package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Loop connects a Core to a relay (design 2.4, ADR 0007, ADR 0012). It sends
// the hello and the keyrings, reads the frames, and sends the answers.
type Loop struct {
	Core *Core
	Keys *ChainKeys
	Dial func() (net.Conn, error)
	Logf func(format string, args ...any)

	// AskTimeout is how long the runner waits for an answer of the relay to a
	// `keyring` question. 0: 5 seconds (ADR 0012).
	AskTimeout time.Duration
}

const maxConcurrent = 32

func (l *Loop) logf(format string, args ...any) {
	if l.Logf != nil {
		l.Logf(format, args...)
	}
}

type waiter struct {
	ref, conn *uint64
	timer     *time.Timer
}

// session is one connection of the loop.
type session struct {
	l   *Loop
	ctx context.Context
	nc  net.Conn

	wmu sync.Mutex // one writer at a time

	mu      sync.Mutex
	nextRef uint64
	pending map[uint64]chan *protocol.Frame
	waiters map[string]map[*waiter]struct{}

	kick chan struct{}
	sem  chan struct{}
}

// Run serves one connection until it closes or the context ends. It returns
// the reason. The caller connects again after an error.
func (l *Loop) Run(ctx context.Context) error {
	nc, err := l.Dial()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &session{l: l, ctx: ctx, nc: nc, pending: map[uint64]chan *protocol.Frame{},
		waiters: map[string]map[*waiter]struct{}{}, kick: make(chan struct{}, 1), sem: make(chan struct{}, maxConcurrent)}
	defer func() {
		cancel()
		l.Keys.SetFetch(nil)
		l.Core.SetAdvisors(nil)
		l.Core.SetLive(nil)
		s.stopWaiters()
		nc.Close()
	}()
	go func() { // a closed context closes the connection, so that the read stops
		<-ctx.Done()
		nc.Close()
	}()

	o := l.Keys.Org()
	hello := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRunner, Env: l.Core.Env,
		Keyrings: []protocol.KeyringRef{{Pin: o.Pin(), Version: o.Version()}}}
	if err := s.send(&protocol.Frame{Hello: hello}); err != nil {
		return err
	}
	l.Keys.SetFetch(s.fetch)
	l.Core.SetAdvisors(s)
	l.Core.SetLive(s.sendLive)
	go s.worker()
	s.kickWorker() // a request that waited for a restart

	br := bufio.NewReaderSize(nc, 32<<10)
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("the connection to the relay closed: %w", err)
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			continue
		}
		if err := s.dispatch(f); err != nil {
			return err
		}
	}
}

func (s *session) send(f *protocol.Frame) error {
	line, err := f.Line()
	if err != nil {
		return err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return protocol.WriteLine(s.nc, line)
}

// reply sends a frame as the answer to a frame that came with `ref` and `conn`.
func (s *session) reply(to *protocol.Frame, body protocol.Frame) {
	body.Ref, body.Conn = to.Ref, to.Conn
	if err := s.send(&body); err != nil {
		s.l.logf("runner: cannot send an answer: %v", err)
	}
}

func (s *session) errorReply(to *protocol.Frame, code, text string) {
	s.reply(to, protocol.Frame{Error: &protocol.ErrorFrame{Code: code, Text: text}})
}

// dispatch handles one frame. It returns an error only to stop the session.
func (s *session) dispatch(f *protocol.Frame) error {
	// An answer to a question of ours has no `conn`: the relay sets `conn` on
	// every frame that it forwards from another client.
	if f.Conn == nil && f.Ref != nil && (f.Keyrings != nil || f.Error != nil || (f.Sealed != nil && f.Sealed.Type == protocol.SealedAdvice)) {
		if s.deliverPending(f) {
			return nil
		}
	}
	switch f.Kind() {
	case protocol.KindSealed:
		s.spawn(func() { s.request(f) })
	case protocol.KindDecision:
		s.spawn(func() { s.decision(f) })
	case protocol.KindWait:
		s.wait(f)
	case protocol.KindGet:
		s.get(f)
	case protocol.KindWatch:
		s.watch(f)
	case protocol.KindError:
		if f.Conn == nil {
			return fmt.Errorf("the relay refused the runner: %s: %s", f.Error.Code, f.Error.Text)
		}
	}
	return nil
}

func (s *session) spawn(fn func()) {
	select {
	case s.sem <- struct{}{}:
	case <-s.ctx.Done():
		return
	}
	go func() {
		defer func() { <-s.sem }()
		fn()
	}()
}

// ---- requests, decisions and the worker ----

func (s *session) request(f *protocol.Frame) {
	in, err := s.l.Core.Accept(f.Sealed)
	if err != nil {
		s.l.logf("runner: %v", err) // no answer: the requester asks again
		return
	}
	for _, a := range in.Answers {
		if a.Error != nil {
			s.l.logf("runner: refused a request: %s: %s", a.Error.Code, a.Error.Text)
		}
		s.reply(f, *a.Frame())
	}
	if in.Entry != nil && in.Fresh {
		s.l.logf("runner: request %s", in.Entry.ID)
	}
	if in.Entry != nil && s.l.Core.State.Final(in.Entry) == nil {
		s.addWaiter(in.Entry.ID, &waiter{ref: f.Ref, conn: f.Conn})
		if fin := s.l.Core.State.Final(in.Entry); fin != nil { // it ended while we registered
			s.finish(in.Entry)
		}
	}
	// The request can wait for its advice now: the requester has `queued`.
	if err := s.l.Core.Enqueue(in); err != nil {
		s.l.logf("runner: %v", err)
		return
	}
	s.deliver(&in.Effects)
	s.kickWorker()
}

func (s *session) decision(f *protocol.Frame) {
	res, err := s.l.Core.HandleDecision(f.Decision.Envelope)
	if err != nil {
		s.l.logf("runner: %v", err)
		return
	}
	s.l.logf("runner: decision: %s", res.Why)
	s.deliver(&res.Effects)
	s.kickWorker()
}

func (s *session) kickWorker() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// worker runs the approved commands, one at a time.
func (s *session) worker() {
	for {
		select {
		case <-s.kick:
		case <-s.ctx.Done():
			return
		}
		for {
			eff, ran, err := s.l.Core.RunNext(s.ctx)
			if err != nil {
				s.l.logf("runner: %v", err)
			}
			if eff != nil {
				s.deliver(eff)
			}
			if !ran || s.ctx.Err() != nil {
				break
			}
		}
	}
}

// deliver sends the reviews to the devices, and the final statuses to the
// askers that wait for them.
func (s *session) deliver(eff *Effects) {
	for _, r := range eff.Reviews {
		if err := s.send(&protocol.Frame{Sealed: r}); err != nil {
			s.l.logf("runner: cannot send a review: %v", err)
		}
	}
	for _, e := range eff.Finished {
		s.finish(e)
	}
}

// sendLive sends a snapshot of a running command (ADR 0058). The next one replaces a lost one.
func (s *session) sendLive(sealed *protocol.Sealed) {
	_ = s.send(&protocol.Frame{Sealed: sealed})
}

func (s *session) finish(e *Entry) {
	final := s.l.Core.State.Final(e)
	if final == nil {
		return
	}
	if rec := s.l.Core.TakeRecord(e.ID); rec != nil {
		if err := s.send(&protocol.Frame{Sealed: rec}); err != nil {
			s.l.logf("runner: cannot send a record: %v", err)
		}
	}
	for _, w := range s.takeWaiters(e.ID) {
		s.reply(&protocol.Frame{Ref: w.ref, Conn: w.conn}, protocol.Frame{Sealed: final})
	}
}

// ---- waiters ----

func (s *session) addWaiter(id string, w *waiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waiters[id] == nil {
		s.waiters[id] = map[*waiter]struct{}{}
	}
	s.waiters[id][w] = struct{}{}
}

func (s *session) takeWaiters(id string) []*waiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*waiter
	for w := range s.waiters[id] {
		if w.timer != nil {
			w.timer.Stop()
		}
		out = append(out, w)
	}
	delete(s.waiters, id)
	return out
}

func (s *session) stopWaiters() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ws := range s.waiters {
		for w := range ws {
			if w.timer != nil {
				w.timer.Stop()
			}
		}
	}
	s.waiters = map[string]map[*waiter]struct{}{}
}

// wait answers `wait`: the final status when there is one, else after the
// time that the asker gave, an error `pending` (ADR 0007).
func (s *session) wait(f *protocol.Frame) {
	id := f.Wait.ID
	final, err := s.l.Core.StatusFor(id)
	switch {
	case errors.Is(err, ErrUnknownID):
		s.errorReply(f, protocol.ErrUnknownID, "the runner does not know this request")
		return
	case final != nil:
		s.reply(f, protocol.Frame{Sealed: final})
		return
	}
	w := &waiter{ref: f.Ref, conn: f.Conn}
	w.timer = time.AfterFunc(time.Duration(f.Wait.Seconds)*time.Second, func() {
		s.mu.Lock()
		_, still := s.waiters[id][w]
		delete(s.waiters[id], w)
		s.mu.Unlock()
		if still {
			s.errorReply(f, protocol.ErrPending, "no status yet")
		}
	})
	s.addWaiter(id, w)
	if e, ok := s.l.Core.State.ByID(id); ok && s.l.Core.State.Final(e) != nil { // it ended while we registered
		s.finish(e)
	}
}

func (s *session) get(f *protocol.Frame) {
	b, ok := s.l.Core.State.Blob(f.Get.Blob)
	if !ok {
		s.errorReply(f, protocol.ErrUnknownBlob, "no such blob")
		return
	}
	s.reply(f, protocol.Frame{Sealed: b})
}

// watch gives a device the reviews that wait at the head of the queues. New
// reviews reach the devices that are connected through the relay, which routes
// them by `to`, so the answer is made once.
func (s *session) watch(f *protocol.Frame) {
	for _, r := range s.l.Core.Heads() {
		s.reply(f, protocol.Frame{Sealed: r})
	}
}

// ---- questions of the runner ----

func (s *session) deliverPending(f *protocol.Frame) bool {
	s.mu.Lock()
	ch := s.pending[*f.Ref]
	s.mu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- f:
	default:
	}
	return true
}

// fetch asks the relay for the versions of a keyring after a version, and for
// the policies. It waits at most AskTimeout.
func (s *session) fetch(pin protocol.Hash, after int) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
	wait := s.l.AskTimeout
	if wait <= 0 {
		wait = 5 * time.Second
	}
	s.mu.Lock()
	s.nextRef++
	ref := s.nextRef
	ch := make(chan *protocol.Frame, 16)
	s.pending[ref] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, ref)
		s.mu.Unlock()
	}()
	if err := s.send(&protocol.Frame{Ref: &ref, Keyring: &protocol.KeyringQuestion{Pin: pin, After: after}}); err != nil {
		return nil, nil, err
	}
	var versions []protocol.Envelope
	var pols []protocol.PolicyFrame
	next := after + 1
	deadline := time.After(wait)
	for {
		select {
		case f := <-ch:
			if f.Error != nil {
				return nil, nil, fmt.Errorf("%s: %s", f.Error.Code, f.Error.Text)
			}
			k := f.Keyrings
			if k.Pin != pin || k.From != next {
				return nil, nil, errors.New("the relay answered with other versions than we asked for")
			}
			versions = append(versions, k.Versions...)
			pols = append(pols, k.Policies...)
			next += len(k.Versions)
			if !k.More {
				return versions, pols, nil
			}
		case <-deadline:
			return nil, nil, errors.New("no answer from the relay")
		case <-s.ctx.Done():
			return nil, nil, s.ctx.Err()
		}
	}
}

// Ask sends a job to the relay, and waits for the advice or for an error (ADR 0021).
func (s *session) Ask(ctx context.Context, job *protocol.Sealed) (*protocol.Sealed, error) {
	s.mu.Lock()
	s.nextRef++
	ref := s.nextRef
	ch := make(chan *protocol.Frame, 4)
	s.pending[ref] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, ref)
		s.mu.Unlock()
	}()
	if err := s.send(&protocol.Frame{Ref: &ref, Sealed: job}); err != nil {
		return nil, err
	}
	select {
	case f := <-ch:
		switch {
		case f.Error != nil && f.Error.Code == protocol.ErrNoAdvisor:
			return nil, ErrNoAdvisor
		case f.Error != nil && f.Error.Code == protocol.ErrBusy:
			return nil, ErrBusy
		case f.Error != nil:
			return nil, fmt.Errorf("%s: %s", f.Error.Code, f.Error.Text)
		}
		return f.Sealed, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
