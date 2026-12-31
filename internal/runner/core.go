package runner

import (
	"crypto/hpke"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Core is the logic of a runner that does not need a network: it takes a
// request or a decision, and gives the frames that must go out. The loop that
// talks to the relay uses it. A Core is safe for use by several goroutines.
type Core struct {
	Env      string
	Key      *store.KeyPair
	State    *State
	Verifier *Verifier
	Keys     Keyrings
	Place    Place
	// Now is the clock of the runner. nil: the real clock. A review expires by
	// this clock only (ADR 0004).
	Now func() time.Time
	// ReviewLife is how long a review lasts. 0: 60 minutes.
	ReviewLife time.Duration
	// Exec runs the approved commands.
	Exec sandbox.Executor
	// Run says how a command runs.
	Run RunConfig
	// Audit is the audit log (design 6.12, ADR 0030). nil: no log.
	Audit *slog.Logger
	// AdviceTimeout is how long the runner waits for advice. 0: DefaultAdviceTimeout.
	AdviceTimeout time.Duration

	mu      sync.Mutex
	running bool                      // a command runs: one at a time
	queues  map[protocol.Hash][]*Item // by the pin of the user, in arrival order

	recMu   sync.Mutex
	records map[string]*protocol.Sealed // sealed records to send, by the ID of the request (ADR 0057)

	liveMu sync.Mutex
	live   func(*protocol.Sealed) // sends a snapshot of a running command (ADR 0058). nil: none

	advMu    sync.Mutex // the connection to the advisors, and the time of the last question for the keyring
	advisors Advisors
	orgAsked time.Time
}

// Answer is one frame for the asker of a request.
type Answer struct {
	Sealed *protocol.Sealed
	Error  *protocol.ErrorFrame
}

// Frame returns the answer as a frame body. The caller adds `ref` and `conn`.
func (a Answer) Frame() *protocol.Frame {
	return &protocol.Frame{Sealed: a.Sealed, Error: a.Error}
}

// Effects are what a step of the runner makes the loop do.
type Effects struct {
	// Reviews are sealed reviews that the devices must get.
	Reviews []*protocol.Sealed
	// Finished are the requests that got a final status. The loop sends the
	// status to the askers that wait for it.
	Finished []*Entry
}

func (c *Core) orgRef() protocol.KeyringRef {
	o := c.Keys.Org()
	return protocol.KeyringRef{Pin: o.Pin(), Version: o.Version()}
}

// seal signs a status for an entry, and seals it for the requester.
func (c *Core) seal(e *Entry, st protocol.Status) (*protocol.Sealed, error) {
	st.ID, st.Request, st.Org = e.ID, e.Hash, c.orgRef()
	st.To = e.Envelope.Signatures[0].KeyID
	if st.Flags == nil {
		st.Flags = []string{}
	}
	env, err := protocol.SignMessage(&st, c.Key.Signer())
	if err != nil {
		return nil, err
	}
	x, err := e.Requester.PublicKey()
	if err != nil {
		return nil, err
	}
	return protocol.SealEnvelope(protocol.SealedStatus, c.Env, []hpke.PublicKey{x}, env)
}

// settle holds what the history record needs besides the request and the
// status.
type settle struct {
	review    *protocol.Hash
	advice    *protocol.RecordAdvice // the advice of that review, or nil
	noAdvice  string                 // when advice is nil: why (ADR 0020). "": no review
	decidedBy []protocol.KeyID
	outBytes  int
}

// forReview sets what a record keeps from the review that the decision used.
func (s *settle) forReview(rs *ReviewState) {
	if rs == nil {
		return
	}
	h := rs.Hash
	s.review = &h
	s.advice, s.noAdvice = rs.recordAdvice()
}

// Finish gives an entry its final status, writes it and the history record,
// and returns the sealed status to send. If the entry has a final status
// already, it returns that one and false: the first decision wins (design
// 6.10). It does not change the queues: use it for a request that is not in a
// queue.
func (c *Core) Finish(e *Entry, st protocol.Status) (*protocol.Sealed, bool, error) {
	return c.finish(e, st, settle{})
}

func (c *Core) finish(e *Entry, st protocol.Status, info settle) (*protocol.Sealed, bool, error) {
	if f := c.State.Final(e); f != nil {
		return f, false, nil
	}
	sealed, err := c.seal(e, st)
	if err != nil {
		return nil, false, err
	}
	ok, err := c.State.SetFinal(e, sealed)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return c.State.Final(e), false, nil
	}
	if err := c.writeRecord(e, st, info); err != nil {
		return nil, false, err
	}
	return sealed, true, nil
}

// writeRecord signs and keeps the history record of a settled request.
func (c *Core) writeRecord(e *Entry, st protocol.Status, info settle) error {
	var req protocol.Request
	payload, err := e.Envelope.Bytes()
	if err != nil {
		return err
	}
	if err := protocol.Decode(payload, &req); err != nil {
		return err
	}
	decided := info.decidedBy
	if decided == nil {
		decided = []protocol.KeyID{}
	}
	unhide, expose := req.Unhide, req.Expose
	if unhide == nil {
		unhide = []string{}
	}
	if expose == nil {
		expose = []string{}
	}
	advice, noAdvice := info.advice, info.noAdvice
	if advice == nil && noAdvice == "" {
		noAdvice = protocol.NoAdviceNoReview
	}
	var signed protocol.Envelope
	_, err = c.State.AppendRecord(func(seq int64) (protocol.Envelope, error) {
		rec := &protocol.Record{Env: c.Env, Seq: seq, ID: e.ID, Request: e.Hash, Review: info.review,
			Command: req.Command, Mode: req.Mode, Why: req.Why, Unhide: unhide, Expose: expose,
			Requester: e.Envelope.Signatures[0].KeyID, User: req.User.Pin, DecidedBy: decided,
			Advice: advice, NoAdvice: noAdvice, Status: st.Status, Exit: st.Exit, OutputBytes: info.outBytes,
			Stdout: st.Stdout, Stderr: st.Stderr, Org: c.orgRef()}
		var err error
		signed, err = protocol.SignMessage(rec, c.Key.Signer())
		return signed, err
	})
	if err != nil {
		return err
	}
	c.auditStatus(e, st, info.outBytes)
	c.keepRecord(e.ID, signed, decided)
	return nil
}

// keepRecord seals the record for the devices of the users that decided, and keeps it until the
// loop sends it (ADR 0057). A request with no decider, or whose deciders have no device, gives none.
func (c *Core) keepRecord(id string, env protocol.Envelope, decided []protocol.KeyID) {
	xs, err := c.deciderKeys(decided, protocol.MaxRecipients)
	if err != nil || len(xs) == 0 {
		return
	}
	sealed, err := protocol.SealEnvelope(protocol.SealedRecord, c.Env, xs, env)
	if err != nil {
		log.Printf("runner: cannot seal the record of %s: %v", id, err)
		return
	}
	c.recMu.Lock()
	defer c.recMu.Unlock()
	if c.records == nil {
		c.records = map[string]*protocol.Sealed{}
	}
	c.records[id] = sealed
}

// TakeRecord returns the sealed record of a settled request, once. nil: there is none.
func (c *Core) TakeRecord(id string) *protocol.Sealed {
	c.recMu.Lock()
	defer c.recMu.Unlock()
	s := c.records[id]
	delete(c.records, id)
	return s
}

// deciderKeys returns the encryption keys of the devices of each user that has a device in
// decided (ADR 0057): first the devices in decided, then the other devices of these users, in the
// order of the keyring. It returns at most max keys (ADR 0058). A key that the organization
// excluded is left out.
func (c *Core) deciderKeys(decided []protocol.KeyID, max int) ([]hpke.PublicKey, error) {
	var first, rest []hpke.PublicKey
	seen := map[protocol.KeyID]bool{}
	for _, m := range c.Keys.Org().Latest().Members {
		us, err := c.Keys.UserLatest(m.User)
		if err != nil || !us.ListsOrg(c.Keys.Org().Pin()) {
			continue
		}
		mine := false
		for _, d := range us.Devices {
			mine = mine || slices.Contains(decided, d.Key.ID())
		}
		if !mine {
			continue
		}
		for _, d := range us.Devices {
			id := d.Key.ID()
			if !m.KeyAllowed(id) || seen[id] {
				continue
			}
			seen[id] = true
			x, err := d.Enc.PublicKey()
			if err != nil {
				return nil, err
			}
			if slices.Contains(decided, id) {
				first = append(first, x)
			} else {
				rest = append(rest, x)
			}
		}
	}
	out := append(first, rest...)
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// rejected makes the final status of a request that did not run.
func rejected(reason string) protocol.Status {
	return protocol.Status{Status: protocol.StatusRejected, Reason: reason}
}

// Intake is what the runner does with a sealed request.
type Intake struct {
	Answers []Answer // frames for the asker, in order
	Entry   *Entry   // the request, when the runner accepted it
	Fresh   bool     // the runner did not have this request before
	Effects          // reviews to send, and requests that finished

	next *Item // the request waits to join its queue: call Enqueue
}

// HandleRequest runs the steps of ADR 0012 for a request: verify, find a
// duplicate, give an ID, answer `queued`, apply the checks that reject it, and
// put it in the queue of its user. An error means that the runner could not
// write its state: it sends no answer, and the requester asks again.
func (c *Core) HandleRequest(s *protocol.Sealed) (*Intake, error) {
	in, err := c.Accept(s)
	if err != nil {
		return nil, err
	}
	if err := c.Enqueue(in); err != nil {
		return nil, err
	}
	return in, nil
}

// Accept runs the steps of HandleRequest up to the queue. The caller sends the answers, and then
// calls Enqueue: the request can wait for its advice there, and the requester must get `queued`
// before.
func (c *Core) Accept(s *protocol.Sealed) (*Intake, error) {
	v, ref := c.Verifier.Check(s)
	if ref != nil {
		return &Intake{Answers: []Answer{{Error: &protocol.ErrorFrame{Code: ref.Code, Text: ref.Text}}}}, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, fresh, err := c.State.Add(v.Envelope, v.Requester.Enc)
	if err != nil {
		return nil, fmt.Errorf("runner: cannot keep the request: %w", err)
	}
	out := &Intake{Entry: e, Fresh: fresh}
	if f := c.State.Final(e); f != nil { // asked again after the end: the final status only
		out.Answers = []Answer{{Sealed: f}}
		return out, nil
	}
	queued, err := c.seal(e, protocol.Status{Status: protocol.StatusQueued})
	if err != nil {
		return nil, err
	}
	out.Answers = []Answer{{Sealed: queued}}
	if !fresh {
		return out, nil // it is in the queue already
	}
	c.auditRequest(e, v)
	if v.Reject != "" {
		final, _, err := c.finish(e, rejected(v.Reject), settle{})
		if err != nil {
			return nil, err
		}
		out.Answers = append(out.Answers, Answer{Sealed: final})
		out.Finished = append(out.Finished, e)
		return out, nil
	}
	out.next = &Item{Entry: e, V: v, Decided: map[protocol.Hash]Approval{}}
	return out, nil
}

// Enqueue puts the request of an Intake in the queue of its user, if it waits for that. It adds the
// reviews and the end of requests to the Effects of the Intake.
func (c *Core) Enqueue(in *Intake) error {
	it := in.next
	if it == nil {
		return nil
	}
	in.next = nil
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enqueue(it, &in.Effects)
}

// enqueue puts an item at the end of the queue of its user. If it is first, it
// gets a review.
func (c *Core) enqueue(it *Item, eff *Effects) error {
	if c.queues == nil {
		c.queues = map[protocol.Hash][]*Item{}
	}
	user := it.V.Member.User
	c.queues[user] = append(c.queues[user], it)
	return c.advance(user, eff)
}

// advance gives a review to the head of a queue when it has none. A request
// that nobody can approve is rejected, and the next one becomes the head.
func (c *Core) advance(user protocol.Hash, eff *Effects) error {
	for {
		q := c.queues[user]
		if len(q) == 0 {
			delete(c.queues, user)
			return nil
		}
		head := q[0]
		if head.Review != nil || head.advising {
			return nil // it has a review, or another caller waits for its advice
		}
		p, advice, advisor, noAdvice, ok := c.advise(head)
		if !ok { // the item ended while the runner waited for the advice
			continue
		}
		rs, err := c.makeReview(head, p, advice, advisor, noAdvice)
		switch {
		case errors.Is(err, errNoApprover), errors.Is(err, errTooManyApprovers):
			if err := c.drop(head, rejected(err.Error()), settle{}, eff); err != nil {
				return err
			}
			continue
		case err != nil:
			return err
		}
		head.Review = rs
		head.Decided = map[protocol.Hash]Approval{}
		eff.Reviews = append(eff.Reviews, rs.Sealed)
		return nil
	}
}

// drop gives an item its final status and takes it out of its queue.
func (c *Core) drop(it *Item, st protocol.Status, info settle, eff *Effects) error {
	if it.cancel != nil {
		it.cancel() // stop the wait for its advice
	}
	if _, _, err := c.finish(it.Entry, st, info); err != nil {
		return err
	}
	user := it.V.Member.User
	c.queues[user] = slices.DeleteFunc(c.queues[user], func(x *Item) bool { return x == it })
	eff.Finished = append(eff.Finished, it.Entry)
	return nil
}

// Heads returns the reviews at the head of each queue, for a device that
// asks (`watch`). They are in the order of the pins of the users.
func (c *Core) Heads() []*protocol.Sealed {
	c.mu.Lock()
	defer c.mu.Unlock()
	pins := make([]protocol.Hash, 0, len(c.queues))
	for p := range c.queues {
		pins = append(pins, p)
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i] < pins[j] })
	var out []*protocol.Sealed
	for _, p := range pins {
		if q := c.queues[p]; len(q) > 0 && q[0].Review != nil {
			out = append(out, q[0].Review.Sealed)
		}
	}
	return out
}

// IgnoreOpen gives the status `ignored` to each request that has no final
// status, at the start of the runner (ADR 0012).
func (c *Core) IgnoreOpen() ([]*Entry, error) {
	open := c.State.Open()
	for _, e := range open {
		if _, _, err := c.Finish(e, protocol.Status{Status: protocol.StatusIgnored}); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// ErrUnknownID is returned by StatusFor for an ID that the runner does not
// know.
var ErrUnknownID = errors.New("runner: unknown request ID")

// StatusFor returns the sealed final status of a request that the asker names
// by ID. It is the answer to `wait`. When there is no final status yet, it
// returns nil and a nil error.
func (c *Core) StatusFor(id string) (*protocol.Sealed, error) {
	e, ok := c.State.ByID(id)
	if !ok {
		return nil, ErrUnknownID
	}
	return c.State.Final(e), nil
}
