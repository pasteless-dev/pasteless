// Package advisor is the advisor program (ADR 0017, ADR 0021, ADR 0044). It connects to the relay,
// takes the jobs that the runners of its organization send, runs the advice command on each,
// signs the advice and sends it back.
package advisor

import (
	"bufio"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// Options are the settings of `pasteless advisor`.
type Options struct {
	DataDir    string // "": the default data directory
	RelayDir   string // the directory of the sockets of the relay
	StartRelay bool   // start the relay when it does not run
	Command    Command
	Logf       func(format string, args ...any)
	// AskTimeout is how long the advisor waits for an answer of the relay to a `keyring`
	// question. 0: 5 seconds.
	AskTimeout time.Duration
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

const refreshEvery = 30 * time.Second // the most often that the advisor asks for the organization keyring (ADR 0017)

// advisor is the state that lives from one connection to the next.
type advisor struct {
	o    *Options
	key  *store.KeyPair
	keys *runner.ChainKeys

	mu          sync.Mutex
	lastRefresh time.Time
}

// Serve runs the advisor until the context ends. It connects again after a loss, with a pause that
// grows to 10 seconds.
func Serve(ctx context.Context, o Options) error {
	dataDir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dataDir, true)
	if err != nil {
		return err
	}
	ad, err := st.AdvisorDir()
	if err != nil {
		return err
	}
	pin, err := runner.ReadOrgFile(ad)
	if err != nil {
		return fmt.Errorf("advisor: this machine is not an advisor (no valid %s): run `pasteless join` with an invite of an admin: %w", filepath.Join(ad, "org.json"), err)
	}
	key, err := store.ReadKey(filepath.Join(ad, "key.json"))
	if err != nil {
		return err
	}
	keys, err := runner.NewChainKeys(st, pin, "", nil)
	if err != nil {
		return fmt.Errorf("advisor: cannot load the organization keyring: %w", err)
	}
	a := &advisor{o: &o, key: key, keys: keys}
	if _, ok := keys.Org().Latest().AdvisorKey(key.KeyID()); !ok {
		return fmt.Errorf("advisor: the key of this machine (%s) is not an advisor in the organization keyring", key.KeyID())
	}
	o.logf("advisor: serving %s", relay.PathsIn(o.RelayDir).Socket)
	pause := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := a.run(ctx)
		if ctx.Err() != nil {
			return nil
		}
		o.logf("advisor: %v", err)
		if time.Since(start) > time.Minute {
			pause = time.Second
		}
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return nil
		}
		pause = min(pause*2, 10*time.Second)
	}
	return nil
}

// session is one connection to the relay.
type session struct {
	a   *advisor
	ctx context.Context
	nc  net.Conn

	wmu sync.Mutex // one writer at a time

	mu      sync.Mutex
	nextRef uint64
	pending map[uint64]chan *protocol.Frame
}

func (a *advisor) run(ctx context.Context) error {
	if a.o.StartRelay {
		if err := relay.EnsureRunning(a.o.RelayDir); err != nil {
			return err
		}
	}
	nc, err := net.DialTimeout("unix", relay.PathsIn(a.o.RelayDir).Socket, 5*time.Second)
	if err != nil {
		return err
	}
	if err := relay.Start(nc, protocol.RoleAdvisor, a.key.Signer(), a.keys.Upload()); err != nil {
		nc.Close()
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &session{a: a, ctx: ctx, nc: nc, pending: map[uint64]chan *protocol.Frame{}}
	defer func() {
		cancel()
		a.keys.SetFetch(nil)
		nc.Close()
	}()
	go func() { <-ctx.Done(); nc.Close() }()

	o := a.keys.Org()
	hello := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleAdvisor, Keys: []protocol.EncID{a.key.EncID()},
		Keyrings: []protocol.KeyringRef{{Pin: o.Pin(), Version: o.Version()}}}
	if err := s.send(&protocol.Frame{Hello: hello}); err != nil {
		return err
	}
	a.keys.SetFetch(s.fetch)

	// The reader runs on its own, so that the answers to `keyring` can arrive while a job runs.
	jobs := make(chan *protocol.Frame, 1)
	readErr := make(chan error, 1)
	go func() { readErr <- s.read(jobs) }()
	for {
		select {
		case f := <-jobs:
			if reply, err := s.advise(f); err != nil {
				a.o.logf("advisor: no advice for a job: %v", err) // the runner waits for its timeout
			} else if err := s.send(reply); err != nil {
				return err
			}
			if err := s.send(&protocol.Frame{Ready: &protocol.Empty{}}); err != nil {
				return err
			}
		case err := <-readErr:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("the connection to the relay closed: %w", err)
		case <-ctx.Done():
			return ctx.Err()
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

// read sends the jobs to jobs and the answers to a question to the asker. It returns on an error.
func (s *session) read(jobs chan<- *protocol.Frame) error {
	br := bufio.NewReaderSize(s.nc, 32<<10)
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			return err
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			continue
		}
		switch {
		case f.Sealed != nil && f.Sealed.Type == protocol.SealedAdviceRequest:
			select {
			case jobs <- f:
			default: // the relay gives one job at a time: this is a fault, and the runner times out
				s.a.o.logf("advisor: a job came while another one runs: dropped")
			}
		case f.Ref != nil:
			s.mu.Lock()
			ch := s.pending[*f.Ref]
			s.mu.Unlock()
			if ch != nil {
				select {
				case ch <- f:
				default:
				}
			}
		}
	}
}

// fetch asks the relay for versions of a keyring (`keyring`, ADR 0007).
func (s *session) fetch(pin protocol.Hash, after int) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
	wait := s.a.o.AskTimeout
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
			if k == nil || k.Pin != pin || k.From != next {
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

// refreshOrg asks for a newer organization keyring, at most once in 30 seconds.
func (a *advisor) refreshOrg() {
	a.mu.Lock()
	if time.Since(a.lastRefresh) < refreshEvery {
		a.mu.Unlock()
		return
	}
	a.lastRefresh = time.Now()
	a.mu.Unlock()
	a.keys.RefreshOrg()
}

// advise checks a job, runs the advice command, and makes the frame with the signed advice. An
// error means that the advisor sends no advice.
func (s *session) advise(f *protocol.Frame) (*protocol.Frame, error) {
	a := s.a
	env, err := f.Sealed.OpenEnvelope(a.key.Opener())
	if err != nil {
		return nil, fmt.Errorf("cannot open the job: %w", err)
	}
	if len(env.Signatures) != 1 {
		return nil, errors.New("the job has not exactly one signature")
	}
	signer := env.Signatures[0].KeyID
	if _, ok := a.keys.Org().Latest().RunnerKey(signer); !ok {
		a.refreshOrg() // a runner that the organization added lately
	}
	org := a.keys.Org()
	run, ok := org.Latest().RunnerKey(signer)
	if !ok {
		return nil, fmt.Errorf("the key %s that signed the job is not a runner of the organization", signer)
	}
	pub, err := run.Key.PublicKey()
	if err != nil {
		return nil, err
	}
	var job protocol.Job
	if _, err := env.Open(&job, func(id protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, id == signer }); err != nil {
		return nil, fmt.Errorf("the signature of the job does not verify: %w", err)
	}
	if job.Org.Pin != org.Pin() || job.Env != string(run.Key.ID()) || f.Sealed.Env != string(run.Key.ID()) {
		return nil, errors.New("the job is not for this organization, or the environment is not the one of its runner")
	}
	hash, err := env.Hash()
	if err != nil {
		return nil, err
	}
	in := &Input{Version: InputVersion, Command: job.Command, Mode: string(job.Mode), Expose: job.Expose,
		Unhide: job.Unhide, Why: job.Why, Facts: job.Facts, History: []json.RawMessage{}}
	advice, err := a.o.Command.Run(s.ctx, in, a.o.logf)
	if err != nil {
		return nil, err
	}
	signed, err := protocol.SignMessage(&protocol.AdviceAnswer{Job: hash, Advice: *advice}, a.key.Signer())
	if err != nil {
		return nil, err
	}
	x, err := run.Enc.PublicKey()
	if err != nil {
		return nil, err
	}
	sealed, err := protocol.SealEnvelope(protocol.SealedAdvice, job.Env, []hpke.PublicKey{x}, signed)
	if err != nil {
		return nil, err
	}
	return &protocol.Frame{Ref: f.Ref, Conn: f.Conn, Sealed: sealed}, nil
}
