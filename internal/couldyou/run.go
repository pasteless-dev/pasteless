package couldyou

import (
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Defaults and limits of the waiting time, in seconds (design 4.11).
const (
	DefaultWait = 90
	MaxWait     = 3600
)

// connection attempts before the runner has given an ID (ADR 0012)
const maxAttempts = 3

// RunOptions describes one request.
type RunOptions struct {
	Env     string // "": the environment of the invite
	Command string
	Mode    protocol.Mode // "": read
	Unhide  []string
	Expose  []string // parts of the host that the command needs (ADR 0013)
	Why     string   // why the agent needs the command (optional)
	Wait    time.Duration
}

// Result is what one run found out. Exactly one of these is set: Status
// (the final status), Pending (an ID, no final status) or Reason (the runner
// refused the request before it gave an ID).
type Result struct {
	ID      string
	Status  *protocol.Status
	Stdout  []byte
	Stderr  []byte
	Pending bool
	Reason  string
}

// Run sends a request and waits for its status (ADR 0012). It tries the relays in order.
func (c *Client) Run(o RunOptions) (*Result, error) {
	return c.onRelays(true, func() (*Result, error) { return c.run(o) })
}

// run is Run on the relay of c.entry.
func (c *Client) run(o RunOptions) (*Result, error) {
	rf, t, err := c.prepare(o.Env)
	if err != nil {
		return nil, rejected(err)
	}
	if o.Mode == "" {
		o.Mode = protocol.ModeRead
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	expose := append([]string{}, o.Expose...)
	slices.Sort(expose)
	expose = slices.Compact(expose)
	req := &protocol.Request{To: t.Runner.Key.ID(), Env: t.Env, Command: o.Command, Mode: o.Mode,
		Unhide: append([]string{}, o.Unhide...), Expose: expose, Why: o.Why, Nonce: nonce,
		User: protocol.KeyringRef{Pin: rf.Pin, Version: t.User.Version()}}
	if err := req.Validate(); err != nil {
		return nil, rejected(fail("%v", err))
	}
	env, err := protocol.SignMessage(req, c.key.Signer())
	if err != nil {
		return nil, err
	}
	want, err := env.Hash()
	if err != nil {
		return nil, err
	}
	rx, err := t.Runner.Enc.PublicKey()
	if err != nil {
		return nil, err
	}
	sealed, err := protocol.SealEnvelope(protocol.SealedRequest, t.Env, []hpke.PublicKey{rx}, env)
	if err != nil {
		return nil, rejected(fail("%v", err))
	}

	deadline := time.Now().Add(o.Wait)
	id := ""
	for attempt := 0; ; attempt++ {
		ref := c.conn.nextRef()
		err = c.conn.send(&protocol.Frame{Ref: &ref, Sealed: sealed})
		var st *protocol.Status
		if err == nil {
			st, id, err = c.awaitStatus(t, ref, &want, id, deadline)
		}
		switch {
		case err == nil:
			res, ferr := c.finish(t, id, st)
			if errors.Is(ferr, errClosed) { // the agent can get the output with --resume
				return &Result{ID: id, Pending: true}, nil
			}
			return res, ferr
		case errors.Is(err, errTimeout):
			if id == "" {
				return nil, fail("no answer from the runner")
			}
			return &Result{ID: id, Pending: true}, nil
		case errors.Is(err, errClosed):
			if id != "" {
				return &Result{ID: id, Pending: true}, nil
			}
			if attempt+1 >= maxAttempts {
				return nil, fail("the connection to pasteless closed before the runner answered")
			}
			if err := c.connect(true); err != nil { // the same request bytes: the same ID
				return nil, err
			}
		default:
			var we *wireError
			if errors.As(err, &we) {
				return &Result{Reason: reason(we)}, nil
			}
			return nil, err
		}
	}
}

// Resume asks again for the status of a request (couldyou --resume ID). It tries the relays
// in order.
func (c *Client) Resume(id string, wait time.Duration) (*Result, error) {
	return c.onRelays(true, func() (*Result, error) { return c.resume(id, wait) })
}

// resume is Resume on the relay of c.entry.
func (c *Client) resume(id string, wait time.Duration) (*Result, error) {
	i := strings.LastIndexByte(id, ':')
	if i < 1 || i == len(id)-1 {
		return nil, rejected(fail("bad request id %q", id))
	}
	_, t, err := c.prepare(id[:i])
	if err != nil {
		return nil, rejected(err)
	}
	secs := int(wait / time.Second)
	secs = max(1, min(secs, MaxWait))
	ref := c.conn.nextRef()
	if err := c.conn.send(&protocol.Frame{Ref: &ref, Wait: &protocol.WaitFrame{Env: t.Env, ID: id, Seconds: secs}}); err != nil {
		return nil, fail("the connection to pasteless closed")
	}
	st, _, err := c.awaitStatus(t, ref, nil, id, time.Now().Add(wait+5*time.Second))
	var we *wireError
	switch {
	case err == nil:
		if st.ID != id {
			return nil, fail("the runner answered for another request")
		}
		res, ferr := c.finish(t, id, st)
		if errors.Is(ferr, errClosed) {
			return nil, fail("the connection to pasteless closed")
		}
		return res, ferr
	case errors.Is(err, errTimeout):
		return &Result{ID: id, Pending: true}, nil
	case errors.As(err, &we) && we.Code == protocol.ErrPending:
		return &Result{ID: id, Pending: true}, nil
	case errors.As(err, &we):
		return &Result{ID: id, Reason: we.Code}, nil
	case errors.Is(err, errClosed):
		return nil, fail("the connection to pasteless closed")
	}
	return nil, err
}

// awaitStatus reads the answers with this ref until a final status comes.
// It returns the ID that a `queued` status gave. A status that does not
// verify is dropped, as the rules of ADR 0012 say.
func (c *Client) awaitStatus(t *target, ref uint64, want *protocol.Hash, id string, deadline time.Time) (*protocol.Status, string, error) {
	for {
		f, err := c.conn.recvRef(ref, deadline)
		if err != nil {
			return nil, id, err
		}
		if f.Sealed == nil {
			continue
		}
		st, err := c.openStatus(t, f.Sealed, want)
		if err != nil {
			continue
		}
		if want == nil && id != "" && st.ID != id {
			continue
		}
		id = st.ID
		if st.Status == protocol.StatusQueued {
			continue
		}
		return st, id, nil
	}
}

// openStatus opens a sealed status and verifies it: the runner key signed it,
// it is for this requester, it is in this environment, and (when known) it
// is about our request.
func (c *Client) openStatus(t *target, s *protocol.Sealed, want *protocol.Hash) (*protocol.Status, error) {
	if s.Type != protocol.SealedStatus || s.Env != t.Env {
		return nil, errors.New("not a status of this environment")
	}
	env, err := s.OpenEnvelope(c.key.Opener())
	if err != nil {
		return nil, err
	}
	runnerPub, err := t.Runner.Key.PublicKey()
	if err != nil {
		return nil, err
	}
	var st protocol.Status
	signers, err := env.Open(&st, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		return runnerPub, k == t.Runner.Key.ID()
	})
	if err != nil || len(signers) != 1 {
		return nil, errors.New("bad signature")
	}
	if st.To != c.key.KeyID() {
		return nil, errors.New("status for another requester")
	}
	if i := strings.LastIndexByte(st.ID, ':'); st.ID[:i] != t.Env {
		return nil, errors.New("status for another environment")
	}
	if want != nil && st.Request != *want {
		return nil, errors.New("status for another request")
	}
	return &st, nil
}

// finish gets the output blobs of a final status.
func (c *Client) finish(t *target, id string, st *protocol.Status) (*Result, error) {
	res := &Result{ID: id, Status: st}
	var err error
	if res.Stdout, err = c.getBlob(t, st.Stdout); err != nil {
		return nil, err
	}
	if res.Stderr, err = c.getBlob(t, st.Stderr); err != nil {
		return nil, err
	}
	return res, nil
}

// getBlob asks for a blob and checks its hash and its length (ADR 0012).
func (c *Client) getBlob(t *target, b *protocol.BlobRef) ([]byte, error) {
	if b == nil {
		return nil, nil
	}
	ref := c.conn.nextRef()
	if err := c.conn.send(&protocol.Frame{Ref: &ref, Get: &protocol.GetFrame{Env: t.Env, Blob: b.Blob}}); err != nil {
		return nil, err
	}
	for {
		f, err := c.conn.recvRef(ref, time.Now().Add(30*time.Second))
		if err != nil {
			var we *wireError
			if errors.As(err, &we) || errors.Is(err, errTimeout) {
				return nil, fail("the output is not valid (%v)", err)
			}
			return nil, err
		}
		s := f.Sealed
		if s == nil || s.Type != protocol.SealedBlob || s.Env != t.Env {
			continue
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(s.Sealed)
		if err != nil || protocol.HashBytes(raw) != b.Blob {
			continue // not the blob that the signed status names
		}
		plain, err := s.Open(c.key.Opener())
		if err != nil || len(plain) != b.Bytes {
			return nil, fail("the output is not valid")
		}
		return plain, nil
	}
}
