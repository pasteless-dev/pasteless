package runner

import (
	"crypto/ecdh"
	"errors"
	"fmt"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// Core is the logic of a runner that does not need a network or a clock of
// its own: it takes a request, and gives the frames that go back. The loop
// that talks to the relay uses it.
type Core struct {
	Env      string
	Key      *store.KeyPair
	State    *State
	Verifier *Verifier
	Keys     Keyrings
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
	return protocol.SealEnvelope(protocol.SealedStatus, c.Env, []*ecdh.PublicKey{x}, env)
}

// Finish gives an entry its final status, writes it, and returns the sealed
// status to send. If the entry has a final status already, it returns that one
// and false: the first decision wins (design 6.10).
func (c *Core) Finish(e *Entry, st protocol.Status) (*protocol.Sealed, bool, error) {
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
	return sealed, true, nil
}

// rejected makes the final status of a request that did not run.
func rejected(reason string) protocol.Status {
	return protocol.Status{Status: protocol.StatusRejected, Reason: reason}
}

// Intake is what the runner does with a sealed request.
type Intake struct {
	Answers []Answer // frames for the asker, in order
	Queue   *Entry   // set when the request must wait in a queue
	Entry   *Entry   // the request, when the runner accepted it
	Fresh   bool     // the runner did not have this request before
}

// HandleRequest runs the steps of ADR 0012 for a request: verify, find a
// duplicate, give an ID, answer `queued`, and apply the checks that reject it.
// An error means that the runner could not write its state: it sends no
// answer, and the requester asks again.
func (c *Core) HandleRequest(s *protocol.Sealed) (*Intake, error) {
	v, ref := c.Verifier.Check(s)
	if ref != nil {
		return &Intake{Answers: []Answer{{Error: &protocol.ErrorFrame{Code: ref.Code, Text: ref.Text}}}}, nil
	}
	e, fresh, err := c.State.Add(v.Envelope, v.Requester.X25519)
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
	if v.Reject != "" {
		final, _, err := c.Finish(e, rejected(v.Reject))
		if err != nil {
			return nil, err
		}
		out.Answers = append(out.Answers, Answer{Sealed: final})
		return out, nil
	}
	out.Queue = e
	return out, nil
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

// StatusFor returns the sealed final status of a request that the asker names
// by ID. It is the answer to `wait`. When there is no final status yet, it
// returns nil and a nil error. For an ID that the runner does not know, it
// returns ErrUnknownID.
var ErrUnknownID = errors.New("runner: unknown request ID")

func (c *Core) StatusFor(id string) (*protocol.Sealed, error) {
	e, ok := c.State.ByID(id)
	if !ok {
		return nil, ErrUnknownID
	}
	return c.State.Final(e), nil
}
