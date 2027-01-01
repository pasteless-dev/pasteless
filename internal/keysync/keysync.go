// Package keysync holds the checks that a program makes when it gets the versions of a keyring from
// a relay (ADR 0007, ADR 0062). It has no connection, no store and no timer: the caller sends the
// question, reads the frames, and saves the chain.
package keysync

import (
	"errors"
	"fmt"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// ErrUnknownKeyring says that the relay does not know the keyring, or that the caller got no
// version of it and holds none.
var ErrUnknownKeyring = errors.New("the relay does not know the keyring")

// Answer collects the frames that answer one `keyring` question.
type Answer struct {
	Versions []protocol.Envelope // the versions after the version in the question
	Policies []protocol.PolicyFrame

	pin  protocol.Hash
	next int // the number that the next frame must start with
}

// NewAnswer starts the answer to a question about the keyring with this pin, after a version.
func NewAnswer(pin protocol.Hash, after int) *Answer {
	return &Answer{pin: pin, next: after + 1}
}

// Add reads a frame that has the ref of the question. It returns true when the answer is complete.
// A frame that is an error, or that does not fit the question, is an error.
func (a *Answer) Add(f *protocol.Frame) (done bool, err error) {
	if f.Error != nil {
		if f.Error.Code == protocol.ErrUnknownKeyring {
			return false, ErrUnknownKeyring
		}
		return false, fmt.Errorf("the relay said %s: %s", f.Error.Code, f.Error.Text)
	}
	k := f.Keyrings
	if k == nil || k.Pin != a.pin || k.From != a.next {
		return false, errors.New("the relay sent a keyring answer that does not fit the question")
	}
	a.Versions = append(a.Versions, k.Versions...)
	a.Policies = append(a.Policies, k.Policies...)
	a.next += len(k.Versions)
	return !k.More, nil
}

// ExtendUser adds the versions to a user chain. With a nil chain, it starts the chain from the first
// version, and the pin of the chain must be pin. It changes the chain that it gets. With no version
// and no chain, it returns ErrUnknownKeyring.
func ExtendUser(ch *keyring.UserChain, pin protocol.Hash, envs []protocol.Envelope) (*keyring.UserChain, error) {
	for _, e := range envs {
		if ch == nil {
			var err error
			if ch, err = keyring.NewUserChain(e); err != nil {
				return nil, fmt.Errorf("bad user keyring: %w", err)
			}
			if ch.Pin() != pin {
				return nil, errors.New("the relay sent a keyring that does not match the pin")
			}
			continue
		}
		if err := ch.Append(e); err != nil {
			return nil, fmt.Errorf("the relay sent a user keyring version that does not extend the chain: %w", err)
		}
	}
	if ch == nil {
		return nil, ErrUnknownKeyring
	}
	return ch, nil
}

// ExtendOrg adds the versions to an organization chain, as ExtendUser does. The caller holds a chain
// that it verified before, so each version that it adds is new to the caller: its signer must not
// be removed since (ADR 0062, keyring.AppendNew). A caller that keeps the old chain after an error
// passes a clone, because the versions before the bad one stay in the chain.
func ExtendOrg(ch *keyring.OrgChain, pin protocol.Hash, envs []protocol.Envelope, users keyring.UserLookup, latest keyring.UserLatest) (*keyring.OrgChain, error) {
	held := ch != nil
	for _, e := range envs {
		if ch == nil {
			var err error
			if ch, err = keyring.NewOrgChain(e, users); err != nil {
				return nil, fmt.Errorf("bad organization keyring: %w", err)
			}
			if ch.Pin() != pin {
				return nil, errors.New("the relay sent a keyring that does not match the pin")
			}
			continue
		}
		add := func() error { return ch.Append(e, users) }
		if held {
			add = func() error { return ch.AppendNew(e, users, latest) }
		}
		if err := add(); err != nil {
			return nil, fmt.Errorf("the relay sent a keyring version that does not extend the chain: %w", err)
		}
	}
	if ch == nil {
		return nil, ErrUnknownKeyring
	}
	return ch, nil
}
