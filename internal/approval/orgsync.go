package approval

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// syncTime is how long the UI waits for the chains of a shared organization.
const syncTime = 30 * time.Second

// maxSyncQuestions limits the questions of one sync: the organization, and the user keyrings that
// its versions name.
const maxSyncQuestions = 256

var errUnknownKeyring = errors.New("the relay does not know the keyring")

// orgSync gets the chain of a shared organization from the relay of its link, and the user
// chains that its versions name (ADR 0053). It uses the connection before the link reads it. The
// pin is the anchor: the user keyring of the device lists it. The chains are verified from their
// pins, and kept in the store.
type orgSync struct {
	send      func(*protocol.Frame) error
	nc        net.Conn // for the deadline of the reads
	br        *bufio.Reader
	st        *store.Store
	users     map[protocol.Hash]*keyring.UserChain
	fresh     map[protocol.Hash]bool // the chain is as new as the relay has it
	questions int
	held      []*protocol.Frame // the frames that came during the sync and are not answers
}

// maxHeld limits the frames that a sync holds for the link. A relay that sends more is wrong.
const maxHeld = 1024

// syncOrg sends with send and reads with br. It returns the chain of the organization with this
// pin, and the other frames that came meanwhile, for the link to read. id is the identity of the
// device: its user chain is the one that the UI has.
func syncOrg(send func(*protocol.Frame) error, nc net.Conn, br *bufio.Reader, id *store.Identity, pin protocol.Hash) (*keyring.OrgChain, []*protocol.Frame, error) {
	s := &orgSync{send: send, nc: nc, br: br, st: id.Store, users: map[protocol.Hash]*keyring.UserChain{id.User.Pin(): id.User},
		fresh: map[protocol.Hash]bool{id.User.Pin(): true}}
	if err := nc.SetReadDeadline(time.Now().Add(syncTime)); err != nil {
		return nil, nil, err
	}
	defer nc.SetReadDeadline(time.Time{})
	ch, err := s.org(pin)
	return ch, s.held, err
}

// fetch asks for the versions of a keyring after version `after`.
func (s *orgSync) fetch(pin protocol.Hash, after int) ([]protocol.Envelope, error) {
	if s.questions++; s.questions > maxSyncQuestions {
		return nil, errors.New("too many keyring questions")
	}
	ref := uint64(s.questions)
	if err := s.send(&protocol.Frame{Ref: &ref, Keyring: &protocol.KeyringQuestion{Pin: pin, After: after}}); err != nil {
		return nil, err
	}
	var out []protocol.Envelope
	next := after + 1
	for {
		raw, err := protocol.ReadLine(s.br)
		if err != nil {
			return nil, err
		}
		f, err := protocol.ParseFrame(raw)
		if err != nil {
			continue
		}
		if f.Ref == nil || *f.Ref != ref { // a review or a list of runners: the link reads it later
			if len(s.held) >= maxHeld {
				return nil, errors.New("the relay sent too many frames")
			}
			s.held = append(s.held, f)
			continue
		}
		if f.Error != nil {
			if f.Error.Code == protocol.ErrUnknownKeyring {
				return nil, errUnknownKeyring
			}
			return nil, fmt.Errorf("the relay answered %s", f.Error.Code)
		}
		k := f.Keyrings
		if k == nil || k.Pin != pin || k.From != next {
			return nil, errors.New("the relay sent a keyring answer that does not fit the question")
		}
		out = append(out, k.Versions...)
		next += len(k.Versions)
		if !k.More {
			return out, nil
		}
	}
}

// user loads a user chain from the store and asks the relay for the newer versions.
func (s *orgSync) user(pin protocol.Hash) (*keyring.UserChain, error) {
	ch, err := s.st.LoadUserChain(pin)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	after := 0
	if ch != nil {
		after = ch.Version()
	}
	envs, err := s.fetch(pin, after)
	switch {
	case errors.Is(err, errUnknownKeyring) && ch != nil:
		envs = nil
	case err != nil:
		return nil, err
	}
	for _, e := range envs {
		if ch == nil {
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
		return nil, fmt.Errorf("the user keyring %s is unknown", pin)
	}
	if len(envs) > 0 {
		if err := s.st.SaveUserChain(ch); err != nil {
			return nil, err
		}
	}
	s.users[pin], s.fresh[pin] = ch, true
	return ch, nil
}

func (s *orgSync) lookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	ch := s.users[pin]
	if ch == nil || (ch.State(version) == nil && !s.fresh[pin]) {
		var err error
		if ch, err = s.user(pin); err != nil {
			return nil, err
		}
	}
	if st := ch.State(version); st != nil {
		return st, nil
	}
	return nil, keyring.ErrUnknownUser
}

func (s *orgSync) latest(pin protocol.Hash) (*keyring.UserState, error) {
	ch := s.users[pin]
	if ch == nil || !s.fresh[pin] {
		var err error
		if ch, err = s.user(pin); err != nil {
			return nil, err
		}
	}
	return ch.Latest(), nil
}

func (s *orgSync) org(pin protocol.Hash) (*keyring.OrgChain, error) {
	ch, err := s.st.LoadOrgChain(pin, s.lookup)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	after := 0
	if ch != nil {
		after = ch.Version()
	}
	envs, err := s.fetch(pin, after)
	switch {
	case errors.Is(err, errUnknownKeyring) && ch != nil:
		return ch, nil
	case err != nil:
		return nil, err
	}
	held := ch != nil // the versions that the relay adds are new to this verifier (ADR 0062)
	for _, e := range envs {
		if ch == nil {
			if ch, err = keyring.NewOrgChain(e, s.lookup); err != nil {
				return nil, fmt.Errorf("bad organization keyring: %w", err)
			}
			if ch.Pin() != pin {
				return nil, errors.New("the relay sent a keyring that does not match the pin")
			}
			continue
		}
		add := func() error { return ch.Append(e, s.lookup) }
		if held {
			add = func() error { return ch.AppendNew(e, s.lookup, s.latest) }
		}
		if err := add(); err != nil {
			return nil, fmt.Errorf("the relay sent a keyring version that does not extend the chain: %w", err)
		}
	}
	if ch == nil {
		return nil, errUnknownKeyring
	}
	if len(envs) > 0 {
		if err := s.st.SaveOrgChain(ch); err != nil {
			return nil, err
		}
	}
	return ch, nil
}
