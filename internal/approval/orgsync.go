package approval

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"time"

	"github.com/pasteless-dev/pasteless/internal/keysync"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// syncTime is how long the UI waits for the chains of a shared organization.
const syncTime = 30 * time.Second

// maxSyncQuestions limits the questions of one sync: the organization, and the user keyrings that
// its versions name.
const maxSyncQuestions = 256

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
	ans := keysync.NewAnswer(pin, after)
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
		done, err := ans.Add(f)
		if err != nil {
			return nil, err
		}
		if done {
			return ans.Versions, nil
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
	case errors.Is(err, keysync.ErrUnknownKeyring) && ch != nil:
		envs = nil
	case err != nil:
		return nil, err
	}
	if ch, err = keysync.ExtendUser(ch, pin, envs); err != nil {
		return nil, err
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
	case errors.Is(err, keysync.ErrUnknownKeyring) && ch != nil:
		return ch, nil
	case err != nil:
		return nil, err
	}
	if ch, err = keysync.ExtendOrg(ch, pin, envs, s.lookup, s.latest); err != nil {
		return nil, err
	}
	if len(envs) > 0 {
		if err := s.st.SaveOrgChain(ch); err != nil {
			return nil, err
		}
	}
	return ch, nil
}
