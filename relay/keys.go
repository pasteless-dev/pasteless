package relay

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"sort"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// keyInfo is what the relay knows about a key that a verified keyring
// contains (ADR 0049).
type keyInfo struct {
	pub    *mldsa.PublicKey
	role   protocol.Role
	enc    protocol.EncID         // the encryption key of its entry in the keyring
	groups map[protocol.Hash]bool // the pins of its groups
}

// keyStore holds the verified chains of keyrings and the index of keys that
// follows from them. A group is a pin: the pin of a user keyring, or of an
// organization keyring. A device or a requester is in the group of its user
// keyring, and in each organization that has its user as a member and does
// not exclude its key. A runner and an advisor are in the group of their
// organization.
type keyStore struct {
	users map[protocol.Hash]*keyring.UserChain
	orgs  map[protocol.Hash]*keyring.OrgChain
	keys  map[protocol.KeyID]*keyInfo

	// bytes of the versions that the store keeps (ADR 0051)
	size               map[protocol.Hash]int
	total              int
	maxChain, maxStore int
}

func newKeyStore() *keyStore {
	return &keyStore{users: map[protocol.Hash]*keyring.UserChain{},
		orgs: map[protocol.Hash]*keyring.OrgChain{}, keys: map[protocol.KeyID]*keyInfo{},
		size: map[protocol.Hash]int{}, maxChain: maxChainBytes, maxStore: maxStoreBytes}
}

var (
	errNoChain = errors.New("relay: no chain for this pin")
	errTooBig  = errors.New("relay: the chain or the store is too large")
)

// lookup gives the state of a user keyring at a version, for the verification of an
// organization keyring.
func (s *keyStore) lookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	c, ok := s.users[pin]
	if !ok {
		return nil, keyring.ErrUnknownUser
	}
	st := c.State(version)
	if st == nil {
		return nil, keyring.ErrUnknownUser
	}
	return st, nil
}

// add verifies the versions of a `keyrings` frame and keeps the valid ones. It
// returns whether it kept a new version. A frame that does not continue the
// chain that the relay has, or that has a version that is not valid, adds
// nothing from that version on.
func (s *keyStore) add(k *protocol.KeyringsFrame) (bool, error) {
	if len(k.Versions) == 0 {
		return false, nil
	}
	user, org := s.users[k.Pin], s.orgs[k.Pin]
	have := 0
	switch {
	case user != nil:
		have = user.Version()
	case org != nil:
		have = org.Version()
	}
	if k.From > have+1 || (have == 0 && k.From != 1) {
		return false, errNoChain
	}
	skip := have + 1 - k.From
	if skip >= len(k.Versions) {
		return false, nil
	}
	added := false
	for i, env := range k.Versions[skip:] {
		b, err := json.Marshal(env)
		if err != nil {
			return added, err
		}
		if s.size[k.Pin]+len(b) > s.maxChain || s.total+len(b) > s.maxStore {
			return added, errTooBig
		}
		switch {
		case user != nil:
			err = user.Append(env)
		case org != nil:
			err = org.Append(env, s.lookup)
		default: // version 1 of a new chain
			if i != 0 {
				return added, errNoChain
			}
			err = s.start(k.Pin, env)
			user, org = s.users[k.Pin], s.orgs[k.Pin]
		}
		if err != nil {
			return added, err
		}
		s.size[k.Pin] += len(b)
		s.total += len(b)
		added = true
	}
	return added, nil
}

func (s *keyStore) start(pin protocol.Hash, first protocol.Envelope) error {
	switch first.PayloadType {
	case keyring.TypeUserKeyring:
		c, err := keyring.NewUserChain(first)
		if err != nil {
			return err
		}
		if c.Pin() != pin {
			return errors.New("relay: the pin is not the hash of version 1")
		}
		s.users[pin] = c
	case keyring.TypeOrgKeyring:
		c, err := keyring.NewOrgChain(first, s.lookup)
		if err != nil {
			return err
		}
		if c.Pin() != pin {
			return errors.New("relay: the pin is not the hash of version 1")
		}
		s.orgs[pin] = c
	default:
		return errors.New("relay: not a keyring")
	}
	return nil
}

// envelopes returns the chain with this pin.
func (s *keyStore) envelopes(pin protocol.Hash) ([]protocol.Envelope, bool) {
	if c, ok := s.users[pin]; ok {
		return c.Envelopes(), true
	}
	if c, ok := s.orgs[pin]; ok {
		return c.Envelopes(), true
	}
	return nil, false
}

// reindex builds the index of keys again, from the latest state of each chain.
func (s *keyStore) reindex() {
	keys := map[protocol.KeyID]*keyInfo{}
	put := func(sk protocol.SigKey, ek protocol.EncKey, role protocol.Role, group protocol.Hash) *keyInfo {
		id := sk.ID()
		ki := keys[id]
		if ki == nil {
			pub, err := sk.PublicKey()
			if err != nil {
				return nil
			}
			ki = &keyInfo{pub: pub, role: role, enc: ek.ID(), groups: map[protocol.Hash]bool{}}
			keys[id] = ki
		}
		if ki.role != role {
			return nil // a key is in a keyring once (ADR 0006): the first entry wins
		}
		ki.groups[group] = true
		return ki
	}
	for _, pin := range sortedPins(s.users) {
		st := s.users[pin].Latest()
		for _, d := range st.Devices {
			put(d.Key, d.Enc, protocol.RoleDevice, pin)
		}
		for _, r := range st.Requesters {
			put(r.Key, r.Enc, protocol.RoleRequester, pin)
		}
	}
	for _, pin := range sortedPins(s.orgs) {
		st := s.orgs[pin].Latest()
		for _, r := range st.Runners {
			put(r.Key, r.Enc, protocol.RoleRunner, pin)
		}
		for _, a := range st.Advisors {
			put(a.Key, a.Enc, protocol.RoleAdvisor, pin)
		}
		for _, m := range st.Members {
			u, ok := s.users[m.User]
			if !ok {
				continue
			}
			ust := u.Latest()
			for _, d := range ust.Devices {
				if m.KeyAllowed(d.Key.ID()) {
					put(d.Key, d.Enc, protocol.RoleDevice, pin)
				}
			}
			for _, r := range ust.Requesters {
				if m.KeyAllowed(r.Key.ID()) {
					put(r.Key, r.Enc, protocol.RoleRequester, pin)
				}
			}
		}
	}
	s.keys = keys
}

func sortedPins[T any](m map[protocol.Hash]T) []protocol.Hash {
	out := make([]protocol.Hash, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// shares reports whether two keys have a group in common.
func (s *keyStore) shares(a, b protocol.KeyID) bool {
	x, y := s.keys[a], s.keys[b]
	if x == nil || y == nil {
		return false
	}
	for g := range x.groups {
		if y.groups[g] {
			return true
		}
	}
	return false
}

// inGroup reports whether a key is in the group with this pin.
func (s *keyStore) inGroup(k protocol.KeyID, pin protocol.Hash) bool {
	x := s.keys[k]
	return x != nil && x.groups[pin]
}
