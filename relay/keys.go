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

	// the hooks of the caller (ADR 0059). Both may be nil.
	allowMembers func(pin protocol.Hash, version int, members []protocol.Hash) error
	routes       func(pin protocol.Hash, key protocol.SigKey) bool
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

// refused is the error of Config.AllowMembers. The relay answers `forbidden`
// with its text.
type refused struct{ error }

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

// latest gives the latest state of a user chain that the relay holds (ADR 0062).
func (s *keyStore) latest(pin protocol.Hash) (*keyring.UserState, error) {
	c, ok := s.users[pin]
	if !ok {
		return nil, keyring.ErrUnknownUser
	}
	return c.Latest(), nil
}

// add verifies the versions of a `keyrings` frame and keeps the valid ones. It
// returns whether it kept a new version. A frame that does not continue the
// chain that the relay has, or that has a version that is not valid, adds
// nothing from that version on.
//
// An organization chain grows in a copy. When the copy has a new version, add
// calls allowMembers for the newest one, after all other checks. When the hook
// refuses, add keeps none of the versions of the frame and returns a refused
// error (ADR 0059).
func (s *keyStore) add(k *protocol.KeyringsFrame) (bool, error) {
	if len(k.Versions) == 0 {
		return false, nil
	}
	user, org := s.users[k.Pin], s.orgs[k.Pin]
	held := org != nil // the relay had this chain: its next versions are new to it (ADR 0062)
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
	if org != nil {
		org = org.Clone()
	}
	size := 0 // bytes of the versions that this frame adds
	added := false
	var err error
	for i, env := range k.Versions[skip:] {
		var b []byte
		if b, err = json.Marshal(env); err != nil {
			break
		}
		if s.size[k.Pin]+size+len(b) > s.maxChain || s.total+size+len(b) > s.maxStore {
			err = errTooBig
			break
		}
		switch {
		case user != nil:
			err = user.Append(env)
		case org != nil && held:
			err = org.AppendNew(env, s.lookup, s.latest)
		case org != nil: // a chain that the relay builds from version 1 is history
			err = org.Append(env, s.lookup)
		case i != 0: // version 1 of a new chain
			err = errNoChain
		default:
			user, org, err = s.start(k.Pin, env)
		}
		if err != nil {
			break
		}
		size += len(b)
		added = true
	}
	if !added {
		return false, err
	}
	if org != nil && s.allowMembers != nil {
		if herr := s.allowMembers(k.Pin, org.Version(), memberPins(org.Latest())); herr != nil {
			return false, refused{herr}
		}
	}
	if user != nil {
		s.users[k.Pin] = user
	}
	if org != nil {
		s.orgs[k.Pin] = org
	}
	s.size[k.Pin] += size
	s.total += size
	return true, err
}

// memberPins returns the pins of the user keyrings of the members. The members
// are sorted by pin.
func memberPins(st *keyring.OrgState) []protocol.Hash {
	pins := make([]protocol.Hash, 0, len(st.Members))
	for _, m := range st.Members {
		pins = append(pins, m.User)
	}
	return pins
}

// start makes a new chain from version 1. It keeps nothing: add keeps the chain.
func (s *keyStore) start(pin protocol.Hash, first protocol.Envelope) (*keyring.UserChain, *keyring.OrgChain, error) {
	switch first.PayloadType {
	case keyring.TypeUserKeyring:
		c, err := keyring.NewUserChain(first)
		if err != nil {
			return nil, nil, err
		}
		if c.Pin() != pin {
			return nil, nil, errors.New("relay: the pin is not the hash of version 1")
		}
		return c, nil, nil
	case keyring.TypeOrgKeyring:
		c, err := keyring.NewOrgChain(first, s.lookup)
		if err != nil {
			return nil, nil, err
		}
		if c.Pin() != pin {
			return nil, nil, errors.New("relay: the pin is not the hash of version 1")
		}
		return nil, c, nil
	}
	return nil, nil, errors.New("relay: not a keyring")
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
// The keys for which routes says false are in no group (ADR 0059, ADR 0064). The pin that
// routes gets is the pin of the keyring that lists the key: for a key of a user, the user
// chain, also when the key comes in through a member of an organization.
func (s *keyStore) reindex() {
	routes := func(pin protocol.Hash, k protocol.SigKey) bool { return s.routes == nil || s.routes(pin, k) }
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
			if routes(pin, d.Key) {
				put(d.Key, d.Enc, protocol.RoleDevice, pin)
			}
		}
		for _, r := range st.Requesters {
			if routes(pin, r.Key) {
				put(r.Key, r.Enc, protocol.RoleRequester, pin)
			}
		}
	}
	for _, pin := range sortedPins(s.orgs) {
		st := s.orgs[pin].Latest()
		for _, r := range st.Runners {
			if routes(pin, r.Key) {
				put(r.Key, r.Enc, protocol.RoleRunner, pin)
			}
		}
		for _, a := range st.Advisors {
			if routes(pin, a.Key) {
				put(a.Key, a.Enc, protocol.RoleAdvisor, pin)
			}
		}
		for _, m := range st.Members {
			u, ok := s.users[m.User]
			if !ok {
				continue
			}
			ust := u.Latest()
			if !ust.ListsOrg(pin) {
				continue // the user did not join (ADR 0068)
			}
			for _, d := range ust.Devices {
				if m.KeyAllowed(d.Key.ID()) && routes(m.User, d.Key) {
					put(d.Key, d.Enc, protocol.RoleDevice, pin)
				}
			}
			for _, r := range ust.Requesters {
				if m.KeyAllowed(r.Key.ID()) && routes(m.User, r.Key) {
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

// mayWrite reports whether a key may sign the keyring with this pin in its head (ADR 0063): a
// device of the user for a user keyring, and a device of an admin for an organization
// keyring. The key must route.
func (s *keyStore) mayWrite(k protocol.KeyID, pin protocol.Hash) bool {
	x := s.keys[k]
	if x == nil || x.role != protocol.RoleDevice || !x.groups[pin] {
		return false
	}
	if _, ok := s.users[pin]; ok {
		return true
	}
	org := s.orgs[pin]
	if org == nil {
		return false
	}
	for _, m := range org.Latest().Members {
		u := s.users[m.User]
		if u == nil || !m.HasRole(keyring.RoleAdmin) || !m.KeyAllowed(k) {
			continue
		}
		for _, d := range u.Latest().Devices {
			if d.Key.ID() == k {
				return true
			}
		}
	}
	return false
}
