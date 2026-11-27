package keyring

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// ---- the state of a user keyring (design 5.4) ----

// Device is a device of the user.
type Device struct {
	Key    protocol.KeyID    `json:"key"`
	X25519 protocol.X25519ID `json:"x25519"`
	Name   string            `json:"name"`
}

// Requester is a requester of the user. It expires (design 5.12).
type Requester struct {
	Key     protocol.KeyID    `json:"key"`
	X25519  protocol.X25519ID `json:"x25519"`
	Name    string            `json:"name"`
	Expires time.Time         `json:"expires"`
}

// OrgRef is an organization that the user trusts.
type OrgRef struct {
	Pin  protocol.Hash `json:"pin"`
	Name string        `json:"name"`
}

// UserState is the state of a user keyring after some version. The lists
// are sorted (by key, or by pin), so that equal states are equal values.
type UserState struct {
	Name       string      `json:"name"`
	Devices    []Device    `json:"devices"`
	Requesters []Requester `json:"requesters"`
	Orgs       []OrgRef    `json:"orgs"`
}

// Hash is the hash of the state, as a version carries it.
func (s *UserState) Hash() protocol.Hash {
	e := &encoder{}
	e.str("pasteless/user-state/v1")
	e.str(s.Name)
	e.num(uint64(len(s.Devices)))
	for _, d := range s.Devices {
		e.str(string(d.Key))
		e.str(string(d.X25519))
		e.str(d.Name)
	}
	e.num(uint64(len(s.Requesters)))
	for _, r := range s.Requesters {
		e.str(string(r.Key))
		e.str(string(r.X25519))
		e.str(r.Name)
		e.time(r.Expires)
	}
	e.num(uint64(len(s.Orgs)))
	for _, o := range s.Orgs {
		e.str(string(o.Pin))
		e.str(o.Name)
	}
	return e.hash()
}

// Device returns the device with this key.
func (s *UserState) Device(key protocol.KeyID) (Device, bool) {
	for _, d := range s.Devices {
		if d.Key == key {
			return d, true
		}
	}
	return Device{}, false
}

// Requester returns the requester with this key, if it is in the state
// and has not expired at time now (design 5.6, step 4). The key expires at
// its `expires` time.
func (s *UserState) Requester(key protocol.KeyID, now time.Time) (Requester, error) {
	for _, r := range s.Requesters {
		if r.Key == key {
			if !now.Before(r.Expires) {
				return Requester{}, ErrExpiredKey
			}
			return r, nil
		}
	}
	return Requester{}, ErrUnknownKey
}

var (
	ErrUnknownKey = errors.New("keyring: unknown key")
	ErrExpiredKey = errors.New("keyring: expired key")
)

// ---- a version and its changes ----

// UserChange is one change of a user keyring. Exactly one of Add, Remove
// and Set is given, with the fields of its kind:
//
//	add device       key, x25519, name
//	add requester    key, x25519, name, expires
//	add org          pin, name
//	remove device    key
//	remove requester key
//	remove org       pin
//	set name         name
type UserChange struct {
	Add     string            `json:"add,omitempty"`
	Remove  string            `json:"remove,omitempty"`
	Set     string            `json:"set,omitempty"`
	Key     protocol.KeyID    `json:"key,omitempty"`
	X25519  protocol.X25519ID `json:"x25519,omitempty"`
	Name    string            `json:"name,omitempty"`
	Expires *time.Time        `json:"expires,omitempty"`
	Pin     protocol.Hash     `json:"pin,omitempty"`
}

// UserVersion is one version of a user keyring (design 5.3, 5.4). The
// first version has no Previous and no First.
type UserVersion struct {
	Version  int            `json:"version"`
	Previous *protocol.Hash `json:"previous"`
	First    *protocol.Hash `json:"first"`
	Changes  []UserChange   `json:"changes"`
	State    protocol.Hash  `json:"state"`
}

func (*UserVersion) PayloadType() string { return TypeUserKeyring }

// field bits, to check that a change has exactly the fields of its kind
const (
	fKey = 1 << iota
	fX25519
	fName
	fExpires
	fPin
)

func (c *UserChange) fields() int {
	n := 0
	if c.Key != "" {
		n |= fKey
	}
	if c.X25519 != "" {
		n |= fX25519
	}
	if c.Name != "" {
		n |= fName
	}
	if c.Expires != nil {
		n |= fExpires
	}
	if c.Pin != "" {
		n |= fPin
	}
	return n
}

func (c *UserChange) kind() (verb, what string, want int, err error) {
	n := 0
	for _, s := range []string{c.Add, c.Remove, c.Set} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return "", "", 0, errors.New("keyring: a change has exactly one of add, remove and set")
	}
	switch {
	case c.Add == "device":
		return "add", "device", fKey | fX25519 | fName, nil
	case c.Add == "requester":
		return "add", "requester", fKey | fX25519 | fName | fExpires, nil
	case c.Add == "org":
		return "add", "org", fPin | fName, nil
	case c.Remove == "device" || c.Remove == "requester":
		return "remove", c.Remove, fKey, nil
	case c.Remove == "org":
		return "remove", "org", fPin, nil
	case c.Set == "name":
		return "set", "name", fName, nil
	}
	return "", "", 0, errors.New("keyring: unknown change")
}

func (c *UserChange) validate() error {
	_, _, want, err := c.kind()
	if err != nil {
		return err
	}
	if c.fields() != want {
		return errors.New("keyring: a change has the wrong fields for its kind")
	}
	if c.Key != "" {
		if _, err := c.Key.PublicKey(); err != nil {
			return err
		}
	}
	if c.X25519 != "" {
		if _, err := c.X25519.PublicKey(); err != nil {
			return err
		}
	}
	if c.Pin != "" && !c.Pin.Valid() {
		return errors.New("keyring: bad pin")
	}
	if c.Expires != nil {
		if err := checkExpiry(*c.Expires); err != nil {
			return err
		}
	}
	return checkName("name", c.Name, false)
}

func (v *UserVersion) Validate() error {
	if v.Version < 1 {
		return errors.New("keyring: bad version")
	}
	if (v.Version == 1) != (v.Previous == nil) || (v.Previous == nil) != (v.First == nil) {
		return errors.New("keyring: only version 1 has no previous and no first")
	}
	if v.Previous != nil && (!v.Previous.Valid() || !v.First.Valid()) {
		return errors.New("keyring: bad hash")
	}
	if len(v.Changes) == 0 || len(v.Changes) > MaxChanges {
		return errors.New("keyring: bad number of changes")
	}
	for i := range v.Changes {
		if err := v.Changes[i].validate(); err != nil {
			return err
		}
	}
	if !v.State.Valid() {
		return errors.New("keyring: bad state hash")
	}
	return nil
}

// ---- applying changes ----

// userWork is a state that is being changed.
type userWork struct {
	name       string
	devices    map[protocol.KeyID]Device
	requesters map[protocol.KeyID]Requester
	orgs       map[protocol.Hash]OrgRef
	removed    map[protocol.KeyID]bool // keys that were removed in the chain
}

func newUserWork(s *UserState, removed map[protocol.KeyID]bool) *userWork {
	w := &userWork{name: s.Name,
		devices:    map[protocol.KeyID]Device{},
		requesters: map[protocol.KeyID]Requester{},
		orgs:       map[protocol.Hash]OrgRef{},
		removed:    map[protocol.KeyID]bool{}}
	for _, d := range s.Devices {
		w.devices[d.Key] = d
	}
	for _, r := range s.Requesters {
		w.requesters[r.Key] = r
	}
	for _, o := range s.Orgs {
		w.orgs[o.Pin] = o
	}
	for k := range removed {
		w.removed[k] = true
	}
	return w
}

func (w *userWork) hasKey(k protocol.KeyID) bool {
	_, d := w.devices[k]
	_, r := w.requesters[k]
	return d || r
}

func (w *userWork) apply(c *UserChange) error {
	verb, what, _, err := c.kind()
	if err != nil {
		return err
	}
	switch verb + " " + what {
	case "add device", "add requester":
		if w.removed[c.Key] {
			return errors.New("keyring: a removed key never comes back")
		}
		if w.hasKey(c.Key) {
			return errors.New("keyring: key already in the keyring")
		}
		if what == "device" {
			w.devices[c.Key] = Device{c.Key, c.X25519, c.Name}
		} else {
			w.requesters[c.Key] = Requester{c.Key, c.X25519, c.Name, *c.Expires}
		}
	case "remove device":
		if _, ok := w.devices[c.Key]; !ok {
			return errors.New("keyring: no such device")
		}
		delete(w.devices, c.Key)
		w.removed[c.Key] = true
	case "remove requester":
		if _, ok := w.requesters[c.Key]; !ok {
			return errors.New("keyring: no such requester")
		}
		delete(w.requesters, c.Key)
		w.removed[c.Key] = true
	case "add org":
		if _, ok := w.orgs[c.Pin]; ok {
			return errors.New("keyring: organization already trusted")
		}
		w.orgs[c.Pin] = OrgRef{c.Pin, c.Name}
	case "remove org":
		if _, ok := w.orgs[c.Pin]; !ok {
			return errors.New("keyring: no such organization")
		}
		delete(w.orgs, c.Pin)
	case "set name":
		w.name = c.Name
	}
	return nil
}

func (w *userWork) state() (*UserState, error) {
	if len(w.devices) == 0 {
		return nil, errors.New("keyring: a keyring needs at least one device")
	}
	if len(w.devices) > MaxDevices || len(w.requesters) > MaxRequesters || len(w.orgs) > MaxOrgs {
		return nil, errors.New("keyring: too many entries")
	}
	s := &UserState{Name: w.name, Devices: []Device{}, Requesters: []Requester{}, Orgs: []OrgRef{}}
	for _, k := range sortedKeys(w.devices) {
		s.Devices = append(s.Devices, w.devices[k])
	}
	for _, k := range sortedKeys(w.requesters) {
		s.Requesters = append(s.Requesters, w.requesters[k])
	}
	for _, k := range sortedHashes(w.orgs) {
		s.Orgs = append(s.Orgs, w.orgs[k])
	}
	return s, nil
}

// ---- the chain ----

// UserChain is a verified chain of versions of one user keyring.
type UserChain struct {
	envs    []protocol.Envelope
	hashes  []protocol.Hash
	states  []*UserState
	removed map[protocol.KeyID]bool
}

// ParseUserVersion reads the version in an envelope, without verifying the
// signature.
func ParseUserVersion(env protocol.Envelope) (*UserVersion, protocol.Hash, error) {
	if env.PayloadType != TypeUserKeyring {
		return nil, "", fmt.Errorf("keyring: payload type %q", env.PayloadType)
	}
	payload, err := env.Bytes()
	if err != nil {
		return nil, "", err
	}
	var v UserVersion
	if err := protocol.Unmarshal(payload, &v); err != nil {
		return nil, "", err
	}
	return &v, protocol.HashOf(env.PayloadType, payload), nil
}

// next checks version env as the version after prev (nil for version 1),
// and returns the new state.
func nextUserState(prev *UserChain, env protocol.Envelope) (*UserVersion, protocol.Hash, *UserState, map[protocol.KeyID]bool, error) {
	v, h, err := ParseUserVersion(env)
	if err != nil {
		return nil, "", nil, nil, err
	}
	var base *UserState
	removed := map[protocol.KeyID]bool{}
	if prev == nil {
		if v.Version != 1 {
			return nil, "", nil, nil, errors.New("keyring: a chain starts with version 1")
		}
		base = &UserState{}
	} else {
		if v.Version <= prev.Version() {
			return nil, "", nil, nil, ErrNotNewer
		}
		if v.Version != prev.Version()+1 {
			return nil, "", nil, nil, errors.New("keyring: a version is missing")
		}
		if *v.Previous != prev.hashes[len(prev.hashes)-1] {
			return nil, "", nil, nil, errors.New("keyring: previous does not match")
		}
		if *v.First != prev.Pin() {
			return nil, "", nil, nil, errors.New("keyring: first does not match the pin")
		}
		base, removed = prev.State(prev.Version()), prev.removed
	}
	w := newUserWork(base, removed)
	for i := range v.Changes {
		if err := w.apply(&v.Changes[i]); err != nil {
			return nil, "", nil, nil, fmt.Errorf("change %d: %w", i, err)
		}
	}
	st, err := w.state()
	if err != nil {
		return nil, "", nil, nil, err
	}
	if st.Hash() != v.State {
		return nil, "", nil, nil, errors.New("keyring: the state hash does not match the changes")
	}
	// The signer: a device of the previous state, or for version 1 a device
	// of the new state (design 5.3).
	auth := st
	if prev != nil {
		auth = base
	}
	lookup := func(id protocol.KeyID) (ed25519.PublicKey, bool) {
		if _, ok := auth.Device(id); !ok {
			return nil, false
		}
		pub, err := id.PublicKey()
		return pub, err == nil
	}
	if _, _, err := env.Verify(TypeUserKeyring, lookup); err != nil {
		return nil, "", nil, nil, err
	}
	return v, h, st, w.removed, nil
}

// NewUserChain starts a chain with version 1.
func NewUserChain(first protocol.Envelope) (*UserChain, error) {
	_, h, st, removed, err := nextUserState(nil, first)
	if err != nil {
		return nil, err
	}
	return &UserChain{envs: []protocol.Envelope{first}, hashes: []protocol.Hash{h},
		states: []*UserState{st}, removed: removed}, nil
}

// VerifyUserChain verifies a whole chain, from version 1.
func VerifyUserChain(envs []protocol.Envelope) (*UserChain, error) {
	if len(envs) == 0 {
		return nil, errors.New("keyring: empty chain")
	}
	c, err := NewUserChain(envs[0])
	if err != nil {
		return nil, fmt.Errorf("version 1: %w", err)
	}
	for i, e := range envs[1:] {
		if err := c.Append(e); err != nil {
			return nil, fmt.Errorf("version %d: %w", i+2, err)
		}
	}
	return c, nil
}

// Append adds the next version. It returns ErrNotNewer for a version that
// the chain already has or is older than it.
func (c *UserChain) Append(env protocol.Envelope) error {
	_, h, st, removed, err := nextUserState(c, env)
	if err != nil {
		return err
	}
	c.envs = append(c.envs, env)
	c.hashes = append(c.hashes, h)
	c.states = append(c.states, st)
	c.removed = removed
	return nil
}

// Pin is the hash of version 1.
func (c *UserChain) Pin() protocol.Hash { return c.hashes[0] }

// Version is the latest version.
func (c *UserChain) Version() int { return len(c.states) }

// State returns the state after version v (1 to Version). It must not be
// changed.
func (c *UserChain) State(v int) *UserState {
	if v < 1 || v > len(c.states) {
		return nil
	}
	return c.states[v-1]
}

// Latest is the state after the latest version.
func (c *UserChain) Latest() *UserState { return c.states[len(c.states)-1] }

// Envelopes returns the chain, to send or to store.
func (c *UserChain) Envelopes() []protocol.Envelope {
	return append([]protocol.Envelope(nil), c.envs...)
}

// ---- making versions ----

func userDevice(key ed25519.PublicKey, x *ecdh.PublicKey, name string) UserChange {
	return UserChange{Add: "device", Key: protocol.NewKeyID(key), X25519: protocol.NewX25519ID(x), Name: name}
}

// NewUserKeyring makes version 1 of a keyring for a user, with the signer
// as its only device.
func NewUserKeyring(signer ed25519.PrivateKey, x *ecdh.PublicKey, userName, deviceName string) (protocol.Envelope, error) {
	v := UserVersion{Version: 1, Changes: []UserChange{
		{Set: "name", Name: userName},
		userDevice(signer.Public().(ed25519.PublicKey), x, deviceName)}}
	w := newUserWork(&UserState{}, nil)
	for i := range v.Changes {
		if err := v.Changes[i].validate(); err != nil {
			return protocol.Envelope{}, err
		}
		if err := w.apply(&v.Changes[i]); err != nil {
			return protocol.Envelope{}, err
		}
	}
	st, err := w.state()
	if err != nil {
		return protocol.Envelope{}, err
	}
	v.State = st.Hash()
	return signVersion(&v, signer)
}

// Propose makes the next version, with these changes, signed by signer. It
// does not add it to the chain: use Append, after the other holders can
// get it.
func (c *UserChain) Propose(signer ed25519.PrivateKey, changes ...UserChange) (protocol.Envelope, error) {
	prev, first := c.hashes[len(c.hashes)-1], c.Pin()
	v := UserVersion{Version: c.Version() + 1, Previous: &prev, First: &first, Changes: changes}
	w := newUserWork(c.Latest(), c.removed)
	for i := range v.Changes {
		if err := v.Changes[i].validate(); err != nil {
			return protocol.Envelope{}, err
		}
		if err := w.apply(&v.Changes[i]); err != nil {
			return protocol.Envelope{}, err
		}
	}
	st, err := w.state()
	if err != nil {
		return protocol.Envelope{}, err
	}
	v.State = st.Hash()
	return signVersion(&v, signer)
}

func signVersion(m protocol.Message, signer ed25519.PrivateKey) (protocol.Envelope, error) {
	env, err := protocol.SignMessage(m, signer)
	if err != nil {
		return env, err
	}
	b, err := jsonLine(env)
	if err != nil {
		return env, err
	}
	if len(b) > protocol.MaxLine {
		return env, protocol.ErrLineTooLong
	}
	return env, nil
}
