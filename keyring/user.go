package keyring

import (
	"crypto"
	"crypto/hpke"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/protocol"
)

// ---- the state of a user keyring (design 5.4) ----

// Device is a device of the user.
type Device struct {
	Key  protocol.SigKey `json:"key"`
	Enc  protocol.EncKey `json:"enc"`
	Name string          `json:"name"`
}

// Requester is a requester of the user. It does not expire (ADR 0045).
type Requester struct {
	Key  protocol.SigKey `json:"key"`
	Enc  protocol.EncKey `json:"enc"`
	Name string          `json:"name"`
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
		e.str(string(d.Enc))
		e.str(d.Name)
	}
	e.num(uint64(len(s.Requesters)))
	for _, r := range s.Requesters {
		e.str(string(r.Key))
		e.str(string(r.Enc))
		e.str(r.Name)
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
		if d.Key.ID() == key {
			return d, true
		}
	}
	return Device{}, false
}

// Requester returns the requester with this key, if it is in the state
// (design 5.6, step 4).
func (s *UserState) Requester(key protocol.KeyID) (Requester, error) {
	for _, r := range s.Requesters {
		if r.Key.ID() == key {
			return r, nil
		}
	}
	return Requester{}, ErrUnknownKey
}

var ErrUnknownKey = errors.New("keyring: unknown key")

// ---- a version and its changes ----

// UserChange is one change of a user keyring. Exactly one of Add, Remove
// and Set is given, with the fields of its kind:
//
//	add device       key, enc, name
//	add requester    key, enc, name
//	add org          pin, name
//	remove device    key
//	remove requester key
//	remove org       pin
//	set name         name
type UserChange struct {
	Add    string          `json:"add,omitempty"`
	Remove string          `json:"remove,omitempty"`
	Set    string          `json:"set,omitempty"`
	Key    protocol.SigKey `json:"key,omitempty"`
	Enc    protocol.EncKey `json:"enc,omitempty"`
	Name   string          `json:"name,omitempty"`
	Pin    protocol.Hash   `json:"pin,omitempty"`
	Proof  string          `json:"proof,omitempty"` // an add of a key: the proof of ADR 0065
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
	fEnc
	fName
	fPin
	fProof
)

func (c *UserChange) fields() int {
	n := 0
	if c.Key != "" {
		n |= fKey
	}
	if c.Enc != "" {
		n |= fEnc
	}
	if c.Name != "" {
		n |= fName
	}
	if c.Pin != "" {
		n |= fPin
	}
	if c.Proof != "" {
		n |= fProof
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
		return "add", "device", fKey | fEnc | fName | fProof, nil
	case c.Add == "requester":
		return "add", "requester", fKey | fEnc | fName | fProof, nil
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
	// Only a version 1 has an add with no proof. apply checks that (ADR 0065).
	if f := c.fields(); f != want && f != want&^fProof {
		return errors.New("keyring: a change has the wrong fields for its kind")
	}
	if c.Key != "" {
		if _, err := c.Key.PublicKey(); err != nil {
			return err
		}
	}
	if c.Enc != "" {
		if _, err := c.Enc.PublicKey(); err != nil {
			return err
		}
	}
	if c.Pin != "" && !c.Pin.Valid() {
		return errors.New("keyring: bad pin")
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
	devices    map[protocol.SigKey]Device
	requesters map[protocol.SigKey]Requester
	orgs       map[protocol.Hash]OrgRef
	removed    map[protocol.SigKey]bool // keys that were removed in the chain
	pin        protocol.Hash            // the pin of the keyring. Version 1 has none (ADR 0065)
}

func newUserWork(s *UserState, removed map[protocol.SigKey]bool, pin protocol.Hash) *userWork {
	w := &userWork{name: s.Name, pin: pin,
		devices:    map[protocol.SigKey]Device{},
		requesters: map[protocol.SigKey]Requester{},
		orgs:       map[protocol.Hash]OrgRef{},
		removed:    map[protocol.SigKey]bool{}}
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

func (w *userWork) hasKey(k protocol.SigKey) bool {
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
		if err := checkProof(what, w.pin, c.Key, c.Proof); err != nil {
			return err
		}
		if w.removed[c.Key] {
			return errors.New("keyring: a removed key never comes back")
		}
		if w.hasKey(c.Key) {
			return errors.New("keyring: key already in the keyring")
		}
		if what == "device" {
			w.devices[c.Key] = Device{c.Key, c.Enc, c.Name}
		} else {
			w.requesters[c.Key] = Requester{c.Key, c.Enc, c.Name}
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
	removed map[protocol.SigKey]bool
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
func nextUserState(prev *UserChain, env protocol.Envelope) (*UserVersion, protocol.Hash, *UserState, map[protocol.SigKey]bool, error) {
	v, h, err := ParseUserVersion(env)
	if err != nil {
		return nil, "", nil, nil, err
	}
	var base *UserState
	removed := map[protocol.SigKey]bool{}
	var pin protocol.Hash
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
		base, removed, pin = prev.State(prev.Version()), prev.removed, prev.Pin()
	}
	w := newUserWork(base, removed, pin)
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
	if prev == nil && (len(st.Devices) != 1 || len(st.Requesters) != 0) {
		return nil, "", nil, nil, errors.New("keyring: version 1 lists one device and no requester")
	}
	// The signer: a device of the previous state, or for version 1 a device
	// of the new state (design 5.3).
	auth := st
	if prev != nil {
		auth = base
	}
	lookup := func(id protocol.KeyID) (*mldsa.PublicKey, bool) {
		d, ok := auth.Device(id)
		if !ok {
			return nil, false
		}
		pub, err := d.Key.PublicKey()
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
// Head is the hash of the latest version (ADR 0063: the base of a proposal).
func (c *UserChain) Head() protocol.Hash { return c.hashes[len(c.hashes)-1] }

func (c *UserChain) Latest() *UserState { return c.states[len(c.states)-1] }

// Envelopes returns the chain, to send or to store.
func (c *UserChain) Envelopes() []protocol.Envelope {
	return append([]protocol.Envelope(nil), c.envs...)
}

// ---- making versions ----

func userDevice(key *mldsa.PublicKey, x hpke.PublicKey, name string) UserChange {
	return UserChange{Add: "device", Key: protocol.NewSigKey(key), Enc: protocol.NewEncKey(x), Name: name}
}

// NewUserKeyring makes version 1 of a keyring for a user, with the signer
// as its only device.
func NewUserKeyring(signer crypto.Signer, x hpke.PublicKey, userName, deviceName string) (protocol.Envelope, error) {
	v := UserVersion{Version: 1, Changes: []UserChange{
		{Set: "name", Name: userName},
		userDevice(signer.Public().(*mldsa.PublicKey), x, deviceName)}}
	w := newUserWork(&UserState{}, nil, "")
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
func (c *UserChain) Propose(signer crypto.Signer, changes ...UserChange) (protocol.Envelope, error) {
	prev, first := c.hashes[len(c.hashes)-1], c.Pin()
	v := UserVersion{Version: c.Version() + 1, Previous: &prev, First: &first, Changes: changes}
	st, err := c.Preview(changes...)
	if err != nil {
		return protocol.Envelope{}, err
	}
	v.State = st.Hash()
	return signVersion(&v, signer)
}

// Preview returns the state that these changes would make on the latest state. It signs
// nothing and changes nothing. A client uses it to show a proposal (ADR 0063).
func (c *UserChain) Preview(changes ...UserChange) (*UserState, error) {
	w := newUserWork(c.Latest(), c.removed, c.Pin())
	for i := range changes {
		if err := changes[i].validate(); err != nil {
			return nil, err
		}
		if err := w.apply(&changes[i]); err != nil {
			return nil, err
		}
	}
	return w.state()
}

// ParseUserChanges reads the changes of a proposal item, in the encoding of a version.
func ParseUserChanges(raw []byte) ([]UserChange, error) {
	var l []UserChange
	if err := protocol.Decode(raw, &l); err != nil {
		return nil, err
	}
	return l, nil
}

func signVersion(m protocol.Message, signer crypto.Signer) (protocol.Envelope, error) {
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

// ListsOrg reports whether the user keyring lists the organization with this pin. A user counts as
// a member of an organization only when this is true and the organization lists the user (ADR 0068).
func (s *UserState) ListsOrg(pin protocol.Hash) bool {
	return slices.ContainsFunc(s.Orgs, func(o OrgRef) bool { return o.Pin == pin })
}

// LabelOrgs gives each `add org` of the changes the label that it gets in the user keyring (design
// 4.11). The label is the name that the admin gave, with each slash replaced by a hyphen. When a
// label is in use, the label gets the smallest free suffix: acme-1, acme-2. An organization of
// `have`, and an `add org` that comes earlier in the changes, use a label. It returns a copy, and
// it does not change `changes`.
func LabelOrgs(changes []UserChange, have []OrgRef) []UserChange {
	out := slices.Clone(changes)
	used := map[string]bool{}
	for _, o := range have {
		used[o.Name] = true
	}
	for i := range out {
		if out[i].Add != "org" {
			continue
		}
		out[i].Name = freeLabel(strings.ReplaceAll(out[i].Name, "/", "-"), used)
		used[out[i].Name] = true
	}
	return out
}

// freeLabel gives name when no organization has it, and else name with the smallest free suffix.
// It cuts name before the suffix, so that the label has at most MaxName bytes.
func freeLabel(name string, used map[string]bool) string {
	if !used[name] {
		return name
	}
	for n := 1; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		cut := name[:min(len(name), MaxName-len(suffix))]
		for !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
		if l := cut + suffix; !used[l] {
			return l
		}
	}
}
