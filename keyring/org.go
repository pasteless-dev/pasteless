package keyring

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"

	"github.com/pasteless-dev/pasteless/protocol"
)

// ---- the state of an organization keyring (design 5.5) ----

// Member is a member of an organization: the pin of a user keyring, with
// roles. Excluded keys are keys of the member that the organization
// refuses (design 5.12).
type Member struct {
	User     protocol.Hash     `json:"user"`
	Name     string            `json:"name"`
	Roles    []string          `json:"roles"`
	Excluded []protocol.SigKey `json:"excluded"`
}

// Runner is a runner of the organization. The ID of its environment is the ID of its key
// (ADR 0048).
type Runner struct {
	Key  protocol.SigKey `json:"key"`
	Enc  protocol.EncKey `json:"enc"`
	Name string          `json:"name,omitempty"` // text for people, no authority (ADR 0038)
}

// Advisor is an advisor of the organization: a machine that gives advice on
// requests (ADR 0017, ADR 0044). Its name is text for people, and the approval
// UI shows it with the advice.
type Advisor struct {
	Key  protocol.SigKey `json:"key"`
	Enc  protocol.EncKey `json:"enc"`
	Name string          `json:"name"`
}

// OrgState is the state of an organization keyring after some version.
// Members are sorted by user pin, and runners and advisors by key.
type OrgState struct {
	Name     string    `json:"name"`
	Members  []Member  `json:"members"`
	Runners  []Runner  `json:"runners"`
	Advisors []Advisor `json:"advisors"`
}

// Hash is the hash of the state, as a version carries it.
func (s *OrgState) Hash() protocol.Hash {
	e := &encoder{}
	e.str("pasteless/org-state/v1")
	e.str(s.Name)
	e.num(uint64(len(s.Members)))
	for _, m := range s.Members {
		e.str(string(m.User))
		e.str(m.Name)
		e.num(uint64(len(m.Roles)))
		for _, r := range m.Roles {
			e.str(r)
		}
		e.num(uint64(len(m.Excluded)))
		for _, k := range m.Excluded {
			e.str(string(k))
		}
	}
	e.num(uint64(len(s.Runners)))
	for _, r := range s.Runners {
		e.str(string(r.Key))
		e.str(string(r.Enc))
		e.str(r.Name)
	}
	e.num(uint64(len(s.Advisors)))
	for _, a := range s.Advisors {
		e.str(string(a.Key))
		e.str(string(a.Enc))
		e.str(a.Name)
	}
	return e.hash()
}

// Member returns the member with this user keyring pin.
func (s *OrgState) Member(user protocol.Hash) (Member, bool) {
	for _, m := range s.Members {
		if m.User == user {
			return m, true
		}
	}
	return Member{}, false
}

// HasRole reports whether the member has the role.
func (m Member) HasRole(role string) bool { return slices.Contains(m.Roles, role) }

// KeyAllowed reports whether the organization accepts the key of the
// member (it is not excluded).
func (m Member) KeyAllowed(k protocol.KeyID) bool {
	for _, x := range m.Excluded {
		if x.ID() == k {
			return false
		}
	}
	return true
}

// RunnerKey returns the runner with this key. The key ID is the ID of its environment.
func (s *OrgState) RunnerKey(k protocol.KeyID) (Runner, bool) {
	for _, r := range s.Runners {
		if r.Key.ID() == k {
			return r, true
		}
	}
	return Runner{}, false
}

// AdvisorKey returns the advisor with this key.
func (s *OrgState) AdvisorKey(k protocol.KeyID) (Advisor, bool) {
	for _, a := range s.Advisors {
		if a.Key.ID() == k {
			return a, true
		}
	}
	return Advisor{}, false
}

// ---- a version and its changes ----

// OrgChange is one change of an organization keyring. Exactly one of Add,
// Remove and Set is given, with the fields of its kind:
//
//	add member       user, roles, and optionally name
//	remove member    user
//	set roles        user, roles          (Set is "roles")
//	add runner       key, enc, and optionally name
//	remove runner    key
//	add advisor      key, enc, name
//	remove advisor   key
//	add exclusion    user, key            (the organization refuses this key)
//	set name         name                 (the name of the organization)
//	set name         key, and optionally name (the name of a runner; none removes it)
type OrgChange struct {
	Add    string          `json:"add,omitempty"`
	Remove string          `json:"remove,omitempty"`
	Set    string          `json:"set,omitempty"`
	User   protocol.Hash   `json:"user,omitempty"`
	Name   string          `json:"name,omitempty"`
	Roles  []string        `json:"roles,omitempty"`
	Key    protocol.SigKey `json:"key,omitempty"`
	Enc    protocol.EncKey `json:"enc,omitempty"`
	Proof  string          `json:"proof,omitempty"` // an add of a runner or an advisor: the proof of ADR 0065
}

// OrgVersion is one version of an organization keyring. Signer names the
// user keyring, and its version, of the admin whose device signed it
// (design 4.1, rule 7), so that the signature can be checked as it was.
type OrgVersion struct {
	Version  int                 `json:"version"`
	Previous *protocol.Hash      `json:"previous"`
	First    *protocol.Hash      `json:"first"`
	Signer   protocol.KeyringRef `json:"signer"`
	Changes  []OrgChange         `json:"changes"`
	State    protocol.Hash       `json:"state"`
}

func (*OrgVersion) PayloadType() string { return TypeOrgKeyring }

const (
	oUser = 1 << iota
	oName
	oRoles
	oKey
	oEnc
	oProof
)

func (c *OrgChange) fields() int {
	n := 0
	for _, f := range []struct {
		set bool
		bit int
	}{{c.User != "", oUser}, {c.Name != "", oName}, {len(c.Roles) > 0, oRoles},
		{c.Key != "", oKey}, {c.Enc != "", oEnc}, {c.Proof != "", oProof}} {
		if f.set {
			n |= f.bit
		}
	}
	return n
}

// kind returns the verb and object of the change, and the fields that it
// must have. optional fields are in `opt`.
func (c *OrgChange) kind() (verb, what string, want, opt int, err error) {
	n := 0
	for _, s := range []string{c.Add, c.Remove, c.Set} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return "", "", 0, 0, errors.New("keyring: a change has exactly one of add, remove and set")
	}
	switch {
	case c.Add == "member":
		return "add", "member", oUser | oRoles, oName, nil
	case c.Remove == "member":
		return "remove", "member", oUser, 0, nil
	case c.Set == "roles":
		return "set", "roles", oUser | oRoles, 0, nil
	case c.Add == "runner":
		return "add", "runner", oKey | oEnc, oName | oProof, nil
	case c.Remove == "runner":
		return "remove", "runner", oKey, 0, nil
	case c.Add == "advisor":
		return "add", "advisor", oKey | oEnc | oName, oProof, nil
	case c.Remove == "advisor":
		return "remove", "advisor", oKey, 0, nil
	case c.Add == "exclusion":
		return "add", "exclusion", oUser | oKey, 0, nil
	case c.Set == "name" && c.Key != "":
		return "set", "runner name", oKey, oName, nil
	case c.Set == "name":
		return "set", "name", oName, 0, nil
	}
	return "", "", 0, 0, errors.New("keyring: unknown change")
}

func (c *OrgChange) validate() error {
	_, _, want, opt, err := c.kind()
	if err != nil {
		return err
	}
	if f := c.fields(); f&^opt != want {
		return errors.New("keyring: a change has the wrong fields for its kind")
	}
	if c.User != "" && !c.User.Valid() {
		return errors.New("keyring: bad user pin")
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
	if len(c.Roles) > 0 {
		if err := CheckRoles(c.Roles); err != nil {
			return err
		}
	}
	if c.Add == "runner" || (c.Set == "name" && c.Key != "") {
		return CheckRunnerName(c.Name)
	}
	if c.Add == "member" {
		return CheckMemberName(c.Name)
	}
	return checkName("name", c.Name, false)
}

func (v *OrgVersion) Validate() error {
	if v.Version < 1 {
		return errors.New("keyring: bad version")
	}
	if (v.Version == 1) != (v.Previous == nil) || (v.Previous == nil) != (v.First == nil) {
		return errors.New("keyring: only version 1 has no previous and no first")
	}
	if v.Previous != nil && (!v.Previous.Valid() || !v.First.Valid()) {
		return errors.New("keyring: bad hash")
	}
	if err := v.Signer.Check(); err != nil {
		return err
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

type orgWork struct {
	name     string
	members  map[protocol.Hash]Member
	runners  map[protocol.SigKey]Runner
	advisors map[protocol.SigKey]Advisor
	removed  map[protocol.SigKey]bool // runner and advisor keys that were removed in the chain
	pin      protocol.Hash            // the pin of the keyring. Version 1 has none (ADR 0065)
}

func newOrgWork(s *OrgState, removed map[protocol.SigKey]bool, pin protocol.Hash) *orgWork {
	w := &orgWork{name: s.Name, pin: pin, members: map[protocol.Hash]Member{},
		runners: map[protocol.SigKey]Runner{}, advisors: map[protocol.SigKey]Advisor{}, removed: map[protocol.SigKey]bool{}}
	for _, m := range s.Members {
		m.Roles = slices.Clone(m.Roles)
		m.Excluded = slices.Clone(m.Excluded)
		w.members[m.User] = m
	}
	for _, r := range s.Runners {
		w.runners[r.Key] = r
	}
	for _, a := range s.Advisors {
		w.advisors[a.Key] = a
	}
	for k := range removed {
		w.removed[k] = true
	}
	return w
}

// checkJoin checks the proof of the add of a runner or an advisor. A version 1 lists neither
// (ADR 0065).
func (w *orgWork) checkJoin(role string, c *OrgChange) error {
	if w.pin == "" {
		return errors.New("keyring: version 1 lists no runner and no advisor")
	}
	return checkProof(role, w.pin, c.Key, c.Proof)
}

func (w *orgWork) apply(c *OrgChange) error {
	verb, what, _, _, err := c.kind()
	if err != nil {
		return err
	}
	switch verb + " " + what {
	case "add member":
		if _, ok := w.members[c.User]; ok {
			return errors.New("keyring: already a member")
		}
		for _, m := range w.members {
			if m.Name == c.Name {
				return errors.New("keyring: a member has this name already")
			}
		}
		w.members[c.User] = Member{User: c.User, Name: c.Name, Roles: slices.Clone(c.Roles), Excluded: []protocol.SigKey{}}
	case "remove member":
		if _, ok := w.members[c.User]; !ok {
			return errors.New("keyring: not a member")
		}
		delete(w.members, c.User)
	case "set roles":
		m, ok := w.members[c.User]
		if !ok {
			return errors.New("keyring: not a member")
		}
		m.Roles = slices.Clone(c.Roles)
		w.members[c.User] = m
	case "add runner":
		if err := w.checkJoin(what, c); err != nil {
			return err
		}
		if w.removed[c.Key] {
			return errors.New("keyring: a removed key never comes back")
		}
		if _, ok := w.runners[c.Key]; ok {
			return errors.New("keyring: runner already in the keyring")
		}
		if _, ok := w.advisors[c.Key]; ok {
			return errors.New("keyring: the key is an advisor")
		}
		w.runners[c.Key] = Runner{c.Key, c.Enc, c.Name}
	case "add advisor":
		if err := w.checkJoin(what, c); err != nil {
			return err
		}
		if w.removed[c.Key] {
			return errors.New("keyring: a removed key never comes back")
		}
		if _, ok := w.advisors[c.Key]; ok {
			return errors.New("keyring: advisor already in the keyring")
		}
		if _, ok := w.runners[c.Key]; ok {
			return errors.New("keyring: the key is a runner")
		}
		w.advisors[c.Key] = Advisor{c.Key, c.Enc, c.Name}
	case "remove advisor":
		if _, ok := w.advisors[c.Key]; !ok {
			return errors.New("keyring: no such advisor")
		}
		delete(w.advisors, c.Key)
		w.removed[c.Key] = true
	case "remove runner":
		if _, ok := w.runners[c.Key]; !ok {
			return errors.New("keyring: no such runner")
		}
		delete(w.runners, c.Key)
		w.removed[c.Key] = true
	case "set runner name":
		r, ok := w.runners[c.Key]
		if !ok {
			return errors.New("keyring: no such runner")
		}
		r.Name = c.Name
		w.runners[c.Key] = r
	case "add exclusion":
		m, ok := w.members[c.User]
		if !ok {
			return errors.New("keyring: not a member")
		}
		if slices.Contains(m.Excluded, c.Key) {
			return errors.New("keyring: key already excluded")
		}
		m.Excluded = append(m.Excluded, c.Key)
		slices.Sort(m.Excluded)
		w.members[c.User] = m
	case "set name":
		w.name = c.Name
	}
	return nil
}

func (w *orgWork) state() (*OrgState, error) {
	s := &OrgState{Name: w.name, Members: []Member{}, Runners: []Runner{}, Advisors: []Advisor{}}
	admins := 0
	for _, k := range sortedHashes(w.members) {
		m := w.members[k]
		if m.HasRole(RoleAdmin) {
			admins++
		}
		s.Members = append(s.Members, m)
	}
	if admins == 0 {
		return nil, errors.New("keyring: an organization needs at least one admin")
	}
	runnerNames := map[string]bool{}
	for _, k := range sortedKeys(w.runners) {
		r := w.runners[k]
		if r.Name != "" {
			if runnerNames[r.Name] {
				return nil, fmt.Errorf("keyring: the name %q is the name of another runner", r.Name)
			}
			runnerNames[r.Name] = true
		}
		s.Runners = append(s.Runners, r)
	}
	names := map[string]bool{}
	for _, k := range sortedKeys(w.advisors) {
		a := w.advisors[k]
		if names[a.Name] {
			return nil, fmt.Errorf("keyring: two advisors have the name %q", a.Name)
		}
		names[a.Name] = true
		s.Advisors = append(s.Advisors, a)
	}
	return s, nil
}

// ---- the chain ----

// UserLookup returns the state of the user keyring with this pin, after
// this version. The caller keeps verified user chains. It returns
// ErrUnknownUser when it does not have that keyring or that version.
type UserLookup func(pin protocol.Hash, version int) (*UserState, error)

// UserLatest returns the latest state of the user keyring with this pin that the
// caller knows. It returns ErrUnknownUser when it does not have that keyring.
type UserLatest func(pin protocol.Hash) (*UserState, error)

// OrgChain is a verified chain of versions of one organization keyring.
type OrgChain struct {
	envs    []protocol.Envelope
	hashes  []protocol.Hash
	states  []*OrgState
	removed map[protocol.SigKey]bool
}

// ParseOrgVersion reads the version in an envelope, without verifying the
// signature.
func ParseOrgVersion(env protocol.Envelope) (*OrgVersion, protocol.Hash, error) {
	if env.PayloadType != TypeOrgKeyring {
		return nil, "", fmt.Errorf("keyring: payload type %q", env.PayloadType)
	}
	payload, err := env.Bytes()
	if err != nil {
		return nil, "", err
	}
	var v OrgVersion
	if err := protocol.Unmarshal(payload, &v); err != nil {
		return nil, "", err
	}
	return &v, protocol.HashOf(env.PayloadType, payload), nil
}

func nextOrgState(prev *OrgChain, env protocol.Envelope, users UserLookup, latest UserLatest) (*OrgVersion, protocol.Hash, *OrgState, map[protocol.SigKey]bool, error) {
	fail := func(err error) (*OrgVersion, protocol.Hash, *OrgState, map[protocol.SigKey]bool, error) {
		return nil, "", nil, nil, err
	}
	v, h, err := ParseOrgVersion(env)
	if err != nil {
		return fail(err)
	}
	var base *OrgState
	removed := map[protocol.SigKey]bool{}
	var pin protocol.Hash
	if prev == nil {
		if v.Version != 1 {
			return fail(errors.New("keyring: a chain starts with version 1"))
		}
		base = &OrgState{}
	} else {
		if v.Version <= prev.Version() {
			return fail(ErrNotNewer)
		}
		if v.Version != prev.Version()+1 {
			return fail(errors.New("keyring: a version is missing"))
		}
		if *v.Previous != prev.hashes[len(prev.hashes)-1] {
			return fail(errors.New("keyring: previous does not match"))
		}
		if *v.First != prev.Pin() {
			return fail(errors.New("keyring: first does not match the pin"))
		}
		base, removed, pin = prev.State(prev.Version()), prev.removed, prev.Pin()
	}
	w := newOrgWork(base, removed, pin)
	for i := range v.Changes {
		if err := w.apply(&v.Changes[i]); err != nil {
			return fail(fmt.Errorf("change %d: %w", i, err))
		}
	}
	st, err := w.state()
	if err != nil {
		return fail(err)
	}
	if st.Hash() != v.State {
		return fail(errors.New("keyring: the state hash does not match the changes"))
	}
	// The signer must be an admin in the previous state (for version 1, in
	// the new state), and sign with a device that its user keyring had at
	// the version that the message names.
	auth := st
	if prev != nil {
		auth = base
	}
	m, ok := auth.Member(v.Signer.Pin)
	if !ok || !m.HasRole(RoleAdmin) {
		return fail(errors.New("keyring: the signer is not an admin"))
	}
	us, err := users(v.Signer.Pin, v.Signer.Version)
	if err != nil {
		return fail(err)
	}
	lookup := func(id protocol.KeyID) (*mldsa.PublicKey, bool) {
		d, ok := us.Device(id)
		if !ok || !m.KeyAllowed(id) {
			return nil, false
		}
		pub, err := d.Key.PublicKey()
		return pub, err == nil
	}
	_, signers, err := env.Verify(TypeOrgKeyring, lookup)
	if err != nil {
		return fail(err)
	}
	if latest != nil { // a new version: its signer must not be removed since (ADR 0062)
		ls, err := latest(v.Signer.Pin)
		if err != nil {
			return fail(err)
		}
		for _, id := range signers {
			if _, ok := ls.Device(id); !ok {
				return fail(errors.New("keyring: the device that signed was removed"))
			}
		}
	}
	return v, h, st, w.removed, nil
}

// NewOrgChain starts a chain with version 1.
func NewOrgChain(first protocol.Envelope, users UserLookup) (*OrgChain, error) {
	_, h, st, removed, err := nextOrgState(nil, first, users, nil)
	if err != nil {
		return nil, err
	}
	return &OrgChain{envs: []protocol.Envelope{first}, hashes: []protocol.Hash{h},
		states: []*OrgState{st}, removed: removed}, nil
}

// VerifyOrgChain verifies a whole chain, from version 1.
func VerifyOrgChain(envs []protocol.Envelope, users UserLookup) (*OrgChain, error) {
	if len(envs) == 0 {
		return nil, errors.New("keyring: empty chain")
	}
	c, err := NewOrgChain(envs[0], users)
	if err != nil {
		return nil, fmt.Errorf("version 1: %w", err)
	}
	for i, e := range envs[1:] {
		if err := c.Append(e, users); err != nil {
			return nil, fmt.Errorf("version %d: %w", i+2, err)
		}
	}
	return c, nil
}

// Append adds the next version. It returns ErrNotNewer for a version that
// the chain already has or is older than it.
func (c *OrgChain) Append(env protocol.Envelope, users UserLookup) error {
	return c.append(env, users, nil)
}

// AppendNew adds the next version, for a verifier that did not have it before
// (ADR 0062). It does what Append does. It also needs each key that signed to be
// a device in the latest user keyring of the signer, so that a device that the
// user removed cannot sign a version that names an older user keyring.
func (c *OrgChain) AppendNew(env protocol.Envelope, users UserLookup, latest UserLatest) error {
	if latest == nil {
		return errors.New("keyring: AppendNew needs the latest user keyrings")
	}
	return c.append(env, users, latest)
}

func (c *OrgChain) append(env protocol.Envelope, users UserLookup, latest UserLatest) error {
	_, h, st, removed, err := nextOrgState(c, env, users, latest)
	if err != nil {
		return err
	}
	c.envs = append(c.envs, env)
	c.hashes = append(c.hashes, h)
	c.states = append(c.states, st)
	c.removed = removed
	return nil
}

// Clone returns a copy of the chain. It copies the slices and verifies nothing.
// The states and the map of removed keys are shared: Append makes a new map, and
// nobody changes a state. A version that Append adds to the copy does not change
// the chain that was copied.
func (c *OrgChain) Clone() *OrgChain {
	return &OrgChain{envs: slices.Clone(c.envs), hashes: slices.Clone(c.hashes),
		states: slices.Clone(c.states), removed: c.removed}
}

// Pin is the hash of version 1.
func (c *OrgChain) Pin() protocol.Hash { return c.hashes[0] }

// Version is the latest version.
func (c *OrgChain) Version() int { return len(c.states) }

// State returns the state after version v (1 to Version). It must not be
// changed.
func (c *OrgChain) State(v int) *OrgState {
	if v < 1 || v > len(c.states) {
		return nil
	}
	return c.states[v-1]
}

// Latest is the state after the latest version.
// Head is the hash of the latest version (ADR 0063: the base of a proposal).
func (c *OrgChain) Head() protocol.Hash { return c.hashes[len(c.hashes)-1] }

func (c *OrgChain) Latest() *OrgState { return c.states[len(c.states)-1] }

// Envelopes returns the chain, to send or to store.
func (c *OrgChain) Envelopes() []protocol.Envelope {
	return append([]protocol.Envelope(nil), c.envs...)
}

// ---- making versions ----

// NewOrgKeyring makes version 1 of an organization keyring. The signer is a
// device of the user whose keyring is `user`; that user is the first member
// and has the admin role.
func NewOrgKeyring(signer crypto.Signer, user protocol.KeyringRef, orgName, memberName string) (protocol.Envelope, error) {
	v := OrgVersion{Version: 1, Signer: user, Changes: []OrgChange{
		{Set: "name", Name: orgName},
		{Add: "member", User: user.Pin, Name: memberName, Roles: []string{RoleAdmin}}}}
	w := newOrgWork(&OrgState{}, nil, "")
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

// Propose makes the next version, with these changes, signed by a device of
// the user named by `user`.
func (c *OrgChain) Propose(signer crypto.Signer, user protocol.KeyringRef, changes ...OrgChange) (protocol.Envelope, error) {
	prev, first := c.hashes[len(c.hashes)-1], c.Pin()
	v := OrgVersion{Version: c.Version() + 1, Previous: &prev, First: &first, Signer: user, Changes: changes}
	st, err := c.Preview(changes...)
	if err != nil {
		return protocol.Envelope{}, err
	}
	v.State = st.Hash()
	return signVersion(&v, signer)
}

// Preview returns the state that these changes would make on the latest state. It signs
// nothing and changes nothing. A client uses it to show a proposal (ADR 0063).
func (c *OrgChain) Preview(changes ...OrgChange) (*OrgState, error) {
	w := newOrgWork(c.Latest(), c.removed, c.Pin())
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

// ParseOrgChanges reads the changes of a proposal item, in the encoding of a version.
func ParseOrgChanges(raw []byte) ([]OrgChange, error) {
	var l []OrgChange
	if err := protocol.Decode(raw, &l); err != nil {
		return nil, err
	}
	return l, nil
}
