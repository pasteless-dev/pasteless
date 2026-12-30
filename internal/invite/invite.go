// Package invite implements the invite string and the `join` message (design
// 5.8, ADR 0011): making an invite, the join message with its HMAC, the checks
// of the approval UI, and the checks of the joiner.
package invite

import (
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Kinds of invite (design 5.8).
const (
	KindRequester = "requester"
	KindDevice    = "device"
	KindRunner    = "runner"
	KindMember    = "member"
	KindAdvisor   = "advisor"
)

// Prefix starts each invite string.
const Prefix = "pasteless-invite-v1."

// Limits (ADR 0011).
const (
	MaxString       = 1024
	SecretBytes     = 32
	DefaultLifetime = 10 * time.Minute
	MaxLifetime     = 24 * time.Hour
	MaxPending      = 16
	MaxFailures     = 5
	MaxName         = 64 // characters
	// slack that a joiner allows when it checks the longest lifetime, for
	// clocks that do not agree
	lifetimeSlack = 5 * time.Minute
)

// TypeJoin is the payload type of a join message.
const TypeJoin = "application/vnd.pasteless.join.v1+json"

var (
	// ErrExpired is returned for an invite that has expired.
	ErrExpired = errors.New("invite: expired")
)

// Invite is the content of an invite string.
type Invite struct {
	Kind    string         `json:"kind"`
	Pin     protocol.Hash  `json:"pin"`
	Connect *protocol.Hash `json:"connect"` // requester, device: the organization to connect to (ADR 0052)
	Env     *string        `json:"env"`
	Org     *string        `json:"org"`
	Name    *string        `json:"name,omitempty"` // member: the name that the admin gives (ADR 0066)
	Roles   []string       `json:"roles"`
	Secret  string         `json:"secret"` // 32 bytes, base64url, no padding
	Expires time.Time      `json:"expires"`
}

// RelayPin returns the pin of the organization that a server connection for this invite names
// (ADR 0053): `connect` for a requester and a device, and `pin` for the other kinds, as `pin`
// is the keyring of an organization.
func (iv *Invite) RelayPin() protocol.Hash {
	if iv.Connect != nil {
		return *iv.Connect
	}
	return iv.Pin
}

func (*Invite) PayloadType() string { return "invite" } // not signed: it is not a message

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string, n int) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != n {
		return nil, errors.New("invite: bad base64 value")
	}
	return b, nil
}

func isNil(p *string) bool { return p == nil }

func checkText(what, s string, max int) error {
	if s == "" || utf8.RuneCountInString(s) > max {
		return fmt.Errorf("invite: %s: bad length", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("invite: %s: control characters", what)
		}
	}
	return nil
}

// CheckName checks the name of a requester: 1 to MaxName characters, no control character. The
// approval UI checks the name that the user gives (design 5.8).
func CheckName(s string) error { return checkText("name", s, MaxName) }

// Validate checks the invite as a structure. It does not look at the time.
func (iv *Invite) Validate() error {
	if !iv.Pin.Valid() {
		return errors.New("invite: bad pin")
	}
	if _, err := unb64(iv.Secret, SecretBytes); err != nil {
		return errors.New("invite: the secret must be 32 bytes")
	}
	if iv.Expires.IsZero() || iv.Expires.Location() != time.UTC || iv.Expires.Nanosecond() != 0 {
		return errors.New("invite: expires must be a UTC time in whole seconds, written with Z")
	}
	wantEnv, wantOrg, wantName, wantRoles, wantConnect := false, false, false, false, false
	switch iv.Kind {
	case KindRequester:
		wantEnv, wantConnect = true, true
	case KindDevice:
		wantConnect = true
	case KindRunner, KindAdvisor:
	case KindMember:
		wantOrg, wantName, wantRoles = true, true, true
	default:
		return fmt.Errorf("invite: bad kind %q", iv.Kind)
	}
	if wantConnect == (iv.Connect == nil) {
		return fmt.Errorf("invite: wrong fields for kind %s", iv.Kind)
	}
	if iv.Connect != nil && !iv.Connect.Valid() {
		return errors.New("invite: bad connect pin")
	}
	if wantEnv == isNil(iv.Env) || wantOrg == isNil(iv.Org) || wantName == isNil(iv.Name) || wantRoles != (iv.Roles != nil) {
		return fmt.Errorf("invite: wrong fields for kind %s", iv.Kind)
	}
	if iv.Env != nil {
		if err := checkText("env", *iv.Env, protocol.MaxEnv); err != nil {
			return err
		}
	}
	if iv.Org != nil {
		if err := checkText("org", *iv.Org, keyring.MaxName); err != nil {
			return err
		}
	}
	if iv.Name != nil {
		if err := keyring.CheckMemberName(*iv.Name); err != nil {
			return err
		}
	}
	if iv.Roles != nil {
		if err := keyring.CheckRoles(iv.Roles); err != nil {
			return err
		}
	}
	return nil
}

// ID is the invite id: the first 16 bytes of the SHA-256 hash of the
// secret, in lowercase hex.
func (iv *Invite) ID() string {
	s, _ := unb64(iv.Secret, SecretBytes)
	sum := sha256.Sum256(s)
	return hex.EncodeToString(sum[:16])
}

// String is the invite string.
func (iv *Invite) String() string {
	b, err := protocol.Marshal(iv)
	if err != nil {
		return ""
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Parse reads an invite string. It removes white space around the string,
// and refuses white space inside it. It does not look at the time: use Check.
func Parse(s string) (*Invite, error) {
	s = strings.TrimSpace(s)
	if len(s) > MaxString {
		return nil, errors.New("invite: the string is too long")
	}
	rest, ok := strings.CutPrefix(s, Prefix)
	if !ok {
		return nil, errors.New("invite: this is not an invite (it must start with " + Prefix + ")")
	}
	if strings.IndexFunc(rest, unicode.IsSpace) >= 0 {
		return nil, errors.New("invite: white space inside the string")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil {
		return nil, errors.New("invite: bad encoding")
	}
	var iv Invite
	if err := protocol.Decode(raw, &iv); err != nil {
		return nil, err
	}
	if err := iv.Validate(); err != nil {
		return nil, err
	}
	return &iv, nil
}

// Check checks the times of an invite that a joiner has read: it must not be
// expired, and its lifetime must not be longer than MaxLifetime (with a small
// slack for clocks that do not agree).
func (iv *Invite) Check(now time.Time) error {
	if !now.Before(iv.Expires) {
		return ErrExpired
	}
	if iv.Expires.After(now.Add(MaxLifetime + lifetimeSlack)) {
		return errors.New("invite: the expiry is more than 24 hours away")
	}
	return nil
}

// ---- the approval UI: making invites and checking joins ----

// Inviter keeps the invites that an approval UI made. They are in memory
// only (ADR 0011).
type Inviter struct {
	mu      sync.Mutex
	now     func() time.Time
	pending map[string]*pending
}

type pending struct {
	inv      *Invite
	used     bool
	failures int
}

// NewInviter makes an Inviter. now can be nil for the real clock.
func NewInviter(now func() time.Time) *Inviter {
	if now == nil {
		now = time.Now
	}
	return &Inviter{now: now, pending: map[string]*pending{}}
}

// Request describes an invite to make.
type Request struct {
	Kind     string
	Pin      protocol.Hash
	Connect  protocol.Hash // requester, device: the pin of the organization to connect to (ADR 0052)
	Env      string        // requester: the ID of the environment that its requests go to
	Org      string        // member
	Name     string        // member: the name that the admin gives (ADR 0066)
	Roles    []string      // member
	Lifetime time.Duration
}

// ErrTooManyPending is returned when the Inviter has MaxPending invites.
var ErrTooManyPending = errors.New("invite: too many pending invites")

// New makes an invite with a random secret.
func (i *Inviter) New(r Request) (*Invite, error) {
	life := r.Lifetime
	if life == 0 {
		life = DefaultLifetime
	}
	if life < 0 || life > MaxLifetime {
		return nil, errors.New("invite: the lifetime must be between 0 and 24 hours")
	}
	secret := make([]byte, SecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	iv := &Invite{Kind: r.Kind, Pin: r.Pin, Secret: b64(secret),
		Expires: i.now().UTC().Add(life).Truncate(time.Second)}
	if r.Connect != "" {
		iv.Connect = &r.Connect
	}
	if r.Env != "" {
		iv.Env = &r.Env
	}
	if r.Org != "" {
		iv.Org = &r.Org
	}
	if r.Name != "" {
		iv.Name = &r.Name
	}
	if r.Roles != nil {
		iv.Roles = r.Roles
	}
	if err := i.Add(iv); err != nil {
		return nil, err
	}
	return iv, nil
}

// Add keeps an invite that was made elsewhere (tests, vectors).
func (i *Inviter) Add(iv *Invite) error {
	if err := iv.Validate(); err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.dropOld()
	if len(i.pending) >= MaxPending {
		return ErrTooManyPending
	}
	i.pending[iv.ID()] = &pending{inv: iv}
	return nil
}

// dropOld forgets the invites that expired or were used. i.mu must be held.
func (i *Inviter) dropOld() {
	now := i.now()
	for id, p := range i.pending {
		if p.used || !now.Before(p.inv.Expires) {
			delete(i.pending, id)
		}
	}
}

// Pending returns the number of invites that can still be used.
func (i *Inviter) Pending() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.dropOld()
	return len(i.pending)
}

// Accepted is a join that passed all the checks.
type Accepted struct {
	Invite *Invite
	Join   *Join
	Key    protocol.SigKey
}

// Why a join was ignored. The approval UI never sends these to the sender
// (ADR 0011): it can write them in its log.
var (
	ErrUnknownInvite = errors.New("invite: no such invite")
	ErrMismatch      = errors.New("invite: the join does not match the invite")
	ErrBadMAC        = errors.New("invite: bad HMAC")
	ErrKeyExists     = errors.New("invite: the key is in the keyring already")
	ErrBadProof      = errors.New("invite: the key does not prove that it joins this keyring")
)

// Handle checks a `join` frame, in the order of ADR 0011. exists tells
// whether a key is in the keyring already. When it returns an Accepted, the
// invite is used: the caller must sign the new keyring version. On any error
// the caller does nothing and sends no answer.
func (i *Inviter) Handle(f *protocol.JoinFrame, exists func(protocol.SigKey) bool) (*Accepted, error) {
	var j Join
	payload, err := f.Envelope.Bytes()
	if err != nil {
		return nil, err
	}
	if f.Envelope.PayloadType != TypeJoin {
		return nil, fmt.Errorf("invite: payload type %q", f.Envelope.PayloadType)
	}
	if err := protocol.Unmarshal(payload, &j); err != nil {
		return nil, err
	}
	if f.Pin != j.Pin {
		return nil, ErrMismatch
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.dropOld()
	p, ok := i.pending[j.Invite]
	if !ok {
		return nil, ErrUnknownInvite
	}
	iv := p.inv
	if j.Kind != iv.Kind || j.Pin != iv.Pin || !equalPtr(j.Env, iv.Env) {
		return nil, ErrMismatch
	}
	want, err := j.mac(iv)
	if err != nil {
		return nil, err
	}
	got, err := unb64(j.MAC, sha256.Size)
	if err != nil || !hmac.Equal(got, want) {
		p.failures++
		if p.failures >= MaxFailures {
			p.used = true // burn the invite
		}
		return nil, ErrBadMAC
	}
	lookup := func(id protocol.KeyID) (*mldsa.PublicKey, bool) {
		if id != j.Key.ID() {
			return nil, false
		}
		pub, err := j.Key.PublicKey()
		return pub, err == nil
	}
	if _, _, err := f.Envelope.Verify(TypeJoin, lookup); err != nil {
		return nil, err
	}
	if j.Kind != KindMember {
		if err := keyring.CheckProof(j.Kind, j.Pin, j.Key, j.Proof); err != nil {
			return nil, ErrBadProof
		}
	}
	if exists != nil && exists(j.Key) {
		return nil, ErrKeyExists
	}
	p.used = true
	return &Accepted{Invite: iv, Join: &j, Key: j.Key}, nil
}

func equalPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ---- what the approval UI signs after a join ----

// UserChanges returns the change of a user keyring for an accepted
// requester or device.
func (a *Accepted) UserChanges() ([]keyring.UserChange, error) {
	switch a.Invite.Kind {
	case KindDevice:
		return []keyring.UserChange{{Add: "device", Key: a.Join.Key, Enc: a.Join.Enc, Name: a.Join.Name, Proof: a.Join.Proof}}, nil
	case KindRequester:
		return []keyring.UserChange{{Add: "requester", Key: a.Join.Key, Enc: a.Join.Enc,
			Name: a.Join.Name, Proof: a.Join.Proof}}, nil
	}
	return nil, fmt.Errorf("invite: a %s does not join a user keyring", a.Invite.Kind)
}

// OrgChanges returns the changes of an organization keyring for an accepted
// runner or member. The name of a runner is the `name` of its join. The caller sets it to the
// name that the admin confirmed (ADR 0048). The keyring refuses a name that another runner has.
func (a *Accepted) OrgChanges(state *keyring.OrgState) ([]keyring.OrgChange, error) {
	switch a.Invite.Kind {
	case KindRunner:
		return []keyring.OrgChange{{Add: "runner", Key: a.Join.Key, Enc: a.Join.Enc, Name: a.Join.Name, Proof: a.Join.Proof}}, nil
	case KindAdvisor:
		for _, adv := range state.Advisors {
			if adv.Name == a.Join.Name {
				return nil, fmt.Errorf("invite: an advisor has the name %q already", a.Join.Name)
			}
		}
		return []keyring.OrgChange{{Add: "advisor", Key: a.Join.Key, Enc: a.Join.Enc, Name: a.Join.Name, Proof: a.Join.Proof}}, nil
	case KindMember:
		return []keyring.OrgChange{{Add: "member", User: a.Join.User.Pin, Name: *a.Invite.Name, Roles: a.Invite.Roles}}, nil
	}
	return nil, fmt.Errorf("invite: a %s does not join an organization keyring", a.Invite.Kind)
}

// MemberUserChange is the change that the new member signs in their own user
// keyring, to trust the organization. have is the list of organizations that the keyring
// trusts now: the label of the new one is not in it (design 4.11).
func (a *Accepted) MemberUserChange(have []keyring.OrgRef) (keyring.UserChange, error) {
	if a.Invite.Kind != KindMember {
		return keyring.UserChange{}, errors.New("invite: only a member trusts an organization")
	}
	c := keyring.UserChange{Add: "org", Pin: a.Invite.Pin, Name: *a.Invite.Org}
	return keyring.LabelOrgs([]keyring.UserChange{c}, have)[0], nil
}

// ---- the joiner: did it join? ----

// InUserChain reports whether the user keyring has the key that joined, as
// the kind of invite says.
func InUserChain(c *keyring.UserChain, iv *Invite, key protocol.SigKey) bool {
	if c.Pin() != iv.Pin {
		return false
	}
	s := c.Latest()
	switch iv.Kind {
	case KindDevice:
		_, ok := s.Device(key.ID())
		return ok
	case KindRequester:
		_, err := s.Requester(key.ID())
		return err == nil
	}
	return false
}

// InOrgChain reports whether the organization keyring has the runner or the
// member that joined. For a member, user is the pin of their user keyring.
func InOrgChain(c *keyring.OrgChain, iv *Invite, key protocol.SigKey, user protocol.Hash) bool {
	if c.Pin() != iv.Pin {
		return false
	}
	s := c.Latest()
	switch iv.Kind {
	case KindRunner:
		_, ok := s.RunnerKey(key.ID())
		return ok
	case KindAdvisor:
		_, ok := s.AdvisorKey(key.ID())
		return ok
	case KindMember:
		_, ok := s.Member(user)
		return ok
	}
	return false
}
