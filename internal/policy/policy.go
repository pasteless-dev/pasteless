// Package policy implements the policy message (design 6.10, ADR 0009): the
// signed rules of one environment, how a runner checks and keeps them, how a
// local policy file narrows them, and the default policy for personal use.
package policy

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// TypePolicy is the payload type of a policy.
const TypePolicy = "application/vnd.pasteless.policy.v1+json"

// Limits (ADR 0009).
const (
	MaxRequestRules = 64
	MaxAlwaysAsk    = 256
	MaxAlwaysAskLen = 128 // characters
	MaxHistoryRuns  = 256
	MaxCount        = 16

	// All is the entry that means "all runners".
	All = "*"
)

// The kinds of exposure that a rule can allow (ADR 0013).
const (
	KindNetwork   = "network"
	KindProcesses = "processes"
	KindDevices   = "devices"
)

// Rule allows the users that have one of the roles to send requests in one
// of the modes, with the kinds of exposure in Expose (ADR 0013). A request
// with no exposure does not look at Expose.
type Rule struct {
	Roles  []string        `json:"roles"`
	Modes  []protocol.Mode `json:"modes"`
	Expose []string        `json:"expose"`
}

// Approve says who approves a mode, and how many users must approve.
type Approve struct {
	Roles []string `json:"roles"`
	Count int      `json:"count"`
}

// ApproveSet has one Approve for each mode.
type ApproveSet struct {
	Read         Approve `json:"read"`
	Write        Approve `json:"write"`
	Irreversible Approve `json:"irreversible"`
}

// History says who can read the history records of the environment.
type History struct {
	Roles   []string `json:"roles"`   // roles of members: their devices read
	Runners []string `json:"runners"` // environment IDs, or ["*"]
}

// Rules are the rules of a policy. A local policy file has only these.
type Rules struct {
	Request   []Rule     `json:"request"`
	Approve   ApproveSet `json:"approve"`
	AlwaysAsk []string   `json:"always_ask"`
	History   History    `json:"history"`
}

// Policy is the signed policy of one environment.
type Policy struct {
	Env     string              `json:"env"`
	Version int                 `json:"version"`
	Signer  protocol.KeyringRef `json:"signer"`
	Org     protocol.KeyringRef `json:"org"`
	Rules
}

func (*Policy) PayloadType() string { return TypePolicy }

// ---- validation ----

// checkSet requires sorted strings with no duplicate, at most max of them.
func checkSet(what string, l []string, max, maxLen int) error {
	if len(l) > max {
		return fmt.Errorf("policy: %s: too many", what)
	}
	for i, s := range l {
		if s == "" || len(s) > maxLen {
			return fmt.Errorf("policy: %s: bad entry", what)
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
				return fmt.Errorf("policy: %s: control characters", what)
			}
		}
		if i > 0 && l[i-1] >= s {
			return fmt.Errorf("policy: %s: must be sorted, with no duplicate", what)
		}
	}
	return nil
}

// checkAllOrList allows ["*"] alone, or a sorted list of names.
func checkAllOrList(what string, l []string, max int) error {
	if len(l) == 1 && l[0] == All {
		return nil
	}
	if slices.Contains(l, All) {
		return fmt.Errorf("policy: %s: %q must be the only entry", what, All)
	}
	return checkSet(what, l, max, 128)
}

func checkRolesMaybeEmpty(what string, roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	if err := keyring.CheckRoles(roles); err != nil {
		return fmt.Errorf("policy: %s: %w", what, err)
	}
	return nil
}

func (a Approve) validate(mode string) error {
	if err := keyring.CheckRoles(a.Roles); err != nil {
		return fmt.Errorf("policy: approve %s: %w", mode, err)
	}
	if a.Count < 1 || a.Count > MaxCount {
		return fmt.Errorf("policy: approve %s: count must be 1 to %d", mode, MaxCount)
	}
	return nil
}

// Validate checks the rules.
func (r *Rules) Validate() error {
	if len(r.Request) > MaxRequestRules {
		return errors.New("policy: too many request rules")
	}
	for i, rule := range r.Request {
		if err := keyring.CheckRoles(rule.Roles); err != nil {
			return fmt.Errorf("policy: request rule %d: %w", i, err)
		}
		if len(rule.Modes) == 0 || len(rule.Modes) > 3 {
			return fmt.Errorf("policy: request rule %d: bad number of modes", i)
		}
		for j, m := range rule.Modes {
			if !m.Valid() {
				return fmt.Errorf("policy: request rule %d: bad mode %q", i, string(m))
			}
			if j > 0 && rule.Modes[j-1] >= m {
				return fmt.Errorf("policy: request rule %d: modes must be sorted, with no duplicate", i)
			}
		}
		for j, k := range rule.Expose {
			if k != KindProcesses && k != KindDevices && k != KindNetwork {
				return fmt.Errorf("policy: request rule %d: bad exposure kind %q", i, k)
			}
			if j > 0 && rule.Expose[j-1] >= k {
				return fmt.Errorf("policy: request rule %d: exposure kinds must be sorted, with no duplicate", i)
			}
		}
	}
	for mode, a := range map[string]Approve{"read": r.Approve.Read, "write": r.Approve.Write,
		"irreversible": r.Approve.Irreversible} {
		if err := a.validate(mode); err != nil {
			return err
		}
	}
	if err := checkSet("always_ask", r.AlwaysAsk, MaxAlwaysAsk, MaxAlwaysAskLen*4); err != nil {
		return err
	}
	for _, s := range r.AlwaysAsk {
		if n := len([]rune(s)); n > MaxAlwaysAskLen {
			return errors.New("policy: always_ask: entry too long")
		}
	}
	if err := checkRolesMaybeEmpty("history roles", r.History.Roles); err != nil {
		return err
	}
	return checkAllOrList("history runners", r.History.Runners, MaxHistoryRuns)
}

// Validate checks the policy.
func (p *Policy) Validate() error {
	if p.Env == "" || len(p.Env) > protocol.MaxEnv {
		return errors.New("policy: bad env")
	}
	if p.Version < 1 {
		return errors.New("policy: version starts at 1")
	}
	if err := p.Signer.Check(); err != nil {
		return err
	}
	if err := p.Org.Check(); err != nil {
		return err
	}
	return p.Rules.Validate()
}

// ParseLocal reads a local policy file strictly (ADR 0009).
func ParseLocal(data []byte) (*Rules, error) {
	var r Rules
	if err := protocol.Decode(data, &r); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// ---- what the rules say ----

// AllowsRequest reports whether a user with these roles can send a request
// in this mode, with these exposures (design 6.10, "the runner applies a
// request", and ADR 0013). One rule must have a role of the user, the mode,
// and every kind of exposure of the request.
func (r *Rules) AllowsRequest(roles []string, mode protocol.Mode, expose []string) bool {
	for _, rule := range r.Request {
		if !slices.Contains(rule.Modes, mode) || !intersects(rule.Roles, roles) {
			continue
		}
		covered := true
		for _, e := range expose {
			if !slices.Contains(rule.Expose, protocol.ExposeKind(e)) {
				covered = false
				break
			}
		}
		if covered {
			return true
		}
	}
	return false
}

// ApproveFor returns the approval rule of a mode.
func (r *Rules) ApproveFor(mode protocol.Mode) (Approve, bool) {
	switch mode {
	case protocol.ModeRead:
		return r.Approve.Read, true
	case protocol.ModeWrite:
		return r.Approve.Write, true
	case protocol.ModeIrreversible:
		return r.Approve.Irreversible, true
	}
	return Approve{}, false
}

// CanApprove reports whether a member with these roles can give an approval
// for a request in this mode.
func (r *Rules) CanApprove(roles []string, mode protocol.Mode) bool {
	a, ok := r.ApproveFor(mode)
	return ok && intersects(a.Roles, roles)
}

// Complete reports whether the users who approved are enough. Each entry is
// the roles of one user: a user counts once, however many devices signed.
func (r *Rules) Complete(mode protocol.Mode, approvers [][]string) bool {
	a, ok := r.ApproveFor(mode)
	if !ok || len(a.Roles) == 0 {
		return false
	}
	n := 0
	for _, roles := range approvers {
		if intersects(a.Roles, roles) {
			n++
		}
	}
	return n >= a.Count
}

// ReadsHistory reports whether the runner of environment env can read the
// history (apart from the runner that writes it, which always can).
func (r *Rules) ReadsHistory(env string) bool {
	return slices.Contains(r.History.Runners, All) || slices.Contains(r.History.Runners, env)
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// ---- narrowing (ADR 0009) ----

func intersect(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// narrowRequest narrows the request rules. A role must be in a rule of both
// lists. For each pair of rules, the narrowed rule has the roles, the modes and
// the kinds that both rules have. The result has one rule for each set of
// roles and kinds, with the modes that share them, in a fixed order.
func narrowRequest(a, b []Rule) []Rule {
	type atom struct{ mode, roles, kinds string }
	type group struct {
		roles, kinds []string
		modes        []protocol.Mode
	}
	// one entry for each mode, set of roles and set of kinds
	byAtom := map[atom][]string{}
	kindsOf := map[string][]string{}
	for _, x := range a {
		for _, y := range b {
			roles := intersect(x.Roles, y.Roles)
			if len(roles) == 0 {
				continue
			}
			kinds := intersect(x.Expose, y.Expose)
			kk := strings.Join(kinds, ",")
			kindsOf[kk] = kinds
			for _, m := range x.Modes {
				if slices.Contains(y.Modes, m) {
					at := atom{string(m), "", kk}
					byAtom[at] = append(byAtom[at], roles...)
				}
			}
		}
	}
	groups := map[string]*group{}
	for at, roles := range byAtom {
		slices.Sort(roles)
		roles = slices.Compact(roles)
		key := strings.Join(roles, ",") + "|" + at.kinds
		g := groups[key]
		if g == nil {
			g = &group{roles: roles, kinds: kindsOf[at.kinds]}
			groups[key] = g
		}
		g.modes = append(g.modes, protocol.Mode(at.mode))
	}
	out := []Rule{}
	for _, g := range groups {
		slices.Sort(g.modes)
		out = append(out, Rule{Roles: g.roles, Modes: g.modes, Expose: append([]string{}, g.kinds...)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Modes[0] != out[j].Modes[0] {
			return out[i].Modes[0] < out[j].Modes[0]
		}
		ri, rj := strings.Join(out[i].Roles, ","), strings.Join(out[j].Roles, ",")
		if ri != rj {
			return ri < rj
		}
		return strings.Join(out[i].Expose, ",") < strings.Join(out[j].Expose, ",")
	})
	return out
}

// narrowAll narrows two lists that can be ["*"].
func narrowAll(a, b []string) []string {
	switch {
	case slices.Equal(a, []string{All}):
		return slices.Clone(b)
	case slices.Equal(b, []string{All}):
		return slices.Clone(a)
	}
	return intersect(a, b)
}

func narrowApprove(a, b Approve) Approve {
	return Approve{Roles: intersect(a.Roles, b.Roles), Count: max(a.Count, b.Count)}
}

// Narrow returns the rules that the runner applies when it has the signed
// rules and a local file. The result allows only what both allow. Its
// approval rules can have no roles: then the mode cannot be approved.
func Narrow(signed, local *Rules) *Rules {
	if local == nil {
		return signed
	}
	out := &Rules{}
	out.Request = narrowRequest(signed.Request, local.Request)
	out.Approve = ApproveSet{
		Read:         narrowApprove(signed.Approve.Read, local.Approve.Read),
		Write:        narrowApprove(signed.Approve.Write, local.Approve.Write),
		Irreversible: narrowApprove(signed.Approve.Irreversible, local.Approve.Irreversible),
	}
	ask := append(slices.Clone(signed.AlwaysAsk), local.AlwaysAsk...)
	slices.Sort(ask)
	out.AlwaysAsk = slices.Compact(ask)
	if out.AlwaysAsk == nil {
		out.AlwaysAsk = []string{}
	}
	out.History = History{Roles: intersect(signed.History.Roles, local.History.Roles),
		Runners: narrowAll(signed.History.Runners, local.History.Runners)}
	for _, l := range []*[]string{&out.History.Roles, &out.History.Runners} {
		if *l == nil {
			*l = []string{}
		}
	}
	return out
}

// ---- the default policy for personal use ----

// Default is the policy that the first start signs for a personal
// environment (ADR 0009).
func Default(env string, signer, org protocol.KeyringRef) *Policy {
	admin := []string{keyring.RoleAdmin}
	one := Approve{Roles: admin, Count: 1}
	return &Policy{Env: env, Version: 1, Signer: signer, Org: org, Rules: Rules{
		Request: []Rule{{Roles: admin, Modes: []protocol.Mode{protocol.ModeIrreversible, protocol.ModeRead, protocol.ModeWrite},
			Expose: []string{KindDevices, KindNetwork, KindProcesses}}},
		Approve:   ApproveSet{Read: one, Write: one, Irreversible: one},
		AlwaysAsk: []string{},
		History:   History{Roles: admin, Runners: []string{All}},
	}}
}

// ---- signing and verifying ----

// Sign validates and signs a policy. The key must be a device of the user
// that p.Signer names.
func Sign(p *Policy, key crypto.Signer) (protocol.Envelope, error) {
	env, err := protocol.SignMessage(p, key)
	if err != nil {
		return env, err
	}
	frame := protocol.Frame{Policy: &protocol.PolicyFrame{Env: p.Env, Org: p.Org.Pin, Version: p.Version, Envelope: env}}
	if _, err := frame.Line(); err != nil {
		return env, fmt.Errorf("policy: does not fit in a frame: %w", err)
	}
	return env, nil
}

var (
	// ErrNeedOrg is returned when the holder has an older version of the
	// organization keyring than the policy names. The holder must get the
	// newer version, and try again (ADR 0009).
	ErrNeedOrg = errors.New("policy: the organization keyring is older than the policy names")
	// ErrNotNewer is returned for a policy that is not newer than the one
	// that the holder has.
	ErrNotNewer = errors.New("policy: not newer than the policy that is held")
)

// Verify reads and verifies a signed policy. The organization chain must
// have the pin and at least the version that the policy names. The signer
// must be an admin in the organization keyring at that version, and must
// sign with a device that its user keyring had at the version that the
// policy names.
func Verify(env protocol.Envelope, org *keyring.OrgChain, users keyring.UserLookup) (*Policy, error) {
	p, _, err := verify(env, org, users)
	return p, err
}

// verify is Verify. It also returns the keys that signed.
func verify(env protocol.Envelope, org *keyring.OrgChain, users keyring.UserLookup) (*Policy, []protocol.KeyID, error) {
	var p Policy
	payload, err := rawPayload(env)
	if err != nil {
		return nil, nil, err
	}
	if err := protocol.Unmarshal(payload, &p); err != nil {
		return nil, nil, err
	}
	if p.Org.Pin != org.Pin() {
		return nil, nil, errors.New("policy: this is a policy of another organization")
	}
	if p.Org.Version > org.Version() {
		return nil, nil, ErrNeedOrg
	}
	state := org.State(p.Org.Version)
	m, ok := state.Member(p.Signer.Pin)
	if !ok || !m.HasRole(keyring.RoleAdmin) {
		return nil, nil, errors.New("policy: the signer is not an admin")
	}
	us, err := users(p.Signer.Pin, p.Signer.Version)
	if err != nil {
		return nil, nil, err
	}
	lookup := func(id protocol.KeyID) (*mldsa.PublicKey, bool) {
		d, ok := us.Device(id)
		if !ok || !m.KeyAllowed(id) {
			return nil, false
		}
		pub, err := d.Key.PublicKey()
		return pub, err == nil
	}
	_, signers, err := env.Verify(TypePolicy, lookup)
	if err != nil {
		return nil, nil, err
	}
	return &p, signers, nil
}

func rawPayload(env protocol.Envelope) ([]byte, error) {
	if env.PayloadType != TypePolicy {
		return nil, fmt.Errorf("policy: payload type %q", env.PayloadType)
	}
	return env.Bytes()
}

// Holder keeps the newest verified policy of each environment.
type Holder struct{ m map[string]*Policy }

// NewHolder makes an empty holder.
func NewHolder() *Holder { return &Holder{m: map[string]*Policy{}} }

// Accept verifies a policy that comes new to the holder, and keeps it when it is
// newer than the policy that the holder has for the same environment. The signer
// must also be an admin in the latest organization keyring, with a device in the
// latest user keyring (ADR 0062): an admin that the organization removed, or a
// device that the user removed, cannot sign a newer policy.
func (h *Holder) Accept(env protocol.Envelope, org *keyring.OrgChain, users keyring.UserLookup, latest keyring.UserLatest) (*Policy, error) {
	p, signers, err := verify(env, org, users)
	if err != nil {
		return nil, err
	}
	m, ok := org.Latest().Member(p.Signer.Pin)
	if !ok || !m.HasRole(keyring.RoleAdmin) {
		return nil, errors.New("policy: the signer is no longer an admin")
	}
	ls, err := latest(p.Signer.Pin)
	if err != nil {
		return nil, err
	}
	for _, id := range signers {
		if _, ok := ls.Device(id); !ok || !m.KeyAllowed(id) {
			return nil, errors.New("policy: the device that signed was removed")
		}
	}
	return h.keep(p)
}

// Load verifies a policy that the runner stored, and keeps it like Accept. It does not
// look at the latest keyrings: the policy was valid when it came (ADR 0062).
func (h *Holder) Load(env protocol.Envelope, org *keyring.OrgChain, users keyring.UserLookup) (*Policy, error) {
	p, err := Verify(env, org, users)
	if err != nil {
		return nil, err
	}
	return h.keep(p)
}

func (h *Holder) keep(p *Policy) (*Policy, error) {
	if old, ok := h.m[p.Env]; ok && p.Version <= old.Version {
		return old, ErrNotNewer
	}
	h.m[p.Env] = p
	return p, nil
}

// Get returns the policy of an environment.
func (h *Holder) Get(env string) (*Policy, bool) {
	p, ok := h.m[env]
	return p, ok
}
