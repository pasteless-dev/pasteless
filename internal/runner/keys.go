package runner

import (
	"sort"
	"sync"
	"time"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Fetcher asks for the versions of a keyring after a version, and for the
// policies of the organization (the `keyring` question, ADR 0007). The loop
// gives one when it is connected.
type Fetcher func(pin protocol.Hash, after int) ([]protocol.Envelope, []protocol.PolicyFrame, error)

// ChainKeys is the Keyrings of a runner. It reads the chains from the data
// directory, and asks the relay for newer versions when it needs them. It
// verifies every chain from its pin, and every policy from the chain.
type ChainKeys struct {
	st    *store.Store
	env   string
	local *policy.Rules // the local file that narrows the policy, or nil

	polMu   sync.Mutex // the policy holder only: policy.Accept calls lookup, which takes mu
	mu      sync.Mutex
	fetch   Fetcher
	org     *keyring.OrgChain
	users   map[protocol.Hash]*keyring.UserChain
	checked map[protocol.Hash]time.Time // when we asked for the latest version of a user keyring
	holder  *policy.Holder
	recheck time.Duration
}

// NewChainKeys loads the organization chain with this pin from the store.
func NewChainKeys(st *store.Store, orgPin protocol.Hash, env string, local *policy.Rules) (*ChainKeys, error) {
	k := &ChainKeys{st: st, env: env, local: local, users: map[protocol.Hash]*keyring.UserChain{},
		checked: map[protocol.Hash]time.Time{}, holder: policy.NewHolder(), recheck: 30 * time.Second}
	org, err := st.LoadOrgChain(orgPin, k.lookup)
	if err != nil {
		return nil, err
	}
	k.org = org
	k.loadPolicy()
	return k, nil
}

// SetFetch sets the function that asks the relay. nil: no network.
func (k *ChainKeys) SetFetch(f Fetcher) {
	k.mu.Lock()
	k.fetch = f
	k.mu.Unlock()
}

func (k *ChainKeys) fetcher() Fetcher {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fetch
}

// ---- user keyrings ----

// userChain returns a user chain that the runner has, from memory or from the
// store. It does not use the network.
func (k *ChainKeys) userChain(pin protocol.Hash) *keyring.UserChain {
	k.mu.Lock()
	if c := k.users[pin]; c != nil {
		k.mu.Unlock()
		return c
	}
	k.mu.Unlock()
	c, err := k.st.LoadUserChain(pin)
	if err != nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if old := k.users[pin]; old != nil && old.Version() >= c.Version() {
		return old
	}
	k.users[pin] = c
	return c
}

// refreshUser asks the relay for the versions after the one that we have, and
// keeps the new chain. It returns the chain that the runner has afterwards.
func (k *ChainKeys) refreshUser(pin protocol.Hash) *keyring.UserChain {
	cur := k.userChain(pin)
	fetch := k.fetcher()
	if fetch == nil {
		return cur
	}
	after := 0
	var envs []protocol.Envelope
	if cur != nil {
		after, envs = cur.Version(), cur.Envelopes()
	}
	more, _, err := fetch(pin, after)
	k.mu.Lock()
	k.checked[pin] = time.Now()
	k.mu.Unlock()
	if err != nil || len(more) == 0 {
		return cur
	}
	next, err := keyring.VerifyUserChain(append(envs, more...))
	if err != nil || next.Pin() != pin {
		return cur
	}
	k.mu.Lock()
	if old := k.users[pin]; old == nil || old.Version() < next.Version() {
		k.users[pin] = next
	}
	k.mu.Unlock()
	_ = k.st.SaveUserChain(next) // a failure to write does not stop the runner
	return next
}

// lookup gives the user keyrings that organization versions name. It uses the
// network only when the version is not known.
func (k *ChainKeys) lookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	c := k.userChain(pin)
	if c == nil || c.State(version) == nil {
		c = k.refreshUser(pin)
	}
	if c != nil {
		if s := c.State(version); s != nil {
			return s, nil
		}
	}
	return nil, keyring.ErrUnknownUser
}

// User returns the state of a user keyring at a version.
func (k *ChainKeys) User(pin protocol.Hash, version int) (*keyring.UserState, error) {
	return k.lookup(pin, version)
}

// UserLatest returns the latest state that the runner knows. It asks the relay
// again when the last question is old.
func (k *ChainKeys) UserLatest(pin protocol.Hash) (*keyring.UserState, error) {
	c := k.userChain(pin)
	k.mu.Lock()
	stale := time.Since(k.checked[pin]) > k.recheck
	k.mu.Unlock()
	if c == nil || stale {
		c = k.refreshUser(pin)
	}
	if c == nil {
		return nil, keyring.ErrUnknownUser
	}
	return c.Latest(), nil
}

// ---- the organization keyring and the policy ----

// Org returns the organization chain.
func (k *ChainKeys) Org() *keyring.OrgChain {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.org
}

// RefreshOrg asks for newer versions of the organization keyring and of the
// policy. It returns true when the organization chain is newer.
func (k *ChainKeys) RefreshOrg() bool {
	fetch := k.fetcher()
	if fetch == nil {
		return false
	}
	cur := k.Org()
	more, pols, err := fetch(cur.Pin(), cur.Version())
	if err != nil {
		return false
	}
	grew := false
	if len(more) > 0 {
		next, err := k.extend(cur, more)
		if err == nil && next.Pin() == cur.Pin() && next.Version() > cur.Version() {
			k.mu.Lock()
			k.org = next
			k.mu.Unlock()
			_ = k.st.SaveOrgChain(next)
			grew = true
		}
	}
	k.AcceptPolicies(pols)
	return grew
}

// extend adds the versions that came from the relay to a copy of the chain. Each one
// is new to the runner: its signer must not be removed since (ADR 0062).
func (k *ChainKeys) extend(cur *keyring.OrgChain, more []protocol.Envelope) (*keyring.OrgChain, error) {
	next := cur.Clone()
	for _, e := range more {
		if err := next.AppendNew(e, k.lookup, k.UserLatest); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// AcceptPolicies verifies policies for this environment, and keeps the newest.
func (k *ChainKeys) AcceptPolicies(frames []protocol.PolicyFrame) {
	for _, pf := range frames {
		if pf.Env != k.env {
			continue
		}
		org := k.Org()
		if pf.Org != org.Pin() {
			continue
		}
		k.polMu.Lock()
		p, err := k.holder.Accept(pf.Envelope, org, k.lookup, k.UserLatest)
		k.polMu.Unlock()
		if err == nil {
			_ = k.st.SavePolicy(org.Pin(), k.env, p.Version, pf.Envelope) // a newer file only
		}
	}
}

// loadPolicy reads the policy of the store, if there is one.
func (k *ChainKeys) loadPolicy() {
	env, _, err := k.st.LoadPolicy(k.Org().Pin(), k.env)
	if err != nil {
		return
	}
	org := k.Org()
	k.polMu.Lock()
	_, _ = k.holder.Load(env, org, k.lookup)
	k.polMu.Unlock()
}

// Reload reads the chains and the policy again from the store. The approval UI
// writes them there. It returns true when the organization chain is newer.
func (k *ChainKeys) Reload() bool {
	cur := k.Org()
	grew := false
	if next, err := k.st.LoadOrgChain(cur.Pin(), k.lookup); err == nil && next.Version() > cur.Version() {
		k.mu.Lock()
		k.org = next
		k.mu.Unlock()
		grew = true
	}
	k.loadPolicy()
	return grew
}

func (k *ChainKeys) signed() *policy.Policy {
	k.polMu.Lock()
	defer k.polMu.Unlock()
	p, _ := k.holder.Get(k.env)
	return p
}

// Rules returns the rules of the environment, with the local file applied.
func (k *ChainKeys) Rules() *policy.Rules {
	p := k.signed()
	if p == nil {
		k.Reload() // the chain and the policy can have come to the store since the last reload
		if p = k.signed(); p == nil {
			k.RefreshOrg() // or to the relay, after the runner connected
			if p = k.signed(); p == nil {
				return nil
			}
		}
	}
	return policy.Narrow(&p.Rules, k.local)
}

// PolicyVersion is the version of the signed policy, or 0.
func (k *ChainKeys) PolicyVersion() int {
	if p := k.signed(); p != nil {
		return p.Version
	}
	return 0
}

// ---- what the runner sends when it connects ----

// Upload returns the frames that a runner sends before its proof: the chains
// that it has, and its policy (design 2.4, ADR 0049). The relay verifies the
// organization chain with the user chains of its members, so these come first.
func (k *ChainKeys) Upload() []*protocol.Frame {
	org := k.Org()
	var out []*protocol.Frame
	var pins []protocol.Hash
	for _, m := range org.Latest().Members {
		pins = append(pins, m.User)
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i] < pins[j] })
	for _, pin := range pins {
		if c := k.userChain(pin); c != nil {
			out = append(out, protocol.ChainFrames(pin, 1, c.Envelopes())...)
		}
	}
	out = append(out, protocol.ChainFrames(org.Pin(), 1, org.Envelopes())...)
	if env, v, err := k.st.LoadPolicy(org.Pin(), k.env); err == nil {
		out = append(out, &protocol.Frame{Policy: &protocol.PolicyFrame{Env: k.env, Org: org.Pin(), Version: v, Envelope: env}})
	}
	return out
}

// InOrg reports whether a runner key is in the organization keyring, for this
// environment.
func (k *ChainKeys) InOrg(key protocol.KeyID) bool {
	r, ok := k.Org().Latest().RunnerKey(protocol.KeyID(k.env))
	return ok && r.Key.ID() == key
}

var _ Keyrings = (*ChainKeys)(nil)
