package policy

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

func ed(seed string) *mldsa.PrivateKey {
	s := sha256.Sum256([]byte("ed25519 policy test: " + seed))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), s[:])
	if err != nil {
		panic(err)
	}
	return k
}

func x(seed string) hpke.PublicKey {
	s := sha256.Sum256([]byte("x25519 policy test: " + seed))
	k, _ := hpke.MLKEM768X25519().NewPrivateKey(s[:])
	return k.PublicKey()
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// world: alice (admin) and bob (sre) in the organization "acme".
type world struct {
	users map[protocol.Hash]*keyring.UserChain
	alice *keyring.UserChain
	bob   *keyring.UserChain
	org   *keyring.OrgChain
}

func (w *world) lookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	c, ok := w.users[pin]
	if !ok || c.State(version) == nil {
		return nil, keyring.ErrUnknownUser
	}
	return c.State(version), nil
}

func (w *world) latest(pin protocol.Hash) (*keyring.UserState, error) {
	c, ok := w.users[pin]
	if !ok {
		return nil, keyring.ErrUnknownUser
	}
	return c.Latest(), nil
}

func ref(c *keyring.UserChain) protocol.KeyringRef {
	return protocol.KeyringRef{Pin: c.Pin(), Version: c.Version()}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{users: map[protocol.Hash]*keyring.UserChain{}}
	mk := func(name string) *keyring.UserChain {
		c, err := keyring.NewUserChain(must(keyring.NewUserKeyring(deterministic{ed(name + "-laptop")}, x(name+"-laptop"), name, "laptop")))
		if err != nil {
			t.Fatal(err)
		}
		w.users[c.Pin()] = c
		return c
	}
	w.alice, w.bob = mk("alice"), mk("bob")
	org, err := keyring.NewOrgChain(must(keyring.NewOrgKeyring(deterministic{ed("alice-laptop")}, ref(w.alice), "acme", "alice")), w.lookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Append(must(org.Propose(deterministic{ed("alice-laptop")}, ref(w.alice),
		keyring.OrgChange{Add: "member", User: w.bob.Pin(), Name: "bob", Roles: []string{"sre"}})), w.lookup); err != nil {
		t.Fatal(err)
	}
	w.org = org
	return w
}

func (w *world) orgRef() protocol.KeyringRef {
	return protocol.KeyringRef{Pin: w.org.Pin(), Version: w.org.Version()}
}

func (w *world) policy(version int) *Policy {
	return &Policy{Env: "prod", Version: version, Signer: ref(w.alice), Org: w.orgRef(), Rules: Rules{
		Request: []Rule{{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead, protocol.ModeWrite}, Expose: []string{}}},
		Approve: ApproveSet{
			Read:         Approve{Roles: []string{"sre"}, Count: 1},
			Write:        Approve{Roles: []string{"sre"}, Count: 1},
			Irreversible: Approve{Roles: []string{"admin"}, Count: 2}},
		AlwaysAsk: []string{"terraform apply"},
		History:   History{Roles: []string{"sre"}, Runners: []string{"staging"}},
	}}
}

func TestDefaultIsValid(t *testing.T) {
	w := newWorld(t)
	p := Default("chmd@laptop:code/b", ref(w.alice), w.orgRef())
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, m := range []protocol.Mode{protocol.ModeRead, protocol.ModeWrite, protocol.ModeIrreversible} {
		if !p.AllowsRequest([]string{"admin"}, m, nil) || !p.CanApprove([]string{"admin"}, m) {
			t.Errorf("mode %s", m)
		}
		if !p.Complete(m, [][]string{{"admin"}}) {
			t.Errorf("one approval is not enough for %s", m)
		}
	}
	// The default policy allows the network (ADR 0043). A rule with no kind `network` does not.
	if !p.AllowsRequest([]string{"admin"}, protocol.ModeRead, []string{"network", "processes"}) {
		t.Error("the default policy does not allow the network")
	}
	p.Rules.Request[0].Expose = []string{KindProcesses}
	if p.AllowsRequest([]string{"admin"}, protocol.ModeRead, []string{"network"}) {
		t.Error("a rule with no kind network allows the network")
	}
	if p.AllowsRequest([]string{"sre"}, protocol.ModeRead, nil) {
		t.Error("another role")
	}
	if !p.ReadsHistory("any-runner") {
		t.Error("defaults")
	}
}

func TestValidateRefusals(t *testing.T) {
	w := newWorld(t)
	cases := map[string]func(*Policy){
		"env empty":              func(p *Policy) { p.Env = "" },
		"version 0":              func(p *Policy) { p.Version = 0 },
		"bad signer":             func(p *Policy) { p.Signer.Pin = "x" },
		"rule without roles":     func(p *Policy) { p.Request[0].Roles = nil },
		"rule without modes":     func(p *Policy) { p.Request[0].Modes = nil },
		"unknown mode":           func(p *Policy) { p.Request[0].Modes = []protocol.Mode{"delete"} },
		"modes not sorted":       func(p *Policy) { p.Request[0].Modes = []protocol.Mode{protocol.ModeWrite, protocol.ModeRead} },
		"mode twice":             func(p *Policy) { p.Request[0].Modes = []protocol.Mode{protocol.ModeRead, protocol.ModeRead} },
		"roles not sorted":       func(p *Policy) { p.Request[0].Roles = []string{"sre", "admin"} },
		"too many rules":         func(p *Policy) { p.Request = make([]Rule, MaxRequestRules+1) },
		"approve without roles":  func(p *Policy) { p.Approve.Read.Roles = nil },
		"approve count 0":        func(p *Policy) { p.Approve.Write.Count = 0 },
		"approve count 17":       func(p *Policy) { p.Approve.Irreversible.Count = MaxCount + 1 },
		"always_ask not sorted":  func(p *Policy) { p.AlwaysAsk = []string{"b", "a"} },
		"always_ask twice":       func(p *Policy) { p.AlwaysAsk = []string{"a", "a"} },
		"always_ask empty entry": func(p *Policy) { p.AlwaysAsk = []string{""} },
		"always_ask newline":     func(p *Policy) { p.AlwaysAsk = []string{"a\nb"} },
		"always_ask too long":    func(p *Policy) { p.AlwaysAsk = []string{strings.Repeat("a", MaxAlwaysAskLen+1)} },
		"too many always_ask":    func(p *Policy) { p.AlwaysAsk = manyStrings(MaxAlwaysAsk + 1) },
		"history role bad":       func(p *Policy) { p.History.Roles = []string{"SRE"} },
		"* is not alone":         func(p *Policy) { p.History.Runners = []string{"*", "staging"} },
	}
	for name, mutate := range cases {
		p := w.policy(1)
		mutate(p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 256 characters is fine when they are not bytes: the limit is in characters.
	p := w.policy(1)
	p.AlwaysAsk = []string{strings.Repeat("é", MaxAlwaysAskLen)}
	if err := p.Validate(); err != nil {
		t.Errorf("128 characters refused: %v", err)
	}
	// A policy that allows nothing is valid.
	p = w.policy(1)
	p.Request = []Rule{}
	p.History = History{Roles: []string{}, Runners: []string{}}
	if err := p.Validate(); err != nil {
		t.Errorf("empty lists: %v", err)
	}
	if p.AllowsRequest([]string{"sre", "admin"}, protocol.ModeRead, nil) {
		t.Error("an empty policy allows something")
	}
}

func manyStrings(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = string(rune('a'+i/26/26%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
	}
	slices.Sort(out)
	return out
}

func TestRuleSemantics(t *testing.T) {
	w := newWorld(t)
	p := w.policy(1)
	p.Request = append(p.Request, Rule{Roles: []string{"dev"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}})
	for _, c := range []struct {
		roles []string
		mode  protocol.Mode
		want  bool
	}{
		{[]string{"sre"}, protocol.ModeRead, true},
		{[]string{"sre"}, protocol.ModeWrite, true},
		{[]string{"sre"}, protocol.ModeIrreversible, false},
		{[]string{"dev"}, protocol.ModeRead, true},
		{[]string{"dev"}, protocol.ModeWrite, false}, // the roles of two rules do not mix
		{[]string{"dev", "sre"}, protocol.ModeWrite, true},
		{[]string{"admin"}, protocol.ModeRead, false},
		{nil, protocol.ModeRead, false},
		{[]string{"sre"}, "other", false},
	} {
		if got := p.AllowsRequest(c.roles, c.mode, nil); got != c.want {
			t.Errorf("%v %s: %v", c.roles, c.mode, got)
		}
	}
	// Irreversible needs two admins. Two devices of one user are one approval.
	one := [][]string{{"admin"}}
	two := [][]string{{"admin"}, {"admin", "sre"}}
	if p.Complete(protocol.ModeIrreversible, one) || !p.Complete(protocol.ModeIrreversible, two) {
		t.Error("count of 2")
	}
	if p.Complete(protocol.ModeIrreversible, [][]string{{"sre"}, {"sre"}}) {
		t.Error("approvals of a role that cannot approve")
	}
	if !p.Complete(protocol.ModeRead, [][]string{{"sre"}}) || p.Complete(protocol.ModeRead, nil) {
		t.Error("read")
	}
	if p.CanApprove([]string{"sre"}, protocol.ModeIrreversible) || !p.CanApprove([]string{"admin"}, protocol.ModeIrreversible) {
		t.Error("who approves")
	}
	if !p.ReadsHistory("staging") || p.ReadsHistory("dev") {
		t.Error("history")
	}
}

func TestSignAndVerify(t *testing.T) {
	w := newWorld(t)
	env, err := Sign(w.policy(7), ed("alice-laptop"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Verify(env, w.org, w.lookup)
	if err != nil || p.Version != 7 || p.Env != "prod" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	w := newWorld(t)
	sign := func(p *Policy, who string) protocol.Envelope {
		e, err := protocol.SignMessage(p, ed(who))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	t.Run("a member who is not an admin", func(t *testing.T) {
		p := w.policy(1)
		p.Signer = ref(w.bob)
		if _, err := Verify(sign(p, "bob-laptop"), w.org, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("an admin names another user", func(t *testing.T) {
		if _, err := Verify(sign(w.policy(1), "bob-laptop"), w.org, w.lookup); err == nil {
			t.Fatal("bob's key signed for alice")
		}
	})
	t.Run("a key that is not a device", func(t *testing.T) {
		if _, err := Verify(sign(w.policy(1), "mallory"), w.org, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("another organization", func(t *testing.T) {
		p := w.policy(1)
		p.Org.Pin = protocol.Hash("sha256:" + strings.Repeat("c", 64))
		if _, err := Verify(sign(p, "alice-laptop"), w.org, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("an organization version that the holder does not have", func(t *testing.T) {
		p := w.policy(1)
		p.Org.Version = w.org.Version() + 1
		if _, err := Verify(sign(p, "alice-laptop"), w.org, w.lookup); !errors.Is(err, ErrNeedOrg) {
			t.Fatal(err)
		}
	})
	t.Run("the signer was not an admin at the version that the policy names", func(t *testing.T) {
		// Bob becomes an admin in version 3. A policy that names version 2 is
		// not valid for him, also now.
		must0(w.org.Append(must(w.org.Propose(ed("alice-laptop"), ref(w.alice),
			keyring.OrgChange{Set: "roles", User: w.bob.Pin(), Roles: []string{"admin", "sre"}})), w.lookup))
		p := w.policy(1)
		p.Signer = ref(w.bob)
		p.Org.Version = 2
		if _, err := Verify(sign(p, "bob-laptop"), w.org, w.lookup); err == nil {
			t.Fatal("accepted")
		}
		p.Org.Version = 3
		if _, err := Verify(sign(p, "bob-laptop"), w.org, w.lookup); err != nil {
			t.Fatalf("bob is an admin at version 3: %v", err)
		}
	})
	t.Run("an excluded key", func(t *testing.T) {
		w := newWorld(t)
		must0(w.org.Append(must(w.org.Propose(ed("alice-laptop"), ref(w.alice),
			keyring.OrgChange{Add: "exclusion", User: w.alice.Pin(), Key: protocol.NewSigKey(ed("alice-laptop").PublicKey())})), w.lookup))
		if _, err := Verify(sign(w.policy(1), "alice-laptop"), w.org, w.lookup); err == nil {
			t.Fatal("an excluded key signed")
		}
	})
	t.Run("the wrong payload type and a changed payload", func(t *testing.T) {
		e := sign(w.policy(1), "alice-laptop")
		bad := e
		bad.PayloadType = "application/vnd.pasteless.review.v1+json"
		if _, err := Verify(bad, w.org, w.lookup); err == nil {
			t.Error("type")
		}
		b, _ := e.Bytes()
		bad = e
		bad.Payload = protocol.Sign("x", []byte(strings.Replace(string(b), `"version":1`, `"version":9`, 1)), ed("any")).Payload
		if _, err := Verify(bad, w.org, w.lookup); err == nil {
			t.Error("payload")
		}
	})
	t.Run("an invalid policy that is correctly signed", func(t *testing.T) {
		p := w.policy(1)
		p.Approve.Read.Count = 0
		e := protocol.Sign(TypePolicy, mustJSON(t, p), ed("alice-laptop"))
		if _, err := Verify(e, w.org, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
}

func must0(err error) {
	if err != nil {
		panic(err)
	}
}

func mustJSON(t *testing.T, p *Policy) []byte {
	t.Helper()
	// Marshal without validation, to make a bad policy.
	b, err := jsonNoValidate(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHolderKeepsTheNewest(t *testing.T) {
	w := newWorld(t)
	h := NewHolder()
	e3 := must(Sign(w.policy(3), ed("alice-laptop")))
	e2 := must(Sign(w.policy(2), ed("alice-laptop")))
	e3b := must(Sign(func() *Policy { p := w.policy(3); p.AlwaysAsk = []string{"other"}; return p }(), ed("alice-laptop")))
	if _, err := h.Accept(e3, w.org, w.lookup, w.latest); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]protocol.Envelope{"older": e2, "same version, other content": e3b, "same again": e3} {
		if _, err := h.Accept(e, w.org, w.lookup, w.latest); !errors.Is(err, ErrNotNewer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, _ := h.Get("prod")
	if p.Version != 3 || !slices.Equal(p.AlwaysAsk, []string{"terraform apply"}) {
		t.Errorf("%+v", p)
	}
	if _, err := h.Accept(must(Sign(w.policy(4), ed("alice-laptop"))), w.org, w.lookup, w.latest); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Get("staging"); ok {
		t.Error("staging")
	}
}

func TestParseLocal(t *testing.T) {
	good := `{"request":[{"roles":["sre"],"modes":["read"]}],
	 "approve":{"read":{"roles":["sre"],"count":1},"write":{"roles":["sre"],"count":2},"irreversible":{"roles":["sre"],"count":3}},
	 "always_ask":[],"history":{"roles":[],"runners":[]}}`
	if _, err := ParseLocal([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"a version":     strings.Replace(good, `"request"`, `"version":1,"request"`, 1),
		"unknown field": strings.Replace(good, `"request"`, `"extra":1,"request"`, 1),
		"count 0":       strings.Replace(good, `"count":1`, `"count":0`, 1),
		"duplicate key": strings.Replace(good, `"request"`, `"always_ask":[],"request"`, 1),
		"missing":       `{"request":[]}`,
	} {
		if _, err := ParseLocal([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNarrow(t *testing.T) {
	w := newWorld(t)
	signed := &w.policy(1).Rules
	local := &Rules{
		Request: []Rule{
			{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}},
			{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeIrreversible, protocol.ModeRead}, Expose: []string{}}},
		Approve: ApproveSet{
			Read:         Approve{Roles: []string{"admin", "sre"}, Count: 2},
			Write:        Approve{Roles: []string{"dev"}, Count: 1},
			Irreversible: Approve{Roles: []string{"admin"}, Count: 1}},
		AlwaysAsk: []string{"kubectl delete"},
		History:   History{Roles: []string{"sre"}, Runners: []string{"*"}},
	}
	n := Narrow(signed, local)
	// request: sre may read (both), admin may read? signed gives admin nothing for read.
	want := []Rule{{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}}}
	if !reflect.DeepEqual(n.Request, want) {
		t.Errorf("request: %+v", n.Request)
	}
	if n.AllowsRequest([]string{"sre"}, protocol.ModeWrite, nil) || n.AllowsRequest([]string{"admin"}, protocol.ModeIrreversible, nil) {
		t.Error("narrowed policy allows what the local file does not")
	}
	if got := n.Approve.Read; !reflect.DeepEqual(got, Approve{Roles: []string{"sre"}, Count: 2}) {
		t.Errorf("read: %+v", got)
	}
	if n.Approve.Write.Roles == nil || len(n.Approve.Write.Roles) != 0 || n.CanApprove([]string{"sre", "dev"}, protocol.ModeWrite) {
		t.Errorf("write: %+v", n.Approve.Write) // no role stays: nobody can approve
	}
	if n.Approve.Write.Count != 1 {
		t.Errorf("count: %+v", n.Approve.Write)
	}
	if got := n.Approve.Irreversible; !reflect.DeepEqual(got, Approve{Roles: []string{"admin"}, Count: 2}) {
		t.Errorf("irreversible: %+v", got) // the higher count
	}
	if !reflect.DeepEqual(n.AlwaysAsk, []string{"kubectl delete", "terraform apply"}) {
		t.Errorf("always_ask: %v", n.AlwaysAsk)
	}
	if !reflect.DeepEqual(n.History, History{Roles: []string{"sre"}, Runners: []string{"staging"}}) {
		t.Errorf("history: %+v", n.History)
	}
	// With no local file, the rules do not change.
	if Narrow(signed, nil) != signed {
		t.Error("nil local")
	}
	// A narrowed policy can have no roles to approve, so it cannot be complete.
	if n.Complete(protocol.ModeWrite, [][]string{{"sre"}, {"dev"}}) {
		t.Error("a mode that nobody can approve was complete")
	}
}

// Narrowing never allows more than either side (property test).
func TestNarrowNeverAllowsMore(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	roles := []string{"admin", "dev", "sre"}
	pick := func(min int) []string {
		var out []string
		for _, r := range roles {
			if rnd.Intn(2) == 0 {
				out = append(out, r)
			}
		}
		for len(out) < min {
			out = append(out, "")
		}
		if len(out) < min {
			return out
		}
		return out
	}
	nonEmpty := func() []string {
		for {
			if l := pick(0); len(l) > 0 {
				return l
			}
		}
	}
	modes := []protocol.Mode{protocol.ModeIrreversible, protocol.ModeRead, protocol.ModeWrite}
	randRules := func() *Rules {
		r := &Rules{Request: []Rule{}, AlwaysAsk: []string{}}
		for i := rnd.Intn(4); i > 0; i-- {
			var ms []protocol.Mode
			for _, m := range modes {
				if rnd.Intn(2) == 0 {
					ms = append(ms, m)
				}
			}
			if len(ms) > 0 {
				r.Request = append(r.Request, Rule{Roles: nonEmpty(), Modes: ms, Expose: []string{}})
			}
		}
		ap := func() Approve { return Approve{Roles: nonEmpty(), Count: 1 + rnd.Intn(3)} }
		r.Approve = ApproveSet{Read: ap(), Write: ap(), Irreversible: ap()}
		r.History = History{Roles: pick(0), Runners: []string{"*"}}
		if rnd.Intn(2) == 0 {
			r.History.Runners = []string{"a"}
		}
		return r
	}
	for i := 0; i < 2000; i++ {
		a, b := randRules(), randRules()
		n := Narrow(a, b)
		for _, m := range modes {
			for mask := 0; mask < 8; mask++ {
				var rs []string
				for j, r := range roles {
					if mask&(1<<j) != 0 {
						rs = append(rs, r)
					}
				}
				if n.AllowsRequest(rs, m, nil) && !(a.AllowsRequest(rs, m, nil) && b.AllowsRequest(rs, m, nil)) {
					// The roles of different rules do not mix, in a or in b, but a role
					// set may match one rule in a and another in b. The result must
					// still be allowed by both, role by role.
					for _, r := range rs {
						if n.AllowsRequest([]string{r}, m, nil) && !(a.AllowsRequest([]string{r}, m, nil) && b.AllowsRequest([]string{r}, m, nil)) {
							t.Fatalf("%v %s: allowed by the narrowed rules only\n%+v\n%+v\n%+v", rs, m, a, b, n)
						}
					}
				}
				if n.CanApprove(rs, m) && !(a.CanApprove(rs, m) && b.CanApprove(rs, m)) {
					t.Fatalf("approve %v %s", rs, m)
				}
			}
			an, _ := a.ApproveFor(m)
			bn, _ := b.ApproveFor(m)
			nn, _ := n.ApproveFor(m)
			if nn.Count < an.Count || nn.Count < bn.Count {
				t.Fatalf("count %s", m)
			}
		}
		for _, e := range []string{"a", "z"} {
			if n.ReadsHistory(e) && !(a.ReadsHistory(e) && b.ReadsHistory(e)) {
				t.Fatal("history")
			}
		}
		if err := validNarrowed(n); err != nil {
			t.Fatalf("%v\n%+v", err, n)
		}
	}
}

// validNarrowed checks lists of a narrowed policy, which can have approvals with no roles.
func validNarrowed(n *Rules) error {
	c := *n
	for _, a := range []*Approve{&c.Approve.Read, &c.Approve.Write, &c.Approve.Irreversible} {
		if len(a.Roles) == 0 {
			a.Roles = []string{"x"}
		}
	}
	return c.Validate()
}

func FuzzParseLocal(f *testing.F) {
	f.Add([]byte(`{"request":[],"approve":{"read":{"roles":["a"],"count":1},"write":{"roles":["a"],"count":1},"irreversible":{"roles":["a"],"count":1}},"always_ask":[],"history":{"roles":[],"runners":[]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseLocal(b)
		if err != nil {
			return
		}
		_ = Narrow(r, r)
		_ = r.AllowsRequest([]string{"a"}, protocol.ModeRead, nil)
	})
}

func TestRuleExposure(t *testing.T) {
	p := Default("prod", protocol.KeyringRef{}, protocol.KeyringRef{}).Rules
	p.Request = []Rule{
		{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{KindProcesses}},
		{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeRead, protocol.ModeWrite}, Expose: []string{KindDevices, KindProcesses}},
		{Roles: []string{"dev"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}},
	}
	cases := []struct {
		roles  []string
		mode   protocol.Mode
		expose []string
		want   bool
	}{
		{[]string{"sre"}, protocol.ModeRead, nil, true},
		{[]string{"sre"}, protocol.ModeRead, []string{"processes"}, true},
		{[]string{"sre"}, protocol.ModeRead, []string{"device:/dev/sda"}, false},
		{[]string{"sre"}, protocol.ModeRead, []string{"device:/dev/sda", "processes"}, false},
		{[]string{"admin"}, protocol.ModeWrite, []string{"device:/dev/sda", "processes"}, true},
		{[]string{"dev"}, protocol.ModeRead, nil, true},
		{[]string{"dev"}, protocol.ModeRead, []string{"processes"}, false},
		{[]string{"admin"}, protocol.ModeIrreversible, nil, false},
		// One rule must cover every kind: two roles in two rules do not add up.
		{[]string{"sre", "dev"}, protocol.ModeRead, []string{"processes"}, true},
	}
	for _, c := range cases {
		if got := p.AllowsRequest(c.roles, c.mode, c.expose); got != c.want {
			t.Errorf("%v %s %v: got %v, want %v", c.roles, c.mode, c.expose, got, c.want)
		}
	}
	bad := p
	bad.Request = []Rule{{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{"everything"}}}
	if bad.Validate() == nil {
		t.Error("an unknown kind was accepted")
	}
	bad.Request[0].Expose = []string{KindProcesses, KindDevices}
	if bad.Validate() == nil {
		t.Error("kinds that are not sorted were accepted")
	}
	// The default policy allows both kinds.
	d := Default("prod", protocol.KeyringRef{}, protocol.KeyringRef{}).Rules
	if !d.AllowsRequest([]string{"admin"}, protocol.ModeRead, []string{"processes", "device:/dev/sda"}) {
		t.Error("the default policy does not allow exposures")
	}
}

// ADR 0019 removed the field `advisor`. A file that still has it is refused.
func TestOldAdvisorFieldIsRefused(t *testing.T) {
	old := `{"request":[],"approve":{"read":{"roles":["a"],"count":1},"write":{"roles":["a"],"count":1},` +
		`"irreversible":{"roles":["a"],"count":1}},"always_ask":[],"history":{"roles":[],"runners":[]},` +
		`"advisor":{"services":["*"]}}`
	if _, err := ParseLocal([]byte(old)); err == nil {
		t.Error("the field advisor is accepted")
	}
}

// An admin that the organization removed signs a newer policy that names the version where the
// admin was still an admin (ADR 0062). The runner refuses it. A policy that the admin signed before
// stays valid when the runner loads it again.
func TestHolderRefusesAPolicyOfARemovedAdmin(t *testing.T) {
	w := newWorld(t)
	alice := deterministic{ed("alice-laptop")}
	must0(w.org.Append(must(w.org.Propose(alice, ref(w.alice),
		keyring.OrgChange{Set: "roles", User: w.bob.Pin(), Roles: []string{"admin", "sre"}})), w.lookup))
	bobIsAdmin := w.orgRef()
	bob := Sign
	old := w.policy(1)
	old.Signer, old.Org = ref(w.bob), bobIsAdmin
	e1 := must(bob(old, deterministic{ed("bob-laptop")}))
	must0(w.org.Append(must(w.org.Propose(alice, ref(w.alice), keyring.OrgChange{Remove: "member", User: w.bob.Pin()})), w.lookup))

	h := NewHolder()
	if _, err := h.Accept(e1, w.org, w.lookup, w.latest); err == nil {
		t.Error("a new policy of an admin that was removed was accepted")
	}
	if _, err := NewHolder().Load(e1, w.org, w.lookup); err != nil {
		t.Errorf("a policy that was valid when it came must load again: %v", err)
	}
	// Alice still can.
	if _, err := h.Accept(must(Sign(w.policy(1), alice)), w.org, w.lookup, w.latest); err != nil {
		t.Errorf("an admin: %v", err)
	}
}

// A device that the user removed signs a newer policy that names the user keyring from before.
func TestHolderRefusesAPolicyOfARemovedDevice(t *testing.T) {
	w := newWorld(t)
	old := w.policy(1) // names the user keyring with the laptop only
	must0(w.alice.Append(must(w.alice.Propose(deterministic{ed("alice-laptop")},
		keyring.UserChange{Add: "device", Key: protocol.NewSigKey(ed("alice-phone").PublicKey()), Enc: protocol.NewEncKey(x("alice-phone")), Name: "phone",
			Proof: must(keyring.Prove(deterministic{ed("alice-phone")}, "device", w.alice.Pin()))}))))
	must0(w.alice.Append(must(w.alice.Propose(deterministic{ed("alice-phone")},
		keyring.UserChange{Remove: "device", Key: protocol.NewSigKey(ed("alice-laptop").PublicKey())}))))
	if _, err := NewHolder().Accept(must(Sign(old, deterministic{ed("alice-laptop")})), w.org, w.lookup, w.latest); err == nil {
		t.Error("a new policy of a device that the user removed was accepted")
	}
}
