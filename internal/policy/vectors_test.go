package policy

import (
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"flag"
	"io"
	"os"
	"reflect"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors/policy.json")

const vectorFile = "../../testdata/vectors/policy.json"

type verifyCase struct {
	Name     string            `json:"name"`
	Envelope protocol.Envelope `json:"envelope"`
	Expect   string            `json:"expect"` // ok | refused
	Version  int               `json:"version,omitempty"`
}

type narrowCase struct {
	Name     string `json:"name"`
	Signed   Rules  `json:"signed"`
	Local    Rules  `json:"local"`
	Expected Rules  `json:"expected"`
}

type policyVectors struct {
	Comment string                         `json:"comment"`
	Users   map[string][]protocol.Envelope `json:"user_chains"`
	Org     []protocol.Envelope            `json:"org_chain"`
	Verify  []verifyCase                   `json:"verify"`
	Narrow  []narrowCase                   `json:"narrow"`
}

func makeVectors(t *testing.T) policyVectors {
	w := newWorld(t)
	sign := func(p *Policy, who string) protocol.Envelope {
		e, err := protocol.SignMessage(p, deterministic{ed(who)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	v := policyVectors{
		Comment: "Policies (ADR 0009). `verify` cases: a policy envelope that is checked against the organization " +
			"chain and the user chains of this file (the org chain is verified first, with the user chains), with " +
			"the version of the policy when it is accepted. `narrow` cases: the rules that the runner applies when it " +
			"has the signed rules and a local file. Keys come from the labels in policy_test.go.",
		Users: map[string][]protocol.Envelope{"alice": w.alice.Envelopes(), "bob": w.bob.Envelopes()},
		Org:   w.org.Envelopes(),
	}
	add := func(name string, e protocol.Envelope, ok bool, version int) {
		c := verifyCase{Name: name, Envelope: e, Expect: "refused"}
		if ok {
			c.Expect, c.Version = "ok", version
		}
		v.Verify = append(v.Verify, c)
	}
	add("a policy signed by an admin", sign(w.policy(7), "alice-laptop"), true, 7)
	add("the default policy for personal use", sign(Default("prod", ref(w.alice), w.orgRef()), "alice-laptop"), true, 1)
	bobSigned := w.policy(1)
	bobSigned.Signer = ref(w.bob)
	add("signed by a member who is not an admin", sign(bobSigned, "bob-laptop"), false, 0)
	add("signed by a key that is not a device", sign(w.policy(1), "mallory"), false, 0)
	add("signed with the key of another user", sign(w.policy(1), "bob-laptop"), false, 0)
	newer := w.policy(1)
	newer.Org.Version++
	add("names a newer organization version than the chain has", sign(newer, "alice-laptop"), false, 0)
	badCount := w.policy(1)
	badCount.Approve.Read.Count = 0
	add("count 0, correctly signed", signDeterministic(TypePolicy, mustJSON(t, badCount), "alice-laptop"), false, 0)
	unsorted := w.policy(1)
	unsorted.AlwaysAsk = []string{"b", "a"}
	add("always_ask not sorted, correctly signed", signDeterministic(TypePolicy, mustJSON(t, unsorted), "alice-laptop"), false, 0)

	rs := func(mut func(*Rules)) Rules {
		r := w.policy(1).Rules
		if mut != nil {
			mut(&r)
		}
		return r
	}
	narrowed := func(a, b Rules) Rules { return *Narrow(&a, &b) }
	addN := func(name string, signed, local Rules) {
		v.Narrow = append(v.Narrow, narrowCase{Name: name, Signed: signed, Local: local, Expected: narrowed(signed, local)})
	}
	same := rs(nil)
	addN("a local file that is the same", rs(nil), same)
	addN("a local file that allows only read", rs(nil), rs(func(r *Rules) {
		r.Request = []Rule{{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}}}
	}))
	addN("a local file with higher counts and other roles", rs(nil), rs(func(r *Rules) {
		r.Approve = ApproveSet{
			Read:         Approve{Roles: []string{"admin", "sre"}, Count: 2},
			Write:        Approve{Roles: []string{"dev"}, Count: 1},
			Irreversible: Approve{Roles: []string{"admin"}, Count: 1}}
	}))
	addN("always_ask is the union", rs(nil), rs(func(r *Rules) { r.AlwaysAsk = []string{"kubectl delete"} }))
	addN("history with * in the local file", rs(nil), rs(func(r *Rules) {
		r.History = History{Roles: []string{"sre"}, Runners: []string{All}}
	}))
	addN("history with * in the signed rules", rs(func(r *Rules) {
		r.History = History{Roles: []string{"sre"}, Runners: []string{All}}
	}), rs(func(r *Rules) {
		r.History = History{Roles: []string{"sre"}, Runners: []string{"a", "b"}}
	}))
	both := []string{KindDevices, KindProcesses}
	withKinds := func(kinds []string) func(*Rules) {
		return func(r *Rules) {
			r.Request = []Rule{{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead, protocol.ModeWrite}, Expose: kinds}}
		}
	}
	addN("exposure: the local file removes devices", rs(withKinds(both)), rs(withKinds([]string{KindProcesses})))
	addN("exposure: the signed rules allow none", rs(withKinds([]string{})), rs(withKinds(both)))
	addN("exposure: two rules with different kinds", rs(func(r *Rules) {
		r.Request = []Rule{
			{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: both},
			{Roles: []string{"sre"}, Modes: []protocol.Mode{protocol.ModeRead, protocol.ModeWrite}, Expose: []string{KindProcesses}}}
	}), rs(func(r *Rules) {
		r.Request = []Rule{{Roles: []string{"admin", "sre"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: both}}
	}))
	return v
}

func TestPolicyVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(makeVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v policyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	w := &world{users: map[protocol.Hash]*keyring.UserChain{}}
	for name, es := range v.Users {
		c, err := keyring.VerifyUserChain(es)
		if err != nil {
			t.Fatalf("user chain %s: %v", name, err)
		}
		w.users[c.Pin()] = c
	}
	org, err := keyring.VerifyOrgChain(v.Org, w.lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Verify) < 6 || len(v.Narrow) < 5 {
		t.Fatal("too few cases")
	}
	for _, c := range v.Verify {
		p, err := Verify(c.Envelope, org, w.lookup)
		switch c.Expect {
		case "ok":
			if err != nil || p.Version != c.Version {
				t.Errorf("%s: %+v %v", c.Name, p, err)
			}
		default:
			if err == nil {
				t.Errorf("%s: accepted", c.Name)
			} else {
				t.Logf("%s: refused: %v", c.Name, err)
			}
		}
	}
	for _, c := range v.Narrow {
		if err := c.Signed.Validate(); err != nil {
			t.Errorf("%s: signed: %v", c.Name, err)
		}
		if err := c.Local.Validate(); err != nil {
			t.Errorf("%s: local: %v", c.Name, err)
		}
		got := Narrow(&c.Signed, &c.Local)
		if !reflect.DeepEqual(*got, c.Expected) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.Name, *got, c.Expected)
		}
	}
}

// deterministic signs with the deterministic mode of ML-DSA. Sign adds fresh random bytes
// (ADR 0042), so the signatures of the vectors would change each time that a test makes them.
type deterministic struct{ *mldsa.PrivateKey }

func (d deterministic) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.SignDeterministic(msg, opts)
}

// signDeterministic is protocol.Sign with the deterministic mode.
func signDeterministic(typ string, payload []byte, seed string) protocol.Envelope {
	env, err := protocol.SignWith(typ, payload, deterministic{ed(seed)})
	if err != nil {
		panic(err)
	}
	return env
}
