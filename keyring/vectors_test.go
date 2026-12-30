package keyring

import (
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"flag"
	"io"
	"os"
	"testing"

	"github.com/pasteless-dev/pasteless/protocol"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors/keyring.json")

const vectorFile = "../testdata/vectors/keyring.json"

// A case is a chain to verify. `users` are the user chains that the lookup
// knows, by name, each verified before. An org case needs them.
type vectorCase struct {
	Name   string                         `json:"name"`
	Kind   string                         `json:"kind"` // user | org
	Users  map[string][]protocol.Envelope `json:"users,omitempty"`
	Chain  []protocol.Envelope            `json:"chain"`
	Expect string                         `json:"expect"` // ok | refused
	// For ok cases:
	Pin       protocol.Hash `json:"pin,omitempty"`
	Version   int           `json:"version,omitempty"`
	StateHash protocol.Hash `json:"latest_state_hash,omitempty"`
}

type keyringVectors struct {
	Comment string `json:"comment"`
	Seeds   struct {
		MLDSA string `json:"mldsa_seed_of_key_X"`
	} `json:"seeds"`
	Cases []vectorCase `json:"cases"`
}

func envs(es ...protocol.Envelope) []protocol.Envelope { return es }

// craftUser makes a version that is not made by Propose, so that tests and
// vectors can have wrong versions that are correctly signed.
func craftUser(c *UserChain, signer string, mutate func(*UserVersion), changes ...UserChange) protocol.Envelope {
	prev, first := c.hashes[len(c.hashes)-1], c.Pin()
	v := UserVersion{Version: c.Version() + 1, Previous: &prev, First: &first, Changes: changes}
	w := newUserWork(c.Latest(), c.removed, c.Pin())
	for i := range changes {
		if err := w.apply(&changes[i]); err != nil {
			// A change that cannot be applied: keep the state of the version before.
			break
		}
	}
	if st, err := w.state(); err == nil {
		v.State = st.Hash()
	} else {
		v.State = c.Latest().Hash()
	}
	if mutate != nil {
		mutate(&v)
	}
	return must(protocol.SignMessage(&v, det(signer)))
}

func vectorCases(t *testing.T) []vectorCase {
	var cases []vectorCase
	okUser := func(name string, c *UserChain) {
		cases = append(cases, vectorCase{Name: name, Kind: "user", Chain: c.Envelopes(), Expect: "ok",
			Pin: c.Pin(), Version: c.Version(), StateHash: c.Latest().Hash()})
	}
	bad := func(name, kind string, users map[string][]protocol.Envelope, chain []protocol.Envelope) {
		cases = append(cases, vectorCase{Name: name, Kind: kind, Users: users, Chain: chain, Expect: "refused"})
	}

	// A valid user chain of 3 versions.
	alice, _ := newUser(t, "alice")
	must0(alice.Append(must(alice.Propose(det("alice-laptop"), alice.addDevice("alice-phone"), alice.addRequester("sandbox")))))
	must0(alice.Append(must(alice.Propose(det("alice-phone"), UserChange{Remove: "device", Key: kid("alice-laptop")},
		UserChange{Add: "org", Pin: h("a"), Name: "acme"}))))
	okUser("user chain, 3 versions", alice)

	// Wrong user chains, each from a valid first version.
	base, _ := newUser(t, "base")
	v1 := base.Envelopes()[0]
	bad("user: version 2 signed by a key that is not a device", "user",
		nil, envs(v1, craftUser(base, "mallory", nil, base.addDevice("x1"))))
	bad("user: wrong state hash", "user", nil,
		envs(v1, craftUser(base, "base-laptop", func(v *UserVersion) { v.State = h("0") }, base.addDevice("x1"))))
	bad("user: wrong previous", "user", nil,
		envs(v1, craftUser(base, "base-laptop", func(v *UserVersion) { p := h("0"); v.Previous = &p }, base.addDevice("x1"))))
	bad("user: wrong first", "user", nil,
		envs(v1, craftUser(base, "base-laptop", func(v *UserVersion) { p := h("0"); v.First = &p }, base.addDevice("x1"))))
	bad("user: version 3 after version 1", "user", nil,
		envs(v1, craftUser(base, "base-laptop", func(v *UserVersion) { v.Version = 3 }, base.addDevice("x1"))))
	bad("user: version 2 twice", "user", nil, func() []protocol.Envelope {
		c, _ := VerifyUserChain(envs(v1))
		v2 := must(c.Propose(det("base-laptop"), c.addDevice("x1")))
		return envs(v1, v2, v2)
	}())
	bad("user: the last device removed", "user", nil,
		envs(v1, craftUser(base, "base-laptop", nil, UserChange{Remove: "device", Key: kid("base-laptop")})))
	bad("user: a removed key comes back", "user", nil, func() []protocol.Envelope {
		c, _ := VerifyUserChain(envs(v1))
		a := must(c.Propose(det("base-laptop"), c.addDevice("x1")))
		must0(c.Append(a))
		b := must(c.Propose(det("base-laptop"), UserChange{Remove: "device", Key: kid("x1")}))
		must0(c.Append(b))
		return envs(v1, a, b, craftUser(c, "base-laptop", nil, c.addDevice("x1")))
	}())
	bad("user: version 1 signed by a key that it does not add", "user", nil,
		func() []protocol.Envelope {
			var v UserVersion
			payload, _ := v1.Bytes()
			must0(protocol.Unmarshal(payload, &v))
			return envs(must(protocol.SignMessage(&v, det("mallory"))))
		}())
	// The proofs of ADR 0065.
	x1 := func(role string, pin protocol.Hash, seed string) UserChange {
		return UserChange{Add: role, Key: kid("x1"), Enc: xid("x1"), Name: "x1", Proof: proof(seed, role, pin)}
	}
	noProof := x1("device", base.Pin(), "x1")
	noProof.Proof = ""
	bad("user: an add with no proof", "user", nil, envs(v1, craftUser(base, "base-laptop", nil, noProof)))
	bad("user: a proof for another keyring", "user", nil,
		envs(v1, craftUser(base, "base-laptop", nil, x1("device", alice.Pin(), "x1"))))
	bad("user: a proof for another role", "user", nil,
		envs(v1, craftUser(base, "base-laptop", nil, UserChange{Add: "requester", Key: kid("x1"), Enc: xid("x1"), Name: "x1",
			Proof: proof("x1", "device", base.Pin())})))
	bad("user: a proof of another key", "user", nil,
		envs(v1, craftUser(base, "base-laptop", nil, x1("device", base.Pin(), "x2"))))
	bad("user: version 1 with a second device", "user", nil, func() []protocol.Envelope {
		var v UserVersion
		payload, _ := v1.Bytes()
		must0(protocol.Unmarshal(payload, &v))
		v.Changes = append(v.Changes, UserChange{Add: "device", Key: kid("x1"), Enc: xid("x1"), Name: "x1"})
		w := newUserWork(&UserState{}, nil, "")
		for i := range v.Changes {
			must0(w.apply(&v.Changes[i]))
		}
		st, err := w.state()
		must0(err)
		v.State = st.Hash()
		return envs(must(protocol.SignMessage(&v, det("base-laptop"))))
	}())
	bad("user: an empty chain", "user", nil, nil)

	// Org chains.
	bob, _ := newUser(t, "bob")
	users := map[string][]protocol.Envelope{"alice": alice.Envelopes()[:1], "bob": bob.Envelopes()}
	aliceV1 := alice.Envelopes()[:1]
	aliceUser1, _ := VerifyUserChain(aliceV1)
	w := &world{users: map[protocol.Hash]*UserChain{aliceUser1.Pin(): aliceUser1, bob.Pin(): bob}}
	org, err := NewOrgChain(must(NewOrgKeyring(det("alice-laptop"), ref(aliceUser1), "acme", "alice")), w.lookup)
	if err != nil {
		t.Fatal(err)
	}
	must0(org.Append(must(org.Propose(det("alice-laptop"), ref(aliceUser1),
		OrgChange{Add: "member", User: bob.Pin(), Name: "bob", Roles: []string{"sre"}},
		org.addRunner("prod-runner", ""),
		org.addAdvisor("night-advisor", "night advisor"))), w.lookup))
	must0(org.Append(must(org.Propose(det("alice-laptop"), ref(aliceUser1),
		OrgChange{Set: "roles", User: bob.Pin(), Roles: []string{"admin", "sre"}})), w.lookup))
	must0(org.Append(must(org.Propose(det("bob-laptop"), ref(bob),
		OrgChange{Add: "exclusion", User: aliceUser1.Pin(), Key: kid("stolen")})), w.lookup))
	must0(org.Append(must(org.Propose(det("alice-laptop"), ref(aliceUser1),
		OrgChange{Set: "name", Key: kid("prod-runner"), Name: "production, Europe"})), w.lookup))
	cases = append(cases, vectorCase{Name: "org chain, 5 versions, signed by two admins, a runner with a name, an advisor", Kind: "org", Users: users,
		Chain: org.Envelopes(), Expect: "ok", Pin: org.Pin(), Version: org.Version(), StateHash: org.Latest().Hash()})

	craftOrg := func(signer string, user protocol.KeyringRef, mutate func(*OrgVersion), changes ...OrgChange) protocol.Envelope {
		prev, first := org.hashes[len(org.hashes)-1], org.Pin()
		v := OrgVersion{Version: org.Version() + 1, Previous: &prev, First: &first, Signer: user, Changes: changes}
		ww := newOrgWork(org.Latest(), org.removed, org.Pin())
		for i := range changes {
			if err := ww.apply(&changes[i]); err != nil {
				break
			}
		}
		if st, err := ww.state(); err == nil {
			v.State = st.Hash()
		} else {
			v.State = org.Latest().Hash()
		}
		if mutate != nil {
			mutate(&v)
		}
		// Not SignMessage: it refuses a version that is not valid, and a case must be able to be.
		raw, err := json.Marshal(&v)
		if err != nil {
			panic(err)
		}
		return must(protocol.SignWith(TypeOrgKeyring, raw, det(signer)))
	}
	prefix := org.Envelopes()
	with := func(e protocol.Envelope) []protocol.Envelope {
		return append(append([]protocol.Envelope(nil), prefix...), e)
	}
	addRunner := org.addRunner("r2", "")
	// A chain where bob has only the sre role:
	org2, _ := NewOrgChain(org.Envelopes()[0], w.lookup)
	must0(org2.Append(org.Envelopes()[1], w.lookup))
	prefix2 := org2.Envelopes()
	prev, first := org2.hashes[len(org2.hashes)-1], org2.Pin()
	// bobSigns is a version 3 that bob signs with the change. The state hash is right: only the signer is wrong.
	bobSigns := func(change OrgChange) []protocol.Envelope {
		nv := OrgVersion{Version: 3, Previous: &prev, First: &first, Signer: ref(bob), Changes: []OrgChange{change}}
		ww := newOrgWork(org2.Latest(), org2.removed, org2.Pin())
		must0(ww.apply(&nv.Changes[0]))
		st, _ := ww.state()
		nv.State = st.Hash()
		return append(append([]protocol.Envelope(nil), prefix2...), must(protocol.SignMessage(&nv, det("bob-laptop"))))
	}
	bad("org: signed by a member who is not an admin", "org", users, bobSigns(addRunner))
	bad("org: an advisor added by a member who is not an admin", "org", users,
		bobSigns(org.addAdvisor("a3", "bob's advisor")))
	bad("org: signed by a device of another user", "org", users,
		with(craftOrg("bob-laptop", ref(aliceUser1), nil, addRunner)))
	bad("org: wrong state hash", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), func(v *OrgVersion) { v.State = h("0") }, addRunner)))
	bad("org: the last admin removed", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			OrgChange{Set: "roles", User: aliceUser1.Pin(), Roles: []string{"sre"}},
			OrgChange{Set: "roles", User: bob.Pin(), Roles: []string{"sre"}})))
	bad("org: a name that is a key ID", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			org.addRunner("r4", string(kid("r4").ID())))))
	bad("org: a name with a slash", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			org.addRunner("r4", "acme/prod"))))
	bad("org: a name equal to the name of a runner", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			org.addRunner("r5", "production, Europe"))))
	bad("org: two advisors with one name", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			org.addAdvisor("a2", "night advisor"))))
	bad("org: the key of a runner as an advisor", "org", users,
		with(craftOrg("alice-laptop", ref(aliceUser1), nil,
			org.addAdvisor("prod-runner", "other"))))
	runner6 := OrgChange{Add: "runner", Key: kid("r6"), Enc: xid("r6")}
	bad("org: a runner with no proof", "org", users, with(craftOrg("alice-laptop", ref(aliceUser1), nil, runner6)))
	runner6.Proof = proof("r6", "advisor", org.Pin())
	bad("org: a proof for another role", "org", users, with(craftOrg("alice-laptop", ref(aliceUser1), nil, runner6)))
	runner6.Proof = proof("r6", "runner", aliceUser1.Pin())
	bad("org: a proof for another keyring", "org", users, with(craftOrg("alice-laptop", ref(aliceUser1), nil, runner6)))
	newMember := OrgChange{Add: "member", User: protocol.HashOf(protocol.TypeJob, []byte("carol")), Roles: []string{"sre"}}
	bad("org: a member with no name", "org", users, with(craftOrg("alice-laptop", ref(aliceUser1), nil, newMember)))
	newMember.Name = "bob"
	bad("org: a member with the name of another member", "org", users, with(craftOrg("alice-laptop", ref(aliceUser1), nil, newMember)))
	bad("org: signer's user keyring version is not known", "org", users,
		with(craftOrg("alice-laptop", protocol.KeyringRef{Pin: aliceUser1.Pin(), Version: 2}, nil, addRunner)))
	return cases
}

func TestKeyringVectors(t *testing.T) {
	if *update {
		var v keyringVectors
		v.Comment = "Keyring chains of Pasteless (design section 5, ADR 0006). Each case is a chain to verify " +
			"from version 1. `ok` cases must verify, and give the pin, the latest version and the hash of the " +
			"latest state. `refused` cases must be refused as a whole. An org case also lists the user chains " +
			"that the lookup of user keyrings knows: a user keyring is found by its pin, at the version that the " +
			"org version names. Keys are ML-DSA-44 and MLKEM768-X25519 keys made from the SHA-256 of fixed names " +
			"(see keyring_test.go). A signature can differ each time it is made: only its verification is fixed."
		v.Cases = vectorCases(t)
		b, err := json.MarshalIndent(v, "", "  ")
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
	var v keyringVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 10 {
		t.Fatal("too few cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var pin protocol.Hash
			var version int
			var state protocol.Hash
			var err error
			switch c.Kind {
			case "user":
				var ch *UserChain
				if ch, err = VerifyUserChain(c.Chain); err == nil {
					pin, version, state = ch.Pin(), ch.Version(), ch.Latest().Hash()
				}
			case "org":
				w := &world{users: map[protocol.Hash]*UserChain{}}
				for name, es := range c.Users {
					uc, uerr := VerifyUserChain(es)
					if uerr != nil {
						t.Fatalf("user chain %s: %v", name, uerr)
					}
					w.add(uc)
				}
				var ch *OrgChain
				if ch, err = VerifyOrgChain(c.Chain, w.lookup); err == nil {
					pin, version, state = ch.Pin(), ch.Version(), ch.Latest().Hash()
				}
			default:
				t.Fatal("kind")
			}
			switch c.Expect {
			case "ok":
				if err != nil {
					t.Fatal(err)
				}
				if pin != c.Pin || version != c.Version || state != c.StateHash {
					t.Errorf("got %s v%d %s", pin, version, state)
				}
			case "refused":
				if err == nil {
					t.Fatal("accepted")
				}
				t.Logf("refused: %v", err)
			}
		})
	}
}

// deterministic signs with the deterministic mode of ML-DSA. Sign adds fresh random bytes
// (ADR 0042), so the signatures of the vectors would change each time that a test makes them.
type deterministic struct{ *mldsa.PrivateKey }

func (d deterministic) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.SignDeterministic(msg, opts)
}

// det is the key of a name in the keyring tests, with the deterministic mode.
func det(seed string) deterministic { return deterministic{ed(seed)} }
