package keyring

import (
	"errors"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/protocol"
)

// world holds user chains, and answers lookups as a runner would.
type world struct{ users map[protocol.Hash]*UserChain }

func (w *world) lookup(pin protocol.Hash, version int) (*UserState, error) {
	c, ok := w.users[pin]
	if !ok {
		return nil, ErrUnknownUser
	}
	if s := c.State(version); s != nil {
		return s, nil
	}
	return nil, ErrUnknownUser
}

func (w *world) add(c *UserChain) { w.users[c.Pin()] = c }

func ref(c *UserChain) protocol.KeyringRef {
	return protocol.KeyringRef{Pin: c.Pin(), Version: c.Version()}
}

func setup(t *testing.T) (*world, *OrgChain, *UserChain, *UserChain) {
	t.Helper()
	w := &world{users: map[protocol.Hash]*UserChain{}}
	alice, _ := newUser(t, "alice")
	bob, _ := newUser(t, "bob")
	w.add(alice)
	w.add(bob)
	v1 := must(NewOrgKeyring(ed("alice-laptop"), ref(alice), "acme", "alice"))
	org, err := NewOrgChain(v1, w.lookup)
	if err != nil {
		t.Fatal(err)
	}
	return w, org, alice, bob
}

func TestOrgChain(t *testing.T) {
	w, org, alice, bob := setup(t)
	s := org.Latest()
	if s.Name != "acme" || len(s.Members) != 1 || !s.Members[0].HasRole(RoleAdmin) {
		t.Fatalf("%+v", s)
	}
	v2 := must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Add: "member", User: bob.Pin(), Name: "bob", Roles: []string{"sre"}},
		OrgChange{Add: "runner", Key: kid("prod-runner"), Enc: xid("prod-runner")}))
	must0(org.Append(v2, w.lookup))
	// Bob is not an admin yet. Alice makes him one.
	v3 := must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Set: "roles", User: bob.Pin(), Roles: []string{"admin", "sre"}}))
	must0(org.Append(v3, w.lookup))
	// Bob signs the next version, with his device.
	v4 := must(org.Propose(ed("bob-laptop"), ref(bob),
		OrgChange{Add: "exclusion", User: alice.Pin(), Key: kid("stolen")}))
	must0(org.Append(v4, w.lookup))

	m, _ := org.Latest().Member(alice.Pin())
	if m.KeyAllowed(kid("stolen").ID()) || !m.KeyAllowed(kid("alice-laptop").ID()) {
		t.Error("exclusion")
	}
	if r, ok := org.Latest().RunnerKey(kid("prod-runner").ID()); !ok || r.Key != kid("prod-runner") {
		t.Error("runner")
	}
	// A new holder verifies the chain from its pin.
	org2, err := VerifyOrgChain(org.Envelopes(), w.lookup)
	if err != nil {
		t.Fatal(err)
	}
	if org2.Pin() != org.Pin() || org2.Latest().Hash() != org.Latest().Hash() {
		t.Error("holders differ")
	}
}

func TestOrgChainRefusals(t *testing.T) {
	w, org, alice, bob := setup(t)
	must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Add: "member", User: bob.Pin(), Name: "bob", Roles: []string{"sre"}})), w.lookup))

	t.Run("a non admin signs", func(t *testing.T) {
		bad := must(org.Propose(ed("bob-laptop"), ref(bob), OrgChange{Add: "runner", Key: kid("r"), Enc: xid("r")}))
		if err := org.Append(bad, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("a device of another user signs for the admin", func(t *testing.T) {
		bad := must(org.Propose(ed("bob-laptop"), ref(alice), OrgChange{Add: "runner", Key: kid("r"), Enc: xid("r")}))
		if err := org.Append(bad, w.lookup); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("a user keyring version that the holder does not have", func(t *testing.T) {
		bad := must(org.Propose(ed("alice-laptop"), protocol.KeyringRef{Pin: alice.Pin(), Version: 99},
			OrgChange{Add: "runner", Key: kid("r"), Enc: xid("r")}))
		if err := org.Append(bad, w.lookup); !errors.Is(err, ErrUnknownUser) {
			t.Fatal(err)
		}
	})
	t.Run("not newer", func(t *testing.T) {
		if err := org.Append(org.Envelopes()[1], w.lookup); !errors.Is(err, ErrNotNewer) {
			t.Fatal(err)
		}
	})
	t.Run("the last admin", func(t *testing.T) {
		for name, ch := range map[string]OrgChange{
			"removed": {Remove: "member", User: alice.Pin()},
			"demoted": {Set: "roles", User: alice.Pin(), Roles: []string{"sre"}},
		} {
			if _, err := org.Propose(ed("alice-laptop"), ref(alice), ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	t.Run("runners", func(t *testing.T) {
		must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
			OrgChange{Add: "runner", Key: kid("r1"), Enc: xid("r1")})), w.lookup))
		if _, err := org.Propose(ed("alice-laptop"), ref(alice),
			OrgChange{Add: "runner", Key: kid("r1"), Enc: xid("r1")}); err == nil {
			t.Error("a runner twice")
		}
		// A runner and its replacement can be in one version (ADR 0048).
		must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
			OrgChange{Remove: "runner", Key: kid("r1")},
			OrgChange{Add: "runner", Key: kid("r2"), Enc: xid("r2")})), w.lookup))
		if _, err := org.Propose(ed("alice-laptop"), ref(alice),
			OrgChange{Remove: "runner", Key: kid("r2")},
			OrgChange{Add: "runner", Key: kid("r1"), Enc: xid("r1")}); err == nil {
			t.Error("a removed runner key came back")
		}
	})
	t.Run("names", func(t *testing.T) {
		set := func(key, name string) error {
			v, err := org.Propose(ed("alice-laptop"), ref(alice), OrgChange{Set: "name", Key: kid(key), Name: name})
			if err == nil {
				err = org.Append(v, w.lookup)
			}
			return err
		}
		must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
			OrgChange{Add: "runner", Key: kid("r3"), Enc: xid("r3"), Name: "laptop"})), w.lookup))
		if r, _ := org.Latest().RunnerKey(kid("r3").ID()); r.Name != "laptop" {
			t.Errorf("name %q", r.Name)
		}
		if err := set("r3", "laptop, project b"); err != nil {
			t.Error(err)
		}
		if err := set("r3", ""); err != nil { // none removes it
			t.Error(err)
		}
		if r, _ := org.Latest().RunnerKey(kid("r3").ID()); r.Name != "" {
			t.Errorf("name %q after removal", r.Name)
		}
		must0(set("r3", "x"))
		for name, ch := range map[string]OrgChange{
			"a key ID":                   {Add: "runner", Key: kid("r4"), Enc: xid("r4"), Name: string(kid("r3").ID())},
			"a slash":                    {Add: "runner", Key: kid("r4"), Enc: xid("r4"), Name: "acme/prod"},
			"the name of another runner": {Add: "runner", Key: kid("r4"), Enc: xid("r4"), Name: "x"},
			"a control character":        {Set: "name", Key: kid("r3"), Name: "a\x1b[31mb"},
			"too long":                   {Set: "name", Key: kid("r3"), Name: strings.Repeat("a", MaxName+1)},
			"an unknown runner":          {Set: "name", Key: kid("nobody"), Name: "y"},
		} {
			if _, err := org.Propose(ed("alice-laptop"), ref(alice), ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	t.Run("members and roles", func(t *testing.T) {
		for name, ch := range map[string]OrgChange{
			"member twice":    {Add: "member", User: bob.Pin(), Roles: []string{"sre"}},
			"unknown member":  {Set: "roles", User: h("c"), Roles: []string{"sre"}},
			"unsorted roles":  {Set: "roles", User: bob.Pin(), Roles: []string{"sre", "admin"}},
			"repeated roles":  {Set: "roles", User: bob.Pin(), Roles: []string{"sre", "sre"}},
			"upper case role": {Set: "roles", User: bob.Pin(), Roles: []string{"SRE"}},
			"no roles":        {Set: "roles", User: bob.Pin()},
			"exclude unknown": {Add: "exclusion", User: h("c"), Key: kid("k")},
			"member with key": {Add: "member", User: h("c"), Roles: []string{"sre"}, Key: kid("k")},
		} {
			if _, err := org.Propose(ed("alice-laptop"), ref(alice), ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
}

// A signature stays valid after the device is removed from the user keyring:
// the version names the version of the user keyring that it used.
func TestHistoryStaysValidAfterDeviceRemoval(t *testing.T) {
	w, org, alice, bob := setup(t)
	signedAt := ref(alice) // alice v1: the laptop is a device
	must0(org.Append(must(org.Propose(ed("alice-laptop"), signedAt,
		OrgChange{Add: "member", User: bob.Pin(), Name: "bob", Roles: []string{"sre"}})), w.lookup))

	// Alice gets a phone, and removes the laptop.
	must0(alice.Append(must(alice.Propose(ed("alice-laptop"), addDevice("alice-phone")))))
	must0(alice.Append(must(alice.Propose(ed("alice-phone"), UserChange{Remove: "device", Key: kid("alice-laptop")}))))

	// The old chain still verifies, from its pin.
	if _, err := VerifyOrgChain(org.Envelopes(), w.lookup); err != nil {
		t.Fatalf("history broke: %v", err)
	}
	// The removed laptop cannot sign a new version that names the new keyring.
	bad := must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Set: "roles", User: bob.Pin(), Roles: []string{"sre", "sre2"}}))
	if err := org.Append(bad, w.lookup); err == nil {
		t.Fatal("a removed device signed")
	}
	// The laptop could name the old keyring version, which is a replay of its
	// old power. A holder that knows the newer version refuses it (design 5.13):
	// that check is made when messages are received, not by the chain.
	good := must(org.Propose(ed("alice-phone"), ref(alice),
		OrgChange{Set: "roles", User: bob.Pin(), Roles: []string{"sre", "sre2"}}))
	must0(org.Append(good, w.lookup))
}

func TestExcludedKeyCannotSign(t *testing.T) {
	w, org, alice, _ := setup(t)
	must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Add: "exclusion", User: alice.Pin(), Key: kid("alice-laptop")})), w.lookup))
	bad := must(org.Propose(ed("alice-laptop"), ref(alice), OrgChange{Set: "name", Name: "evil"}))
	if err := org.Append(bad, w.lookup); err == nil {
		t.Fatal("an excluded key signed")
	}
}

func TestOrgChainClone(t *testing.T) {
	w, org, alice, _ := setup(t)
	cp := org.Clone()
	addRunner := OrgChange{Add: "runner", Key: kid("r1"), Enc: xid("r1")}
	must0(cp.Append(must(cp.Propose(ed("alice-laptop"), ref(alice), addRunner)), w.lookup))
	must0(cp.Append(must(cp.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Remove: "runner", Key: kid("r1")})), w.lookup))
	if org.Version() != 1 || len(org.Envelopes()) != 1 || cp.Version() != 3 {
		t.Fatalf("versions: chain %d, copy %d", org.Version(), cp.Version())
	}
	// The map of removed keys is not shared. The copy refuses the key that it
	// removed, and the chain that was copied still takes it.
	if _, err := cp.Propose(ed("alice-laptop"), ref(alice), addRunner); err == nil {
		t.Fatal("the copy took a removed key")
	}
	must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice), addRunner)), w.lookup))
}

// A relay that restarts verifies a chain again. It needs the user chain of each
// signer, a former member too (ADR 0059).
func TestVerifyNeedsTheSigners(t *testing.T) {
	w, org, alice, bob := setup(t)
	must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice),
		OrgChange{Add: "member", User: bob.Pin(), Name: "bob", Roles: []string{"admin"}})), w.lookup))
	must0(org.Append(must(org.Propose(ed("bob-laptop"), ref(bob),
		OrgChange{Add: "exclusion", User: alice.Pin(), Key: kid("stolen")})), w.lookup))
	only := func(chains ...*UserChain) UserLookup {
		x := &world{users: map[protocol.Hash]*UserChain{}}
		for _, c := range chains {
			x.add(c)
		}
		return x.lookup
	}
	if _, err := VerifyOrgChain(org.Envelopes(), only(alice, bob)); err != nil {
		t.Fatal(err)
	}
	// Without the chain of bob, the versions before his signature verify.
	if _, err := VerifyOrgChain(org.Envelopes(), only(alice)); !errors.Is(err, ErrUnknownUser) {
		t.Fatalf("err %v", err)
	}
	if _, err := VerifyOrgChain(org.Envelopes()[:2], only(alice)); err != nil {
		t.Fatal(err)
	}
	// Without the chain of alice, not even version 1 verifies.
	if _, err := VerifyOrgChain(org.Envelopes(), only(bob)); !errors.Is(err, ErrUnknownUser) {
		t.Fatalf("err %v", err)
	}
}

func FuzzParseVersions(f *testing.F) {
	c := must(NewUserKeyring(ed("a"), x("a"), "a", "l"))
	b, _ := c.Bytes()
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		var u UserVersion
		_ = protocol.Unmarshal(data, &u)
		var o OrgVersion
		_ = protocol.Unmarshal(data, &o)
	})
}

func FuzzVerifyUserChain(f *testing.F) {
	k := ed("a")
	v1 := must(NewUserKeyring(k, x("a"), "a", "l"))
	c, _ := NewUserChain(v1)
	v2 := must(c.Propose(k, addDevice("b")))
	for _, e := range []protocol.Envelope{v1, v2} {
		b, _ := jsonLine(e)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var e protocol.Envelope
		if protocol.Decode(data, &e) != nil {
			return
		}
		c, err := NewUserChain(v1)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Append(e) // must not panic
	})
}

func h(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

// Advisors (ADR 0017, ADR 0044): an admin adds and removes them. A removed key never comes back. The
// name of an advisor is unique, and a key is a runner or an advisor, not both.
func TestAdvisors(t *testing.T) {
	w, org, alice, _ := setup(t)
	add := func(key, name string) error {
		p, err := org.Propose(ed("alice-laptop"), ref(alice), OrgChange{Add: "advisor", Key: kid(key), Enc: xid(key), Name: name})
		if err != nil {
			return err
		}
		return org.Append(p, w.lookup)
	}
	if err := add("a1", "night"); err != nil {
		t.Fatal(err)
	}
	a, ok := org.Latest().AdvisorKey(kid("a1").ID())
	if !ok || a.Name != "night" || len(org.Latest().Advisors) != 1 {
		t.Fatalf("%+v", org.Latest().Advisors)
	}
	if err := add("a1", "again"); err == nil {
		t.Error("the same advisor twice")
	}
	if err := add("a2", "night"); err == nil {
		t.Error("two advisors with one name")
	}
	if err := add("a3", ""); err == nil {
		t.Error("an advisor with no name")
	}
	if _, err := org.Propose(ed("alice-laptop"), ref(alice), OrgChange{Add: "runner", Key: kid("a1"), Enc: xid("a1")}); err == nil {
		t.Error("the key of an advisor as a runner")
	}
	must0(org.Append(must(org.Propose(ed("alice-laptop"), ref(alice), OrgChange{Remove: "advisor", Key: kid("a1")})), w.lookup))
	if len(org.Latest().Advisors) != 0 {
		t.Error("the advisor is still there")
	}
	if err := add("a1", "back"); err == nil {
		t.Error("a removed key came back")
	}
}

// A device that the user removed signs a version of the organization keyring that names the user keyring
// from before the removal. Append, for the versions of a chain, accepts it. AppendNew refuses it (ADR 0062).
func TestAppendNewRefusesARemovedDevice(t *testing.T) {
	w, org, alice, _ := setup(t)
	old := ref(alice)
	must0(alice.Append(must(alice.Propose(ed("alice-laptop"), UserChange{Add: "device", Key: kid("alice-phone"), Enc: xid("alice-phone"), Name: "phone"}))))
	must0(alice.Append(must(alice.Propose(ed("alice-phone"), UserChange{Remove: "device", Key: kid("alice-laptop")}))))
	latest := func(pin protocol.Hash) (*UserState, error) {
		if c, ok := w.users[pin]; ok {
			return c.Latest(), nil
		}
		return nil, ErrUnknownUser
	}
	forged := must(org.Propose(ed("alice-laptop"), old, OrgChange{Add: "runner", Key: kid("evil-runner"), Enc: xid("evil-runner")}))
	if err := org.Clone().AppendNew(forged, w.lookup, latest); err == nil {
		t.Error("AppendNew accepted a version that a removed device signed")
	}
	if err := org.Clone().AppendNew(forged, w.lookup, nil); err == nil {
		t.Error("AppendNew with no latest lookup must fail")
	}
	// The version was valid when it was signed: a chain that is checked from version 1 keeps it.
	if err := org.Clone().Append(forged, w.lookup); err != nil {
		t.Errorf("Append: %v", err)
	}
	// A version that the other device signs, and names the latest keyring, passes.
	good := must(org.Propose(ed("alice-phone"), ref(alice), OrgChange{Add: "runner", Key: kid("good-runner"), Enc: xid("good-runner")}))
	if err := org.Clone().AppendNew(good, w.lookup, latest); err != nil {
		t.Errorf("AppendNew: %v", err)
	}
}
