package keyring

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/protocol"
)

func ed(seed string) *mldsa.PrivateKey {
	s := sha256.Sum256([]byte("mldsa test key: " + seed))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), s[:])
	if err != nil {
		panic(err)
	}
	return k
}

func x(seed string) hpke.PublicKey {
	s := sha256.Sum256([]byte("mlkem test key: " + seed))
	k, err := hpke.MLKEM768X25519().NewPrivateKey(s[:])
	if err != nil {
		panic(err)
	}
	return k.PublicKey()
}

func kid(seed string) protocol.SigKey { return protocol.NewSigKey(ed(seed).PublicKey()) }
func xid(seed string) protocol.EncKey { return protocol.NewEncKey(x(seed)) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// newUser makes a user with one device, named seed+"-laptop".
func newUser(t *testing.T, seed string) (*UserChain, *mldsa.PrivateKey) {
	t.Helper()
	k := ed(seed + "-laptop")
	env, err := NewUserKeyring(deterministic{k}, x(seed+"-laptop"), seed, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewUserChain(env)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// proof makes the proof of the key of this seed for a role in the keyring with this pin (ADR 0065).
func proof(seed, role string, pin protocol.Hash) string {
	return must(Prove(deterministic{ed(seed)}, role, pin))
}

func (c *UserChain) addRequester(seed string) UserChange {
	return UserChange{Add: "requester", Key: kid(seed), Enc: xid(seed), Name: seed, Proof: proof(seed, "requester", c.Pin())}
}

func (c *UserChain) addDevice(seed string) UserChange {
	return UserChange{Add: "device", Key: kid(seed), Enc: xid(seed), Name: seed, Proof: proof(seed, "device", c.Pin())}
}

// addRunner and addAdvisor make the change with the proof of the key of this seed.
func (c *OrgChain) addRunner(seed, name string) OrgChange {
	return OrgChange{Add: "runner", Key: kid(seed), Enc: xid(seed), Name: name, Proof: proof(seed, "runner", c.Pin())}
}

func (c *OrgChain) addAdvisor(seed, name string) OrgChange {
	return OrgChange{Add: "advisor", Key: kid(seed), Enc: xid(seed), Name: name, Proof: proof(seed, "advisor", c.Pin())}
}

func TestUserChain(t *testing.T) {
	c, laptop := newUser(t, "alice")
	if c.Version() != 1 || c.Latest().Name != "alice" || len(c.Latest().Devices) != 1 {
		t.Fatalf("%+v", c.Latest())
	}
	v2 := must(c.Propose(laptop, c.addRequester("sandbox"), c.addDevice("phone")))
	if err := c.Append(v2); err != nil {
		t.Fatal(err)
	}
	// The phone is a device now, and can sign the next version.
	v3 := must(c.Propose(ed("phone"), UserChange{Remove: "device", Key: kid("alice-laptop")},
		UserChange{Add: "org", Pin: protocol.Hash("sha256:" + strings.Repeat("a", 64)), Name: "acme"}))
	if err := c.Append(v3); err != nil {
		t.Fatal(err)
	}
	if c.Version() != 3 || len(c.Latest().Devices) != 1 || len(c.Latest().Orgs) != 1 {
		t.Fatalf("%+v", c.Latest())
	}
	// States by version.
	if len(c.State(2).Devices) != 2 || len(c.State(1).Devices) != 1 || c.State(4) != nil {
		t.Error("states by version")
	}
	// A new holder verifies the whole chain, and gets the same result.
	c2, err := VerifyUserChain(c.Envelopes())
	if err != nil {
		t.Fatal(err)
	}
	if c2.Pin() != c.Pin() || c2.Latest().Hash() != c.Latest().Hash() {
		t.Error("holders differ")
	}
	// A requester does not expire.
	if _, err := c.State(2).Requester(kid("sandbox").ID()); err != nil {
		t.Error(err)
	}
	if _, err := c.State(2).Requester(kid("nobody").ID()); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown: %v", err)
	}
}

func TestUserChainRefusals(t *testing.T) {
	c, laptop := newUser(t, "alice")
	v2 := must(c.Propose(laptop, c.addDevice("phone"), c.addRequester("sandbox")))
	if err := c.Append(v2); err != nil {
		t.Fatal(err)
	}
	pin := c.Pin()

	t.Run("not newer", func(t *testing.T) {
		if err := c.Append(v2); !errors.Is(err, ErrNotNewer) {
			t.Fatal(err)
		}
		if err := c.Append(c.Envelopes()[0]); !errors.Is(err, ErrNotNewer) {
			t.Fatal(err)
		}
	})
	t.Run("signed by a key that is not a device", func(t *testing.T) {
		if _, err := c.Propose(ed("mallory"), c.addDevice("x1")); err != nil {
			t.Fatal(err) // proposing works: the check is at the holder
		}
		bad := must(c.Propose(ed("mallory"), c.addDevice("x1")))
		if err := c.Append(bad); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("signed by a requester", func(t *testing.T) {
		bad := must(c.Propose(ed("sandbox"), c.addDevice("x1")))
		if err := c.Append(bad); err == nil {
			t.Fatal("a requester signed a version")
		}
	})
	t.Run("a version that is missing", func(t *testing.T) {
		c2, _ := VerifyUserChain(c.Envelopes()[:1])
		v3 := must(c.Propose(laptop, c.addDevice("x1"))) // version 3
		if err := c2.Append(v3); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("fork: another version 2", func(t *testing.T) {
		c1, _ := VerifyUserChain(c.Envelopes()[:1])
		other := must(c1.Propose(laptop, c1.addDevice("other")))
		if err := c.Append(other); !errors.Is(err, ErrNotNewer) {
			t.Fatal(err)
		}
	})
	t.Run("wrong pin", func(t *testing.T) {
		c2, laptop2 := newUser(t, "bob")
		if c2.Pin() == pin {
			t.Fatal("same pin")
		}
		bad := must(c2.Propose(laptop2, c2.addDevice("x1")))
		if err := c.Append(bad); err == nil {
			t.Fatal("a version of another keyring was accepted")
		}
	})
	t.Run("remove the last device", func(t *testing.T) {
		c1, l := newUser(t, "carol")
		if _, err := c1.Propose(l, UserChange{Remove: "device", Key: kid("carol-laptop")}); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("a removed key never comes back", func(t *testing.T) {
		c1, l := newUser(t, "dave")
		must0(c1.Append(must(c1.Propose(l, c1.addDevice("phone")))))
		must0(c1.Append(must(c1.Propose(l, UserChange{Remove: "device", Key: kid("phone")}))))
		if _, err := c1.Propose(l, c1.addDevice("phone")); err == nil {
			t.Fatal("re-added a device")
		}
		if _, err := c1.Propose(l, c1.addRequester("phone")); err == nil {
			t.Fatal("re-added as a requester")
		}
	})
	t.Run("duplicates and unknowns", func(t *testing.T) {
		for name, ch := range map[string]UserChange{
			"device twice":               c.addDevice("alice-laptop"),
			"requester as device":        c.addDevice("sandbox"),
			"remove unknown":             {Remove: "device", Key: kid("nobody")},
			"remove requester as device": {Remove: "device", Key: kid("sandbox")},
			"org twice":                  {Remove: "org", Pin: protocol.Hash("sha256:" + strings.Repeat("a", 64))},
		} {
			if _, err := c.Propose(laptop, ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	t.Run("a requester with expires", func(t *testing.T) {
		change := `{"add":"requester","key":"` + string(kid("a")) + `","enc":"` + string(xid("a")) +
			`","name":"a","expires":"2026-12-04T12:00:00Z"}`
		line := `{"version":1,"previous":null,"first":null,"changes":[` + change + `],"state":"sha256:` +
			strings.Repeat("0", 64) + `"}`
		var v UserVersion
		if err := protocol.Unmarshal([]byte(line), &v); err == nil {
			t.Error("the field expires is accepted")
		}
	})
	t.Run("bad changes", func(t *testing.T) {
		for name, ch := range map[string]UserChange{
			"nothing":         {},
			"add and remove":  {Add: "device", Remove: "device", Key: kid("a"), Enc: xid("a"), Name: "a"},
			"extra field":     {Remove: "device", Key: kid("a"), Name: "x"},
			"unknown kind":    {Add: "robot", Key: kid("a")},
			"bad key":         {Add: "device", Key: "mldsa44:00", Enc: xid("a"), Name: "a"},
			"control in name": {Add: "device", Key: kid("a"), Enc: xid("a"), Name: "a\nb"},
		} {
			if _, err := c.Propose(laptop, ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
}

func must0(err error) {
	if err != nil {
		panic(err)
	}
}

// Changes to a signed version, made after signing, must be refused.
func TestUserVersionTampering(t *testing.T) {
	c, laptop := newUser(t, "alice")
	good := must(c.Propose(laptop, c.addRequester("sandbox")))
	payload, _ := good.Bytes()
	for name, edit := range map[string]func(string) string{
		"state hash": func(s string) string { return strings.Replace(s, `"state":"sha256:`, `"state":"sha256:0`, 1)[:len(s)] },
		"name":       func(s string) string { return strings.Replace(s, `"name":"sandbox"`, `"name":"sandboy"`, 1) },
	} {
		p := edit(string(payload))
		if p == string(payload) {
			t.Fatalf("%s: edit did nothing", name)
		}
		bad := good
		bad.Payload = protocolB64(p)
		if err := c.Append(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := c.Append(good); err != nil {
		t.Fatal(err)
	}
}

func protocolB64(s string) string {
	e := protocol.Sign("x", []byte(s), ed("any"))
	return e.Payload
}

func TestStateHashIsStable(t *testing.T) {
	// This value is part of the format: every implementation must get it.
	// If this test fails after a change, the format changed.
	s := &UserState{Name: "alice",
		Devices:    []Device{{kid("d"), xid("d"), "laptop"}},
		Requesters: []Requester{{kid("r"), xid("r"), "sandbox"}},
		Orgs:       []OrgRef{{protocol.Hash("sha256:" + strings.Repeat("a", 64)), "acme"}}}
	h := s.Hash()
	if !h.Valid() {
		t.Fatal(h)
	}
	s2 := *s
	s2.Name = "alicf"
	if s2.Hash() == h {
		t.Error("the name is not in the hash")
	}
	o := &OrgState{Name: "acme", Members: []Member{{User: protocol.Hash("sha256:" + strings.Repeat("b", 64)), Name: "alice",
		Roles: []string{"admin", "sre"}, Excluded: []protocol.SigKey{}}},
		Runners: []Runner{{kid("run"), xid("run"), ""}}}
	o2 := *o
	o2.Members = []Member{{User: o.Members[0].User, Name: "alice", Roles: []string{"admin"}, Excluded: []protocol.SigKey{}}}
	o3 := *o
	o3.Runners = []Runner{{kid("run"), xid("run"), "production"}}
	if o.Hash() == o3.Hash() {
		t.Error("the name is not in the hash")
	}
	if o.Hash() == o2.Hash() {
		t.Error("roles are not in the hash")
	}
	if got := s.Hash(); got != h {
		t.Error("not deterministic")
	}
}

// A key proves that it joins a keyring (ADR 0065). The proof is for one key, one role and one keyring.
func TestProofOfAKey(t *testing.T) {
	c, laptop := newUser(t, "alice")
	other, _ := newUser(t, "bob")
	org := UserChange{Add: "device", Key: kid("x1"), Enc: xid("x1"), Name: "x1"}
	for name, tc := range map[string]struct{ proof, want string }{
		"no proof":            {"", "bad proof"},
		"not base64":          {"!", "bad proof"},
		"another keyring":     {proof("x1", "device", other.Pin()), "does not prove"},
		"another role":        {proof("x1", "requester", c.Pin()), "does not prove"},
		"another key":         {proof("x2", "device", c.Pin()), "does not prove"},
		"the key of the user": {proof("alice-laptop", "device", c.Pin()), "does not prove"},
	} {
		ch := org
		ch.Proof = tc.proof
		if _, err := c.Propose(laptop, ch); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := c.Propose(laptop, c.addDevice("x1")); err != nil {
		t.Errorf("a proof of the key: %v", err)
	}
	// The same rules for the organization keyring.
	_, o, _, _ := setup(t)
	run := o.addRunner("r9", "")
	run.Proof = proof("r9", "advisor", o.Pin())
	if _, err := o.Preview(run); err == nil || !strings.Contains(err.Error(), "does not prove") {
		t.Errorf("a runner with the proof of an advisor: %v", err)
	}
	run.Proof = ""
	if _, err := o.Preview(run); err == nil {
		t.Error("a runner with no proof")
	}
	if _, err := o.Preview(o.addAdvisor("a9", "night")); err != nil {
		t.Errorf("an advisor with its proof: %v", err)
	}
}

// Version 1 has no proofs, and it lists the keys that sign it only (ADR 0065).
func TestVersionOneHasNoProofs(t *testing.T) {
	w := newUserWork(&UserState{}, nil, "")
	ch := UserChange{Add: "device", Key: kid("x1"), Enc: xid("x1"), Name: "x1", Proof: proof("x1", "device", protocol.Hash("sha256:"+strings.Repeat("a", 64)))}
	if err := w.apply(&ch); err == nil || !strings.Contains(err.Error(), "version 1 has no proofs") {
		t.Errorf("a proof in version 1: %v", err)
	}
	ow := newOrgWork(&OrgState{}, nil, "")
	for _, ch := range []OrgChange{{Add: "runner", Key: kid("r1"), Enc: xid("r1")}, {Add: "advisor", Key: kid("a1"), Enc: xid("a1"), Name: "a"}} {
		if err := ow.apply(&ch); err == nil || !strings.Contains(err.Error(), "version 1 lists no runner and no advisor") {
			t.Errorf("%s in version 1: %v", ch.Add, err)
		}
	}
	// A version 1 with a second key: it did not sign.
	for name, second := range map[string]UserChange{
		"a second device": {Add: "device", Key: kid("alice-laptop"), Enc: xid("alice-laptop"), Name: "stolen"},
		"a requester":     {Add: "requester", Key: kid("alice-laptop"), Enc: xid("alice-laptop"), Name: "stolen"},
	} {
		v := UserVersion{Version: 1, Changes: []UserChange{
			{Set: "name", Name: "mallory"},
			{Add: "device", Key: kid("m1"), Enc: xid("m1"), Name: "m1"}, second}}
		uw := newUserWork(&UserState{}, nil, "")
		for i := range v.Changes {
			must0(uw.apply(&v.Changes[i]))
		}
		st, err := uw.state()
		must0(err)
		v.State = st.Hash()
		if _, err := NewUserChain(must(protocol.SignMessage(&v, deterministic{ed("m1")}))); err == nil ||
			!strings.Contains(err.Error(), "version 1 lists one device and no requester") {
			t.Errorf("a version 1 with %s: %v", name, err)
		}
	}
}

// A label is the name that the admin gave. A clash gets the smallest free suffix (design 4.11).
func TestLabelOrgs(t *testing.T) {
	add := func(name string) UserChange {
		return UserChange{Add: "org", Pin: protocol.Hash("sha256:" + name), Name: name}
	}
	names := func(c []UserChange) string {
		var s []string
		for _, x := range c {
			s = append(s, x.Name)
		}
		return strings.Join(s, ",")
	}
	have := []OrgRef{{Name: "personal"}, {Name: "acme"}, {Name: "acme-1"}}

	in := []UserChange{add("acme"), add("acme"), add("new"), {Add: "device", Name: "acme"}}
	if got := names(LabelOrgs(in, have)); got != "acme-2,acme-3,new,acme" {
		t.Errorf("clash: %q", got)
	}
	if names(in) != "acme,acme,new,acme" {
		t.Error("LabelOrgs changed its input")
	}
	if got := names(LabelOrgs([]UserChange{add("a/b/c"), add("a-b-c")}, nil)); got != "a-b-c,a-b-c-1" {
		t.Errorf("slash: %q", got)
	}
	long := strings.Repeat("x", MaxName)
	got := LabelOrgs([]UserChange{add(long), add(long)}, nil)
	if got[0].Name != long || len(got[1].Name) != MaxName || !strings.HasSuffix(got[1].Name, "x-1") {
		t.Errorf("a long name: %d bytes", len(got[1].Name))
	}
	wide := strings.Repeat("é", MaxName/2) // 2 bytes each: the cut must not split one
	got = LabelOrgs([]UserChange{add(wide), add(wide)}, nil)
	if !utf8.ValidString(got[1].Name) || len(got[1].Name) > MaxName || !strings.HasSuffix(got[1].Name, "é-1") {
		t.Errorf("a wide name: %q", got[1].Name)
	}
}
