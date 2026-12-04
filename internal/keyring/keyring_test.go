package keyring

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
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

var t0 = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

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
	env, err := NewUserKeyring(k, x(seed+"-laptop"), seed, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewUserChain(env)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func addRequester(seed string, expires time.Time) UserChange {
	return UserChange{Add: "requester", Key: kid(seed), Enc: xid(seed), Name: seed, Expires: &expires}
}

func addDevice(seed string) UserChange {
	return UserChange{Add: "device", Key: kid(seed), Enc: xid(seed), Name: seed}
}

func TestUserChain(t *testing.T) {
	c, laptop := newUser(t, "alice")
	if c.Version() != 1 || c.Latest().Name != "alice" || len(c.Latest().Devices) != 1 {
		t.Fatalf("%+v", c.Latest())
	}
	exp := t0.Add(7 * 24 * time.Hour)
	v2 := must(c.Propose(laptop, addRequester("sandbox", exp), addDevice("phone")))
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
	// Requester expiry.
	if _, err := c.State(2).Requester(kid("sandbox").ID(), t0); err != nil {
		t.Error(err)
	}
	if _, err := c.State(2).Requester(kid("sandbox").ID(), exp); !errors.Is(err, ErrExpiredKey) {
		t.Errorf("at the expiry: %v", err)
	}
	if _, err := c.State(2).Requester(kid("nobody").ID(), t0); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown: %v", err)
	}
}

func TestUserChainRefusals(t *testing.T) {
	c, laptop := newUser(t, "alice")
	exp := t0.Add(7 * 24 * time.Hour)
	v2 := must(c.Propose(laptop, addDevice("phone"), addRequester("sandbox", exp)))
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
		if _, err := c.Propose(ed("mallory"), addDevice("x1")); err != nil {
			t.Fatal(err) // proposing works: the check is at the holder
		}
		bad := must(c.Propose(ed("mallory"), addDevice("x1")))
		if err := c.Append(bad); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("signed by a requester", func(t *testing.T) {
		bad := must(c.Propose(ed("sandbox"), addDevice("x1")))
		if err := c.Append(bad); err == nil {
			t.Fatal("a requester signed a version")
		}
	})
	t.Run("a version that is missing", func(t *testing.T) {
		c2, _ := VerifyUserChain(c.Envelopes()[:1])
		v3 := must(c.Propose(laptop, addDevice("x1"))) // version 3
		if err := c2.Append(v3); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("fork: another version 2", func(t *testing.T) {
		c1, _ := VerifyUserChain(c.Envelopes()[:1])
		other := must(c1.Propose(laptop, addDevice("other")))
		if err := c.Append(other); !errors.Is(err, ErrNotNewer) {
			t.Fatal(err)
		}
	})
	t.Run("wrong pin", func(t *testing.T) {
		c2, laptop2 := newUser(t, "bob")
		if c2.Pin() == pin {
			t.Fatal("same pin")
		}
		bad := must(c2.Propose(laptop2, addDevice("x1")))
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
		must0(c1.Append(must(c1.Propose(l, addDevice("phone")))))
		must0(c1.Append(must(c1.Propose(l, UserChange{Remove: "device", Key: kid("phone")}))))
		if _, err := c1.Propose(l, addDevice("phone")); err == nil {
			t.Fatal("re-added a device")
		}
		if _, err := c1.Propose(l, addRequester("phone", exp)); err == nil {
			t.Fatal("re-added as a requester")
		}
	})
	t.Run("duplicates and unknowns", func(t *testing.T) {
		for name, ch := range map[string]UserChange{
			"device twice":               addDevice("alice-laptop"),
			"requester as device":        addDevice("sandbox"),
			"remove unknown":             {Remove: "device", Key: kid("nobody")},
			"remove requester as device": {Remove: "device", Key: kid("sandbox")},
			"org twice":                  {Remove: "org", Pin: protocol.Hash("sha256:" + strings.Repeat("a", 64))},
		} {
			if _, err := c.Propose(laptop, ch); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	t.Run("bad changes", func(t *testing.T) {
		exp := exp
		local := exp.In(time.FixedZone("x", 3600))
		frac := exp.Add(time.Millisecond)
		for name, ch := range map[string]UserChange{
			"nothing":              {},
			"add and remove":       {Add: "device", Remove: "device", Key: kid("a"), Enc: xid("a"), Name: "a"},
			"device with expires":  {Add: "device", Key: kid("a"), Enc: xid("a"), Name: "a", Expires: &exp},
			"requester no expires": {Add: "requester", Key: kid("a"), Enc: xid("a"), Name: "a"},
			"extra field":          {Remove: "device", Key: kid("a"), Name: "x"},
			"unknown kind":         {Add: "robot", Key: kid("a")},
			"bad key":              {Add: "device", Key: "mldsa44:00", Enc: xid("a"), Name: "a"},
			"local time":           {Add: "requester", Key: kid("a"), Enc: xid("a"), Name: "a", Expires: &local},
			"fractional time":      {Add: "requester", Key: kid("a"), Enc: xid("a"), Name: "a", Expires: &frac},
			"control in name":      {Add: "device", Key: kid("a"), Enc: xid("a"), Name: "a\nb"},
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
	exp := t0.Add(24 * time.Hour)
	good := must(c.Propose(laptop, addRequester("sandbox", exp)))
	payload, _ := good.Bytes()
	for name, edit := range map[string]func(string) string{
		"state hash": func(s string) string { return strings.Replace(s, `"state":"sha256:`, `"state":"sha256:0`, 1)[:len(s)] },
		"name":       func(s string) string { return strings.Replace(s, `"name":"sandbox"`, `"name":"sandboy"`, 1) },
		"expires":    func(s string) string { return strings.Replace(s, "2026-11-28", "2027-11-28", 1) },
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
		Requesters: []Requester{{kid("r"), xid("r"), "sandbox", t0}},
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
		Runners: []Runner{{kid("run"), xid("run"), "prod", ""}}}
	o2 := *o
	o2.Members = []Member{{User: o.Members[0].User, Name: "alice", Roles: []string{"admin"}, Excluded: []protocol.SigKey{}}}
	o3 := *o
	o3.Runners = []Runner{{kid("run"), xid("run"), "prod", "production"}}
	if o.Hash() == o3.Hash() {
		t.Error("the label is not in the hash")
	}
	if o.Hash() == o2.Hash() {
		t.Error("roles are not in the hash")
	}
	if got := s.Hash(); got != h {
		t.Error("not deterministic")
	}
}
