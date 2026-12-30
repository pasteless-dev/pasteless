package invite

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

var now = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

func seed(name string) []byte {
	s := sha256.Sum256([]byte("invite test: " + name))
	return s[:]
}

func edKey(name string) *mldsa.PrivateKey {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed(name))
	if err != nil {
		panic(err)
	}
	return k
}

func xKey(name string) hpke.PublicKey {
	k, _ := hpke.MLKEM768X25519().NewPrivateKey(seed("x " + name))
	return k.PublicKey()
}

func hash(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

func ptr(s string) *string { return &s }

func hashp(c string) *protocol.Hash { h := hash(c); return &h }

func fixed(kind string) *Invite {
	iv := &Invite{Kind: kind, Pin: hash("a"), Secret: b64(seed("secret " + kind)), Expires: now.Add(10 * time.Minute)}
	switch kind {
	case KindRequester:
		iv.Connect, iv.Env = hashp("b"), ptr("chmd@laptop:code/b")
	case KindDevice:
		iv.Connect = hashp("b")
	case KindMember:
		iv.Org, iv.Name = ptr("acme"), ptr("alice")
		iv.Roles = []string{"sre"}
	}
	return iv
}

func joiner(name string, iv *Invite) Joiner {
	j := Joiner{Signer: edKey(name), Enc: xKey(name), Name: "nas sandbox"}
	if iv.Kind == KindMember {
		j.Name = "" // the invite has the name of a member (ADR 0066)
		j.User = &protocol.KeyringRef{Pin: hash("b"), Version: 3}
	}
	return j
}

func newInviter() *Inviter { return NewInviter(func() time.Time { return now }) }

func TestInviteStringRoundTrip(t *testing.T) {
	for _, kind := range []string{KindRequester, KindDevice, KindRunner, KindMember} {
		iv := fixed(kind)
		s := iv.String()
		if !strings.HasPrefix(s, Prefix) || len(s) > MaxString || strings.ContainsAny(s, " \n\t") {
			t.Fatalf("%s: %q", kind, s)
		}
		got, err := Parse("  " + s + "\n") // white space around is removed
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if got.String() != s || got.ID() != iv.ID() || len(got.ID()) != 32 {
			t.Errorf("%s: round trip differs", kind)
		}
	}
}

func TestParseRefusals(t *testing.T) {
	good := fixed(KindRequester).String()
	enc := func(s string) string { return Prefix + base64.RawURLEncoding.EncodeToString([]byte(s)) }
	secret := b64(seed("s"))
	obj := func(kind, env, org, roles, sec, exp string) string {
		connect := "null"
		if kind == "requester" || kind == "device" {
			connect = `"` + string(hash("b")) + `"`
		}
		return enc(`{"kind":"` + kind + `","pin":"` + string(hash("a")) + `","connect":` + connect + `,"env":` + env + `,"org":` + org +
			`,"roles":` + roles + `,"secret":"` + sec + `","expires":"` + exp + `"}`)
	}
	ok := obj("requester", `"e"`, "null", "null", secret, "2026-11-28T10:10:00Z")
	if _, err := Parse(ok); err != nil {
		t.Fatalf("control case: %v", err)
	}
	for name, s := range map[string]string{
		"no prefix":          strings.TrimPrefix(good, Prefix),
		"other version":      strings.Replace(good, "v1", "v2", 1),
		"white space inside": good[:40] + " " + good[40:],
		"too long":           good + strings.Repeat("A", MaxString),
		"not base64":         Prefix + "!!!",
		"padded base64":      good + "=",
		"not json":           enc("hello"),
		"unknown field":      enc(strings.Replace(`{"kind":"device","pin":"`+string(hash("a"))+`","connect":"`+string(hash("b"))+`","env":null,"org":null,"roles":null,"secret":"`+secret+`","expires":"2026-11-28T10:10:00Z"}`, `"kind"`, `"x":1,"kind"`, 1)),
		"duplicate key":      enc(strings.Replace(`{"kind":"device","pin":"`+string(hash("a"))+`","connect":"`+string(hash("b"))+`","env":null,"org":null,"roles":null,"secret":"`+secret+`","expires":"2026-11-28T10:10:00Z"}`, `"kind":"device"`, `"kind":"device","kind":"device"`, 1)),
		"bad kind":           obj("robot", "null", "null", "null", secret, "2026-11-28T10:10:00Z"),
		"requester no env":   obj("requester", "null", "null", "null", secret, "2026-11-28T10:10:00Z"),
		"device with env":    obj("device", `"e"`, "null", "null", secret, "2026-11-28T10:10:00Z"),
		"runner with org":    obj("runner", `"e"`, `"acme"`, "null", secret, "2026-11-28T10:10:00Z"),
		"member no roles":    obj("member", "null", `"acme"`, "null", secret, "2026-11-28T10:10:00Z"),
		"member empty roles": obj("member", "null", `"acme"`, "[]", secret, "2026-11-28T10:10:00Z"),
		"member bad roles":   obj("member", "null", `"acme"`, `["b","a"]`, secret, "2026-11-28T10:10:00Z"),
		"member with env":    obj("member", `"e"`, `"acme"`, `["a"]`, secret, "2026-11-28T10:10:00Z"),
		"short secret":       obj("requester", `"e"`, "null", "null", b64(seed("s")[:16]), "2026-11-28T10:10:00Z"),
		"padded secret":      obj("requester", `"e"`, "null", "null", secret+"=", "2026-11-28T10:10:00Z"),
		"local time":         obj("requester", `"e"`, "null", "null", secret, "2026-11-28T11:10:00+01:00"),
		"fractional seconds": obj("requester", `"e"`, "null", "null", secret, "2026-11-28T10:10:00.5Z"),
		"control in env":     obj("requester", `"a\nb"`, "null", "null", secret, "2026-11-28T10:10:00Z"),
		"empty env":          obj("requester", `""`, "null", "null", secret, "2026-11-28T10:10:00Z"),
		"device no connect":  enc(`{"kind":"device","pin":"` + string(hash("a")) + `","connect":null,"env":null,"org":null,"roles":null,"secret":"` + secret + `","expires":"2026-11-28T10:10:00Z"}`),
		"runner connect":     enc(`{"kind":"runner","pin":"` + string(hash("a")) + `","connect":"` + string(hash("b")) + `","env":null,"org":null,"roles":null,"secret":"` + secret + `","expires":"2026-11-28T10:10:00Z"}`),
		"bad connect":        enc(`{"kind":"device","pin":"` + string(hash("a")) + `","connect":"sha256:zz","env":null,"org":null,"roles":null,"secret":"` + secret + `","expires":"2026-11-28T10:10:00Z"}`),
		"bad pin":            enc(strings.Replace(`{"kind":"device","pin":"`+string(hash("a"))+`","connect":"`+string(hash("b"))+`","env":null,"org":null,"roles":null,"secret":"`+secret+`","expires":"2026-11-28T10:10:00Z"}`, string(hash("a")), "sha256:zz", 1)),
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckTimes(t *testing.T) {
	iv := fixed(KindDevice)
	if err := iv.Check(now); err != nil {
		t.Fatal(err)
	}
	if err := iv.Check(iv.Expires); !errors.Is(err, ErrExpired) {
		t.Errorf("at the expiry: %v", err)
	}
	if err := iv.Check(iv.Expires.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Errorf("after: %v", err)
	}
	long := fixed(KindDevice)
	long.Expires = now.Add(48 * time.Hour)
	if err := long.Check(now); err == nil {
		t.Error("a lifetime of 48 hours")
	}
	edge := fixed(KindDevice)
	edge.Expires = now.Add(MaxLifetime)
	if err := edge.Check(now); err != nil {
		t.Errorf("24 hours: %v", err)
	}
}

func TestNewMakesInvites(t *testing.T) {
	i := newInviter()
	a, err := i.New(Request{Kind: KindRequester, Pin: hash("a"), Connect: hash("b"), Env: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Expires.Equal(now.Add(DefaultLifetime)) || a.Env == nil || *a.Env != "prod" {
		t.Errorf("%+v", a)
	}
	b, _ := i.New(Request{Kind: KindDevice, Pin: hash("a"), Connect: hash("b")})
	if a.Secret == b.Secret || a.ID() == b.ID() {
		t.Error("two invites share a secret")
	}
	if _, err := i.New(Request{Kind: KindDevice, Pin: hash("a"), Connect: hash("b"), Lifetime: 25 * time.Hour}); err == nil {
		t.Error("25 hours")
	}
	if _, err := i.New(Request{Kind: KindRequester, Pin: hash("a"), Connect: hash("b")}); err == nil {
		t.Error("a requester with no environment")
	}
	m, err := i.New(Request{Kind: KindMember, Pin: hash("a"), Org: "acme", Name: "alice", Roles: []string{"sre"}})
	if err != nil || m.Roles[0] != "sre" {
		t.Fatalf("%v", err)
	}
	// At most 16 pending invites.
	i2 := newInviter()
	for n := 0; n < MaxPending; n++ {
		if _, err := i2.New(Request{Kind: KindDevice, Pin: hash("a"), Connect: hash("b")}); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
	}
	if _, err := i2.New(Request{Kind: KindDevice, Pin: hash("a"), Connect: hash("b")}); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("17th: %v", err)
	}
}

func handle(t *testing.T, i *Inviter, f *protocol.JoinFrame, exists func(protocol.SigKey) bool) (*Accepted, error) {
	t.Helper()
	// Through the wire, as the UI gets it.
	line, err := (&protocol.Frame{Join: f}).Line()
	if err != nil {
		t.Fatal(err)
	}
	fr, err := protocol.ParseFrame(line)
	if err != nil {
		t.Fatal(err)
	}
	return i.Handle(fr.Join, exists)
}

func TestJoinForEachKind(t *testing.T) {
	for _, kind := range []string{KindRequester, KindDevice, KindRunner, KindMember, KindAdvisor} {
		i := newInviter()
		iv := fixed(kind)
		must0(i.Add(iv))
		f, err := NewJoin(iv, joiner("new", iv))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		acc, err := handle(t, i, f, nil)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if acc.Key != protocol.NewSigKey(edKey("new").PublicKey()) || acc.Join.Name != joiner("new", iv).Name {
			t.Errorf("%s: %+v", kind, acc.Join)
		}
		if i.Pending() != 0 {
			t.Errorf("%s: the invite stays", kind)
		}
		// The same message again is ignored.
		if _, err := handle(t, i, f, nil); !errors.Is(err, ErrUnknownInvite) {
			t.Errorf("%s: second use: %v", kind, err)
		}
	}
}

func must0(err error) {
	if err != nil {
		panic(err)
	}
}

func TestHandleRefusals(t *testing.T) {
	setup := func(kind string) (*Inviter, *Invite) {
		i := newInviter()
		iv := fixed(kind)
		must0(i.Add(iv))
		return i, iv
	}
	reasons := map[string]error{}
	check := func(name string, i *Inviter, f *protocol.JoinFrame, want error) {
		t.Helper()
		_, err := handle(t, i, f, nil)
		if err == nil {
			t.Errorf("%s: accepted", name)
			return
		}
		if want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
		reasons[name] = err
	}
	// remake signs a modified message with the new key, with the HMAC of the original.
	remake := func(iv *Invite, mutate func(*Join), fixMAC bool) *protocol.JoinFrame {
		who := joiner("new", iv)
		f, _ := NewJoin(iv, who)
		var j Join
		p, _ := f.Envelope.Bytes()
		must0(protocol.Unmarshal(p, &j))
		mutate(&j)
		if fixMAC {
			m, _ := j.mac(iv)
			j.MAC = b64(m)
		}
		env, err := protocol.SignMessage(&j, who.Signer)
		if err != nil {
			t.Fatal(err)
		}
		return &protocol.JoinFrame{Pin: j.Pin, Envelope: env}
	}

	i, iv := setup(KindRequester)
	check("a name changed after the HMAC", i, remake(iv, func(j *Join) { j.Name = "evil" }, false), ErrBadMAC)
	check("a key changed after the HMAC", i, remake(iv, func(j *Join) {
		j.Key = protocol.NewSigKey(edKey("other").PublicKey())
	}, false), ErrBadMAC)
	check("another kind, with the right HMAC", i, remake(iv, func(j *Join) { j.Kind = KindDevice; j.Env = nil }, true), ErrMismatch)
	check("another env, with the right HMAC", i, remake(iv, func(j *Join) { j.Env = ptr("prod") }, true), ErrMismatch)
	check("another pin, with the right HMAC", i, remake(iv, func(j *Join) { j.Pin = hash("c") }, true), ErrMismatch)
	check("an unknown invite", i, remake(iv, func(j *Join) { j.Invite = strings.Repeat("0", 32) }, true), ErrUnknownInvite)
	f, _ := NewJoin(iv, joiner("new", iv))
	f.Pin = hash("c")
	check("the pin of the frame is not the pin of the message", i, f, ErrMismatch)

	// A message that is not signed by the key that it names.
	good, _ := NewJoin(iv, joiner("new", iv))
	var j Join
	p, _ := good.Envelope.Bytes()
	must0(protocol.Unmarshal(p, &j))
	forged, _ := protocol.SignMessage(&j, edKey("mallory"))
	check("signed by another key", i, &protocol.JoinFrame{Pin: iv.Pin, Envelope: forged}, nil)
	// The message with a signature that is not valid.
	bad := good.Envelope
	bad.Signatures = []protocol.Signature{{KeyID: good.Envelope.Signatures[0].KeyID, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}}
	check("a signature that is not valid", i, &protocol.JoinFrame{Pin: iv.Pin, Envelope: bad}, nil)
	// None of these used the invite.
	if i.Pending() != 1 {
		t.Fatal("a refused join used the invite")
	}
	// A key that is in the keyring already.
	if _, err := handle(t, i, good, func(protocol.SigKey) bool { return true }); !errors.Is(err, ErrKeyExists) {
		t.Errorf("key exists: %v", err)
	}
	if i.Pending() != 1 {
		t.Fatal("the invite was used")
	}
	// The good one still works.
	if _, err := handle(t, i, good, nil); err != nil {
		t.Fatal(err)
	}

	// Five wrong HMACs burn the invite.
	i, iv = setup(KindDevice)
	wrong := remake(iv, func(j *Join) { j.Name = "x" }, false)
	for n := 1; n <= MaxFailures; n++ {
		if _, err := handle(t, i, wrong, nil); !errors.Is(err, ErrBadMAC) {
			t.Fatalf("attempt %d: %v", n, err)
		}
	}
	right, _ := NewJoin(iv, joiner("new", iv))
	if _, err := handle(t, i, right, nil); !errors.Is(err, ErrUnknownInvite) {
		t.Errorf("after 5 failures: %v", err)
	}
	// Four wrong HMACs do not.
	i, iv = setup(KindDevice)
	for n := 1; n < MaxFailures; n++ {
		handle(t, i, remake(iv, func(j *Join) { j.Name = "x" }, false), nil)
	}
	right, _ = NewJoin(iv, joiner("new", iv))
	if _, err := handle(t, i, right, nil); err != nil {
		t.Errorf("after 4 failures: %v", err)
	}

	// An expired invite.
	i, iv = setup(KindDevice)
	late := NewInviter(func() time.Time { return now.Add(11 * time.Minute) })
	must0(late.Add(iv))
	_ = i
	right, _ = NewJoin(iv, joiner("new", iv))
	if _, err := handle(t, late, right, nil); err == nil {
		t.Error("an expired invite was used")
	}
	// Wrong payload type.
	e := protocol.Sign("other", []byte("x"), edKey("new"))
	if _, err := newInviter().Handle(&protocol.JoinFrame{Pin: hash("a"), Envelope: e}, nil); err == nil {
		t.Error("payload type")
	}
	t.Logf("%d refusals, each with its own reason", len(reasons))
}

func TestJoinValidation(t *testing.T) {
	iv := fixed(KindRequester)
	good := joiner("new", iv)
	for name, mutate := range map[string]func(*Joiner){
		"empty name":           func(j *Joiner) { j.Name = "" },
		"long name":            func(j *Joiner) { j.Name = strings.Repeat("a", MaxName+1) },
		"control in name":      func(j *Joiner) { j.Name = "a\nb" },
		"user for a requester": func(j *Joiner) { j.User = &protocol.KeyringRef{Pin: hash("b"), Version: 1} },
	} {
		j := good
		mutate(&j)
		if _, err := NewJoin(iv, j); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 64 characters, not bytes.
	j := good
	j.Name = strings.Repeat("é", MaxName)
	if _, err := NewJoin(iv, j); err != nil {
		t.Errorf("64 characters: %v", err)
	}
	// A member needs a user keyring.
	m := fixed(KindMember)
	if _, err := NewJoin(m, Joiner{Signer: edKey("m"), Enc: xKey("m")}); err == nil {
		t.Error("a member with no user keyring")
	}
	// The invite has the name of a member: a join with a name is refused (ADR 0066).
	if _, err := NewJoin(m, Joiner{Signer: edKey("m"), Enc: xKey("m"), Name: "bob", User: &protocol.KeyringRef{Pin: hash("b"), Version: 3}}); err == nil {
		t.Error("a member that names itself")
	}
}

func TestMACCoversEveryField(t *testing.T) {
	iv := fixed(KindMember)
	f, _ := NewJoin(iv, joiner("new", iv))
	var base Join
	p, _ := f.Envelope.Bytes()
	must0(protocol.Unmarshal(p, &base))
	baseCtx := string(base.Context())
	for name, mutate := range map[string]func(*Join){
		"kind":         func(j *Join) { j.Kind = KindDevice },
		"invite":       func(j *Join) { j.Invite = strings.Repeat("1", 32) },
		"pin":          func(j *Join) { j.Pin = hash("c") },
		"key":          func(j *Join) { j.Key = protocol.NewSigKey(edKey("o").PublicKey()) },
		"x25519":       func(j *Join) { j.Enc = protocol.NewEncKey(xKey("o")) },
		"name":         func(j *Join) { j.Name = "other" },
		"env":          func(j *Join) { j.Env = ptr("e") },
		"user pin":     func(j *Join) { j.User = &protocol.KeyringRef{Pin: hash("c"), Version: 3} },
		"user version": func(j *Join) { j.User = &protocol.KeyringRef{Pin: hash("b"), Version: 4} },
	} {
		j := base
		mutate(&j)
		if string(j.Context()) == baseCtx {
			t.Errorf("%s is not in the context", name)
		}
	}
	// Fields that are joined cannot be moved: "ab"+"c" is not "a"+"bc".
	a, b := base, base
	a.Name, b.Name = "ab", "a"
	a.Env, b.Env = ptr("c"), ptr("bc")
	if string(a.Context()) == string(b.Context()) {
		t.Error("the context has no length prefixes")
	}
}

func TestAcceptedChanges(t *testing.T) {
	// A requester gets 7 days. A device and a runner get their own changes.
	i := newInviter()
	req := fixed(KindRequester)
	must0(i.Add(req))
	f, _ := NewJoin(req, joiner("new", req))
	acc, err := handle(t, i, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := acc.UserChanges()
	if err != nil || len(ch) != 1 || ch[0].Add != "requester" {
		t.Fatalf("%+v %v", ch, err)
	}
	if _, err := acc.OrgChanges(nil); err == nil {
		t.Error("a requester does not join an organization")
	}
	if _, err := acc.MemberUserChange(nil); err == nil {
		t.Error("a requester does not trust an organization")
	}
}

// End to end with the keyrings: a requester, a device and a runner join, and
// the joiner finds its key.
func TestJoinWithKeyrings(t *testing.T) {
	adminKey := edKey("admin")
	userV1, _ := keyring.NewUserKeyring(adminKey, xKey("admin"), "alice", "laptop")
	user, err := keyring.NewUserChain(userV1)
	must0(err)
	userRef := protocol.KeyringRef{Pin: user.Pin(), Version: 1}
	lookup := func(pin protocol.Hash, v int) (*keyring.UserState, error) {
		if pin == user.Pin() && user.State(v) != nil {
			return user.State(v), nil
		}
		return nil, keyring.ErrUnknownUser
	}
	orgV1, _ := keyring.NewOrgKeyring(adminKey, userRef, "personal", "alice")
	org, err := keyring.NewOrgChain(orgV1, lookup)
	must0(err)

	inv := NewInviter(func() time.Time { return now })

	// requester
	req, _ := inv.New(Request{Kind: KindRequester, Pin: user.Pin(), Connect: hash("b"), Env: "prod"})
	f, _ := NewJoin(req, joiner("sandbox", req))
	acc, err := handle(t, inv, f, func(k protocol.SigKey) bool { _, ok := user.Latest().Device(k.ID()); return ok })
	must0(err)
	ch, _ := acc.UserChanges()
	v2, err := user.Propose(adminKey, ch...)
	must0(err)
	must0(user.Append(v2))
	key := acc.Key
	if !InUserChain(user, req, key) {
		t.Error("the requester does not find its key")
	}

	// device
	dev, _ := inv.New(Request{Kind: KindDevice, Pin: user.Pin(), Connect: hash("b")})
	f, _ = NewJoin(dev, joiner("phone", dev))
	acc, err = handle(t, inv, f, nil)
	must0(err)
	ch, _ = acc.UserChanges()
	v3, err := user.Propose(adminKey, ch...)
	must0(err)
	must0(user.Append(v3))
	if !InUserChain(user, dev, acc.Key) {
		t.Error("the device does not find its key")
	}
	if InUserChain(user, req, acc.Key) {
		t.Error("a device was found as a requester")
	}

	// runner with the name that it proposes, then a second runner with the same name
	run, _ := inv.New(Request{Kind: KindRunner, Pin: org.Pin()})
	f, _ = NewJoin(run, joiner("runner", run))
	acc, err = handle(t, inv, f, nil)
	must0(err)
	oc, err := acc.OrgChanges(org.Latest())
	must0(err)
	if oc[0].Name != "nas sandbox" {
		t.Errorf("the name of the runner: %+v", oc)
	}
	ref := protocol.KeyringRef{Pin: user.Pin(), Version: user.Version()}
	o2, err := org.Propose(adminKey, ref, oc...)
	must0(err)
	must0(org.Append(o2, lookup))
	if !InOrgChain(org, run, acc.Key, "") {
		t.Error("the runner does not find its key")
	}
	run2, _ := inv.New(Request{Kind: KindRunner, Pin: org.Pin()})
	f, _ = NewJoin(run2, joiner("runner2", run2))
	acc2, err := handle(t, inv, f, nil)
	must0(err)
	oc, err = acc2.OrgChanges(org.Latest())
	must0(err)
	if _, err := org.Propose(adminKey, ref, oc...); err == nil {
		t.Error("the keyring signed a second runner with the same name")
	}

	// member: the admin adds the member, the member trusts the organization
	mem, _ := inv.New(Request{Kind: KindMember, Pin: org.Pin(), Org: "personal", Name: "bob", Roles: []string{"sre"}})
	bob, _ := keyring.NewUserKeyring(edKey("bob"), xKey("bob"), "bob", "laptop")
	bobChain, err := keyring.NewUserChain(bob)
	must0(err)
	j := Joiner{Signer: edKey("bob"), Enc: xKey("bob"),
		User: &protocol.KeyringRef{Pin: bobChain.Pin(), Version: 1}}
	f, _ = NewJoin(mem, j)
	acc, err = handle(t, inv, f, nil)
	must0(err)
	oc, err = acc.OrgChanges(org.Latest())
	must0(err)
	if oc[0].Add != "member" || oc[0].User != bobChain.Pin() || oc[0].Name != "bob" || oc[0].Roles[0] != "sre" {
		t.Errorf("%+v", oc)
	}
	o3, err := org.Propose(adminKey, ref, oc...)
	must0(err)
	must0(org.Append(o3, lookup))
	if !InOrgChain(org, mem, acc.Key, bobChain.Pin()) {
		t.Error("the member is not found")
	}
	uc, err := acc.MemberUserChange(nil)
	if err != nil || uc.Add != "org" || uc.Pin != org.Pin() || uc.Name != "personal" {
		t.Errorf("%+v %v", uc, err)
	}
	if uc, err = acc.MemberUserChange([]keyring.OrgRef{{Name: "personal"}}); err != nil || uc.Name != "personal-1" {
		t.Errorf("the label of an organization that the user trusts: %+v %v", uc, err)
	}
	if uc, err = acc.MemberUserChange(nil); err != nil {
		t.Fatal(err)
	}
	bobProposed, err := bobChain.Propose(edKey("bob"), uc)
	must0(err)
	must0(bobChain.Append(bobProposed))
	if len(bobChain.Latest().Orgs) != 1 {
		t.Error("the member does not trust the organization")
	}
}

func TestInviterIsSafeForManyGoroutines(t *testing.T) {
	i := newInviter()
	iv := fixed(KindDevice)
	must0(i.Add(iv))
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			f, _ := NewJoin(iv, joiner("new", iv))
			if _, err := i.Handle(f, nil); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(n)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d joins used one invite", ok)
	}
}

func FuzzParseInvite(f *testing.F) {
	for _, k := range []string{KindRequester, KindDevice, KindRunner, KindMember} {
		f.Add(fixed(k).String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		iv, err := Parse(s)
		if err != nil {
			return
		}
		again, err := Parse(iv.String())
		if err != nil || again.ID() != iv.ID() {
			t.Fatalf("read but not written back: %v", err)
		}
	})
}

// RelayPin is the organization that a connection to a server names: `connect` when the invite
// has one (a requester, a device), else `pin`, which is the keyring of an organization.
func TestRelayPin(t *testing.T) {
	user, org := hash("a"), hash("b")
	if got := (&Invite{Kind: KindRequester, Pin: user, Connect: &org}).RelayPin(); got != org {
		t.Errorf("requester: %s", got)
	}
	if got := (&Invite{Kind: KindRunner, Pin: org}).RelayPin(); got != org {
		t.Errorf("runner: %s", got)
	}
}
