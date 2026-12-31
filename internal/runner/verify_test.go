package runner

import (
	"crypto/hpke"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// world is the keyrings of a user with one runner and one requester.
type world struct {
	users  map[protocol.Hash]*keyring.UserChain // other members
	t      *testing.T
	id     *store.Identity
	runner *store.KeyPair
	req    *store.KeyPair
	rules  *policy.Rules
	now    time.Time
	nonce  int
}

type testKeys struct{ w *world }

func (k testKeys) Org() *keyring.OrgChain { return k.w.id.Org }
func (k testKeys) chain(pin protocol.Hash) *keyring.UserChain {
	if pin == k.w.id.User.Pin() {
		return k.w.id.User
	}
	return k.w.users[pin]
}
func (k testKeys) User(pin protocol.Hash, version int) (*keyring.UserState, error) {
	if c := k.chain(pin); c != nil {
		if s := c.State(version); s != nil {
			return s, nil
		}
	}
	return nil, keyring.ErrUnknownUser
}
func (k testKeys) UserLatest(pin protocol.Hash) (*keyring.UserState, error) {
	if c := k.chain(pin); c != nil {
		return c.Latest(), nil
	}
	return nil, keyring.ErrUnknownUser
}
func (k testKeys) Rules() *policy.Rules { return k.w.rules }
func (k testKeys) PolicyVersion() int   { return 1 }

func newWorld(t *testing.T) *world {
	t.Helper()
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, id: id, runner: newKey(t), req: newKey(t), now: time.Now(),
		users: map[protocol.Hash]*keyring.UserChain{}}
	if err := id.AddLocalRunner("dev", w.runner); err != nil {
		t.Fatal(err)
	}
	qpub, qx := w.req.PublicKeys()
	v, err := id.User.Propose(id.Device.Signer(), keyring.UserChange{Add: "requester",
		Key: protocol.NewSigKey(qpub), Enc: protocol.NewEncKey(qx), Name: "sandbox", Proof: prove(t, w.req, "requester", id.User.Pin())})
	if err != nil {
		t.Fatal(err)
	}
	if err := id.User.Append(v); err != nil {
		t.Fatal(err)
	}
	w.rules = &policy.Default("dev", id.UserRef(), id.OrgRef()).Rules
	return w
}

func (w *world) verifier() *Verifier {
	return &Verifier{Env: "dev", Key: w.runner, Keys: testKeys{w},
		Device: func(p string) error {
			if p == "/dev/sda" || p == "/dev/null" {
				return nil
			}
			return errors.New("no such device")
		}}
}

// request makes a sealed request from the requester. mutate can change it.
func (w *world) request(mutate func(*protocol.Request)) *protocol.Sealed {
	return w.requestWith(w.req, w.runner, "dev", mutate)
}

func (w *world) requestWith(signer, to *store.KeyPair, env string, mutate func(*protocol.Request)) *protocol.Sealed {
	w.t.Helper()
	w.nonce++
	req := &protocol.Request{To: w.runner.KeyID(), Env: "dev", Command: "ls", Mode: protocol.ModeRead, Why: "a test",
		Unhide: []string{}, Expose: []string{}, Nonce: strings.Repeat("0", 28) + hex4(w.nonce),
		User: protocol.KeyringRef{Pin: w.id.User.Pin(), Version: w.id.User.Version()}}
	if mutate != nil {
		mutate(req)
	}
	// The message is signed as it is: the test wants requests that are not valid.
	b, err := json.Marshal(req)
	if err != nil {
		w.t.Fatal(err)
	}
	e, err := protocol.SignWith(protocol.TypeRequest, b, signer.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	_, x := to.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedRequest, env, []hpke.PublicKey{x}, e)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func hex4(n int) string {
	const d = "0123456789abcdef"
	return string([]byte{d[n>>12&15], d[n>>8&15], d[n>>4&15], d[n&15]})
}

func TestCheckAcceptsAGoodRequest(t *testing.T) {
	w := newWorld(t)
	v, ref := w.verifier().Check(w.request(nil))
	if ref != nil {
		t.Fatalf("refused: %v", ref)
	}
	if v.Reject != "" || v.Request.Command != "ls" || v.Requester.Key != w.req.SigKey() ||
		v.Member.User != w.id.User.Pin() || !v.Member.HasRole(keyring.RoleAdmin) {
		t.Fatalf("%+v", v)
	}
	if h, _ := v.Envelope.Hash(); h != v.Hash {
		t.Error("the hash is not the hash of the message")
	}
	// An exposure that the default policy allows.
	v, ref = w.verifier().Check(w.request(func(r *protocol.Request) {
		r.Expose = []string{"device:/dev/sda", "processes"}
		r.Mode = protocol.ModeWrite
	}))
	if ref != nil || v.Reject != "" {
		t.Fatalf("exposure: %v %+v", ref, v)
	}
}

func TestCheckRefusals(t *testing.T) {
	w := newWorld(t)
	other := newKey(t)
	cases := []struct {
		name string
		s    func() *protocol.Sealed
		code string
	}{
		{"a user that is not a member", func() *protocol.Sealed {
			return w.request(func(r *protocol.Request) { r.User.Pin = testRef("e").Pin })
		}, protocol.ErrNotMember},
		{"a key that is not in the keyring", func() *protocol.Sealed {
			return w.requestWith(other, w.runner, "dev", nil)
		}, protocol.ErrUnknownKey},
		{"a user keyring version that does not exist", func() *protocol.Sealed {
			return w.request(func(r *protocol.Request) { r.User.Version = 99 })
		}, protocol.ErrUnknownKey},
		{"a version before the key joined", func() *protocol.Sealed {
			return w.request(func(r *protocol.Request) { r.User.Version = 1 })
		}, protocol.ErrUnknownKey},
		{"a request for another runner key", func() *protocol.Sealed {
			return w.request(func(r *protocol.Request) { r.To = other.KeyID() })
		}, protocol.ErrBadRequest},
		{"a request for another environment", func() *protocol.Sealed {
			return w.request(func(r *protocol.Request) { r.Env = "prod" })
		}, protocol.ErrBadRequest},
		{"a sealed envelope for another environment", func() *protocol.Sealed {
			return w.requestWith(w.req, w.runner, "prod", nil)
		}, protocol.ErrBadRequest},
		{"sealed for another key", func() *protocol.Sealed {
			return w.requestWith(w.req, other, "dev", nil)
		}, protocol.ErrBadRequest},
	}
	for _, c := range cases {
		v, ref := w.verifier().Check(c.s())
		if ref == nil || ref.Code != c.code {
			t.Errorf("%s: got %v %+v, want %s", c.name, ref, v, c.code)
		}
	}
	// The wrong kind of sealed envelope.
	s := w.request(nil)
	s.Type = protocol.SealedStatus
	if _, ref := w.verifier().Check(s); ref == nil || ref.Code != protocol.ErrBadRequest {
		t.Errorf("type: %v", ref)
	}
}

func TestCheckSignature(t *testing.T) {
	w := newWorld(t)
	// A request that the requester key did not sign: another key signs, but the
	// envelope names the requester key.
	req := &protocol.Request{To: w.runner.KeyID(), Env: "dev", Command: "ls", Mode: protocol.ModeRead, Why: "a test",
		Unhide: []string{}, Expose: []string{}, Nonce: strings.Repeat("0", 32),
		User: protocol.KeyringRef{Pin: w.id.User.Pin(), Version: w.id.User.Version()}}
	b, _ := json.Marshal(req)
	e, _ := protocol.SignWith(protocol.TypeRequest, b, w.req.Signer())
	e.Signatures[0].Sig = flipSig(e.Signatures[0].Sig)
	_, x := w.runner.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedRequest, "dev", []hpke.PublicKey{x}, e)
	if err != nil {
		t.Fatal(err)
	}
	if _, ref := w.verifier().Check(s); ref == nil || ref.Code != protocol.ErrBadSignature {
		t.Errorf("a changed signature: %v", ref)
	}
	// Two signatures are not allowed for a request.
	e2, _ := protocol.SignWith(protocol.TypeRequest, b, w.req.Signer())
	e2.Signatures = append(e2.Signatures, e2.Signatures[0])
	s2, _ := protocol.SealEnvelope(protocol.SealedRequest, "dev", []hpke.PublicKey{x}, e2)
	if _, ref := w.verifier().Check(s2); ref == nil || ref.Code != protocol.ErrBadRequest {
		t.Errorf("two signatures: %v", ref)
	}
	// Garbage in the sealed envelope.
	g, _ := protocol.Seal(protocol.SealedRequest, "dev", []hpke.PublicKey{x}, []byte("not json"))
	if _, ref := w.verifier().Check(g); ref == nil || ref.Code != protocol.ErrBadRequest {
		t.Errorf("garbage: %v", ref)
	}
}

func flipSig(sig string) string {
	b := []byte(sig)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func TestCheckRejectReasons(t *testing.T) {
	w := newWorld(t)
	narrow := func(mut func(*policy.Rules)) *policy.Rules {
		r := *w.rules
		mut(&r)
		return &r
	}
	cases := []struct {
		name   string
		mutate func(*protocol.Request)
		rules  *policy.Rules
		want   string
	}{
		{"a good request", nil, nil, ""},
		{"a command that is too long", func(r *protocol.Request) { r.Command = strings.Repeat("a", 2001) }, nil, "too long"},
		{"control characters", func(r *protocol.Request) { r.Command = "ls\x07" }, nil, "control characters"},
		{"a here-document", func(r *protocol.Request) { r.Command = "cat <<'EOF'\nhello\nEOF" }, nil, ""},
		{"an empty command", func(r *protocol.Request) { r.Command = "" }, nil, "bad request"},
		{"a mode that does not exist", func(r *protocol.Request) { r.Mode = "delete" }, nil, "bad request"},
		{"an exposure that does not exist", func(r *protocol.Request) { r.Expose = []string{"journal"} }, nil, "unknown exposure"},
		{"secrets are allowed", func(r *protocol.Request) { r.Unhide = []string{".env"} }, nil, ""},
		{"a device that does not exist", func(r *protocol.Request) { r.Expose = []string{"device:/dev/nope"} }, nil, "device not found"},
		{"a sure write declared read", func(r *protocol.Request) { r.Command = "kubectl delete pod x" }, nil,
			"declared read, but kubectl delete writes"},
		{"an irreversible change declared write", func(r *protocol.Request) {
			r.Command, r.Mode = "ls && rm -rf x", protocol.ModeWrite
		}, nil, "declared write, but rm is irreversible"},
		{"an irreversible change declared irreversible", func(r *protocol.Request) {
			r.Command, r.Mode = "rm x", protocol.ModeIrreversible
		}, nil, ""},
		{"a probable write declared read is not rejected", func(r *protocol.Request) { r.Command = "echo x > f" }, nil, ""},
		{"a part that the rules cannot read is not rejected", func(r *protocol.Request) { r.Command = "python -c 'import os'" }, nil, ""},
		{"the always-ask list does not reject", func(r *protocol.Request) { r.Command = "sudo ls" }, nil, ""},
		{"no policy", nil, &policy.Rules{}, "no policy"},
		{"a mode that the policy does not allow", func(r *protocol.Request) { r.Mode = protocol.ModeIrreversible },
			narrow(func(r *policy.Rules) {
				r.Request = []policy.Rule{{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}}}
			}), "mode not allowed"},
		{"an exposure that the policy does not allow", func(r *protocol.Request) { r.Expose = []string{"processes"} },
			narrow(func(r *policy.Rules) {
				r.Request = []policy.Rule{{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{}}}
			}), "exposure not allowed"},
		{"an exposure of a kind that the policy allows", func(r *protocol.Request) { r.Expose = []string{"processes"} },
			narrow(func(r *policy.Rules) {
				r.Request = []policy.Rule{{Roles: []string{"admin"}, Modes: []protocol.Mode{protocol.ModeRead}, Expose: []string{"processes"}}}
			}), ""},
	}
	for _, c := range cases {
		w.rules = &policy.Default("dev", w.id.UserRef(), w.id.OrgRef()).Rules
		if c.rules != nil {
			if c.rules.Request == nil && c.name == "no policy" {
				w.rules = nil
			} else {
				w.rules = c.rules
			}
		}
		v, ref := w.verifier().Check(w.request(c.mutate))
		if ref != nil {
			t.Errorf("%s: refused: %v", c.name, ref)
			continue
		}
		if v.Reject != c.want {
			t.Errorf("%s: reject %q, want %q", c.name, v.Reject, c.want)
		}
	}
}

func TestDeviceNode(t *testing.T) {
	for path, want := range map[string]bool{
		"/dev/null": true, "/dev/zero": true, "/dev/nonexistent": false,
		"/etc/passwd": false, "/dev": false, "/dev/pts": false,
	} {
		if got := DeviceNode(path) == nil; got != want {
			t.Errorf("DeviceNode(%q) = %v, want %v", path, got, want)
		}
	}
}

// member is another user of the organization, with a device and a requester.
type member struct {
	chain  *keyring.UserChain
	device *store.KeyPair
	req    *store.KeyPair
}

// addMember adds a member with the role admin to the organization, with one
// device and one requester. The user keyring lists the organization (ADR 0068).
func (w *world) addMember(name string) *member { return w.addUser(name, true) }

// addUser lists a user in the organization. With joined, the user keyring lists the organization
// too. Without it, the user did not join, and does not count as a member (ADR 0068).
func (w *world) addUser(name string, joined bool) *member {
	w.t.Helper()
	st, err := store.Open(privateDir(w.t), true)
	if err != nil {
		w.t.Fatal(err)
	}
	other, err := store.FirstStart(st, name, name+"-laptop")
	if err != nil {
		w.t.Fatal(err)
	}
	m := &member{chain: other.User, device: other.Device, req: newKey(w.t)}
	qpub, qx := m.req.PublicKeys()
	changes := []keyring.UserChange{{Add: "requester",
		Key: protocol.NewSigKey(qpub), Enc: protocol.NewEncKey(qx), Name: name + " sandbox", Proof: prove(w.t, m.req, "requester", m.chain.Pin())}}
	if joined {
		changes = append(changes, keyring.UserChange{Add: "org", Pin: w.id.Org.Pin(), Name: "acme"})
	}
	v, err := m.chain.Propose(m.device.Signer(), changes...)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := m.chain.Append(v); err != nil {
		w.t.Fatal(err)
	}
	w.users[m.chain.Pin()] = m.chain
	ov, err := w.id.Org.Propose(w.id.Device.Signer(), w.id.UserRef(),
		keyring.OrgChange{Add: "member", User: m.chain.Pin(), Name: name, Roles: []string{keyring.RoleAdmin}})
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.id.Org.Append(ov, func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		return testKeys{w}.User(pin, version)
	}); err != nil {
		w.t.Fatal(err)
	}
	return m
}

// requestOf makes a sealed request from a member.
func (w *world) requestOf(m *member, mutate func(*protocol.Request)) *protocol.Sealed {
	return w.requestWith(m.req, w.runner, "dev", func(r *protocol.Request) {
		r.User = protocol.KeyringRef{Pin: m.chain.Pin(), Version: m.chain.Version()}
		if mutate != nil {
			mutate(r)
		}
	})
}

// The user removes the requester. A request that names the version of the user keyring from before the removal
// is refused (ADR 0062).
func TestCheckRefusesARemovedRequesterAtAnOldVersion(t *testing.T) {
	w := newWorld(t)
	old := w.id.User.Version()
	v, err := w.id.User.Propose(w.id.Device.Signer(), keyring.UserChange{Remove: "requester", Key: w.req.SigKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.id.User.Append(v); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{w.id.User.Version(), old} {
		_, ref := w.verifier().Check(w.request(func(r *protocol.Request) { r.User.Version = version }))
		if ref == nil || ref.Code != protocol.ErrUnknownKey {
			t.Errorf("a removed requester that names version %d: %v", version, ref)
		}
	}
}

// The organization lists a user that does not list the organization: the user does not count as a member
// (ADR 0068). It is the same for a user that left. The runner refuses the request, ignores the decision, and
// sends the user no review.
func TestAUserThatDidNotJoinIsNoMember(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	eve := w.addUser("eve", false)
	left := w.addMember("carol")
	v, err := left.chain.Propose(left.device.Signer(), keyring.UserChange{Remove: "org", Pin: w.id.Org.Pin()})
	if err != nil {
		t.Fatal(err)
	}
	if err := left.chain.Append(v); err != nil {
		t.Fatal(err)
	}
	if _, ref := w.verifier().Check(w.requestOf(bob, nil)); ref != nil {
		t.Fatalf("a member: %v", ref)
	}
	for name, m := range map[string]*member{"did not join": eve, "left": left} {
		if _, ref := w.verifier().Check(w.requestOf(m, nil)); ref == nil || ref.Code != protocol.ErrNotMember {
			t.Errorf("%s: %v", name, ref)
		}
	}
	c, _ := w.runnerCore()
	a1, _ := c.HandleRequest(w.request(nil))
	rv, _ := w.openReview(a1.Reviews[0], w.id.Device)
	if len(rv.To) != 2 {
		t.Errorf("the review goes to alice and bob only: %d devices", len(rv.To))
	}
	for _, m := range []*member{eve, left} {
		if res := handle(t, c, w.declineBy(m.device, m.chain, a1.Entry.Hash)); res.Why != "ignored: the user is not a member" {
			t.Errorf("a decision of a user that is no member: %q", res.Why)
		}
	}
}

// A user that decided and then left gets no output (ADR 0068).
func TestAUserThatLeftIsNoDecider(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	c, _ := w.runnerCore()
	decided := []protocol.KeyID{bob.device.KeyID()}
	if xs, err := c.deciderKeys(decided, 10); err != nil || len(xs) == 0 {
		t.Fatalf("a member: %d keys, %v", len(xs), err)
	}
	v, err := bob.chain.Propose(bob.device.Signer(), keyring.UserChange{Remove: "org", Pin: w.id.Org.Pin()})
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.chain.Append(v); err != nil {
		t.Fatal(err)
	}
	if xs, err := c.deciderKeys(decided, 10); err != nil || len(xs) != 0 {
		t.Errorf("a user that left: %d keys, %v", len(xs), err)
	}
}
