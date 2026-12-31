package login

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// refusal is an answer to a claim that a test scripts.
type refusal struct {
	status           int
	code, text, body string // body: not "": the body of the answer, as it is
}

// fakeServer follows ADR 0046 and ADR 0060. It checks what a real server checks.
type fakeServer struct {
	t         *testing.T
	srv       *httptest.Server
	mu        sync.Mutex
	challenge string
	polls     int
	statuses  []string // the answers to the polls, in order: pending, 429, denied, done...
	loginURL  string   // "": an https URL
	got       *protocol.Login

	known   map[protocol.Hash]bool // the organizations that the server made
	account *keyring.UserChain     // the user keyring of the account: "": the first claim sets it
	refuse  *refusal               // not nil: the answer to every claim
	claims  int                    // the claims that the server read
	body    *protocol.ClaimBody    // the body of the last claim that the server read
}

func newServer(t *testing.T, statuses ...string) *fakeServer {
	f := &fakeServer{t: t, statuses: statuses, known: map[protocol.Hash]bool{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) host() string { return strings.TrimPrefix(f.srv.URL, "https://") }

func (f *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { json.NewEncoder(w).Encode(v) }
	switch {
	case r.Method == "GET" && r.URL.Path == "/v1/challenge":
		b := make([]byte, protocol.ChallengeBytes)
		rand.Read(b)
		f.challenge = hex.EncodeToString(b)
		reply(map[string]any{"challenge": f.challenge, "expires": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
	case r.Method == "POST" && r.URL.Path == "/v1/login":
		var env protocol.Envelope
		raw, _ := io.ReadAll(r.Body)
		if err := protocol.Decode(raw, &env); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		var l protocol.Login
		signers, err := env.Open(&l, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
			var m protocol.Login
			if protocol.Unmarshal(mustPayload(env), &m) != nil || m.KeyID() != k {
				return nil, false
			}
			pub, err := m.Sign.PublicKey()
			return pub, err == nil
		})
		if err != nil || len(signers) != 1 || l.Host != f.host() || l.Challenge != f.challenge {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		f.got = &l
		f.challenge = "" // a challenge is accepted once
		u := f.loginURL
		if u == "" {
			u = "https://" + f.host() + "/login"
		}
		reply(map[string]any{"login": "abc123", "url": u, "code": "BCDF-GHJK", "interval": 1,
			"expires": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)})
	case r.Method == "GET" && r.URL.Path == "/v1/login/abc123":
		s := "pending"
		if f.polls < len(f.statuses) {
			s = f.statuses[f.polls]
		}
		f.polls++
		switch s {
		case "429":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case "done":
			reply(map[string]any{"status": "done", "name": "alice\x1b[31m", "expires": "2027-01-01T00:00:00Z"})
		default:
			reply(map[string]any{"status": s})
		}
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/v1/orgs/"):
		f.claim(w, r)
	default:
		http.NotFound(w, r)
	}
}

// claim makes the checks 1 to 5 of ADR 0060, in order, and answers as the ADR says.
func (f *fakeServer) claim(w http.ResponseWriter, r *http.Request) {
	f.claims++
	fail := func(status int, code, text string) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(protocol.ErrorFrame{Code: code, Text: text})
	}
	if f.refuse != nil && f.refuse.body != "" {
		w.WriteHeader(f.refuse.status)
		io.WriteString(w, f.refuse.body)
		return
	}
	if f.refuse != nil {
		fail(f.refuse.status, f.refuse.code, f.refuse.text)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var b protocol.ClaimBody
	if protocol.Decode(raw, &b) != nil {
		fail(400, protocol.ErrBadRequest, "the body is not a claim")
		return
	}
	f.body = &b
	// The checks 1 and 2: the claim is for this server, and a linked device key signs it.
	if f.got == nil {
		fail(401, protocol.ErrUnknownKey, "no link")
		return
	}
	var c protocol.Claim
	signers, err := b.Claim.Open(&c, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		pub, err := f.got.Sign.PublicKey()
		return pub, err == nil && k == f.got.KeyID()
	})
	if err != nil || len(signers) != 1 || c.Host != f.host() || c.Challenge != f.challenge {
		fail(401, protocol.ErrBadSignature, "the claim is not valid")
		return
	}
	f.challenge = "" // a challenge is accepted once
	user, err := keyring.VerifyUserChain(b.User)
	if err != nil {
		fail(400, protocol.ErrBadRequest, "the user chain does not verify")
		return
	}
	// The check 3: the keyring of the account, and the device in its last version.
	if _, ok := user.Latest().Device(signers[0]); !ok || f.account != nil && f.account.Pin() != user.Pin() {
		fail(401, protocol.ErrUnknownKey, "the account has another keyring")
		return
	}
	// The check 4: version 1, signed by this user, with the pin of the claim and of the URL.
	org, err := keyring.NewOrgChain(b.Org, func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		if s := user.State(version); pin == user.Pin() && s != nil {
			return s, nil
		}
		return nil, keyring.ErrUnknownUser
	})
	if err != nil || c.Pin != org.Pin() || r.URL.Path != "/v1/orgs/"+string(org.Pin()) {
		fail(400, protocol.ErrBadRequest, "version 1 is not valid")
		return
	}
	st := org.Latest()
	if len(st.Members) != 1 || st.Members[0].User != user.Pin() || len(st.Members[0].Excluded) != 0 ||
		len(st.Runners) != 0 || len(st.Advisors) != 0 {
		fail(400, protocol.ErrBadRequest, "version 1 has more than the signer")
		return
	}
	// The check 5, and the end of the claim.
	if f.known[org.Pin()] {
		w.WriteHeader(409)
		return
	}
	if f.account == nil || user.Version() > f.account.Version() {
		f.account = user
	}
	f.known[org.Pin()] = true
	w.WriteHeader(201)
}

func mustPayload(e protocol.Envelope) []byte {
	b, _ := e.Bytes()
	return b
}

func newIdentity(t *testing.T) string {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.FirstStart(st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	return dir
}

func run(t *testing.T, f *fakeServer, dir string) (string, error) {
	var out bytes.Buffer
	err := Run(context.Background(), Options{DataDir: dir, Server: f.host(), Client: f.srv.Client(), Out: &out,
		Sleep: func(context.Context, time.Duration) error { return nil }})
	return out.String(), err
}

func TestLogin(t *testing.T) {
	f := newServer(t, "pending", "429", "done")
	dir := newIdentity(t)
	out, err := run(t, f, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://" + f.host() + "/login", "BCDF-GHJK", "laptop", "linked to the account alice?[31m until 2027-01-01 00:00 UTC"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output has no %q:\n%s", want, out)
		}
	}
	if f.polls != 3 {
		t.Errorf("%d polls", f.polls)
	}
	if f.got == nil || f.got.Name != "laptop" || f.got.Host != f.host() {
		t.Errorf("the server got %+v", f.got)
	}
	// The key digits on the screen are the first 16 of the key id.
	st, _ := store.Open(dir, false)
	id, _ := store.LoadIdentity(st)
	if d := strings.TrimPrefix(string(id.Device.KeyID()), "mldsa44:")[:16]; !strings.Contains(out, d) {
		t.Errorf("no key digits %s in:\n%s", d, out)
	}
	// The claim: the server made the personal organization, with the checks of ADR 0060.
	if !f.known[id.Org.Pin()] || f.account == nil || f.account.Pin() != id.User.Pin() ||
		!strings.Contains(out, "The server knows your personal organization.") {
		t.Errorf("the personal organization is not known: %v\n%s", f.known, out)
	}
	// The messages of the body have the types of the protocol, not the type of another message.
	if f.body.Claim.PayloadType != protocol.TypeClaim || f.body.Org.PayloadType != keyring.TypeOrgKeyring {
		t.Errorf("the body has the types %q and %q", f.body.Claim.PayloadType, f.body.Org.PayloadType)
	}
}

// The personal organization has more than one version: the claim sends version 1 only, and
// the whole user chain.
func TestClaimSendsVersionOne(t *testing.T) {
	f := newServer(t, "done")
	dir := newIdentity(t)
	st, _ := store.Open(dir, false)
	id, _ := store.LoadIdentity(st)
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	if id.Org.Version() < 2 || id.User.Version() < 2 {
		t.Fatalf("organization version %d, user version %d", id.Org.Version(), id.User.Version())
	}
	if _, err := run(t, f, dir); err != nil {
		t.Fatal(err)
	}
	first, err := id.Org.Envelopes()[0].Hash()
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.body.Org.Hash()
	if err != nil || got != first || !f.known[id.Org.Pin()] || len(f.body.User) != id.User.Version() {
		t.Errorf("version 1: %v %v, known %v, %d user versions", got == first, err, f.known, len(f.body.User))
	}
}

// A second login sends the claim again. The server answers 409, and the login goes on.
func TestClaimAgain(t *testing.T) {
	f := newServer(t, "done", "done")
	dir := newIdentity(t)
	for i := 0; i < 2; i++ {
		f.polls = 0
		out, err := run(t, f, dir)
		if err != nil || !strings.Contains(out, "The server knows your personal organization.") {
			t.Fatalf("login %d: %v\n%s", i+1, err, out)
		}
	}
	if f.claims != 2 || len(f.known) != 1 {
		t.Errorf("%d claims, %d organizations", f.claims, len(f.known))
	}
}

// The account has the user keyring of another machine: the claim gets unknown-key, and the
// client says what to do (design 5.10).
func TestClaimOfAnotherKeyring(t *testing.T) {
	f := newServer(t, "done")
	other := newIdentity(t)
	st, _ := store.Open(other, false)
	id, _ := store.LoadIdentity(st)
	f.account = id.User
	_, err := run(t, f, newIdentity(t))
	if err == nil || !strings.Contains(err.Error(), "pasteless invite --device") ||
		!strings.Contains(err.Error(), "pasteless join") || len(f.known) != 0 {
		t.Errorf("%v, %d organizations", err, len(f.known))
	}
}

func TestClaimRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		r    refusal
		want string
	}{
		{"a refusal by a rule", refusal{403, protocol.ErrForbidden, "the plan has one organization\x1b[31m", ""}, "refused the personal organization: the plan has one organization?[31m"},
		{"a login that expired", refusal{401, protocol.ErrLoginExpired, "x", ""}, "the login expired: run pasteless login again"},
		{"a bad signature", refusal{401, protocol.ErrBadSignature, "x", ""}, "HTTP 401 (bad-signature)"},
		{"a body that is not valid", refusal{400, protocol.ErrBadRequest, "x", ""}, "HTTP 400 (bad-request)"},
		{"a code with a control character", refusal{418, "te\napot", "x", ""}, "HTTP 418 (te?apot)"},
		{"a server that does not know the call", refusal{404, "", "", ""}, "HTTP 404"},
	} {
		f := newServer(t, "done")
		f.refuse = &c.r
		_, err := run(t, f, newIdentity(t))
		if err == nil || !strings.Contains(err.Error(), c.want) || len(f.known) != 0 {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The answer to a claim is not an error frame: the client shows the status only.
func TestClaimAnswerIsNotAnErrorFrame(t *testing.T) {
	f := newServer(t, "done")
	f.refuse = &refusal{status: 403, body: `<script>secret text</script>`}
	_, err := run(t, f, newIdentity(t))
	if err == nil || strings.Contains(err.Error(), "secret text") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("%v", err)
	}
}

// ClaimOrg claims a second organization of the device (ADR 0067). The server answers 201 and then 409,
// and the client takes both. A refusal of a rule of the server is ErrRefused. Any other answer is not.
func TestClaimOrg(t *testing.T) {
	f := newServer(t, "done")
	dir := newIdentity(t)
	if _, err := run(t, f, dir); err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(dir, false)
	id, _ := store.LoadIdentity(st)
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	org, err := keyring.NewOrgChain(v1, func(pin protocol.Hash, v int) (*keyring.UserState, error) {
		if s := id.User.State(v); s != nil && pin == id.User.Pin() {
			return s, nil
		}
		return nil, keyring.ErrUnknownUser
	})
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Server: f.host(), Client: f.srv.Client()}
	for i := range 2 {
		if err := ClaimOrg(context.Background(), opt, id, org); err != nil {
			t.Fatalf("claim %d: %v", i, err)
		}
	}
	if !f.known[org.Pin()] || len(f.known) != 2 {
		t.Errorf("the server knows %d organizations", len(f.known))
	}
	for _, c := range []struct {
		name    string
		r       refusal
		refused bool
	}{
		{"a rule of the server", refusal{403, protocol.ErrForbidden, "one organization", ""}, true},
		{"a forbidden with no frame", refusal{status: 403, body: "no"}, true},
		{"a body that is not valid", refusal{400, protocol.ErrBadRequest, "x", ""}, true},
		{"a login that expired", refusal{401, protocol.ErrLoginExpired, "x", ""}, false},
		{"a server that fails", refusal{500, "internal", "x", ""}, false},
	} {
		f.refuse = &c.r
		err := ClaimOrg(context.Background(), opt, id, org)
		if err == nil || errors.Is(err, ErrRefused) != c.refused {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
