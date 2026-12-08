package login

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// fakeServer follows ADR 0046. It checks what a real server checks.
type fakeServer struct {
	t         *testing.T
	srv       *httptest.Server
	mu        sync.Mutex
	challenge string
	polls     int
	statuses  []string // the answers to the polls, in order: pending, 429, denied, done...
	loginURL  string   // "": an https URL
	got       *protocol.Login
}

func newServer(t *testing.T, statuses ...string) *fakeServer {
	f := &fakeServer{t: t, statuses: statuses}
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
	default:
		http.NotFound(w, r)
	}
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
}

func TestLoginEnds(t *testing.T) {
	for status, want := range map[string]string{"denied": "denied", "expired": "expired", "weird": "unknown login status"} {
		f := newServer(t, status)
		_, err := run(t, f, newIdentity(t))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", status, err)
		}
	}
}

func TestLoginRefusesAPageThatIsNotHTTPS(t *testing.T) {
	f := newServer(t, "done")
	f.loginURL = "http://example.org/login"
	out, err := run(t, f, newIdentity(t))
	if err == nil || strings.Contains(out, "example.org") || f.polls != 0 {
		t.Fatalf("%v, polls %d, output %q", err, f.polls, out)
	}
}

func TestLoginServerErrors(t *testing.T) {
	dir := newIdentity(t)
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "<script>secret text</script>", 500)
	}))
	defer bad.Close()
	var out bytes.Buffer
	err := Run(context.Background(), Options{DataDir: dir, Server: strings.TrimPrefix(bad.URL, "https://"),
		Client: bad.Client(), Out: &out})
	if err == nil || strings.Contains(err.Error(), "secret text") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("%v", err)
	}
	// An answer with an unknown field.
	odd := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"challenge":"x","expires":"2027-01-01T00:00:00Z","token":"t"}`)
	}))
	defer odd.Close()
	err = Run(context.Background(), Options{DataDir: dir, Server: strings.TrimPrefix(odd.URL, "https://"),
		Client: odd.Client(), Out: &out})
	if err == nil || !strings.Contains(err.Error(), "bad answer") {
		t.Errorf("%v", err)
	}
}

func TestLoginNeedsAKeyring(t *testing.T) {
	f := newServer(t)
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	_, err := run(t, f, dir)
	if err == nil || f.challenge != "" {
		t.Errorf("%v", err)
	}
}
