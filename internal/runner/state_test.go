package runner

import (
	"crypto/ecdh"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// privateDir makes a directory with the mode 0700, as the store requires.
func privateDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "rn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func newKey(t testing.TB) *store.KeyPair {
	t.Helper()
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testRef(c string) protocol.KeyringRef {
	return protocol.KeyringRef{Pin: protocol.Hash("sha256:" + strings.Repeat(c, 64)), Version: 1}
}

// signedRequest makes a signed request. n changes the nonce.
func signedRequest(t testing.TB, signer *store.KeyPair, runner protocol.KeyID, env, command string, n int) protocol.Envelope {
	t.Helper()
	req := &protocol.Request{To: runner, Env: env, Command: command, Mode: protocol.ModeRead, Why: "a test",
		Secrets: []string{}, Expose: []string{}, Nonce: strings.Repeat("0", 31) + string(rune('a'+n)),
		User: testRef("a")}
	e, err := protocol.SignMessage(req, signer.Signer())
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sealedStatus(t testing.TB, to *store.KeyPair, signer *store.KeyPair, id string) *protocol.Sealed {
	t.Helper()
	exit := 0
	st := &protocol.Status{ID: id, Request: testRef("b").Pin, To: to.KeyID(), Status: protocol.StatusDone,
		Exit: &exit, Flags: []string{}, Org: testRef("c")}
	e, err := protocol.SignMessage(st, signer.Signer())
	if err != nil {
		t.Fatal(err)
	}
	_, x := to.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedStatus, "prod", []*ecdh.PublicKey{x}, e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStateAddAndReopen(t *testing.T) {
	dir := privateDir(t)
	runner, req := newKey(t), newKey(t)
	s, err := OpenState(dir, "prod")
	if err != nil {
		t.Fatal(err)
	}
	e1 := signedRequest(t, req, runner.KeyID(), "prod", "ls", 1)
	e2 := signedRequest(t, req, runner.KeyID(), "prod", "ls", 2)
	a, fresh, err := s.Add(e1, req.X25519ID())
	if err != nil || !fresh || a.ID != "prod:1" {
		t.Fatalf("first: %+v %v %v", a, fresh, err)
	}
	// The same bytes get the same ID, and nothing new is written.
	again, fresh, err := s.Add(e1, req.X25519ID())
	if err != nil || fresh || again != a {
		t.Fatalf("again: %+v %v %v", again, fresh, err)
	}
	b, _, err := s.Add(e2, req.X25519ID())
	if err != nil || b.ID != "prod:2" {
		t.Fatalf("second: %+v %v", b, err)
	}
	if got, ok := s.ByID("prod:2"); !ok || got != b {
		t.Error("ByID")
	}
	if got, ok := s.ByHash(a.Hash); !ok || got != a {
		t.Error("ByHash")
	}
	// The first request gets a final status.
	st := sealedStatus(t, req, runner, "prod:1")
	if ok, err := s.SetFinal(a, st); err != nil || !ok {
		t.Fatalf("SetFinal: %v %v", ok, err)
	}
	if ok, _ := s.SetFinal(a, st); ok {
		t.Error("a second final status replaced the first")
	}
	if open := s.Open(); len(open) != 1 || open[0].ID != "prod:2" {
		t.Fatalf("open: %+v", open)
	}

	// After a restart: the same IDs, the same statuses, and the next ID is new.
	s2, err := OpenState(dir, "prod")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.ByHash(a.Hash)
	if !ok || got.ID != "prod:1" || got.Final == nil {
		t.Fatalf("reopened first: %+v", got)
	}
	if got, ok := s2.ByHash(b.Hash); !ok || got.Final != nil {
		t.Fatalf("reopened second: %+v", got)
	}
	third := signedRequest(t, req, runner.KeyID(), "prod", "ls", 3)
	c, _, err := s2.Add(third, req.X25519ID())
	if err != nil || c.ID != "prod:3" {
		t.Fatalf("third: %+v %v", c, err)
	}
	// Files are private.
	for _, p := range []string{"requests/1.json", "status/1.json"} {
		fi, err := os.Stat(filepath.Join(dir, p))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
}

func TestStateRefusesDamagedFiles(t *testing.T) {
	runner, req := newKey(t), newKey(t)
	make := func(t *testing.T) (string, *Entry) {
		dir := privateDir(t)
		s, _ := OpenState(dir, "prod")
		e, _, err := s.Add(signedRequest(t, req, runner.KeyID(), "prod", "ls", 1), req.X25519ID())
		if err != nil {
			t.Fatal(err)
		}
		return dir, e
	}
	cases := map[string]func(dir string){
		"not json": func(dir string) { os.WriteFile(filepath.Join(dir, "requests", "1.json"), []byte("nope"), 0o600) },
		"a stray file": func(dir string) {
			os.WriteFile(filepath.Join(dir, "requests", "x.json"), []byte("{}"), 0o600)
		},
		"a number with a zero": func(dir string) {
			os.Rename(filepath.Join(dir, "requests", "1.json"), filepath.Join(dir, "requests", "01.json"))
		},
		"another environment": nil,
		"a bad status": func(dir string) {
			os.WriteFile(filepath.Join(dir, "status", "1.json"), []byte("nope"), 0o600)
		},
	}
	for name, damage := range cases {
		dir, _ := make(t)
		if damage == nil {
			if _, err := OpenState(dir, "staging"); !errors.Is(err, ErrDamaged) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		damage(dir)
		if _, err := OpenState(dir, "prod"); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBlobs(t *testing.T) {
	dir := privateDir(t)
	req := newKey(t)
	s, _ := OpenState(dir, "prod")
	_, x := req.PublicKeys()
	b, err := protocol.Seal(protocol.SealedBlob, "prod", []*ecdh.PublicKey{x}, []byte("output"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.PutBlob(b)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Blob(h)
	if !ok {
		t.Fatal("blob not found")
	}
	if plain, err := got.Open(req.Opener()); err != nil || string(plain) != "output" {
		t.Fatalf("%q %v", plain, err)
	}
	if _, ok := s.Blob(protocol.Hash("sha256:" + strings.Repeat("0", 64))); ok {
		t.Error("a blob that does not exist was found")
	}
	if _, ok := s.Blob("nonsense"); ok {
		t.Error("a bad hash was accepted")
	}
	// A blob file with other content than its name says is refused.
	other, _ := protocol.Seal(protocol.SealedBlob, "prod", []*ecdh.PublicKey{x}, []byte("other"))
	line, _ := other.Line()
	os.WriteFile(filepath.Join(dir, "blobs", strings.TrimPrefix(string(h), "sha256:")), line, 0o600)
	if _, ok := s.Blob(h); ok {
		t.Error("a blob with the wrong content was returned")
	}
}
