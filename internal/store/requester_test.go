package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// privateDir makes a directory with the mode 0700, as the store requires.
func privateDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "rq")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func pin(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

func TestRequesterFile(t *testing.T) {
	dir := privateDir(t)
	if _, err := ReadRequester(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	rf, err := NewRequesterFile(pin("a"), pin("c"), "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteRequester(dir, rf); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRequester(dir)
	if err != nil || *got != *rf {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	// A new write replaces the file.
	rf2, _ := NewRequesterFile(pin("b"), pin("c"), "dev")
	if err := WriteRequester(dir, rf2); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadRequester(dir); got.Env != "dev" {
		t.Fatalf("not replaced: %+v", got)
	}
	// The key and the file are private.
	if fi, _ := os.Stat(filepath.Join(dir, "requester.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}

func TestRequesterFileRefusals(t *testing.T) {
	good := `{"format":"couldyou-v1","pin":"` + string(pin("a")) + `","connect":"` + string(pin("c")) + `","env":"prod"}`
	cases := map[string]string{
		"another format": strings.Replace(good, "couldyou-v1", "couldyou-v2", 1),
		"unknown field":  strings.Replace(good, `"env":"prod"`, `"env":"prod","extra":1`, 1),
		"a name":         strings.Replace(good, `"env":"prod"`, `"env":"prod","name":"x"`, 1),
		"duplicate":      strings.Replace(good, `"env":"prod"`, `"env":"prod","env":"dev"`, 1),
		"bad pin":        strings.Replace(good, string(pin("a")), "sha256:zz", 1),
		"no connect":     strings.Replace(good, `"connect":"`+string(pin("c"))+`",`, "", 1),
		"bad connect":    strings.Replace(good, string(pin("c")), "sha256:zz", 1),
		"empty env":      strings.Replace(good, `"env":"prod"`, `"env":""`, 1),
		"not json":       "nope",
	}
	for name, content := range cases {
		dir := privateDir(t)
		os.WriteFile(filepath.Join(dir, "requester.json"), []byte(content), 0o600)
		if _, err := ReadRequester(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dir := privateDir(t)
	os.WriteFile(filepath.Join(dir, "requester.json"), []byte(good), 0o600)
	if _, err := ReadRequester(dir); err != nil {
		t.Fatalf("good file: %v", err)
	}
	os.Chmod(dir, 0o755)
	if _, err := ReadRequester(dir); err == nil {
		t.Error("a directory that others can read was accepted")
	}
}

func FuzzReadRequester(f *testing.F) {
	f.Add([]byte(`{"format":"couldyou-v1","pin":"sha256:` + strings.Repeat("a", 64) + `","connect":"sha256:` + strings.Repeat("c", 64) + `","env":"prod"}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, b []byte) {
		dir := privateDir(t)
		os.WriteFile(filepath.Join(dir, "requester.json"), b, 0o600)
		r, err := ReadRequester(dir)
		if err == nil && r.Validate() != nil {
			t.Fatal("ReadRequester returned an invalid file")
		}
	})
}

func TestChainCache(t *testing.T) {
	cache := ChainCache{Dir: privateDir(t)}
	s := newStore(t)
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.LoadUserChain(id.User.Pin()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty cache: %v", err)
	}
	if err := cache.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	if err := cache.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	u, err := cache.LoadUserChain(id.User.Pin())
	if err != nil || u.Version() != id.User.Version() {
		t.Fatalf("user chain: %v", err)
	}
	o, err := cache.LoadOrgChain(id.Org.Pin(), func(p protocol.Hash, v int) (*keyring.UserState, error) {
		if p == u.Pin() && u.State(v) != nil {
			return u.State(v), nil
		}
		return nil, keyring.ErrUnknownUser
	})
	if err != nil || o.Version() != 1 {
		t.Fatalf("org chain: %v", err)
	}
	// A shorter chain is not an error: another process was faster. It does
	// not replace the longer chain.
	short, _ := keyring.VerifyUserChain(id.User.Envelopes()[:1])
	if err := cache.SaveUserChain(short); err != nil {
		t.Fatal(err)
	}
	if u, _ := cache.LoadUserChain(id.User.Pin()); u.Version() != 2 {
		t.Errorf("the longer chain was replaced: version %d", u.Version())
	}
	// A bad pin.
	if _, err := cache.LoadUserChain("sha256:zz"); err == nil {
		t.Error("bad pin")
	}
}
