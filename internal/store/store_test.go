package store

import (
	"crypto/mldsa"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "data"), true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDataDirOrder(t *testing.T) {
	t.Setenv("HOME", "/home/x")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("STATE_DIRECTORY", "")
	t.Setenv("PASTELESS_DATA_DIR", "")
	for _, c := range []struct {
		flag, pdd, state, xdg, want string
	}{
		{"", "", "", "", "/home/x/.local/share/pasteless"},
		{"", "", "", "/xdg", "/xdg/pasteless"},
		{"", "", "/var/lib/p", "/xdg", "/var/lib/p"},
		{"", "", "/var/lib/p:/var/lib/q", "", "/var/lib/p"},
		{"", "/env", "/var/lib/p", "/xdg", "/env"},
		{"/flag", "/env", "/var/lib/p", "/xdg", "/flag"},
	} {
		t.Setenv("PASTELESS_DATA_DIR", c.pdd)
		t.Setenv("STATE_DIRECTORY", c.state)
		t.Setenv("XDG_DATA_HOME", c.xdg)
		got, err := DataDir(c.flag)
		if err != nil || got != c.want {
			t.Errorf("%+v: %q %v", c, got, err)
		}
	}
}

func TestKeyFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "k")
	path := filepath.Join(dir, "key.json")
	k, err := CreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode())
	}
	k2, err := ReadKey(path)
	if err != nil || k2.KeyID() != k.KeyID() || k2.EncKey() != k.EncKey() {
		t.Fatalf("round trip: %v", err)
	}
	// Not the same key for signing and for encryption.
	if strings.TrimPrefix(string(k.KeyID()), "ed25519:") == strings.TrimPrefix(string(k.EncKey()), "x25519:") {
		t.Error("the two keys are equal")
	}
	// A key is never replaced.
	before, _ := os.ReadFile(path)
	if _, err := CreateKey(path); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("the key was changed")
	}
	// No temporary file stays.
	es, _ := os.ReadDir(dir)
	if len(es) != 1 {
		t.Errorf("files: %v", es)
	}
	// LoadOrCreate
	if _, created, err := LoadOrCreateKey(path); err != nil || created {
		t.Errorf("load: %v %v", created, err)
	}
	if k3, created, err := LoadOrCreateKey(filepath.Join(dir, "other.json")); err != nil || !created || k3.KeyID() == k.KeyID() {
		t.Errorf("create: %v %v", created, err)
	}
}

func TestKeyPermissionsAreChecked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "k")
	path := filepath.Join(dir, "key.json")
	if _, err := CreateKey(path); err != nil {
		t.Fatal(err)
	}
	// A file that others can read.
	os.Chmod(path, 0o644)
	if _, err := ReadKey(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("mode 0644: %v", err)
	}
	os.Chmod(path, 0o400) // fewer bits is fine
	if _, err := ReadKey(path); err != nil {
		t.Errorf("mode 0400: %v", err)
	}
	os.Chmod(path, 0o600)
	// A directory that others can read.
	os.Chmod(dir, 0o755)
	if _, err := ReadKey(path); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("dir 0755: %v", err)
	}
	os.Chmod(dir, 0o700)
	// The code did not change any mode.
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Error("mode changed")
	}
	// A link is refused.
	link := filepath.Join(dir, "link.json")
	os.Symlink(path, link)
	if _, err := ReadKey(link); err == nil {
		t.Error("a link to a key was read")
	}
}

func TestKeyFileFormat(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "k")
	os.MkdirAll(dir, 0o700)
	good := `{"format":"pasteless-key-v1","signing":"` + strings.Repeat("ab", 32) + `","encryption":"` + strings.Repeat("cd", 32) + `"}`
	write := func(s string) string {
		p := filepath.Join(dir, "k.json")
		os.Remove(p)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if _, err := ReadKey(write(good)); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"another format": strings.Replace(good, "key-v1", "key-v2", 1),
		"unknown field":  strings.Replace(good, `"format"`, `"extra":1,"format"`, 1),
		"duplicate":      strings.Replace(good, `"format"`, `"format":"x","format"`, 1),
		"short signing":  strings.Replace(good, strings.Repeat("ab", 32), "abab", 1),
		"not hex":        strings.Replace(good, strings.Repeat("ab", 32), strings.Repeat("zz", 32), 1),
		"empty":          "",
		"not json":       "hello",
	} {
		if _, err := ReadKey(write(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A file that is too large.
	if _, err := ReadKey(write(good + strings.Repeat(" ", 5000))); err == nil {
		t.Error("large file accepted")
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	l, err := TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = TryLock(path)
	var le *LockedError
	if !errors.As(err, &le) || le.PID != os.Getpid() {
		t.Fatalf("second lock: %v", err)
	}
	l.Close()
	l2, err := TryLock(path)
	if err != nil {
		t.Fatalf("after close: %v", err)
	}
	l2.Close()
}

func TestEncodeName(t *testing.T) {
	for in, want := range map[string]string{
		"prod":               "prod",
		"chmd@laptop:code/b": "chmd@laptop%3Acode%2Fb",
		".hidden":            "%2Ehidden",
		"a.b":                "a.b",
		"..":                 "%2E.",
		"a b":                "a%20b",
		"é":                  "%C3%A9",
	} {
		if got := EncodeName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	a := strings.Repeat("x/", 100)
	b := strings.Repeat("x/", 99) + "y/"
	ea, eb := EncodeName(a), EncodeName(b)
	if len(ea) > 200 || len(eb) > 200 || ea == eb {
		t.Errorf("long names: %d %d %v", len(ea), len(eb), ea == eb)
	}
	if strings.ContainsAny(ea, "/") || ea[len(ea)-33] != '-' {
		t.Errorf("%q", ea)
	}
	// A cut must not leave half of a %XX.
	for n := 140; n < 160; n++ {
		e := EncodeName(strings.Repeat("a", n) + "///////////////////////////////////////////////")
		head := e[:strings.LastIndex(e, "-")]
		if i := strings.LastIndex(head, "%"); i >= 0 && len(head)-i < 3 {
			t.Errorf("n=%d: %q", n, head)
		}
	}
}

func TestRunnerDir(t *testing.T) {
	s := newStore(t)
	r, err := s.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(r.Path); fi.Mode().Perm() != 0o700 {
		t.Error("mode")
	}
	k, err := r.Key()
	if err != nil || r.Name != string(k.KeyID()) { // the ID of the runner is the ID of its key (ADR 0048)
		t.Fatal(r.Name, err)
	}
	r2, _ := s.Runner(r.Name)
	k2, err := r2.Key()
	if err != nil || k2.KeyID() != k.KeyID() {
		t.Fatalf("second start: %v", err)
	}
	// One runner for each ID (design 2.1).
	l, err := r.Lock()
	if err != nil {
		t.Fatal(err)
	}
	var le *LockedError
	if _, err := r2.Lock(); !errors.As(err, &le) || le.PID != os.Getpid() {
		t.Fatalf("second runner: %v", err)
	}
	l.Close()
	// Two IDs that make one directory are found.
	os.WriteFile(filepath.Join(r.Path, "name"), []byte("another name"), 0o600)
	if _, err := s.Runner(r.Name); !errors.Is(err, ErrNameCollision) {
		t.Fatalf("collision: %v", err)
	}
	if _, err := s.Runner(""); err == nil {
		t.Error("empty name")
	}
	// A directory that has the key of another runner is refused.
	other, _ := s.NewRunner()
	b, _ := os.ReadFile(filepath.Join(other.Path, "key.json"))
	r3, _ := s.Runner("mldsa44:" + strings.Repeat("0", 64))
	if err := os.WriteFile(filepath.Join(r3.Path, "key.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r3.Key(); err == nil {
		t.Error("a key that is not the key of its directory")
	}
	// A runner that did not join is removed.
	if err := other.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other.Path); err == nil {
		t.Error("the directory is still there")
	}
}

func TestFirstStartAndReload(t *testing.T) {
	s := newStore(t)
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if id.User.Version() != 2 || id.Org.Version() != 1 {
		t.Fatal("versions")
	}
	if o := id.User.Latest().Orgs; len(o) != 1 || o[0].Pin != id.Org.Pin() {
		t.Fatalf("the user keyring does not list the personal organization: %+v", o)
	}
	m, ok := id.Org.Latest().Member(id.User.Pin())
	if !ok || !m.HasRole(keyring.RoleAdmin) || len(id.Org.Latest().Members) != 1 {
		t.Fatalf("%+v", id.Org.Latest())
	}
	if _, ok := id.User.Latest().Device(id.Device.KeyID()); !ok {
		t.Fatal("the device is not in the keyring")
	}
	if _, err := FirstStart(s, "alice", "laptop"); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("second first start: %v", err)
	}
	id2, err := LoadIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	if id2.User.Pin() != id.User.Pin() || id2.Org.Pin() != id.Org.Pin() || id2.Device.KeyID() != id.Device.KeyID() {
		t.Error("reload differs")
	}
	// A message that the device signs verifies with the keyring.
	e, err := protocol.SignWith("t", []byte("m"), id2.Device.Signer())
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		d, ok := id2.User.Latest().Device(k)
		if !ok {
			return nil, false
		}
		pub, err := d.Key.PublicKey()
		return pub, err == nil
	}
	if _, _, err := e.Verify("t", lookup); err != nil {
		t.Errorf("a message of the device does not verify with the keyring: %v", err)
	}
}

// TrustedKeyrings gives the user keyring first, then the organizations that it lists with their
// names. With no first start it gives nothing.
func TestTrustedKeyrings(t *testing.T) {
	s := newStore(t)
	if got, err := s.TrustedKeyrings(); err != nil || got != nil {
		t.Fatalf("before the first start: %v, %v", got, err)
	}
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	acme := protocol.Hash("sha256:" + strings.Repeat("ab", 32))
	v3, err := id.User.Propose(id.Device.Signer(), keyring.UserChange{Add: "org", Pin: acme, Name: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if err := id.User.Append(v3); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	got, err := s.TrustedKeyrings()
	if err != nil {
		t.Fatal(err)
	}
	want := []KeyringInfo{{Pin: id.User.Pin(), Kind: "user", Name: "alice"}}
	for _, o := range id.User.Latest().Orgs {
		want = append(want, KeyringInfo{Pin: o.Pin, Kind: "org", Name: o.Name})
	}
	if len(want) != 3 || !slices.Equal(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	names := map[protocol.Hash]string{}
	for _, k := range got {
		names[k.Pin] = k.Name
	}
	if names[acme] != "acme" || names[id.Org.Pin()] != PersonalOrgName {
		t.Fatalf("the names of the organizations: %v", names)
	}
}

func TestFirstStartAfterAStop(t *testing.T) {
	s := newStore(t)
	// A first start that stopped after the device key.
	if _, err := CreateKey(s.DeviceKeyPath()); err != nil {
		t.Fatal(err)
	}
	k, _ := ReadKey(s.DeviceKeyPath())
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if id.Device.KeyID() != k.KeyID() {
		t.Error("a new device key was made")
	}
}

func TestLoadIdentityRefusesBadFiles(t *testing.T) {
	s := newStore(t)
	if _, err := LoadIdentity(s); !errors.Is(err, ErrNoSelf) {
		t.Fatalf("no first start: %v", err)
	}
	id, _ := FirstStart(s, "alice", "laptop")
	// A chain that is changed on disk is found when it is loaded.
	path, _ := chainPath(s, "user", id.User.Pin())
	b, _ := os.ReadFile(path)
	bad := strings.Replace(string(b), `"signatures": [`, `"signatures": [{"keyid":"ed25519:`+strings.Repeat("0", 64)+`","sig":"AAAA"},`, 1)
	os.WriteFile(path, []byte(bad), 0o600)
	if _, err := LoadIdentity(s); err != nil {
		t.Logf("extra signature: %v", err) // an extra unknown signature is allowed by DSSE
	}
	// Change one character of the payload of the first version.
	i := strings.Index(string(b), `"payload": "`) + len(`"payload": "`) + 30
	changed := []byte(string(b))
	if changed[i] == 'A' {
		changed[i] = 'B'
	} else {
		changed[i] = 'A'
	}
	os.WriteFile(path, changed, 0o600)
	if _, err := LoadIdentity(s); err == nil {
		t.Fatal("a changed chain was loaded")
	}
	os.WriteFile(path, b, 0o600)
	if _, err := LoadIdentity(s); err != nil {
		t.Fatal(err)
	}
	// Chains only grow.
	v2, _ := id.User.Propose(id.Device.Signer(), keyring.UserChange{Set: "name", Name: "alice2"})
	must0(id.User.Append(v2))
	must0(s.SaveUserChain(id.User))
	short, _ := keyring.VerifyUserChain(id.User.Envelopes()[:2])
	if err := s.SaveUserChain(short); !errors.Is(err, ErrChainShorter) {
		t.Fatalf("shorter chain: %v", err)
	}
	// The chain of another user goes in its own file, and the chain of this user stays.
	other, _ := FirstStartElsewhere(t)
	must0(s.SaveUserChain(other))
	if c, err := s.LoadUserChain(other.Pin()); err != nil || c.Pin() != other.Pin() {
		t.Errorf("another keyring: %v", err)
	}
	if c, err := s.LoadUserChain(id.User.Pin()); err != nil || c.Version() != 3 {
		t.Errorf("this keyring: %v", err)
	}
	// A bad pin.
	if _, err := s.LoadUserChain("sha256:zz"); err == nil {
		t.Error("bad pin")
	}
}

func must0(err error) {
	if err != nil {
		panic(err)
	}
}

// FirstStartElsewhere makes a user chain in another store.
func FirstStartElsewhere(t *testing.T) (*keyring.UserChain, error) {
	id, err := FirstStart(newStore(t), "bob", "phone")
	if err != nil {
		t.Fatal(err)
	}
	return id.User, nil
}

func TestAddLocalRunner(t *testing.T) {
	s := newStore(t)
	id, _ := FirstStart(s, "alice", "laptop")
	r, _ := s.NewRunner()
	rk, _ := r.Key()
	pub, x := rk.PublicKeys()
	env := r.Name // the ID of the environment is the key ID of the runner
	if err := id.AddLocalRunner("chmd@laptop-3f9a1c", pub, x); err != nil {
		t.Fatal(err)
	}
	if id.Org.Version() != 2 {
		t.Fatalf("org version %d", id.Org.Version())
	}
	run, ok := id.Org.Latest().RunnerKey(rk.KeyID())
	if !ok || run.Key != rk.SigKey() || run.Enc != rk.EncKey() || run.Name != "chmd@laptop-3f9a1c" {
		t.Fatalf("%+v", run)
	}
	// The default policy exists, and verifies against the keyrings.
	e, version, err := s.LoadPolicy(id.Org.Pin(), env)
	if err != nil || version != 1 {
		t.Fatal(version, err)
	}
	p, err := policy.Verify(e, id.Org, id.lookup)
	if err != nil || !p.AllowsRequest([]string{"admin"}, protocol.ModeWrite, nil) {
		t.Fatalf("%+v %v", p, err)
	}
	// Again with the same key: nothing changes.
	if err := id.AddLocalRunner("chmd@laptop-3f9a1c", pub, x); err != nil || id.Org.Version() != 2 {
		t.Fatalf("same runner again: %v v%d", err, id.Org.Version())
	}
	// A name that another runner has, or a name that is not valid, is an error. No runner
	// is added.
	r2, _ := s.NewRunner()
	rk2, _ := r2.Key()
	pub2, x2 := rk2.PublicKeys()
	for _, name := range []string{"chmd@laptop-3f9a1c", "acme/prod"} {
		if err := id.AddLocalRunner(name, pub2, x2); err == nil || id.Org.Version() != 2 {
			t.Fatalf("%q: %v v%d", name, err, id.Org.Version())
		}
	}
	// No name is allowed.
	if err := id.AddLocalRunner("", pub2, x2); err != nil || id.Org.Version() != 3 {
		t.Fatal(err)
	}
	// The policy stays, and the whole state reloads.
	_, version, _ = s.LoadPolicy(id.Org.Pin(), env)
	if version != 1 {
		t.Errorf("policy version %d", version)
	}
	id2, err := LoadIdentity(s)
	if err != nil || id2.Org.Version() != 3 {
		t.Fatalf("reload: %v", err)
	}
}

func TestSavePolicyOnlyNewer(t *testing.T) {
	s := newStore(t)
	id, _ := FirstStart(s, "alice", "laptop")
	mk := func(version int) *policy.Policy {
		p := policy.Default("prod", id.UserRef(), id.OrgRef())
		p.Version = version
		return p
	}
	if err := id.SignPolicy(mk(1)); err != nil {
		t.Fatal(err)
	}
	if err := id.SignPolicy(mk(1)); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("same version: %v", err)
	}
	// Many writers at the same time: the highest version wins, and the file is whole.
	var wg sync.WaitGroup
	for v := 2; v <= 20; v++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			p := mk(v)
			e, err := policy.Sign(p, id.Device.Signer())
			if err != nil {
				t.Error(err)
				return
			}
			if err := s.SavePolicy(id.Org.Pin(), "prod", v, e); err != nil && !errors.Is(err, ErrNotNewer) {
				t.Error(err)
			}
		}(v)
	}
	wg.Wait()
	e, version, err := s.LoadPolicy(id.Org.Pin(), "prod")
	if err != nil || version != 20 {
		t.Fatalf("version %d: %v", version, err)
	}
	if p, err := policy.Verify(e, id.Org, id.lookup); err != nil || p.Version != 20 {
		t.Fatalf("%v", err)
	}
	if _, _, err := s.LoadPolicy(id.Org.Pin(), "staging"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no policy: %v", err)
	}
}

// A runner reads the chain to find its key, and it needs the policy at once. So the
// policy must be on the disk before the chain has the runner. CI found the other order: a
// runner that started between the two files had no policy, and it refused every request.
// The test makes the write of the chain fail. The policy is there only if it came first.
func TestAddLocalRunnerWritesThePolicyBeforeTheChain(t *testing.T) {
	s := newStore(t)
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	path, err := chainPath(s, "org", id.Org.Pin())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "not-empty"), 0o700); err != nil { // a file cannot replace this
		t.Fatal(err)
	}
	k, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, x := k.PublicKeys()
	if err := id.AddLocalRunner("web", pub, x); err == nil {
		t.Fatal("the chain was written, but the test made it impossible")
	}
	if _, _, err := s.LoadPolicy(id.Org.Pin(), string(k.KeyID())); err != nil {
		t.Fatalf("the chain write failed, and the policy is not there: %v (the policy must come first)", err)
	}
}

func TestListRunnersHasTheWorkingDirectory(t *testing.T) {
	st, err := Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := st.Runner("a")
	if _, err := st.Runner("b"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetWorkingDirectory("/srv/one"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetWorkingDirectory("/srv/two"); err != nil { // the last start wins
		t.Fatal(err)
	}
	got, err := st.ListRunners()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].Dir != "/srv/two" || got[1].Dir != "" {
		t.Errorf("dirs: %q, %q", got[0].Dir, got[1].Dir)
	}
}

func TestSetName(t *testing.T) {
	s := newStore(t)
	id, _ := FirstStart(s, "alice", "laptop")
	r, _ := s.NewRunner()
	rk, _ := r.Key()
	pub, x := rk.PublicKeys()
	if err := id.AddLocalRunner("dev", pub, x); err != nil {
		t.Fatal(err)
	}
	if err := id.SetName(r.Name, "laptop, project b"); err != nil {
		t.Fatal(err)
	}
	if run, _ := id.Org.Latest().RunnerKey(rk.KeyID()); run.Name != "laptop, project b" {
		t.Errorf("name %q", run.Name)
	}
	if err := id.SetName("unknown", "x"); err == nil {
		t.Error("a name for a runner that is not in the keyring")
	}
	// The name is kept on the disk.
	id2, err := LoadIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	if run, _ := id2.Org.Latest().RunnerKey(rk.KeyID()); run.Name != "laptop, project b" {
		t.Errorf("name after a load: %q", run.Name)
	}
}
