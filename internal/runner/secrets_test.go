package runner

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/protocol"
)

// secretsWorld is a runner with a working directory that has a .env file and a home directory
// that has a hidden directory.
type secretsWorld struct {
	w         *world
	c         *Core
	ex        *fakeExec
	dir, home string
	env, kube string
}

func newSecretsWorld(t *testing.T) *secretsWorld {
	t.Helper()
	w := newWorld(t)
	c, ex := w.runnerCore()
	s := &secretsWorld{w: w, c: c, ex: ex, dir: t.TempDir(), home: t.TempDir()}
	s.env = filepath.Join(s.dir, ".env")
	s.kube = filepath.Join(s.home, ".kube")
	os.WriteFile(s.env, []byte("DB_HOST=localhost\nDB_PASSWORD=hunter2-hunter2\n"), 0o600)
	os.MkdirAll(s.kube, 0o700)
	os.WriteFile(filepath.Join(s.kube, "config"), []byte("token: kube-token-0123456789\n"), 0o600)
	c.Run = RunConfig{Dir: s.dir, Home: s.home, Timeout: time.Minute,
		Always: []string{"/state/pasteless"}, Hide: []string{s.kube}}
	return s
}

// run sends a request, approves it, runs it, and gives the final status.
func (s *secretsWorld) run(t *testing.T, command string, secrets ...string) (*protocol.Status, sandbox.Spec, protocol.Hash) {
	t.Helper()
	in, err := s.c.HandleRequest(s.w.request(func(r *protocol.Request) { r.Command, r.Unhide = command, secrets }))
	if err != nil || len(in.Reviews) != 1 {
		why := ""
		if err == nil && len(in.Answers) > 1 && in.Answers[1].Sealed != nil {
			why = s.w.open(in.Answers[1].Sealed).Reason
		}
		t.Fatalf("%v %+v (%s)", err, in, why)
	}
	_, hash := s.w.openReview(in.Reviews[0], s.w.id.Device)
	handle(t, s.c, s.w.approveBy(s.w.id.Device, s.w.id.User, hash))
	runNext(t, s.c)
	final, _ := s.c.StatusFor(in.Entry.ID)
	if final == nil {
		t.Fatal("no final status")
	}
	s.ex.mu.Lock()
	spec := s.ex.specs[len(s.ex.specs)-1]
	s.ex.mu.Unlock()
	return s.w.open(final), spec, hash
}

func TestSecretsAreHiddenUnlessTheRequestNamesThem(t *testing.T) {
	s := newSecretsWorld(t)
	// No name: the project file and the directory of the list are hidden, and so is the state of Pasteless.
	st, spec, _ := s.run(t, "cat .env")
	want := []string{"/state/pasteless", s.kube, s.env}
	if !slices.Equal(spec.Hide, want) || st.Status != protocol.StatusDone {
		t.Errorf("hide %v, status %s", spec.Hide, st.Status)
	}
	// The name shows the file, and only that one.
	_, spec, _ = s.run(t, "cat .env", ".env")
	if want := []string{"/state/pasteless", s.kube}; !slices.Equal(spec.Hide, want) {
		t.Errorf("hide %v, want %v", spec.Hide, want)
	}
	// A file in a hidden directory shows the directory, with ~.
	_, spec, _ = s.run(t, "kubectl get pods", "~/.kube/config")
	if want := []string{"/state/pasteless", s.env}; !slices.Equal(spec.Hide, want) {
		t.Errorf("hide %v, want %v", spec.Hide, want)
	}
	// The state of Pasteless is never shown.
	_, spec, _ = s.run(t, "cat /state/pasteless/key", "/state/pasteless/key")
	if !slices.Contains(spec.Hide, "/state/pasteless") {
		t.Errorf("the state of Pasteless shows: %v", spec.Hide)
	}
}

func TestTheReviewSaysWhichSecretsTheCommandSees(t *testing.T) {
	s := newSecretsWorld(t)
	fact := func(secrets ...string) string {
		in, err := s.c.HandleRequest(s.w.request(func(r *protocol.Request) {
			r.Unhide = secrets
		}))
		if err != nil || len(in.Reviews) != 1 {
			t.Fatalf("%v %+v", err, in)
		}
		rv, hash := s.w.openReview(in.Reviews[0], s.w.id.Device)
		for _, f := range rv.Facts {
			if f.Name == "secret files" {
				handle(t, s.c, s.w.declineBy(s.w.id.Device, s.w.id.User, rv.Request))
				_ = hash
				return f.Value
			}
		}
		t.Fatal("no fact about the secret files")
		return ""
	}
	if got := fact(); got != "none exposed; the files of the list and of the project are hidden" {
		t.Errorf("no name: %q", got)
	}
	if got := fact(".env", "~/.kube"); got != "exposed: ~/.kube, .env. The others are hidden" && got != "exposed: .env, ~/.kube. The others are hidden" {
		t.Errorf("two names: %q", got)
	}
	if got := fact("README.md"); !strings.Contains(got, "Named, but not on the list: README.md") {
		t.Errorf("not on the list: %q", got)
	}
	if got := fact("/state/pasteless/x"); !strings.Contains(got, "never shown") {
		t.Errorf("the state: %q", got)
	}
}

func TestTheValuesOfAnExposedFileAreRedacted(t *testing.T) {
	s := newSecretsWorld(t)
	b64 := func(x string) string { return base64.StdEncoding.EncodeToString([]byte(x)) }
	cases := []struct {
		name           string
		stdout, stderr string
		wantOut        string
		wantErr        string
		redacted       bool
	}{
		{"nothing of the file", "1\n", "", "1\n", "", false},
		{"the value", "DB_PASSWORD=hunter2-hunter2\n", "", "[REDACTED]\n", "", true},
		{"the value on stderr", "ok\n", "failed with hunter2-hunter2\n", "ok\n", "failed with [REDACTED]\n", true},
		{"the value in base64", "key " + b64("hunter2-hunter2") + "\n", "", "key [REDACTED]\n", "", true},
		{"the file in base64", b64("DB_HOST=localhost\nDB_PASSWORD=hunter2-hunter2\n"), "", "[REDACTED]", "", true},
		{"a value of another file", "kube-token-0123456789", "", "kube-token-0123456789", "", false}, // the file is not exposed
	}
	for _, tc := range cases {
		s.ex.mu.Lock()
		s.ex.result = sandbox.Result{Stdout: []byte(tc.stdout), Stderr: []byte(tc.stderr)}
		s.ex.mu.Unlock()
		st, _, _ := s.run(t, "grep -c DB_PASSWORD .env", ".env")
		if st.Status != protocol.StatusDone || slices.Contains(st.Flags, "redacted") != tc.redacted ||
			s.blob(t, st.Stdout) != tc.wantOut || s.blob(t, st.Stderr) != tc.wantErr {
			t.Errorf("%s: %+v %q %q", tc.name, st, s.blob(t, st.Stdout), s.blob(t, st.Stderr))
		}
	}
	// A request that names nothing is not checked: the command did not see the file.
	s.ex.mu.Lock()
	s.ex.result = sandbox.Result{Stdout: []byte("hunter2-hunter2")}
	s.ex.mu.Unlock()
	if st, _, _ := s.run(t, "echo hunter2-hunter2"); st.Status != protocol.StatusDone {
		t.Errorf("a request with no secret: %+v", st)
	}
	// The directory of the list gives its values too.
	s.ex.mu.Lock()
	s.ex.result = sandbox.Result{Stdout: []byte("token: kube-token-0123456789\n")}
	s.ex.mu.Unlock()
	if st, _, _ := s.run(t, "cat ~/.kube/config", "~/.kube"); st.Status != protocol.StatusDone || s.blob(t, st.Stdout) != "[REDACTED]\n" {
		t.Errorf("a value of the directory: %+v", st)
	}
	// The history has the request, with the size of what the command wrote.
	recs, _ := s.c.State.RecordsAfter(0)
	last := recs[len(recs)-1]
	if last.Status != protocol.StatusDone || last.OutputBytes == 0 || len(last.Unhide) != 1 {
		t.Errorf("record: %+v", last)
	}
}
