package runner

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/redact"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/protocol"
)

// blob gives the text of one stream of a final status.
func (s *secretsWorld) blob(t *testing.T, ref *protocol.BlobRef) string {
	t.Helper()
	if ref == nil {
		return ""
	}
	sealed, ok := s.c.State.Blob(ref.Blob)
	if !ok {
		t.Fatal("no blob")
	}
	b, err := sealed.Open(s.w.req.Opener())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The engine runs with no setting: a runner always scans the output (ADR 0031).
func TestTheOutputIsRedacted(t *testing.T) {
	s := newSecretsWorld(t)
	tok := "ghp_" + strings.Repeat("aB3dE5gH7j", 3) + "Kl9mNo"
	s.ex.result = sandbox.Result{Stdout: []byte("hello\nGITHUB_TOKEN=" + tok + "\n"), Stderr: []byte("warn " + tok + "\n")}
	st, _, _ := s.run(t, "env")
	if st.Status != protocol.StatusDone || !slices.Contains(st.Flags, "redacted") {
		t.Fatalf("%+v", st)
	}
	if got := s.blob(t, st.Stdout); got != "hello\nGITHUB_TOKEN="+redact.Mark+"\n" {
		t.Errorf("stdout: %q", got)
	}
	if got := s.blob(t, st.Stderr); got != "warn "+redact.Mark+"\n" {
		t.Errorf("stderr: %q", got)
	}
	// Output with no secret is not changed, and has no flag.
	s.ex.result = sandbox.Result{Stdout: []byte("all clear\n")}
	st, _, _ = s.run(t, "ls")
	if st.Status != protocol.StatusDone || slices.Contains(st.Flags, "redacted") || s.blob(t, st.Stdout) != "all clear\n" {
		t.Errorf("%+v", st)
	}
}

func TestOutputThatTheEngineCannotCheckIsWithheld(t *testing.T) {
	s := newSecretsWorld(t)
	s.c.Run.Redact = func([]byte) ([]byte, []string, error) { return nil, nil, redact.ErrCannotTell }
	s.ex.result = sandbox.Result{Stdout: []byte("data\n")}
	st, _, _ := s.run(t, "ls")
	if st.Status != protocol.StatusWithheld || st.Reason != UncheckedReason || st.Exit == nil || st.Stdout != nil || st.Stderr != nil {
		t.Errorf("%+v", st)
	}
	// An error on the second stream withholds the first one too.
	calls := 0
	s.c.Run.Redact = func(b []byte) ([]byte, []string, error) {
		if calls++; calls == 2 {
			return nil, nil, errors.New("boom")
		}
		return b, nil, nil
	}
	s.ex.result = sandbox.Result{Stdout: []byte("data\n"), Stderr: []byte("more\n")}
	if st, _, _ := s.run(t, "ls"); st.Status != protocol.StatusWithheld || st.Stdout != nil {
		t.Errorf("%+v", st)
	}
	// A stream that is too long for the engine.
	s.c.Run.Redact = nil
	s.ex.result = sandbox.Result{Stdout: make([]byte, redact.MaxText+1)}
	if st, _, _ := s.run(t, "ls"); st.Status != protocol.StatusWithheld || st.Reason != UncheckedReason {
		t.Errorf("%+v", st)
	}
}

// The check of the values of the exposed files runs first, and the engine runs on the result.
func TestTheValueCheckComesBeforeTheEngine(t *testing.T) {
	s := newSecretsWorld(t)
	var seen string
	s.c.Run.Redact = func(b []byte) ([]byte, []string, error) { seen += string(b); return b, nil, nil }
	s.ex.result = sandbox.Result{Stdout: []byte("DB_PASSWORD=hunter2-hunter2\n")}
	st, _, _ := s.run(t, "cat .env", ".env")
	if st.Status != protocol.StatusDone || !slices.Contains(st.Flags, "redacted") || strings.Contains(seen, "hunter2") {
		t.Errorf("%+v %q", st, seen)
	}
}
