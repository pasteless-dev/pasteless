package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/redact"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
)

// scannerScript makes a scanner that reports the values that are in a file, one for each line.
func scannerScript(t *testing.T, body string) *redact.Scanner {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(p, []byte("#!/bin/bash\nif [[ $1 == stdin && $2 == --help ]]; then exit 0; fi\n"+
		`while [[ $# -gt 0 ]]; do [[ $1 == --report-path ]] && p=$2; shift; done`+"\ncat >/dev/null\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := redact.Find(p)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	return s
}

// body gives the text of one stream of a final status.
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

func TestTheScannerRedactsTheOutput(t *testing.T) {
	s := newSecretsWorld(t)
	s.c.Run.Redact = scannerScript(t, `printf '[{"RuleID":"github-pat","Secret":"ghp_SECRETSECRET"}]' > "$p"`)
	s.ex.result = sandbox.Result{Stdout: []byte("ok\ntoken=ghp_SECRETSECRET\n"), Stderr: []byte("warn ghp_SECRETSECRET\n")}
	st, _, _ := s.run(t, "env")
	if st.Status != protocol.StatusDone || !contains(st.Flags, "redacted") {
		t.Fatalf("%+v", st)
	}
	if got := s.blob(t, st.Stdout); got != "ok\ntoken=[REDACTED]\n" {
		t.Errorf("stdout: %q", got)
	}
	if got := s.blob(t, st.Stderr); got != "warn [REDACTED]\n" {
		t.Errorf("stderr: %q", got)
	}
	// Output with no finding is not changed, and has no flag.
	s.c.Run.Redact = scannerScript(t, `echo '[]' > "$p"`)
	s.ex.result = sandbox.Result{Stdout: []byte("all clear\n")}
	st, _, _ = s.run(t, "ls")
	if st.Status != protocol.StatusDone || contains(st.Flags, "redacted") || s.blob(t, st.Stdout) != "all clear\n" {
		t.Errorf("%+v", st)
	}
}

func TestOutputThatTheScannerCannotCheckIsWithheld(t *testing.T) {
	s := newSecretsWorld(t)
	s.ex.result = sandbox.Result{Stdout: []byte("data\n")}
	for name, body := range map[string]string{
		"the scanner fails":         `exit 2`,
		"the report is not valid":   `echo 'garbage' > "$p"`,
		"a value that is not there": `echo '[{"RuleID":"x","Secret":"decoded-value"}]' > "$p"`,
	} {
		s.c.Run.Redact = scannerScript(t, body)
		st, _, _ := s.run(t, "ls")
		if st.Status != protocol.StatusWithheld || st.Reason != UncheckedReason || st.Exit == nil || st.Stdout != nil || st.Stderr != nil {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// The scanner does not replace the check of the values of the exposed files: a value that the
// scanner does not know still withholds the output.
func TestTheValueCheckComesBeforeTheScanner(t *testing.T) {
	s := newSecretsWorld(t)
	s.c.Run.Redact = scannerScript(t, `echo '[]' > "$p"`)
	s.ex.result = sandbox.Result{Stdout: []byte("DB_PASSWORD=hunter2-hunter2\n")}
	if st, _, _ := s.run(t, "cat .env", ".env"); st.Status != protocol.StatusWithheld || st.Reason != WithheldReason {
		t.Errorf("%+v", st)
	}
}

func TestTheRealScannerRedactsTheOutput(t *testing.T) {
	sc, err := redact.Find("")
	if err != nil || sc == nil {
		t.Skip("no gitleaks or betterleaks in PATH")
	}
	s := newSecretsWorld(t)
	s.c.Run.Redact = sc
	tok := "ghp_" + strings.Repeat("aB3dE5gH7j", 3) + "Kl9mNo"
	s.ex.result = sandbox.Result{Stdout: []byte("hello\nGITHUB_TOKEN=" + tok + "\n")}
	st, _, _ := s.run(t, "env")
	got := s.blob(t, st.Stdout)
	if st.Status != protocol.StatusDone || !contains(st.Flags, "redacted") || strings.Contains(got, tok) || !strings.HasPrefix(got, "hello\nGITHUB_TOKEN=") {
		t.Errorf("%+v %q", st, got)
	}
}

func TestTheReviewSaysWhichScannerChecksTheOutput(t *testing.T) {
	s := newSecretsWorld(t)
	fact := func() string {
		for _, f := range s.c.secretFacts(&protocol.Request{Command: "ls", Mode: protocol.ModeRead}) {
			if f.Name == "output scanner" {
				return f.Value
			}
		}
		return ""
	}
	if got := fact(); !strings.HasPrefix(got, "none") {
		t.Errorf("no scanner: %q", got)
	}
	s.c.Run.Redact = scannerScript(t, `echo '[]' > "$p"`)
	if got := fact(); !strings.HasPrefix(got, "gitleaks:") {
		t.Errorf("a scanner: %q", got)
	}
}
