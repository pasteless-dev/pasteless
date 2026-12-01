package redact

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fake makes a scanner that is a script. The script writes the report that it is told to write.
func fake(t *testing.T, report, extra string) *Scanner {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fakeleaks")
	body := "#!/bin/bash\n" + `while [[ $# -gt 0 ]]; do [[ $1 == --report-path ]] && p=$2; shift; done` + "\ncat >/dev/null\n" + extra +
		"\nprintf '%s' '" + report + "' > \"$p\"\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Scanner{Path: p, Name: "fakeleaks", read: []string{"stdin"}}
}

func TestRedactReplacesEveryPlaceOfAFoundValue(t *testing.T) {
	s := fake(t, `[{"RuleID":"x","Secret":"abc123SECRET"},{"RuleID":"y","Secret":"abc123SECRET-longer"}]`, "")
	out, found, err := s.Redact([]byte("a=abc123SECRET b=abc123SECRET-longer c=abc123SECRET\nbye\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); got != "a="+Mark+" b="+Mark+" c="+Mark+"\nbye\n" {
		t.Errorf("the longest value goes first: %q", got)
	}
	if strings.Join(found, ",") != "x,y" {
		t.Errorf("rules: %v", found)
	}
}

func TestRedactLeavesCleanTextAndIgnoresWhatIsNotASecret(t *testing.T) {
	s := fake(t, `[{"RuleID":"kv-secret","Secret":"true"},{"RuleID":"kv-secret","Secret":"1234"},{"RuleID":"kv-secret","Secret":"/etc/x"},{"RuleID":"kv-secret","Secret":"~/y"},{"RuleID":"z","Secret":""}]`, "")
	in := []byte("password=true pass=1234 token=/etc/x key=~/y\n")
	out, found, err := s.Redact(in)
	if err != nil || !bytes.Equal(out, in) || len(found) != 0 {
		t.Errorf("%q %v %v", out, found, err)
	}
	// A nil scanner, and an empty text, change nothing.
	var none *Scanner
	if out, _, err := none.Redact(in); err != nil || !bytes.Equal(out, in) {
		t.Error("nil scanner")
	}
}

func TestRedactCannotTellWhenTheScannerFailsOrDecodes(t *testing.T) {
	cases := map[string]*Scanner{
		"fails":        fake(t, `[]`, "exit 1"),
		"bad report":   fake(t, `not json`, ""),
		"not in text":  fake(t, `[{"RuleID":"base64","Secret":"decodedvalue"}]`, ""),
		"no such file": {Path: "/nonexistent/scanner", Name: "x", read: []string{"stdin"}},
	}
	for name, s := range cases {
		out, _, err := s.Redact([]byte("a\nb=ZGVjb2RlZHZhbHVl\n"))
		if !errors.Is(err, ErrCannotTell) || out != nil {
			t.Errorf("%s: %q %v", name, out, err)
		}
	}
}

func TestScannerRunsInAnEmptyDirectoryWithAMinimalEnvironment(t *testing.T) {
	t.Setenv("GITLEAKS_CONFIG", "/etc/passwd")
	probe := filepath.Join(t.TempDir(), "probe")
	s := fake(t, `[]`, `{ pwd; env | grep -c GITLEAKS_CONFIG; ls -A; } > `+probe)
	if _, _, err := s.Redact([]byte("x\n")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(probe)
	lines := strings.Fields(string(b))
	if !strings.Contains(lines[0], "pasteless-scan-") || lines[1] != "0" {
		t.Errorf("directory or environment: %q", b)
	}
}

func TestFind(t *testing.T) {
	if s, err := Find("off"); s != nil || err != nil {
		t.Error("off")
	}
	if _, err := Find("/nonexistent/scanner"); err == nil {
		t.Error("a scanner that does not exist is an error")
	}
	t.Setenv("PATH", t.TempDir())
	if s, err := Find(""); s != nil || err != nil {
		t.Error("none in PATH is no scanner, and no error")
	}
}

// The real scanner, where there is one: a token is found, the text around it stays, and a text
// with no secret is not changed. The test also checks that a rule of ours works.
func TestRealScanner(t *testing.T) {
	s, err := Find("")
	if err != nil || s == nil {
		t.Skip("no gitleaks or betterleaks in PATH")
	}
	tok := "ghp_" + strings.Repeat("aB3dE5gH7j", 3) + "Kl9mNo"
	text := "line one\ntoken=" + tok + "\nDB_PASSWORD=correct-horse-battery\nAuthorization: Bearer abcdef1234567890xyz\n" +
		"postgres://app:s3cretpw@db/x\nlast line\n"
	out, found, err := s.Redact([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{tok, "correct-horse-battery", "abcdef1234567890xyz", "s3cretpw"} {
		if strings.Contains(string(out), leaked) {
			t.Errorf("%s: %q is still in %q (found %v)", s.Name, leaked, out, found)
		}
	}
	for _, kept := range []string{"line one", "DB_PASSWORD=", "Authorization: Bearer ", "postgres://app:", "last line"} {
		if !strings.Contains(string(out), kept) {
			t.Errorf("lost %q: %q", kept, out)
		}
	}
	clean := []byte("total 4\ndrwxr-xr-x 2 u u 4096 Dec 1 .\nverbose=true\nworkers=8\n")
	if out, found, err := s.Redact(clean); err != nil || !bytes.Equal(out, clean) {
		t.Errorf("a clean text changed: %q %v %v", out, found, err)
	}
	// A .gitleaks.toml in the working directory of the runner must not turn the check off.
	proj := t.TempDir()
	os.WriteFile(filepath.Join(proj, ".gitleaks.toml"), []byte("[allowlist]\nregexes = [\".*\"]\n"), 0o600)
	t.Chdir(proj)
	if out, _, err := s.Redact([]byte("token=" + tok + "\n")); err != nil || strings.Contains(string(out), tok) {
		t.Errorf("a config of the project hid a secret: %q %v", out, err)
	}
}
