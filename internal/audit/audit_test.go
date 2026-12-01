package audit

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOneLineForEachEventWithTheNameAsTheEvent(t *testing.T) {
	var b bytes.Buffer
	h := Handler(&b, false)
	log := slog.New(h)
	log.Info("request", "env", "dev", "id", "dev:1", "command", "ls -l")
	got := b.String()
	if got != "event=request env=dev id=dev:1 command=\"ls -l\"\n" {
		t.Errorf("a line for syslog has no time and no level: %q", got)
	}
	b.Reset()
	log = slog.New(Handler(&b, true))
	log.Info("status", "id", "dev:1")
	if !strings.HasPrefix(b.String(), "time=") || !strings.Contains(b.String(), " event=status id=dev:1\n") || strings.Contains(b.String(), "level=") {
		t.Errorf("a line for stderr or a file has the time: %q", b.String())
	}
}

// The command is text of an agent. It must not be able to make a second line, or a second field.
func TestTextOfAnAgentCannotMakeAnotherLine(t *testing.T) {
	var b bytes.Buffer
	log := slog.New(Handler(&b, false))
	for _, cmd := range []string{"ls\nevent=status status=done", `echo "x" id=dev:99`, "a\x1b[2Jb", "tab\there", "ok=1 event=decision"} {
		b.Reset()
		log.Info("request", "id", "dev:1", "command", cmd)
		out := b.String()
		if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
			t.Errorf("%q: not one line: %q", cmd, out)
		}
		if strings.ContainsAny(strings.TrimSuffix(out, "\n"), "\x1b\r\n\t") {
			t.Errorf("%q: a control character in the line: %q", cmd, out)
		}
	}
}

func TestDestinations(t *testing.T) {
	// off: nothing, and no error.
	l, closeFn, err := New(Off, nil)
	if err != nil || l == nil || closeFn() != nil {
		t.Fatalf("off: %v", err)
	}
	l.Info("request", "id", "x")
	// a file: lines are appended, with the time.
	path := filepath.Join(t.TempDir(), "audit.log")
	l, closeFn, err = New("file:"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Info("request", "id", "dev:1")
	l.Info("status", "id", "dev:1", "status", "done")
	closeFn()
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "event=request id=dev:1") || !strings.Contains(lines[1], "status=done") {
		t.Errorf("file: %q", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file must be private: %v %v", err, fi)
	}
	// a file that cannot be opened, and a destination that does not exist, are errors.
	if _, _, err := New("file:"+filepath.Join(path, "x", "y"), nil); err == nil {
		t.Error("a file that cannot be opened")
	}
	if _, _, err := New("a-socket", nil); err == nil {
		t.Error("an unknown destination")
	}
	// auto: never an error. It is syslog, or it is stderr, and it says so.
	var warned string
	l, closeFn, err = New(Auto, func(f string, a ...any) { warned = f })
	if err != nil || l == nil {
		t.Fatalf("auto: %v", err)
	}
	closeFn()
	_ = warned // there is a syslog here, or there is a warning: both are right
}

// A line that is too long can be lost: a syslog daemon cuts it, or the socket refuses it, and the
// logger drops the error. So the values that can be long have a limit.
func TestLongValuesAreCut(t *testing.T) {
	var b bytes.Buffer
	log := slog.New(Handler(&b, false))
	log.Info("review", "id", "dev:1", "facts", strings.Repeat("g/n=v; ", 2000), "blockers", strings.Repeat("b", 5000),
		"command", strings.Repeat("c", 2000), "advice_name", strings.Repeat("n", 300))
	out := b.String()
	if len(out) > 8192 {
		t.Errorf("the line has %d bytes: more than the 8 KiB of rsyslog", len(out))
	}
	for _, want := range []string{"…[cut 11000 bytes]", "…[cut 4000 bytes]", "…[cut 172 bytes]"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out[:min(len(out), 300)])
		}
	}
	// The command is whole: it is the reason for the log.
	if !strings.Contains(out, strings.Repeat("c", 2000)) {
		t.Error("the command was cut")
	}
	// A cut keeps a character whole.
	if got := Cut(strings.Repeat("é", 10), 5); !strings.HasPrefix(got, "éé…") || !utf8.ValidString(got) {
		t.Errorf("%q", got)
	}
	if Cut("short", 10) != "short" || Cut("exact", 5) != "exact" {
		t.Error("a short text changed")
	}
}
