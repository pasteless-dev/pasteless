package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// needLayer gives a bwrap that has the layer of ADR 0032. SANDBOX_LAYER says what the test host
// has: "yes" (the test fails when there is none), "no" (the layer tests skip), or nothing (they
// skip where there is none). The CI sets it for each version of bwrap.
func needLayer(t *testing.T) Bwrap {
	t.Helper()
	b := needBwrap(t)
	l, err := b.ProbeLayer()
	if err != nil {
		if os.Getenv("SANDBOX_LAYER") == "yes" {
			t.Fatalf("SANDBOX_LAYER=yes, and the probe failed: %v", err)
		}
		t.Skipf("no layer here: %v", err)
	}
	return l
}

func TestProbeLayerMatchesTheHost(t *testing.T) {
	b := needBwrap(t)
	l, err := b.ProbeLayer()
	t.Logf("probe: layer=%v err=%v", l.Layer, err)
	switch os.Getenv("SANDBOX_LAYER") {
	case "yes":
		if err != nil || !l.Layer || !l.Discards() {
			t.Errorf("this host must have the layer: %v", err)
		}
	case "no":
		if err == nil || l.Layer || l.Discards() {
			t.Errorf("this host must not have the layer, and the probe says it has")
		}
	}
	if err != nil && l.Layer {
		t.Error("a failed probe must not turn the layer on")
	}
	if b.Layer {
		t.Error("the probe changed the bwrap that it was called on")
	}
}

func TestReadModeDiscardsTheWrites(t *testing.T) {
	b := needLayer(t)
	d := work(t)
	os.WriteFile(filepath.Join(d, "a.txt"), []byte("one\n"), 0o600)
	r := run(t, b, Spec{Dir: d, Command: "echo new > b.txt && echo two >> a.txt && rm -f nothing && cat a.txt b.txt && ls"})
	if r.Exit != 0 || string(r.Stdout) != "one\ntwo\nnew\na.txt\nb.txt\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", r.Exit, r.Stdout, r.Stderr)
	}
	// The host did not change.
	if b, _ := os.ReadFile(filepath.Join(d, "a.txt")); string(b) != "one\n" {
		t.Errorf("a.txt on the host: %q", b)
	}
	if _, err := os.Stat(filepath.Join(d, "b.txt")); err == nil {
		t.Error("b.txt reached the host")
	}
	// A command can also delete in the layer. The file is back for the next command.
	r = run(t, b, Spec{Dir: d, Command: "rm a.txt && ls | wc -l"})
	if r.Exit != 0 || string(r.Stdout) != "0\n" {
		t.Errorf("rm: exit %d %q %q", r.Exit, r.Stdout, r.Stderr)
	}
	if _, err := os.Stat(filepath.Join(d, "a.txt")); err != nil {
		t.Errorf("the delete reached the host: %v", err)
	}
	// The next command starts with no trace of the last one.
	r = run(t, b, Spec{Dir: d, Command: "ls"})
	if string(r.Stdout) != "a.txt\n" {
		t.Errorf("the layer was not thrown away: %q", r.Stdout)
	}
}

func TestLayerOnlyForModeRead(t *testing.T) {
	b := needLayer(t)
	d := work(t)
	r := run(t, b, Spec{Dir: d, Writable: true, Command: "echo x > kept"})
	if r.Exit != 0 {
		t.Fatal(string(r.Stderr))
	}
	if _, err := os.Stat(filepath.Join(d, "kept")); err != nil {
		t.Errorf("a write in mode write was lost: %v", err)
	}
	// Outside the working directory, mode read still cannot write.
	r = run(t, b, Spec{Dir: d, Command: "touch ../outside 2>&1; echo $?"})
	if strings.TrimSpace(string(r.Stdout)) == "0" {
		t.Error("a write outside the working directory worked")
	}
	if _, err := os.Stat(filepath.Join(d, "..", "outside")); err == nil {
		os.Remove(filepath.Join(d, "..", "outside"))
		t.Error("a file reached the host outside the working directory")
	}
}

func TestLayerKeepsTheHiddenFilesHidden(t *testing.T) {
	b := needLayer(t)
	d := work(t)
	env := filepath.Join(d, ".env")
	os.WriteFile(env, []byte("TOKEN=hunter2-hunter2\n"), 0o600)
	r := run(t, b, Spec{Dir: d, Hide: []string{env}, Command: "cat .env; echo x > other && cat other"})
	if r.Exit != 0 || strings.Contains(string(r.Stdout), "hunter2") || !strings.Contains(string(r.Stdout), "hidden by Pasteless") ||
		!strings.HasSuffix(string(r.Stdout), "x\n") {
		t.Errorf("exit %d, stdout %q, stderr %q", r.Exit, r.Stdout, r.Stderr)
	}
	// The command cannot write the hidden file either.
	r = run(t, b, Spec{Dir: d, Hide: []string{env}, Command: "echo bad > .env"})
	if r.Exit == 0 {
		t.Error("the command wrote a hidden file")
	}
	if b, _ := os.ReadFile(env); string(b) != "TOKEN=hunter2-hunter2\n" {
		t.Errorf("the file on the host: %q", b)
	}
}

func TestLayerInTmp(t *testing.T) {
	b := needLayer(t)
	d, err := os.MkdirTemp("", "pasteless-cwd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	os.WriteFile(filepath.Join(d, "data"), []byte("in the project"), 0o600)
	r := run(t, b, Spec{Dir: d, Command: "cat data && echo ' ok' > new && cat new"})
	if r.Exit != 0 || string(r.Stdout) != "in the project ok\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", r.Exit, r.Stdout, r.Stderr)
	}
	if _, err := os.Stat(filepath.Join(d, "new")); err == nil {
		t.Error("a write reached the host")
	}
}

func TestArgsWithTheLayer(t *testing.T) {
	d := work(t)
	real, _ := filepath.EvalSymlinks(d)
	has := func(a []string, want string) bool { return strings.Contains(strings.Join(a, " "), want) }
	if a := Args(Spec{Command: "ls", Dir: d, Discard: true}); !has(a, "--overlay-src "+real+" --tmp-overlay "+real) {
		t.Errorf("no layer: %v", a)
	}
	for name, s := range map[string]Spec{
		"no request for it": {Command: "ls", Dir: d},
		"mode write":        {Command: "ls", Dir: d, Discard: true, Writable: true},
		"the root":          {Command: "ls", Dir: "/", Discard: true},
		"no directory":      {Command: "ls", Discard: true},
		"a missing path":    {Command: "ls", Dir: filepath.Join(d, "missing"), Discard: true},
	} {
		if a := Args(s); has(a, "overlay") {
			t.Errorf("%s: %v", name, a)
		}
	}
	// A working directory in /tmp has the layer, and not the read-only bind.
	tmp, _ := os.MkdirTemp("", "pasteless-args")
	defer os.RemoveAll(tmp)
	tmpReal, _ := filepath.EvalSymlinks(tmp)
	if a := Args(Spec{Command: "ls", Dir: tmp, Discard: true}); !has(a, "--tmp-overlay "+tmpReal) || has(a, "--ro-bind "+tmp+" "+tmp) {
		t.Errorf("tmp: %v", a)
	}
	if a := Args(Spec{Command: "ls", Dir: tmp}); !has(a, "--ro-bind "+tmp+" "+tmp) {
		t.Errorf("tmp without the layer: %v", a)
	}
}

func TestRunUsesTheLayerOnlyWhenTheProbeWorked(t *testing.T) {
	if (Bwrap{}).Discards() || !(Bwrap{Layer: true}).Discards() {
		t.Error("Discards")
	}
}

// fakeBwrap makes a program that stands in for bwrap, and runs the real bwrap after it changes the
// arguments: what the shell code in `edit` does.
func fakeBwrap(t *testing.T, edit string) Bwrap {
	t.Helper()
	real := needBwrap(t)
	path, err := exec.LookPath(real.program())
	if err != nil {
		t.Skip(err)
	}
	p := filepath.Join(t.TempDir(), "bwrap")
	// The options come in the file descriptor 3 (--args 3). The script puts them back in "$@".
	prelude := `if [ "$1" = --args ]; then mapfile -d '' -t pre <&3; shift 2; set -- "${pre[@]}" "$@"; fi` + "\n"
	script := "#!/bin/bash\n" + prelude + strings.ReplaceAll(edit, "REAL", path)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return Bwrap{Path: p}
}

func TestProbeLayerFails(t *testing.T) {
	for name, tc := range map[string]struct{ edit, want string }{
		"an old bwrap does not know the options": {
			edit: `for a in "$@"; do case $a in --overlay-src|--tmp-overlay) echo "bwrap: Unknown option $a" >&2; exit 1;; esac; done
exec REAL "$@"`,
			want: "Unknown option",
		},
		"the options are accepted, and a write fails": {
			// The layer is a read-only bind: the file system stays read-only.
			edit: `args=(); prev=
for a in "$@"; do
case $prev in --overlay-src) prev=; continue;; --tmp-overlay) args+=(--ro-bind "$a" "$a"); prev=; continue;; esac
case $a in --overlay-src) prev=$a;; --tmp-overlay) prev=$a;; *) args+=("$a");; esac; done
exec REAL "${args[@]}"`,
			want: "no layer for the mode read",
		},
		"the options are accepted, and a write reaches the host": {
			// The layer is a plain bind: the writes go to the host.
			edit: `args=(); prev=
for a in "$@"; do
case $prev in --overlay-src) prev=; continue;; --tmp-overlay) args+=(--bind "$a" "$a"); prev=; continue;; esac
case $a in --overlay-src) prev=$a;; --tmp-overlay) prev=$a;; *) args+=("$a");; esac; done
exec REAL "${args[@]}"`,
			want: "reached the host",
		},
	} {
		b := fakeBwrap(t, tc.edit)
		l, err := b.ProbeLayer()
		if err == nil || !strings.Contains(err.Error(), tc.want) || l.Layer {
			t.Errorf("%s: layer=%v err=%v, want an error with %q", name, l.Layer, err, tc.want)
		}
	}
	// A bwrap that does not start gives an error, and no layer.
	if l, err := (Bwrap{Path: "/nonexistent/bwrap"}).ProbeLayer(); err == nil || l.Layer {
		t.Errorf("no program: %v", err)
	}
}
