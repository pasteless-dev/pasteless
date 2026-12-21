package sandbox

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// work makes a directory in the package directory, not in /tmp: in mode read,
// /tmp is a new empty file system.
func work(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(".", "work")
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(d)
	t.Cleanup(func() { os.RemoveAll(abs) })
	return abs
}

func needBwrap(t *testing.T) Bwrap {
	t.Helper()
	b := Bwrap{}
	if err := b.Check(); err != nil {
		t.Skipf("bwrap does not work here: %v", err)
	}
	return b
}

func run(t *testing.T, b Bwrap, s Spec) *Result {
	t.Helper()
	if s.Timeout == 0 {
		s.Timeout = 20 * time.Second
	}
	r, err := b.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestArgs(t *testing.T) {
	d := work(t)
	os.Mkdir(filepath.Join(d, "dir"), 0o700)
	os.WriteFile(filepath.Join(d, "file"), []byte("x"), 0o600)
	os.Symlink(filepath.Join(d, "dir"), filepath.Join(d, "link"))
	hide := []string{filepath.Join(d, "dir"), filepath.Join(d, "file"), filepath.Join(d, "link"),
		filepath.Join(d, "missing")}

	a := Args(Spec{Command: "ls", Dir: "/work", Hide: hide})
	line := strings.Join(a, " ")
	for _, want := range []string{
		"--die-with-parent", "--new-session", "--unshare-pid", "--ro-bind / /", "--tmpfs /tmp",
		"--tmpfs " + filepath.Join(d, "dir"), "--ro-bind /dev/null " + filepath.Join(d, "file"),
		"--chdir /work", "-- bash -c ls",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	if strings.Contains(line, "missing") {
		t.Error("a path that does not exist was listed")
	}
	if n := strings.Count(line, "--tmpfs "+filepath.Join(d, "dir")); n != 1 {
		t.Errorf("the directory and its link must be hidden once, not %d times", n)
	}
	if strings.Contains(line, "--bind / /") {
		t.Error("read mode must not bind the root as writable")
	}

	// With a notice file, hidden files and directories show it.
	n := strings.Join(Args(Spec{Command: "ls", Hide: hide, Notice: "/notice"}), " ")
	for _, want := range []string{"--ro-bind /notice " + filepath.Join(d, "file"),
		"--tmpfs " + filepath.Join(d, "dir") + " --ro-bind /notice " + filepath.Join(d, "dir", NoticeName)} {
		if !strings.Contains(n, want) {
			t.Errorf("missing %q in %s", want, n)
		}
	}

	w := strings.Join(Args(Spec{Command: "ls", Writable: true}), " ")
	if !strings.Contains(w, "--bind / /") || strings.Contains(w, "--ro-bind / /") || strings.Contains(w+" ", "--tmpfs /tmp ") {
		t.Errorf("writable mode: %s", w)
	}
	// A runtime directory is a new tmpfs in every mode. A path of the runtime directory is hidden by it,
	// and a shown path is bound back.
	rt := Args(Spec{Command: "ls", Runtime: []string{"/run/user/1"}, Hide: []string{"/run/user/1/pasteless"}})
	if line := strings.Join(rt, " "); !strings.Contains(line, "--tmpfs /run/user/1 ") || strings.Contains(line, "pasteless") {
		t.Errorf("runtime directory: %s", line)
	}
	// The command is one argument, and cannot add a bwrap option.
	a = Args(Spec{Command: "--bind /etc /x; ls"})
	if a[len(a)-1] != "--bind /etc /x; ls" || a[len(a)-4] != "--" {
		t.Errorf("the command is not the last argument after --: %v", a)
	}
}

func TestStreamsAndExit(t *testing.T) {
	b := needBwrap(t)
	r := run(t, b, Spec{Command: "echo out; echo err >&2; exit 3"})
	if string(r.Stdout) != "out\n" || string(r.Stderr) != "err\n" || r.Exit != 3 || len(r.Flags()) != 0 {
		t.Fatalf("%+v", r)
	}
	if r := run(t, b, Spec{Command: "nonexistent-program-xyz"}); r.Exit != 127 {
		t.Errorf("command not found: exit %d", r.Exit)
	}
	if r := run(t, b, Spec{Command: "kill -9 $$"}); r.Exit != 137 {
		t.Errorf("a signal: exit %d, want 137", r.Exit)
	}
}

func TestReadModeCannotWrite(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	r := run(t, b, Spec{Command: "touch f", Dir: d})
	if r.Exit == 0 {
		t.Error("a write worked in read mode")
	}
	if _, err := os.Stat(filepath.Join(d, "f")); err == nil {
		t.Error("the file exists")
	}
	r = run(t, b, Spec{Command: "touch f", Dir: d, Writable: true})
	if r.Exit != 0 {
		t.Errorf("write mode: %s", r.Stderr)
	}
	if _, err := os.Stat(filepath.Join(d, "f")); err != nil {
		t.Errorf("write mode left no file: %v", err)
	}
	// /tmp is writable in read mode, and is thrown away.
	r = run(t, b, Spec{Command: "touch /tmp/pasteless-sandbox-test && echo ok"})
	if string(r.Stdout) != "ok\n" {
		t.Errorf("tmp: %s", r.Stderr)
	}
	if _, err := os.Stat("/tmp/pasteless-sandbox-test"); err == nil {
		os.Remove("/tmp/pasteless-sandbox-test")
		t.Error("a file in /tmp left the sandbox")
	}
}

func TestHiddenPaths(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	os.Mkdir(filepath.Join(d, "secrets"), 0o700)
	os.WriteFile(filepath.Join(d, "secrets", "key"), []byte("TOPSECRET"), 0o600)
	os.WriteFile(filepath.Join(d, "token"), []byte("TOPSECRET"), 0o600)
	os.WriteFile(filepath.Join(d, "visible"), []byte("fine"), 0o600)
	hide := []string{filepath.Join(d, "secrets"), filepath.Join(d, "token")}
	for _, writable := range []bool{false, true} {
		r := run(t, b, Spec{Dir: d, Hide: hide, Writable: writable,
			Command: "cat secrets/key token visible; ls secrets; cat secrets/" + NoticeName})
		out := string(r.Stdout) + string(r.Stderr)
		if strings.Contains(out, "TOPSECRET") {
			t.Errorf("writable=%v: a hidden file was read: %q", writable, out)
		}
		if !strings.Contains(out, "fine") {
			t.Errorf("writable=%v: a visible file was hidden: %q", writable, out)
		}
		// The agent learns what happened: the notice shows in place of the file,
		// and in the hidden directory at the name of each entry.
		if strings.Count(out, "hidden by Pasteless") != 3 || !strings.Contains(out, "--unhide") {
			t.Errorf("writable=%v: the notice is wrong: %q", writable, out)
		}
	}
	// The files are still there for the host.
	if b, _ := os.ReadFile(filepath.Join(d, "token")); string(b) != "TOPSECRET" {
		t.Error("the host file changed")
	}
}

func TestStdinIsClosed(t *testing.T) {
	b := needBwrap(t)
	r := run(t, b, Spec{Command: "cat; echo done", Timeout: 5 * time.Second})
	if string(r.Stdout) != "done\n" || r.TimedOut {
		t.Fatalf("%+v", r)
	}
}

func TestEnvironmentAndDir(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	r := run(t, b, Spec{Command: "pwd; echo $PASTELESS_TEST", Dir: d,
		Env: []string{"PASTELESS_TEST=yes", "PATH=" + os.Getenv("PATH")}})
	if string(r.Stdout) != d+"\nyes\n" {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	// The command does not get the variables of the runner when Env is given.
	t.Setenv("PASTELESS_LEAK", "x")
	r = run(t, b, Spec{Command: "echo ${PASTELESS_LEAK:-none}", Env: []string{"PATH=" + os.Getenv("PATH")}})
	if string(r.Stdout) != "none\n" {
		t.Errorf("leak: %q", r.Stdout)
	}
}

func TestTimeoutKillsTheSandbox(t *testing.T) {
	b := needBwrap(t)
	start := time.Now()
	r := run(t, b, Spec{Command: "sleep 6001 & sleep 6002; wait", Timeout: 500 * time.Millisecond})
	if !r.TimedOut || r.Exit != ExitTimeout || !slices.Equal(r.Flags(), []string{"timeout"}) {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("took %v: the command was not killed at once", d)
	}
	noProcessLeft(t, "sleep 6001")
}

func TestTimeoutWithAChildThatKeepsThePipe(t *testing.T) {
	b := needBwrap(t)
	start := time.Now()
	// The child ignores nothing, but holds stdout: the runner must not wait for it.
	r := run(t, b, Spec{Command: "(sleep 6003) & echo before; sleep 6004", Timeout: 500 * time.Millisecond})
	if !r.TimedOut || string(r.Stdout) != "before\n" {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("took %v: the runner waited for the child", d)
	}
	noProcessLeft(t, "sleep 6003")
}

// noProcessLeft fails when a process with this command line runs. The tests
// use numbers in the commands that no other program uses.
func noProcessLeft(t *testing.T, cmdline string) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	out, _ := exec.Command("pgrep", "-f", "^"+cmdline).Output()
	if len(strings.TrimSpace(string(out))) > 0 {
		exec.Command("pkill", "-f", "^"+cmdline).Run()
		t.Errorf("a process of the command still runs: %q", out)
	}
}

func TestLargeOutputIsCutInTheMiddle(t *testing.T) {
	b := needBwrap(t)
	r := run(t, b, Spec{Command: "head -c 100000 /dev/zero | tr '\\0' a; printf 'END'; echo err >&2"})
	if !r.Truncated || !slices.Equal(r.Flags(), []string{"truncated"}) {
		t.Fatalf("flags %v", r.Flags())
	}
	out := string(r.Stdout)
	marker := "[... 83" // 100003 - 16384 = 83619 bytes omitted
	if !strings.Contains(out, marker) || !strings.HasSuffix(out, "END") || len(out) > HeadBytes+TailBytes+64 {
		t.Fatalf("len %d, marker %v, end %q", len(out), strings.Contains(out, marker), out[len(out)-10:])
	}
	if string(r.Stderr) != "err\n" {
		t.Errorf("stderr %q", r.Stderr)
	}
}

func TestBwrapMissing(t *testing.T) {
	_, err := Bwrap{Path: "/nonexistent/bwrap"}.Run(context.Background(), Spec{Command: "true"})
	if err == nil {
		t.Fatal("no error")
	}
	if err := (Bwrap{Path: "/nonexistent/bwrap"}).Check(); err == nil {
		t.Fatal("Check passed")
	}
	if _, err := (Bwrap{}).Run(context.Background(), Spec{}); err == nil {
		t.Fatal("an empty command was accepted")
	}
}

func TestCapture(t *testing.T) {
	cases := []struct {
		name  string
		size  int
		chunk int
		trunc bool
	}{
		{"empty", 0, 1, false},
		{"small", 100, 7, false},
		{"exactly the limit", HeadBytes + TailBytes, 1000, false},
		{"one byte more", HeadBytes + TailBytes + 1, 1000, true},
		{"large, one write", 1 << 20, 1 << 20, true},
		{"large, small writes", 200000, 13, true},
	}
	for _, c := range cases {
		var cp capture
		data := make([]byte, c.size)
		for i := range data {
			data[i] = byte('a' + i%26)
		}
		for off := 0; off < len(data); off += c.chunk {
			end := min(off+c.chunk, len(data))
			cp.Write(data[off:end])
		}
		out, trunc := cp.bytes()
		if trunc != c.trunc {
			t.Errorf("%s: truncated=%v", c.name, trunc)
		}
		if !c.trunc {
			if string(out) != string(data) {
				t.Errorf("%s: output changed", c.name)
			}
			continue
		}
		if !strings.HasPrefix(string(out), string(data[:HeadBytes])) || !strings.HasSuffix(string(out), string(data[len(data)-TailBytes:])) {
			t.Errorf("%s: the head or the tail is wrong", c.name)
		}
		if len(cp.head) != HeadBytes || len(cp.tail) != TailBytes {
			t.Errorf("%s: kept %d and %d bytes", c.name, len(cp.head), len(cp.tail))
		}
	}
}

func TestHiddenLists(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	t.Setenv("SSH_AUTH_SOCK", "/run/user/1000/agent.sock")
	p := StatePaths("/data/x")
	for _, want := range []string{"/data/x", "/run/user/1000/pasteless"} {
		if !slices.Contains(p, want) {
			t.Errorf("StatePaths misses %s: %v", want, p)
		}
	}
	s := DefaultSecrets("/home/u")
	for _, want := range []string{"/home/u/.ssh", "/home/u/.aws", "/home/u/.kube", "/home/u/.netrc",
		"/home/u/.config/gh", "/home/u/.docker/config.json", "/home/u/.zsh_history", "/run/user/1000/agent.sock",
		"/var/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock",
		"/run/user/1000/docker.sock", "/run/user/1000/podman/podman.sock"} {
		if !slices.Contains(s, want) {
			t.Errorf("DefaultSecrets misses %s", want)
		}
	}
}

// A network namespace does not hide a socket that is a file. A hidden socket refuses the
// connection. The socket is in a directory that is not in /tmp: the command sees /tmp empty.
func TestHiddenSocketRefusesTheConnection(t *testing.T) {
	b := needBwrap(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	dir, err := os.MkdirTemp(".", "sock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, _ = filepath.Abs(dir)
	sock := filepath.Join(dir, "podman.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err) // the path is too long for a socket
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("pong"))
			c.Close()
		}
	}()
	connect := `python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect('` + sock + `'); print(s.recv(10).decode())"`
	if r := run(t, b, Spec{Command: connect}); string(r.Stdout) != "pong\n" {
		t.Fatalf("a command cannot reach the socket (the test is wrong): %q %q", r.Stdout, r.Stderr)
	}
	r := run(t, b, Spec{Command: connect, Hide: []string{sock}})
	if r.Exit == 0 || !strings.Contains(string(r.Stderr), "refused") {
		t.Errorf("the hidden socket accepted: exit %d %q %q", r.Exit, r.Stdout, r.Stderr)
	}
}

func TestNoticeFileIsRemoved(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	os.WriteFile(filepath.Join(d, "token"), []byte("x"), 0o600)
	// An own temporary directory: other tests, in other packages, run commands at
	// the same time, and each one makes a notice file in the shared directory.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	run(t, b, Spec{Dir: d, Hide: []string{filepath.Join(d, "token")}, Command: "true"})
	if left, _ := filepath.Glob(filepath.Join(tmp, "pasteless-notice-*")); len(left) > 0 {
		t.Errorf("a notice file stays: %v", left)
	}
}

func TestProjectSecrets(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, ".envrc": true, ".env.local": true, ".env.production": true,
		".env.example": false, ".env.sample": false, ".env.template": false, ".env.dist": false,
		".env.": false, "env": false, ".environment": false, "dev.env": false,
		"prod.tfvars": true, "x.auto.tfvars.json": true, "terraform.tfstate": true,
		"terraform.tfstate.backup": true, "terraform.tf": false, "main.tf": false,
	} {
		if got := IsProjectSecret(name); got != want {
			t.Errorf("IsProjectSecret(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestExposeProcesses(t *testing.T) {
	b := needBwrap(t)
	count := func(expose []string) int {
		r := run(t, b, Spec{Command: "ls /proc | grep -c '^[0-9]'", Expose: expose})
		var n int
		if _, err := fmt.Sscan(strings.TrimSpace(string(r.Stdout)), &n); err != nil {
			t.Fatalf("%q %q: %v", r.Stdout, r.Stderr, err)
		}
		return n
	}
	if n := count(nil); n > 20 {
		t.Errorf("a default sandbox sees %d processes", n)
	}
	if n := count([]string{"processes"}); n < 30 {
		t.Errorf("with the exposure, the command sees only %d processes", n)
	}
	// The exposure shows the process list. It does not show the environment of other processes.
	r := run(t, b, Spec{Expose: []string{"processes"},
		Command: "ps -eo pid,comm | wc -l; head -c 10 /proc/1/environ 2>&1 | head -c 60"})
	if !strings.Contains(string(r.Stdout), "Permission denied") && !strings.Contains(string(r.Stdout)+string(r.Stderr), "denied") {
		t.Logf("environ of process 1: %q", r.Stdout)
	}
	args := strings.Join(Args(Spec{Command: "ps", Expose: []string{"processes"}}), " ")
	if strings.Contains(args, "--unshare-pid") || strings.Contains(args, "--proc") {
		t.Errorf("a pid namespace with the exposure: %s", args)
	}
}

func TestExposeProcessesTimeoutKillsTheTree(t *testing.T) {
	b := needBwrap(t)
	start := time.Now()
	r := run(t, b, Spec{Expose: []string{"processes"}, Timeout: 500 * time.Millisecond,
		Command: "(sleep 6011) & sleep 6012 & wait"})
	if !r.TimedOut {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	noProcessLeft(t, "sleep 6011")
	noProcessLeft(t, "sleep 6012")
}

// A process that its parent left becomes a child of the runner (the sub-reaper). The runner must
// end it, and remove its zombie, at the end of the command and at the timeout (ADR 0013).
func TestExposeProcessesEndsAProcessWhoseParentEnded(t *testing.T) {
	b := needBwrap(t)
	before := ownChildren()
	// The subshell ends at once: sleep has no parent in the sandbox.
	r := run(t, b, Spec{Expose: []string{"processes"}, Command: "(sleep 6021 >/dev/null 2>&1 &); echo ok"})
	if string(r.Stdout) != "ok\n" || r.Exit != 0 {
		t.Fatalf("%+v", r)
	}
	noProcessLeft(t, "sleep 6021")
	if left := ownChildren(); len(left) != len(before) {
		t.Errorf("children of the runner: %v, before: %v", left, before)
	}

	start := time.Now()
	r = run(t, b, Spec{Expose: []string{"processes"}, Timeout: 500 * time.Millisecond,
		Command: "(sleep 6022 >/dev/null 2>&1 &); (sleep 6023 >/dev/null 2>&1 &); sleep 6024"})
	if !r.TimedOut || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("%+v after %v", r, time.Since(start))
	}
	for _, c := range []string{"sleep 6022", "sleep 6023", "sleep 6024"} {
		noProcessLeft(t, c)
	}
	if left := ownChildren(); len(left) != len(before) {
		t.Errorf("children of the runner: %v, before: %v", left, before)
	}
}

// Another child of the runner, that started before the command, stays.
func TestExposeProcessesLeavesOtherChildren(t *testing.T) {
	b := needBwrap(t)
	other := exec.Command("sleep", "6025")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	run(t, b, Spec{Expose: []string{"processes"}, Command: "(sleep 6026 >/dev/null 2>&1 &); true"})
	if err := syscall.Kill(other.Process.Pid, 0); err != nil {
		t.Errorf("the other child was killed: %v", err)
	}
	noProcessLeft(t, "sleep 6026")
}

func TestExposeDevice(t *testing.T) {
	b := needBwrap(t)
	if fi, err := os.Stat("/dev/fuse"); err != nil || fi.Mode()&os.ModeDevice == 0 {
		t.Skip("no /dev/fuse on this host")
	}
	probe := "test -c /dev/fuse && echo yes || echo no"
	if r := run(t, b, Spec{Command: probe}); string(r.Stdout) != "no\n" {
		t.Fatalf("a default sandbox has /dev/fuse: %q", r.Stdout)
	}
	if r := run(t, b, Spec{Command: probe, Expose: []string{"device:/dev/fuse"}}); string(r.Stdout) != "yes\n" {
		t.Fatalf("the exposure did not bind the device: %q %q", r.Stdout, r.Stderr)
	}
	// Only that device: not the others.
	r := run(t, b, Spec{Command: "test -e /dev/kvm && echo kvm; test -e /dev/fuse && echo fuse", Expose: []string{"device:/dev/fuse"}})
	if string(r.Stdout) != "fuse\n" {
		t.Errorf("%q", r.Stdout)
	}
	// A device that does not exist is skipped by Args.
	if a := strings.Join(Args(Spec{Command: "x", Expose: []string{"device:/dev/nonexistent"}}), " "); strings.Contains(a, "nonexistent") {
		t.Errorf("a missing device was bound: %s", a)
	}
}

func TestWorkingDirectoryInTmp(t *testing.T) {
	b := needBwrap(t)
	d, err := os.MkdirTemp("", "pasteless-cwd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	os.WriteFile(filepath.Join(d, "data"), []byte("in the project"), 0o600)
	// Read mode: the directory is there, and read-only. The rest of /tmp is empty.
	r := run(t, b, Spec{Dir: d, Command: "cat data; touch new 2>/dev/null && echo WROTE; ls /tmp | wc -l"})
	if string(r.Stdout) != "in the project1\n" || r.Exit != 0 {
		t.Fatalf("%q %q exit %d", r.Stdout, r.Stderr, r.Exit)
	}
	if _, err := os.Stat(filepath.Join(d, "new")); err == nil {
		t.Error("a write reached the directory in read mode")
	}
	// Write mode: as before.
	r = run(t, b, Spec{Dir: d, Writable: true, Command: "touch new && echo ok"})
	if string(r.Stdout) != "ok\n" {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	for p, want := range map[string]bool{"/tmp": true, "/tmp/x/y": true, "/var/tmp/z": true, "/tmpx": false, "/home/a": false, "": false, "/tmp/../etc": false} {
		if inTmp(p) != want {
			t.Errorf("inTmp(%q) = %v", p, !want)
		}
	}
}

func TestHiddenDirectoryShowsTheNoticeAtTheNamesOfItsEntries(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	dir := filepath.Join(d, ".ssh")
	os.MkdirAll(filepath.Join(dir, "keys.d"), 0o700)
	os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("PRIVATE-KEY"), 0o600)
	os.WriteFile(filepath.Join(dir, "keys.d", "inner"), []byte("PRIVATE-INNER"), 0o600)
	for _, writable := range []bool{false, true} {
		r := run(t, b, Spec{Dir: d, Hide: []string{dir}, Writable: writable,
			Command: "cat .ssh/id_ed25519; echo ---; ls .ssh; echo ---; ls .ssh/keys.d; cat .ssh/keys.d/PASTELESS-HIDDEN.txt; cat .ssh/keys.d/inner"})
		out := string(r.Stdout) + string(r.Stderr)
		if strings.Contains(out, "PRIVATE") {
			t.Fatalf("writable=%v: a secret is visible:\n%s", writable, out)
		}
		for _, want := range []string{"This file is hidden by Pasteless", "id_ed25519", "keys.d", NoticeName} {
			if !strings.Contains(out, want) {
				t.Errorf("writable=%v: missing %q in:\n%s", writable, want, out)
			}
		}
		// A file that is not in the hidden directory is still not there.
		if !strings.Contains(out, "inner: No such file") {
			t.Errorf("writable=%v: the nested file is not absent:\n%s", writable, out)
		}
	}
	// The host files are the same.
	if b, _ := os.ReadFile(filepath.Join(dir, "id_ed25519")); string(b) != "PRIVATE-KEY" {
		t.Error("the host file changed")
	}
	// Many entries: only the first ones are mirrored, and nothing fails.
	many := filepath.Join(d, "many")
	os.Mkdir(many, 0o700)
	for i := 0; i < maxMirrored+20; i++ {
		os.WriteFile(filepath.Join(many, strings.Repeat("f", 1)+string(rune('a'+i%26))+strings.Repeat("x", i/26)), []byte("S"), 0o600)
	}
	if r := run(t, b, Spec{Dir: d, Hide: []string{many}, Command: "ls many | wc -l"}); strings.TrimSpace(string(r.Stdout)) != "65" {
		t.Errorf("entries shown: %q %q", r.Stdout, r.Stderr)
	}
}

// The names of the hidden paths are not in the command line of bwrap: PID 1 of the sandbox, and
// a command reads it in /proc/1/cmdline.
func TestHiddenNamesAreNotInTheCommandLine(t *testing.T) {
	b := needBwrap(t)
	d := work(t)
	secret := filepath.Join(d, "private-folder-name")
	if err := os.Mkdir(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	r := run(t, b, Spec{Command: "tr '\\0' ' ' </proc/1/cmdline; echo; ls -d private-f*", Dir: d, Hide: []string{secret}})
	if r.Exit != 0 {
		t.Fatalf("exit %d: %s", r.Exit, r.Stderr)
	}
	cmdline, _, _ := strings.Cut(string(r.Stdout), "\n")
	if strings.Contains(cmdline, "private-folder-name") || strings.Contains(cmdline, "--tmpfs") {
		t.Errorf("the command line of PID 1 shows the arguments: %q", cmdline)
	}
}

// A command has no network, unless the request exposes it (ADR 0043): not even the loopback of the
// host.
func TestNoNetworkUnlessExposed(t *testing.T) {
	b := needBwrap(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	cmd := fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", port) // a connection to the host
	d := work(t)
	if r := run(t, b, Spec{Command: cmd, Dir: d}); r.Exit == 0 {
		t.Error("a command with no exposure reached the loopback of the host")
	}
	if r := run(t, b, Spec{Command: cmd, Dir: d, Expose: []string{"network"}}); r.Exit != 0 {
		t.Errorf("a command with the exposure network did not reach the host: exit %d: %s", r.Exit, r.Stderr)
	}
}

// bwrap cannot bind a file over a socket that the user cannot open, for example the socket of
// Docker for a user who is not in the group docker. Such a socket is out of reach already: the
// sandbox does not hide it, and the command runs.
func TestSocketThatTheUserCannotOpenDoesNotStopTheCommand(t *testing.T) {
	b := needBwrap(t)
	if os.Getuid() == 0 {
		t.Skip("root can open every socket")
	}
	dir, err := os.MkdirTemp(".", "sock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, _ = filepath.Abs(dir)
	sock := filepath.Join(dir, "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	if kind, _ := hidePath(sock); kind != "" {
		t.Errorf("a socket that the user cannot open is hidden as a %s", kind)
	}
	r := run(t, b, Spec{Command: "echo ran", Hide: []string{sock}})
	if string(r.Stdout) != "ran\n" || r.Exit != 0 {
		t.Errorf("the command did not run: exit %d %q %q", r.Exit, r.Stdout, r.Stderr)
	}
}

// Watch gets the output so far while the command runs, and a last call when it ends (ADR 0058).
func TestWatchGetsTheOutputWhileTheCommandRuns(t *testing.T) {
	b := needBwrap(t)
	type call struct {
		out, err string
		done     bool
	}
	var mu sync.Mutex
	var calls []call
	r := run(t, b, Spec{Command: "echo one; sleep 0.5; echo two >&2; sleep 0.5; echo three", WatchEvery: 100 * time.Millisecond,
		Watch: func(o, e []byte, done bool) {
			mu.Lock()
			calls = append(calls, call{string(o), string(e), done})
			mu.Unlock()
		}})
	mu.Lock()
	defer mu.Unlock()
	if string(r.Stdout) != "one\nthree\n" || len(calls) < 3 {
		t.Fatalf("%+v %+v", r, calls)
	}
	if calls[0].out != "one\n" || calls[0].done {
		t.Errorf("the first call: %+v", calls[0])
	}
	last := calls[len(calls)-1]
	if last != (call{"one\nthree\n", "two\n", true}) {
		t.Errorf("the last call: %+v", last)
	}
	for _, c := range calls[:len(calls)-1] {
		if c.done {
			t.Errorf("a call before the end is done: %+v", c)
		}
	}
}

// A command with no output has no call: there is nothing to show.
func TestWatchHasNoCallWithoutOutput(t *testing.T) {
	b := needBwrap(t)
	called := false
	run(t, b, Spec{Command: "true", Watch: func([]byte, []byte, bool) { called = true }})
	if called {
		t.Error("Watch was called")
	}
}

// serveSocket makes a unix socket that answers "pong", and a command that connects to it.
func serveSocket(t *testing.T, sock string) string {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err) // the path is too long for a socket
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("pong"))
			c.Close()
		}
	}()
	return `python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect('` + sock + `'); print(s.recv(10).decode())"`
}

// A command in a network namespace still connects to a socket that is a file: the session bus
// lets it start a process outside the sandbox. A runtime directory is an empty tmpfs, in every mode.
func TestRuntimeDirectoryIsEmpty(t *testing.T) {
	b := needBwrap(t)
	rt := work(t)
	connect := serveSocket(t, filepath.Join(rt, "bus"))
	if r := run(t, b, Spec{Command: connect}); string(r.Stdout) != "pong\n" {
		t.Fatalf("a command cannot reach the socket (the test is wrong): %q %q", r.Stdout, r.Stderr)
	}
	os.WriteFile(filepath.Join(rt, "file"), []byte("x"), 0o600)
	for _, writable := range []bool{false, true} {
		r := run(t, b, Spec{Command: connect, Writable: writable, Runtime: []string{rt}})
		if r.Exit == 0 || strings.Contains(string(r.Stdout), "pong") {
			t.Errorf("writable %v: the socket in the runtime directory answered: %q %q", writable, r.Stdout, r.Stderr)
		}
		r = run(t, b, Spec{Command: "ls -A " + rt + " | wc -l; touch " + rt + "/new && echo new", Writable: writable, Runtime: []string{rt}})
		if string(r.Stdout) != "0\nnew\n" {
			t.Errorf("writable %v: the runtime directory is not empty and new: %q %q", writable, r.Stdout, r.Stderr)
		}
		if _, err := os.Stat(filepath.Join(rt, "new")); err == nil {
			t.Errorf("writable %v: a write in the runtime directory reached the host", writable)
		}
	}
}

// A request shows a socket in the runtime directory, for example `--unhide ssh-agent`. Only this one
// stays, and only the hidden entries that it did not name are gone. The names of the hidden
// paths in the runtime directory are not in the sandbox.
func TestRuntimeDirectoryKeepsWhatTheRequestShows(t *testing.T) {
	b := needBwrap(t)
	rt := work(t)
	agent := filepath.Join(rt, "agent")
	connect := serveSocket(t, agent)
	other := filepath.Join(rt, "other")
	os.WriteFile(other, []byte("x"), 0o600)
	r := run(t, b, Spec{Command: connect, Runtime: []string{rt}, RuntimeShow: []string{agent}, Hide: []string{other}})
	if string(r.Stdout) != "pong\n" {
		t.Fatalf("the shown socket does not answer: %q %q", r.Stdout, r.Stderr)
	}
	r = run(t, b, Spec{Command: "ls -A " + rt, Runtime: []string{rt}, RuntimeShow: []string{agent}, Hide: []string{other}})
	if string(r.Stdout) != "agent\n" {
		t.Errorf("the runtime directory has %q, want only the shown socket", r.Stdout)
	}
}

// The tmux socket and the X server socket are in /tmp. In mode write the command sees the /tmp of the host.
func TestWriteModeHidesTheSocketsOfTheTerminal(t *testing.T) {
	b := needBwrap(t)
	tmp := work(t)
	dir := filepath.Join(tmp, fmt.Sprintf("tmux-%d", os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMUX_TMPDIR", tmp)
	connect := serveSocket(t, filepath.Join(dir, "default"))
	if r := run(t, b, Spec{Command: connect, Writable: true}); r.Exit == 0 || strings.Contains(string(r.Stdout), "pong") {
		t.Errorf("the socket of tmux answered: %q %q", r.Stdout, r.Stderr)
	}
	if got := strings.Join(hideTmpSockets(), " "); !strings.Contains(got, "--tmpfs "+dir) {
		t.Errorf("hideTmpSockets = %q, want a tmpfs over %s", got, dir)
	}
}

func TestRuntimeDirs(t *testing.T) {
	d := work(t)
	link := d + "-link"
	if err := os.Symlink(d, link); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(link)
	t.Setenv("XDG_RUNTIME_DIR", link)
	got := RuntimeDirs()
	if len(got) == 0 || got[0] != d {
		t.Errorf("RuntimeDirs = %v, want the real path %s first", got, d)
	}
	for i, x := range got {
		if slices.Contains(got[i+1:], x) {
			t.Errorf("%s twice in %v", x, got)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", "/nonexistent")
	for _, x := range RuntimeDirs() {
		if x == "/nonexistent" {
			t.Error("a directory that does not exist")
		}
	}
	if !inAny([]string{"/run/user/1"}, "/run/user/1/bus") || inAny([]string{"/run/user/1"}, "/run/user/12/bus") ||
		inAny([]string{"/run/user/1"}, "/run/user") {
		t.Error("inAny")
	}
}
