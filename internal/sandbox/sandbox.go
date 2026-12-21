// Package sandbox runs one approved command in a bwrap sandbox (design 5.14,
// 6.3, ADR 0012). Nothing else in Pasteless starts a command of an agent.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Exit codes that the runner reports (ADR 0012).
const (
	ExitTimeout = 124 // as timeout(1)
)

// Spec describes one command.
type Spec struct {
	Command  string        // a shell command line, run with bash -c
	Writable bool          // false: the file system is read-only (mode read)
	Dir      string        // the working directory. "": the current directory
	Env      []string      // the process environment. nil: the environment of this process
	Hide     []string      // paths that the command must not see
	Expose   []string      // `network`, `processes` and `device:PATH` (ADR 0013, ADR 0043)
	Timeout  time.Duration // 0: no limit
	// Discard (mode read only): the writes to the working directory go to a layer that the sandbox
	// throws away when the command ends (ADR 0032). Run sets it, when the probe worked.
	Discard bool
	// Notice is the path of a file that shows in place of each hidden file. Run
	// makes it. "": /dev/null, so a hidden file looks empty.
	Notice string
	// Watch gets a copy of the output so far, every WatchEvery, when the output changed (ADR
	// 0058). It gets a last call when the command ends, with done true, if there is any output.
	// The command does not wait for it. nil: no call.
	Watch func(stdout, stderr []byte, done bool)
	// WatchEvery is the time between two calls of Watch. 0: 2 seconds.
	WatchEvery time.Duration
	// Runtime lists the runtime directories of the user (RuntimeDirs). Each one is an empty tmpfs
	// in the sandbox, with only the paths of RuntimeShow in it. A network namespace does not stop
	// a connection to a socket that is a file: the session bus and the sockets of the desktop
	// give a command the whole session.
	Runtime []string
	// RuntimeShow are the paths that the request shows: they stay in a runtime directory.
	RuntimeShow []string
}

// NoticeText is what a command reads in place of a hidden file, and in the
// file NoticeName of a hidden directory (ADR 0012). It tells the agent what
// happened and what to do.
const NoticeText = "This file is hidden by Pasteless.\n" +
	"The user can show it to one command: run couldyou again, and name the file with --unhide FILE.\n"

// NoticeName is the name of the notice file in a hidden directory.
const NoticeName = "PASTELESS-HIDDEN.txt"

// Result is what a command did. Exit is 124 after a timeout, and 128 plus the
// signal number when a signal ended the command.
type Result struct {
	Exit      int
	Stdout    []byte
	Stderr    []byte
	Truncated bool // the output of a stream was cut in the middle
	TimedOut  bool
}

// Flags returns the flags of a status for this result (design 4.7).
func (r *Result) Flags() []string {
	flags := []string{}
	if r.Truncated {
		flags = append(flags, "truncated")
	}
	if r.TimedOut {
		flags = append(flags, "timeout")
	}
	return flags
}

// Executor runs commands. The runner uses this interface, so that tests can
// use a fake.
type Executor interface {
	Run(ctx context.Context, s Spec) (*Result, error)
}

// Bwrap runs commands with bubblewrap.
type Bwrap struct {
	Path  string // the program. "": bwrap in PATH
	Layer bool   // this bwrap makes the layer of ADR 0032: ProbeLayer found it out
}

func (b Bwrap) program() string {
	if b.Path != "" {
		return b.Path
	}
	return "bwrap"
}

// Check runs a command in a sandbox with the same arguments as a real
// command. A runner that fails this check must not start (design 5.14).
func (b Bwrap) Check() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := b.Run(ctx, Spec{Command: "true", Dir: "/"})
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return fmt.Errorf("sandbox: bwrap does not work here: %s", firstLine(res.Stderr))
	}
	return nil
}

// ProbeLayer finds out if this bwrap can give a read-only command a writable layer that it throws
// away (ADR 0032). It runs a command in a new directory with the layer, and checks two things: the
// command can write, and the directory is empty afterwards. An old bwrap does not know the options,
// and bwrap does not make the layer when it is setuid or when the kernel has no overlayfs for it.
// On success, it gives a Bwrap that uses the layer for each command of mode read.
func (b Bwrap) ProbeLayer() (Bwrap, error) {
	dir, err := os.MkdirTemp("", "pasteless-probe-")
	if err != nil {
		return b, fmt.Errorf("sandbox: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := b
	p.Layer = true
	res, err := p.Run(ctx, Spec{Command: "echo probe > f && test -s f", Dir: dir})
	if err != nil {
		return b, err
	}
	if res.Exit != 0 {
		return b, fmt.Errorf("sandbox: no layer for the mode read: %s", firstLine(res.Stderr))
	}
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		return b, errors.New("sandbox: no layer for the mode read: a write reached the host")
	}
	return p, nil
}

// Discards says if a command of mode read can write: the writes go to a layer that is thrown away.
func (b Bwrap) Discards() bool { return b.Layer }

func firstLine(b []byte) string {
	for i, c := range b {
		if c == '\n' {
			b = b[:i]
			break
		}
	}
	if len(b) == 0 {
		return "(no message)"
	}
	return string(b)
}

// hidePath says how to hide a path, or "" when there is nothing to hide.
// A directory gets a new empty file system with the notice in it. A file or a
// socket gets the notice. A link is followed: the target is what holds the
// secret.
func hidePath(p string) (kind, real string) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", ""
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", ""
	}
	if fi.IsDir() {
		return "dir", real
	}
	// A command connects to a socket only when it can write to the file. A socket that it cannot
	// write to needs no hiding, and bwrap cannot bind a file over it: the socket of Docker is
	// owned by root, and a user who is not in the group docker cannot open it.
	if fi.Mode()&os.ModeSocket != 0 && syscall.Access(real, 2) != nil { // 2 is W_OK
		return "", ""
	}
	return "file", real
}

// Args returns the arguments of bwrap for a command. The command line is the
// last argument group.
func Args(s Spec) []string {
	hostProcesses := slices.Contains(s.Expose, "processes")
	a := []string{"--die-with-parent", "--new-session"}
	if !slices.Contains(s.Expose, "network") {
		a = append(a, "--unshare-net") // no network, not even the loopback of the host (ADR 0043)
	}
	if !hostProcesses {
		a = append(a, "--unshare-pid")
	}
	if s.Writable {
		a = append(a, "--bind", "/", "/")
	} else {
		a = append(a, "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp")
		// The new /tmp is empty. A working directory in it must stay: the command
		// sees it, like the rest of the file system. With the layer, the command can
		// also write in it, and the writes are lost (ADR 0032).
		switch dir := layerDir(s.Dir); {
		case s.Discard && dir != "":
			a = append(a, "--overlay-src", dir, "--tmp-overlay", dir)
		case inTmp(s.Dir):
			a = append(a, "--ro-bind", s.Dir, s.Dir)
		}
	}
	if !hostProcesses { // with the exposure, the /proc of the host comes with the root
		a = append(a, "--proc", "/proc")
	}
	a = append(a, "--dev", "/dev")
	a = append(a, deviceArgs(s.Expose)...)
	a = append(a, runtimeArgs(s)...)
	if s.Writable { // the real /tmp is there: the sockets of the terminal and of the display are not
		a = append(a, hideTmpSockets()...)
	}
	notice := s.Notice
	if notice == "" {
		notice = "/dev/null"
	}
	var done []string
	for _, p := range s.Hide {
		kind, real := hidePath(p)
		if kind == "" || slices.Contains(done, real) || inAny(s.Runtime, real) {
			continue // a path in a runtime directory is hidden already: its name stays private
		}
		done = append(done, real)
		if kind == "dir" {
			a = append(a, "--tmpfs", real)
			if s.Notice != "" {
				a = append(a, noticeArgs(real, notice)...)
			}
		} else {
			a = append(a, "--ro-bind", notice, real)
		}
	}
	if s.Dir != "" {
		a = append(a, "--chdir", s.Dir)
	}
	return append(a, "--", "bash", "-c", s.Command)
}

// RuntimeDirs returns the runtime directories of the user that exist: $XDG_RUNTIME_DIR and
// /run/user/UID, as real paths, each one once. The runner may have no variable (a unit of the
// system), and the directory is there all the same.
func RuntimeDirs() []string {
	var dirs []string
	for _, d := range []string{os.Getenv("XDG_RUNTIME_DIR"), fmt.Sprintf("/run/user/%d", os.Getuid())} {
		if d == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(d)
		if err != nil || real == "/" {
			continue
		}
		if fi, err := os.Stat(real); err == nil && fi.IsDir() && !slices.Contains(dirs, real) {
			dirs = append(dirs, real)
		}
	}
	return dirs
}

// inAny reports whether path is one of the directories, or is inside one.
func inAny(dirs []string, path string) bool {
	for _, d := range dirs {
		if rel, err := filepath.Rel(d, path); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return true
		}
	}
	return false
}

// runtimeArgs makes each runtime directory an empty tmpfs, and binds the paths that the request
// shows back into it. Only a path that the command can use is bound: a socket that it cannot
// write to is not (hidePath).
func runtimeArgs(s Spec) []string {
	var a []string
	for _, rt := range s.Runtime {
		a = append(a, "--tmpfs", rt)
	}
	var done []string
	for _, p := range s.RuntimeShow {
		kind, real := hidePath(p)
		if kind == "" || !inAny(s.Runtime, real) || slices.Contains(done, real) {
			continue
		}
		done = append(done, real)
		a = append(a, "--bind", real, real)
	}
	return a
}

// hideTmpSockets makes empty the places in /tmp of the sockets that a command can use to type in the
// terminal of the user or in a window: the socket of tmux, and the sockets of the X server. It
// returns the arguments of bwrap. In mode write the command sees the /tmp of the host.
// TMUX_TMPDIR moves the sockets of tmux.
func hideTmpSockets() []string {
	uid := os.Getuid()
	dirs := []string{"/tmp/.X11-unix", fmt.Sprintf("/tmp/tmux-%d", uid)}
	if t := os.Getenv("TMUX_TMPDIR"); t != "" {
		dirs = append(dirs, filepath.Join(t, fmt.Sprintf("tmux-%d", uid)))
	}
	var a []string
	var done []string
	for _, d := range dirs {
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() && !slices.Contains(done, d) {
			done = append(done, d)
			a = append(a, "--tmpfs", d)
		}
	}
	return a
}

// layerDir gives the real path of the directory that gets the layer: the working directory. It
// gives "" when there is none, or when it is the root: an overlay of the root does not have the
// other file systems that are mounted below it.
func layerDir(dir string) string {
	if dir == "" {
		return ""
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real == "/" {
		return ""
	}
	if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
		return ""
	}
	return real
}

// maxMirrored is the number of entries of a hidden directory that show the
// notice at their own name.
const maxMirrored = 64

// noticeArgs makes a hidden directory show the notice: in the file NoticeName,
// and at the name of each entry of the directory (the first maxMirrored). A
// command that reads `~/.ssh/id_ed25519` then reads the notice, and not an
// error that says nothing. The names are visible: the content is not. An entry
// that is a directory is an empty directory with the notice in it.
func noticeArgs(dir, notice string) []string {
	a := []string{"--ro-bind", notice, filepath.Join(dir, NoticeName)}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return a
	}
	n := 0
	for _, e := range ents {
		if e.Name() == NoticeName || n >= maxMirrored {
			continue
		}
		n++
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			a = append(a, "--dir", p, "--ro-bind", notice, filepath.Join(p, NoticeName))
		} else {
			a = append(a, "--ro-bind", notice, p)
		}
	}
	return a
}

// inTmp reports whether a path is /tmp or /var/tmp, or is inside one of them.
func inTmp(p string) bool {
	if p == "" {
		return false
	}
	p = filepath.Clean(p)
	for _, t := range []string{"/tmp", "/var/tmp"} {
		if p == t || strings.HasPrefix(p, t+"/") {
			return true
		}
	}
	return false
}

// deviceArgs binds the devices of the exposures into the minimal /dev. A
// device that is a link in /dev is bound at the path of the link, and at its
// real path.
func deviceArgs(expose []string) []string {
	var a []string
	var done []string
	bind := func(src, dst string) {
		if !slices.Contains(done, dst) {
			done = append(done, dst)
			a = append(a, "--dev-bind", src, dst)
		}
	}
	for _, e := range expose {
		path, ok := strings.CutPrefix(e, "device:")
		if !ok {
			continue
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		bind(real, real)
		bind(real, path)
	}
	return a
}

// Run starts the command, waits for it, and returns what it did. It returns
// an error only when it could not start the sandbox: a command that fails is
// a result.
func (b Bwrap) Run(ctx context.Context, s Spec) (*Result, error) {
	if s.Command == "" {
		return nil, errors.New("sandbox: empty command")
	}
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	s.Discard = b.Layer && !s.Writable
	if len(s.Hide) > 0 {
		n, err := writeNotice()
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.Remove(n) }()
		s.Notice = n
	}
	// The options go through a pipe (--args 3), and not in the command line: PID 1 of the
	// sandbox is bwrap, and a command reads /proc/1/cmdline. The options name the paths
	// that the sandbox hides. bwrap takes the command from its command line, not from the pipe.
	all := Args(s)
	opts, command := all[:len(all)-4], all[len(all)-4:] // the end is: -- bash -c COMMAND
	argsR, argsW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	defer argsR.Close()
	go func() {
		defer argsW.Close()
		_, _ = argsW.Write([]byte(strings.Join(opts, "\x00") + "\x00")) // a write error: bwrap did not start
	}()
	cmd := exec.CommandContext(ctx, b.program(), append([]string{"--args", "3"}, command...)...)
	cmd.ExtraFiles = []*os.File{argsR}
	cmd.Env = s.Env
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	// Cancel kills the bwrap process. With --die-with-parent and --unshare-pid,
	// this ends the first process of the sandbox, and the kernel then ends every
	// other process in it. Killing a process group does not work here:
	// --new-session applies to the process inside bwrap. With the exposure
	// `processes` there is no pid namespace, so the kernel ends nothing else. The runner is the
	// sub-reaper (ADR 0013): killLeft ends every process that the command left, also a
	// process whose parent already ended. It runs at the timeout, and when the command ends.
	exposed := slices.Contains(s.Expose, "processes")
	var keep map[int]bool
	if exposed {
		becomeSubreaper()
		keep = ownChildren()
	}
	cmd.Cancel = func() error {
		if exposed {
			killLeft(cmd.Process.Pid, keep)
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 2 * time.Second // a child that keeps the pipes open
	cmd.Stdin = nil                 // /dev/null: the command cannot read input
	var out, errc capture
	cmd.Stdout, cmd.Stderr = &out, &errc

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		watch(s, &out, &errc, stop)
	}()
	err = cmd.Run()
	if exposed {
		killLeft(cmd.Process.Pid, keep)
	}
	close(stop)
	<-stopped
	if s.Watch != nil && out.count()+errc.count() > 0 {
		o, _ := out.bytes()
		e, _ := errc.bytes()
		s.Watch(o, e, true)
	}
	res := &Result{}
	var timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	switch {
	case cmd.ProcessState == nil:
		return nil, fmt.Errorf("sandbox: cannot start %s: %w", b.program(), err)
	case timedOut:
		res.TimedOut, res.Exit = true, ExitTimeout
	default:
		res.Exit = exitCode(cmd.ProcessState)
	}
	var truncOut, truncErr bool
	res.Stdout, truncOut = out.bytes()
	res.Stderr, truncErr = errc.bytes()
	res.Truncated = truncOut || truncErr
	return res, nil
}

// watch calls s.Watch every s.WatchEvery with the output so far, when it changed, until stop closes.
func watch(s Spec, out, errc *capture, stop <-chan struct{}) {
	if s.Watch == nil {
		return
	}
	every := s.WatchEvery
	if every <= 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var last int64
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			n := out.count() + errc.count()
			if n == last {
				continue
			}
			last = n
			o, _ := out.bytes()
			e, _ := errc.bytes()
			s.Watch(o, e, false)
		}
	}
}

// writeNotice makes the file that shows in place of the hidden files.
func writeNotice() (string, error) {
	f, err := os.CreateTemp("", "pasteless-notice-")
	if err != nil {
		return "", fmt.Errorf("sandbox: %w", err)
	}
	_, err = f.WriteString(NoticeText)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("sandbox: %w", err)
	}
	return f.Name(), nil
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
