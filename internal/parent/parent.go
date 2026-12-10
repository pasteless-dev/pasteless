// Package parent ties the life of a child process to the program that started it
// (design 7.23). A program stops the processes that it started when it stops, for
// any reason, a crash included. It does not stop a process that was already running.
//
// The starter makes a pipe and passes the read end to the child as a file
// descriptor. It names the number in the variable PASTELESS_PARENT_FD. The child
// stops when it reads end-of-file on that descriptor, that is, when the starter
// stops and the system closes the write end. With no variable, the process runs
// until a signal.
package parent

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// Env is the variable that names the descriptor.
const Env = "PASTELESS_PARENT_FD"

// Start starts cmd as a child that stops with this program. It returns the write
// end of the pipe. The caller must keep it open for as long as the child must
// run: when the caller closes it, or when this program stops, the child stops.
// The Go runtime closes a file that nothing refers to, so the caller must keep
// a reference. Start sets cmd.ExtraFiles and the variable in cmd.Env, and it
// uses the environment of this program when cmd.Env is nil.
func Start(cmd *exec.Cmd) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	fd := 3 + len(cmd.ExtraFiles) - 1 // the child gets ExtraFiles from descriptor 3
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = nil
	for _, e := range env {
		if !strings.HasPrefix(e, Env+"=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, Env+"="+strconv.Itoa(fd))
	err = cmd.Start()
	r.Close() // the child has its own copy
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// Watch makes a process that a program started stop with it. It does nothing when
// the variable is not set. Otherwise it calls stop when the starter stops. It
// returns an error when the variable is not a descriptor number: a wrong value
// must not leave a process that runs for ever.
func Watch(stop func()) error {
	v, ok := os.LookupEnv(Env)
	if !ok {
		return nil
	}
	if err := os.Unsetenv(Env); err != nil { // a process that this one starts must not read it
		return err
	}
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return fmt.Errorf("%s=%q is not a file descriptor", Env, v)
	}
	syscall.CloseOnExec(fd) // the commands that this process runs must not get it
	f := os.NewFile(uintptr(fd), "parent")
	if f == nil {
		return fmt.Errorf("%s=%d is not a file descriptor", Env, fd)
	}
	go func() {
		_, _ = io.Copy(io.Discard, f)
		stop()
	}()
	return nil
}
