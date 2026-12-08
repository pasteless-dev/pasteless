package relay

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func canDial(path string) bool {
	nc, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	nc.Close()
	return true
}

// EnsureRunning starts a relay for the directory when none runs (design 2.1).
// The relay is a separate process that has its own session: it keeps running
// when the program that started it stops. It keeps nothing on disk, so a
// restart loses nothing.
func EnsureRunning(dir string) error {
	p := PathsIn(dir)
	if canDial(p.Runners) {
		return nil
	}
	if err := p.Check(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "relay", "--dir", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("relay: cannot start the relay: %w", err)
	}
	go func() { _ = cmd.Wait() }() // no zombie, if the relay stops before this program does
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if canDial(p.Runners) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("relay: the relay did not start in 5 seconds")
}
