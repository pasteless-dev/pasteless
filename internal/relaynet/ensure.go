package relaynet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"
)

func canDial(addr string) bool {
	nc, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	nc.Close()
	return true
}

// EnsureRunning starts a relay when none runs (design 2.5). It starts one only for
// DefaultAddr. For another address it returns an error: the admin runs that relay.
//
// The relay is a child process of the caller. It reads its standard input, and it
// stops when the input closes, that is, when the caller stops. The caller must not
// close the pipe, so the function keeps it open for the life of the process.
func EnsureRunning(addr string) error {
	if addr == "" {
		addr = Address()
	}
	if canDial(addr) {
		return nil
	}
	if addr != DefaultAddr {
		return fmt.Errorf("relay: nothing listens on %s, and pasteless starts a relay only on %s", addr, DefaultAddr)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "relay", "--child")
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("relay: cannot start the relay: %w", err)
	}
	children = append(children, pipe) // keeps the pipe open until this program stops
	go func() { _ = cmd.Wait() }()    // no zombie, if the relay stops before this program does
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if canDial(addr) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("relay: the relay did not start in 5 seconds")
}

var children []interface{ Close() error }
