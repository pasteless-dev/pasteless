package relaynet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/pasteless-dev/pasteless/internal/parent"
)

func canDial(addr string) bool {
	nc, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	nc.Close()
	return true
}

// EnsureRunning starts a relay when none runs (design 2.4). It starts one only for
// DefaultAddr. The relay keeps the personal keyrings of the user of dataDir and no others
// (`pasteless relay --personal`). For another address it returns an error: the admin runs
// that relay.
//
// The relay is a child process of the caller, and it stops when the caller stops
// (package parent). The function keeps the pipe open for the life of the process.
func EnsureRunning(addr, dataDir string) error {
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
	cmd := exec.Command(exe, "relay", "--personal")
	cmd.Env = append(os.Environ(), "PASTELESS_DATA_DIR="+dataDir) // the last value wins
	pipe, err := parent.Start(cmd)
	if err != nil {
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
