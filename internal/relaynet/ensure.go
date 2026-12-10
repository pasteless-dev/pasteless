package relaynet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/parent"
	"github.com/pasteless-dev/pasteless/protocol"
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
// DefaultAddr, and only with pins: the relay keeps the keyrings with these pins and no
// others. The pins are those of the personal keyrings of the user (Store.PersonalPins).
// For another address, or with no pins, it returns an error: the admin runs that relay.
//
// The relay is a child process of the caller, and it stops when the caller stops
// (package parent). The function keeps the pipe open for the life of the process.
func EnsureRunning(addr string, pins []protocol.Hash) error {
	if addr == "" {
		addr = Address()
	}
	if canDial(addr) {
		return nil
	}
	if addr != DefaultAddr {
		return fmt.Errorf("relay: nothing listens on %s, and pasteless starts a relay only on %s", addr, DefaultAddr)
	}
	if len(pins) == 0 {
		return fmt.Errorf("relay: nothing listens on %s, and this machine has no keyring of its own to start a relay for: run a relay", addr)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var list []string
	for _, p := range pins {
		list = append(list, string(p))
	}
	cmd := exec.Command(exe, "relay", "--allow-pin", strings.Join(list, ","))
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
