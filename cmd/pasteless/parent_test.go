package main

import (
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/parent"
)

// noPin is a pin that no keyring has. A relay needs a list of pins, and these tests keep no keyring.
var noPin = "sha256:" + strings.Repeat("0", 64)

// The relay that a program starts stops with that program (design 7.23). A relay
// that nobody started with a pipe runs until a signal. It builds the real program.
func TestRelayStopsWithItsStarter(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program")
	}
	bin := filepath.Join(t.TempDir(), "pasteless")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	up := func(addr string) bool {
		for i := 0; i < 100; i++ {
			if nc, err := net.Dial("tcp", addr); err == nil {
				nc.Close()
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}

	// With the pipe: it stops when the starter closes the pipe.
	addr := free()
	cmd := exec.Command(bin, "relay", "--listen", addr, "--allow-pin", noPin)
	pipe, err := parent.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if !up(addr) {
		t.Fatal("the relay did not start")
	}
	pipe.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the relay did not stop with its starter")
	}

	// With no pipe: it runs on, with no input at all.
	addr = free()
	cmd = exec.Command(bin, "relay", "--listen", addr, "--allow-pin", noPin)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done = make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer cmd.Process.Kill()
	if !up(addr) {
		t.Fatal("the relay did not start")
	}
	select {
	case <-done:
		t.Fatal("a relay with no pipe stopped")
	case <-time.After(500 * time.Millisecond):
	}
}
