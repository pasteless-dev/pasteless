package main

import (
	"bufio"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// `pasteless relay --allow-pin` keeps the keyrings with these pins and refuses the
// others (ADR 0051, design 2.4). It builds the real program.
func TestRelayAllowPin(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program")
	}
	identity := func(name string) *store.Identity {
		st, err := store.Open(filepath.Join(t.TempDir(), "data"), true)
		if err != nil {
			t.Fatal(err)
		}
		id, err := store.FirstStart(st, name, name+"-laptop")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	alice, mallory := identity("alice"), identity("mallory")
	pins, err := alice.Store.PersonalPins()
	if err != nil || len(pins) != 2 || pins[0] != alice.User.Pin() || pins[1] != alice.Org.Pin() {
		t.Fatalf("pins %v, err %v", pins, err)
	}

	bin := filepath.Join(t.TempDir(), "pasteless")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin, "relay", "--listen", addr, "--allow-pin", string(pins[0])+","+string(pins[1]))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	// send makes a connection, uploads the chains of id and reads what the relay answers.
	send := func(id *store.Identity) *protocol.Frame {
		var nc net.Conn
		for i := 0; i < 100; i++ {
			if nc, err = net.Dial("tcp", addr); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		up := protocol.ChainFrames(id.User.Pin(), 1, id.User.Envelopes())
		if err := relaynet.Start(nc, addr, protocol.RoleRequester, nil, up); err != nil {
			t.Fatal(err)
		}
		nc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		line, err := protocol.ReadLine(bufio.NewReader(nc))
		if err != nil {
			return nil // no answer: the relay kept the chain
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := send(alice); f != nil {
		t.Fatalf("the relay refused the keyring of its user: %+v", f)
	}
	if f := send(mallory); f == nil || f.Error == nil || f.Error.Code != protocol.ErrForbidden {
		t.Fatalf("want forbidden for a keyring that is not allowed, got %+v", f)
	}
	bad := exec.Command(bin, "relay", "--listen", "127.0.0.1:0", "--allow-pin", "nonsense")
	if out, err := bad.CombinedOutput(); err == nil || len(out) == 0 {
		t.Fatalf("a bad pin must stop the relay with a message: %v %s", err, out)
	}
}
