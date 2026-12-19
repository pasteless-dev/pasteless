package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	// start runs `pasteless relay` with args and env, and returns its address.
	start := func(env []string, args ...string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		cmd := exec.Command(bin, append([]string{"relay", "--listen", addr}, args...)...)
		cmd.Env = append(os.Environ(), env...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		return addr
	}

	// send makes a connection, uploads the chains of id and reads what the relay answers.
	send := func(addr string, id *store.Identity) *protocol.Frame {
		var nc net.Conn
		var err error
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
	// check says that a relay keeps the keyrings of alice and refuses those of mallory.
	check := func(what, addr string) {
		t.Helper()
		if f := send(addr, alice); f != nil {
			t.Fatalf("%s: the relay refused the keyring of its user: %+v", what, f)
		}
		if f := send(addr, mallory); f == nil || f.Error == nil || f.Error.Code != protocol.ErrForbidden {
			t.Fatalf("%s: want forbidden for a keyring that is not allowed, got %+v", what, f)
		}
	}
	check("--allow-pin", start(nil, "--allow-pin", string(pins[0])+","+string(pins[1])))
	check("--allow-pin, one pin", start(nil, "--allow-pin", string(pins[0])))
	check("--personal", start([]string{"PASTELESS_DATA_DIR=" + alice.Store.Dir()}, "--personal"))

	// `pasteless pins` writes a list that `--allow-pin` takes as it is, and `--long` writes the
	// pins in its first column.
	dataDir := "--data-dir=" + alice.Store.Dir()
	short, err := exec.Command(bin, "pins", dataDir).Output()
	if err != nil {
		t.Fatalf("pasteless pins: %v", err)
	}
	if want := string(pins[0]) + "," + string(pins[1]) + "\n"; string(short) != want {
		t.Fatalf("pasteless pins wrote %q, want %q", short, want)
	}
	check("the output of pasteless pins", start(nil, "--allow-pin", string(short)))
	long, err := exec.Command(bin, "pins", "--long", dataDir).Output()
	if err != nil {
		t.Fatalf("pasteless pins --long: %v", err)
	}
	if want := string(pins[0]) + "\tuser\talice\n" + string(pins[1]) + "\torg\tpersonal\n"; string(long) != want {
		t.Fatalf("pasteless pins --long wrote %q, want %q", long, want)
	}

	// A bad pin, a data directory with no keyring, and a relay with no list stop the relay with a
	// message. The relay has no mode that keeps every keyring (design 2.4). The timeout makes a
	// relay that starts by mistake fail the test, and not block it. The data directory exists, has the
	// mode 0700 and has no keyring.
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--allow-pin", "nonsense"}, "not a pin"},
		{[]string{"--personal"}, "no keyring"},
		{nil, "--personal or --allow-pin"},
		{[]string{"--allow-pin", ""}, "--personal or --allow-pin"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		bad := exec.CommandContext(ctx, bin, append([]string{"relay", "--listen", "127.0.0.1:0"}, c.args...)...)
		bad.Env = append(os.Environ(), "PASTELESS_DATA_DIR="+empty)
		out, err := bad.CombinedOutput()
		cancel()
		if err == nil || !strings.Contains(string(out), c.want) {
			t.Fatalf("%v must stop the relay with %q: %v %s", c.args, c.want, err, out)
		}
	}
}

// `pasteless pins` stops with a message when the data directory has no keyring, and when it gets
// an argument.
func TestPinsStops(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program")
	}
	bin := filepath.Join(t.TempDir(), "pasteless")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--data-dir=" + empty}, "no keyring"},
		{[]string{"--data-dir=" + empty, "--long"}, "no keyring"},
		{[]string{"--data-dir=" + empty, "extra"}, "usage: pasteless pins"},
	} {
		out, err := exec.Command(bin, append([]string{"pins"}, c.args...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), c.want) {
			t.Errorf("%v must stop with %q: %v %s", c.args, c.want, err, out)
		}
	}
}
