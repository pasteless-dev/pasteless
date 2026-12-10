package relay

import (
	"encoding/json"
	"testing"

	"github.com/pasteless-dev/pasteless/protocol"
)

// readUntilClosed reads frames until the relay closes the connection, and
// returns the last error frame.
func readUntilClosed(t *testing.T, c *client) *protocol.Frame {
	t.Helper()
	var last *protocol.Frame
	for {
		f, err := c.recvWithin(2 * 1e9)
		if err != nil {
			return last
		}
		if f.Error != nil {
			last = f
		}
	}
}

func TestAnonymousFramesAreLimited(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	anon := w.anonymous() // the hello is the first frame
	// The hello was the first frame: the relay answers the next maxAnonFrames-1
	// questions, then refuses.
	for i := 1; i < maxAnonFrames; i++ {
		anon.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: hash("e")}, Ref: u(1)})
		anon.expectError(protocol.ErrUnknownKeyring)
	}
	anon.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: hash("e")}, Ref: u(1)})
	if f := readUntilClosed(t, anon); f == nil || f.Error.Code != protocol.ErrForbidden {
		t.Fatalf("want forbidden before the close, got %+v", f)
	}
	// A proven key has no such limit.
	dev := w.device()
	for i := 0; i < maxAnonFrames+10; i++ {
		dev.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(2)})
		if f := dev.recv(); f.Online == nil {
			t.Fatalf("%+v", f)
		}
	}
}

func TestAnonymousConnectionsAreLimited(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	var anons []*client
	for i := 0; i < maxAnon; i++ {
		anons = append(anons, w.anonymous())
	}
	settle()
	extra := w.anonymous()
	if f := readUntilClosed(t, extra); f == nil || f.Error.Code != protocol.ErrForbidden {
		t.Fatalf("want forbidden, got %+v", f)
	}
	// A client with a proven key still gets in.
	dev := w.device()
	dev.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
	if f := dev.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
	// A place is free again when an anonymous connection closes.
	anons[0].nc.Close()
	settle()
	again := w.anonymous()
	again.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: hash("e")}, Ref: u(1)})
	if f := again.recv(); f.Error == nil || f.Error.Code != protocol.ErrUnknownKeyring {
		t.Fatalf("%+v", f)
	}
}

func TestAllowPin(t *testing.T) {
	_, addr := start(t)
	alice := newWorld(t, addr, "alice")
	mallory := newWorld(t, addr, "mallory")
	allowed := map[protocol.Hash]bool{alice.id.User.Pin(): true, alice.id.Org.Pin(): true}
	_, addr = startWith(t, func(p protocol.Hash) bool { return allowed[p] })
	alice.addr, mallory.addr = addr, addr

	// The allowed keyrings work.
	dev := alice.device()
	run := alice.runner()
	settle()
	run.expectNothing()
	dev.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
	if f := dev.recv(); f.Online == nil || len(f.Online.Envs) != 1 {
		t.Fatalf("%+v", f)
	}

	// A keyring that is not allowed gets forbidden, and the relay keeps nothing.
	c := dialRaw(t, addr)
	c.challenge()
	for _, f := range mallory.upload() {
		f.Ref = u(7)
		c.send(f)
		c.expectError(protocol.ErrForbidden)
	}
	req := alice.requester()
	req.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: mallory.id.User.Pin()}, Ref: u(2)})
	if f := req.recv(); f.Error == nil || f.Error.Code != protocol.ErrUnknownKeyring {
		t.Fatalf("%+v", f)
	}
	// A join that names the pin has no device to go to.
	anon := alice.anonymous()
	anon.send(&protocol.Frame{Join: &protocol.JoinFrame{Pin: mallory.id.User.Pin(), Envelope: alice.decision()}, Ref: u(3)})
	if f := anon.recv(); f.Error == nil || f.Error.Code != protocol.ErrOffline {
		t.Fatalf("%+v", f)
	}
}

func TestChainBytesAreLimited(t *testing.T) {
	w := newWorld(t, "", "alice")
	envs := w.id.User.Envelopes()
	size := func(es []protocol.Envelope) int {
		var n int
		for _, e := range es {
			b, _ := json.Marshal(e)
			n += len(b)
		}
		return n
	}
	pin := w.id.User.Pin()
	frame := func(from int, es []protocol.Envelope) *protocol.KeyringsFrame {
		return &protocol.KeyringsFrame{Pin: pin, From: from, Versions: es}
	}
	if len(envs) < 2 {
		t.Fatal("the test needs two versions")
	}

	// One chain over the limit: the relay keeps the versions below it.
	ks := newKeyStore()
	ks.maxChain = size(envs[:1]) + 10
	added, err := ks.add(frame(1, envs))
	if err != errTooBig || !added || ks.users[pin].Version() != 1 {
		t.Fatalf("added %v, err %v, version %d", added, err, ks.users[pin].Version())
	}

	// The store over the limit: a second chain does not fit.
	ks = newKeyStore()
	ks.maxStore = size(envs[:1]) + 10
	if _, err := ks.add(frame(1, envs[:1])); err != nil {
		t.Fatal(err)
	}
	other := newWorld(t, "", "bob")
	oe := other.id.User.Envelopes()
	if _, err := ks.add(&protocol.KeyringsFrame{Pin: other.id.User.Pin(), From: 1, Versions: oe[:1]}); err != errTooBig {
		t.Fatalf("err %v", err)
	}
	if ks.users[other.id.User.Pin()] != nil {
		t.Fatal("the relay kept a chain over the limit")
	}
}
