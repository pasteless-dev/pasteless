package relay

import (
	"bufio"
	"context"
	"crypto/hpke"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

func u(n uint64) *uint64 { return &n }

func hash(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

func start(t *testing.T) (*Relay, Paths) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := New(Config{Dir: dir, Logf: t.Logf})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return r, r.Paths()
}

// A client is a raw connection to the relay.
type client struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

func dialRaw(t *testing.T, path string) *client {
	t.Helper()
	nc, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	return &client{t, nc, bufio.NewReader(nc)}
}

// challenge reads the challenge that the relay sends first.
func (c *client) challenge() string {
	c.t.Helper()
	f := c.recv()
	if f.Challenge == nil {
		c.t.Fatalf("want a challenge, got %+v", f)
	}
	return f.Challenge.Challenge
}

func (c *client) send(f *protocol.Frame) {
	c.t.Helper()
	line, err := f.Line()
	if err != nil {
		c.t.Fatal(err)
	}
	if err := protocol.WriteLine(c.nc, line); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) recvWithin(d time.Duration) (*protocol.Frame, error) {
	c.nc.SetReadDeadline(time.Now().Add(d))
	line, err := protocol.ReadLine(c.br)
	if err != nil {
		return nil, err
	}
	return protocol.ParseFrame(line)
}

func (c *client) recv() *protocol.Frame {
	c.t.Helper()
	f, err := c.recvWithin(2 * time.Second)
	if err != nil {
		c.t.Fatalf("recv: %v", err)
	}
	return f
}

func (c *client) expectNothing() {
	c.t.Helper()
	if f, err := c.recvWithin(150 * time.Millisecond); err == nil {
		c.t.Fatalf("unexpected frame: %+v", f)
	}
}

func (c *client) expectError(code string) *protocol.Frame {
	c.t.Helper()
	f := c.recv()
	if f.Error == nil || f.Error.Code != code {
		c.t.Fatalf("want error %s, got %+v", code, f)
	}
	return f
}

func (c *client) expectClosed() {
	c.t.Helper()
	if _, err := c.recvWithin(2 * time.Second); err == nil {
		c.t.Fatal("connection still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		c.t.Fatal("connection still open (timeout)")
	}
}

// settle waits for the relay to process what clients sent. The relay has no
// answer to most frames, so the tests wait. A slow machine needs more time than
// a fast one: the value was 50 ms, and one test failed on a CI runner.
func settle() { time.Sleep(200 * time.Millisecond) }

// A world is one user with a personal organization, a runner, an advisor and
// a requester, with real keyrings.
type world struct {
	t   *testing.T
	p   Paths
	id  *store.Identity
	run *store.KeyPair
	adv *store.KeyPair
	req *store.KeyPair
}

func newWorld(t *testing.T, p Paths, name string) *world {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, name, name+"-laptop")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, p: p, id: id, run: newKeys(t), adv: newKeys(t), req: newKeys(t)}
	rs, rx := w.run.PublicKeys()
	if err := id.AddLocalRunner("", rs, rx); err != nil {
		t.Fatal(err)
	}
	as, ax := w.adv.PublicKeys()
	if err := id.AddLocalAdvisor("advisor", as, ax); err != nil {
		t.Fatal(err)
	}
	w.addRequester(w.req)
	return w
}

func newKeys(t *testing.T) *store.KeyPair {
	t.Helper()
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (w *world) addRequester(k *store.KeyPair) {
	w.t.Helper()
	w.userChange(keyring.UserChange{Add: "requester", Key: k.SigKey(), Enc: k.EncKey(), Name: "req"})
}

func (w *world) addDevice(k *store.KeyPair, name string) {
	w.t.Helper()
	w.userChange(keyring.UserChange{Add: "device", Key: k.SigKey(), Enc: k.EncKey(), Name: name})
}

func (w *world) userChange(c keyring.UserChange) {
	w.t.Helper()
	v, err := w.id.User.Propose(w.id.Device.Signer(), c)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.id.User.Append(v); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) env() string { return string(w.run.KeyID()) }

// upload is what a client sends before its proof: the user chain, then the
// organization chain.
func (w *world) upload() []*protocol.Frame {
	out := protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes())
	return append(out, protocol.ChainFrames(w.id.Org.Pin(), 1, w.id.Org.Envelopes())...)
}

func (w *world) hello(role protocol.Role, k *store.KeyPair) *protocol.Hello {
	h := &protocol.Hello{Protocol: []int{1}, Role: role}
	switch role {
	case protocol.RoleRunner:
		h.Env = string(k.KeyID())
	case protocol.RoleDevice, protocol.RoleAdvisor:
		h.Keys = []protocol.EncID{k.EncID()}
	}
	return h
}

// connect makes a connection, uploads the chains, proves the key k and sends
// hello.
func (w *world) connect(role protocol.Role, k *store.KeyPair, h *protocol.Hello) *client {
	w.t.Helper()
	c := dialRaw(w.t, w.p.Socket)
	ch := c.challenge()
	for _, f := range w.upload() {
		c.send(f)
	}
	env, err := protocol.SignAuth(k.Signer(), Host, ch, role)
	if err != nil {
		w.t.Fatal(err)
	}
	c.send(&protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
	c.send(&protocol.Frame{Hello: h})
	return c
}

func (w *world) runner() *client {
	return w.connect(protocol.RoleRunner, w.run, w.hello(protocol.RoleRunner, w.run))
}
func (w *world) advisor() *client {
	return w.connect(protocol.RoleAdvisor, w.adv, w.hello(protocol.RoleAdvisor, w.adv))
}
func (w *world) requester() *client {
	return w.connect(protocol.RoleRequester, w.req, w.hello(protocol.RoleRequester, w.req))
}
func (w *world) device() *client {
	return w.connect(protocol.RoleDevice, w.id.Device, w.hello(protocol.RoleDevice, w.id.Device))
}
func (w *world) deviceOf(k *store.KeyPair) *client {
	return w.connect(protocol.RoleDevice, k, w.hello(protocol.RoleDevice, k))
}

// anonymous makes a connection with no proof. It sends hello as a requester.
func (w *world) anonymous() *client {
	w.t.Helper()
	c := dialRaw(w.t, w.p.Socket)
	c.challenge()
	c.send(&protocol.Frame{Hello: &protocol.Hello{Protocol: []int{1}, Role: protocol.RoleRequester}})
	return c
}

func sealedTo(t *testing.T, kind, env string, to ...*store.KeyPair) *protocol.Sealed {
	t.Helper()
	var pubs []hpke.PublicKey
	for _, k := range to {
		_, x := k.PublicKeys()
		pubs = append(pubs, x)
	}
	s, err := protocol.Seal(kind, env, pubs, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *world) decision() protocol.Envelope {
	w.t.Helper()
	x := hash("c")
	d := &protocol.Decision{Approve: &x, User: w.id.UserRef(), Org: w.id.OrgRef(),
		At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, err := protocol.SignMessage(d, w.id.Device.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}
