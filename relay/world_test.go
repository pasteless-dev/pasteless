package relay

import (
	"bufio"
	"crypto/hpke"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

func u(n uint64) *uint64 { return &n }

func hash(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

// start makes a relay and a listener that gives each connection to Accept. The
// package relay has no listener, and these tests cannot import relaynet (an
// import cycle).
func start(t *testing.T) (*Relay, string) {
	t.Helper()
	return startWith(t, nil)
}

// startWith is start with a Config.AllowPin.
func startWith(t *testing.T, allow func(protocol.Hash) bool) (*Relay, string) {
	t.Helper()
	return startConfig(t, Config{AllowPin: allow})
}

// startConfig is start with the hooks of cfg. It sets Hosts and Logf.
func startConfig(t *testing.T, cfg Config) (*Relay, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Hosts, cfg.Logf = []string{l.Addr().String()}, t.Logf
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			r.Accept(nc)
		}
	}()
	t.Cleanup(func() { l.Close(); r.Close() })
	return r, l.Addr().String()
}

// A client is a raw connection to the relay.
type client struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

func dialRaw(t *testing.T, addr string) *client {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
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
	t    *testing.T
	addr string
	id   *store.Identity
	run  *store.KeyPair
	adv  *store.KeyPair
	req  *store.KeyPair
}

func newWorld(t *testing.T, addr, name string) *world {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, name, name+"-laptop")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, addr: addr, id: id, run: newKeys(t), adv: newKeys(t), req: newKeys(t)}
	if err := id.AddLocalRunner("", w.run); err != nil {
		t.Fatal(err)
	}
	if err := id.AddLocalAdvisor("advisor", w.adv); err != nil {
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
	w.userChange(keyring.UserChange{Add: "requester", Key: k.SigKey(), Enc: k.EncKey(), Name: "req", Proof: w.proof(k, "requester")})
}

func (w *world) addDevice(k *store.KeyPair, name string) {
	w.t.Helper()
	w.userChange(keyring.UserChange{Add: "device", Key: k.SigKey(), Enc: k.EncKey(), Name: name, Proof: w.proof(k, "device")})
}

// proof is the proof of the key k for a role in the user keyring (ADR 0065).
func (w *world) proof(k *store.KeyPair, role string) string {
	w.t.Helper()
	p, err := keyring.Prove(k.Signer(), role, w.id.User.Pin())
	if err != nil {
		w.t.Fatal(err)
	}
	return p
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
	c := dialRaw(w.t, w.addr)
	ch := c.challenge()
	for _, f := range w.upload() {
		c.send(f)
	}
	env, err := protocol.SignAuth(k.Signer(), w.addr, ch, role)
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
	c := dialRaw(w.t, w.addr)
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
