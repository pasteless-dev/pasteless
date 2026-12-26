package relay

import (
	"crypto/hpke"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// A relay with no host would refuse every client with bad-signature.
func TestNewNeedsAHost(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("a relay with no host")
	}
}

// A connection that arrives while Close runs is closed, and Close returns when
// the loops of every connection have ended (ADR 0050).
func TestAcceptAndCloseAtTheSameTime(t *testing.T) {
	for i := 0; i < 200; i++ {
		r, err := New(Config{Hosts: []string{"relay.test"}})
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		go r.Accept(a)
		r.Close()
		// The relay closed its end, or it will: the other end ends.
		b.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, b); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("round %d: the connection stays open: %v", i, err)
		}
		b.Close()
	}
}

// The relay sends a challenge first. A key that no keyring has, a wrong proof
// and a role that does not fit the key close the connection (ADR 0049).
func TestAuth(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")

	proof := func(c *client, k *store.KeyPair, host, challenge string, role protocol.Role) {
		env, err := protocol.SignAuth(k.Signer(), host, challenge, role)
		if err != nil {
			t.Fatal(err)
		}
		c.send(&protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
	}
	upload := func(c *client) {
		for _, f := range w.upload() {
			c.send(f)
		}
	}

	t.Run("a key that no keyring has", func(t *testing.T) {
		c := dialRaw(t, addr)
		ch := c.challenge()
		proof(c, newKeys(t), w.addr, ch, protocol.RoleRunner)
		c.expectError(protocol.ErrUnknownKey)
		c.expectClosed()
	})
	t.Run("a key of a keyring that the relay has not got yet", func(t *testing.T) {
		c := dialRaw(t, addr)
		ch := c.challenge()
		proof(c, w.run, w.addr, ch, protocol.RoleRunner)
		c.expectError(protocol.ErrUnknownKey)
		c.expectClosed()
	})
	t.Run("a proof for another challenge", func(t *testing.T) {
		c := dialRaw(t, addr)
		c.challenge()
		upload(c)
		proof(c, w.run, w.addr, strings.Repeat("a", 64), protocol.RoleRunner)
		c.expectError(protocol.ErrBadSignature)
		c.expectClosed()
	})
	t.Run("a proof for another host", func(t *testing.T) {
		c := dialRaw(t, addr)
		ch := c.challenge()
		upload(c)
		proof(c, w.run, "other.example", ch, protocol.RoleRunner)
		c.expectError(protocol.ErrBadSignature)
		c.expectClosed()
	})
	t.Run("a proof that another connection signed", func(t *testing.T) {
		a := dialRaw(t, addr)
		a.challenge()
		b := dialRaw(t, addr)
		ch := b.challenge()
		upload(a)
		upload(b)
		// A proof for the challenge of b, sent on a.
		proof(a, w.run, w.addr, ch, protocol.RoleRunner)
		a.expectError(protocol.ErrBadSignature)
		a.expectClosed()
	})
	t.Run("a role that does not fit the key", func(t *testing.T) {
		c := dialRaw(t, addr)
		ch := c.challenge()
		upload(c)
		proof(c, w.run, w.addr, ch, protocol.RoleDevice)
		c.expectError(protocol.ErrForbidden)
		c.expectClosed()
	})
	t.Run("auth twice", func(t *testing.T) {
		c := dialRaw(t, addr)
		ch := c.challenge()
		upload(c)
		proof(c, w.run, w.addr, ch, protocol.RoleRunner)
		proof(c, w.run, w.addr, ch, protocol.RoleRunner)
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("a hello that does not fit the key", func(t *testing.T) {
		for name, h := range map[string]*protocol.Hello{
			"role":                  w.hello(protocol.RoleDevice, w.id.Device),
			"environment of a key":  {Protocol: []int{1}, Role: protocol.RoleRunner, Env: "prod"},
			"environment of anyone": {Protocol: []int{1}, Role: protocol.RoleRunner, Env: string(newKeys(t).KeyID())},
		} {
			c := dialRaw(t, addr)
			ch := c.challenge()
			upload(c)
			proof(c, w.run, w.addr, ch, protocol.RoleRunner)
			c.send(&protocol.Frame{Hello: h})
			c.expectError(protocol.ErrForbidden)
			c.expectClosed()
			_ = name
		}
		// An encryption key that is not the key of the device.
		c := dialRaw(t, addr)
		ch := c.challenge()
		upload(c)
		proof(c, w.id.Device, w.addr, ch, protocol.RoleDevice)
		c.send(&protocol.Frame{Hello: w.hello(protocol.RoleDevice, newKeys(t))})
		c.expectError(protocol.ErrForbidden)
		c.expectClosed()
	})
	t.Run("a good proof", func(t *testing.T) {
		c := w.runner()
		settle()
		c.expectNothing()
	})
}

func TestHelloRules(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	t.Run("a frame before hello", func(t *testing.T) {
		c := dialRaw(t, addr)
		c.challenge()
		c.send(&protocol.Frame{Environments: &protocol.Empty{}})
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("no common version", func(t *testing.T) {
		c := w.connect(protocol.RoleRequester, w.req, &protocol.Hello{Protocol: []int{7}, Role: protocol.RoleRequester})
		c.expectError(protocol.ErrUnsupportedVersion)
		c.expectClosed()
	})
	t.Run("hello twice", func(t *testing.T) {
		c := w.requester()
		c.send(&protocol.Frame{Hello: w.hello(protocol.RoleRequester, w.req)})
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("garbage", func(t *testing.T) {
		c := dialRaw(t, addr)
		c.challenge()
		protocol.WriteLine(c.nc, []byte(`{"hello":{"protocol":[1],"role":"requester","keyrings":null},"x":1}`))
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("a line over 256 KiB", func(t *testing.T) {
		c := w.requester()
		c.nc.Write([]byte(strings.Repeat("a", protocol.MaxLine+10) + "\n"))
		c.expectError(protocol.ErrTooLarge)
		c.expectClosed()
	})
	t.Run("no hello in time", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for the hello timeout")
		}
		c := dialRaw(t, addr)
		c.challenge()
		c.nc.SetReadDeadline(time.Now().Add(helloTimeout + 3*time.Second))
		if _, err := protocol.ReadLine(c.br); err == nil {
			t.Fatal("got a frame")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("the relay did not close the connection")
		}
	})
}

// A second connection with the same key replaces the first (ADR 0049).
func TestNewestConnectionWins(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	old := w.runner()
	settle()
	fresh := w.runner()
	settle()
	old.expectClosed()
	req := w.requester()
	settle()
	req.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, w.env(), w.run), Ref: u(1)})
	if f := fresh.recv(); f.Sealed == nil {
		t.Fatalf("%+v", f)
	}
	// The name is free again after the runner leaves.
	fresh.nc.Close()
	settle()
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(2)})
	if f := req.recv(); f.Online == nil || len(f.Online.Envs) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestRequestAndStatus(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	run := w.runner()
	req := w.requester()
	other := w.requester()
	settle()

	// A request goes to the runner, with conn.
	req.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, w.env(), w.run), Ref: u(5)})
	got := run.recv()
	if got.Sealed == nil || got.Ref == nil || *got.Ref != 5 || got.Conn == nil {
		t.Fatalf("runner got %+v", got)
	}
	// The runner answers with the status, and copies ref and conn.
	st := sealedTo(t, protocol.SealedStatus, w.env(), w.req)
	run.send(&protocol.Frame{Sealed: st, Ref: got.Ref, Conn: got.Conn})
	back := req.recv()
	if back.Sealed == nil || back.Conn != nil || *back.Ref != 5 || back.Sealed.Type != protocol.SealedStatus {
		t.Fatalf("requester got %+v", back)
	}
	other.expectNothing() // nobody else gets it

	// A status with no conn goes nowhere.
	run.send(&protocol.Frame{Sealed: st})
	req.expectNothing()
	other.expectNothing()

	// A conn number that the requester sends is ignored.
	req.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, w.env(), w.run), Ref: u(6), Conn: u(9999)})
	got = run.recv()
	if got.Conn == nil || *got.Conn == 9999 {
		t.Fatalf("a client set conn: %+v", got)
	}
}

func TestOffline(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	req := w.requester()
	dev := w.device()
	settle()
	nowhere := string(newKeys(t).KeyID())
	req.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, nowhere, w.run), Ref: u(1)})
	f := req.expectError(protocol.ErrOffline)
	if *f.Ref != 1 {
		t.Error("ref")
	}
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: nowhere, ID: nowhere + ":1", Seconds: 5}, Ref: u(2)})
	req.expectError(protocol.ErrOffline)
	req.send(&protocol.Frame{Get: &protocol.GetFrame{Env: nowhere, Blob: hash("d")}, Ref: u(3)})
	req.expectError(protocol.ErrOffline)
	// A decision with no runner.
	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: nowhere, Envelope: w.decision()}})
	dev.expectError(protocol.ErrOffline)
	// The runner of the environment exists in the keyring but is not connected.
	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: w.decision()}})
	dev.expectError(protocol.ErrOffline)
}

func TestForbiddenFrames(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	req := w.requester()
	run := w.runner()
	dev := w.device()
	settle()
	env := w.decision()

	// What an agent in a sandbox must not do.
	for _, f := range []*protocol.Frame{
		{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: env}},
		{Watch: &protocol.WatchFrame{Env: w.env()}},
		{Keyrings: &protocol.KeyringsFrame{Pin: hash("a"), From: 1, Versions: []protocol.Envelope{env}}},
		{Policy: &protocol.PolicyFrame{Env: w.env(), Org: hash("a"), Version: 1, Envelope: env}},
		{Sealed: sealedTo(t, protocol.SealedReview, w.env(), w.id.Device)},
		{Online: &protocol.OnlineFrame{Envs: []string{"x"}}},
	} {
		f.Ref = u(1)
		req.send(f)
		req.expectError(protocol.ErrForbidden)
	}
	run.expectNothing()
	dev.expectNothing()

	// The connection stays open after a forbidden frame.
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(2)})
	if f := req.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
	// A runner must not decide, and a device must not send a request.
	run.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: env}})
	run.expectError(protocol.ErrForbidden)
	dev.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, w.env(), w.run)})
	dev.expectError(protocol.ErrForbidden)
}

func TestReviewsGoToTheirDevices(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	d2, d3 := newKeys(t), newKeys(t)
	w.addDevice(d2, "d2")
	w.addDevice(d3, "d3")
	run := w.runner()
	c1 := w.device()
	c2 := w.deviceOf(d2)
	c3 := w.deviceOf(d3)
	settle()
	run.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedReview, w.env(), w.id.Device, d3)})
	if f := c1.recv(); f.Sealed == nil {
		t.Fatal("d1")
	}
	if f := c3.recv(); f.Sealed == nil {
		t.Fatal("d3")
	}
	c2.expectNothing()
}

func TestDecisionAndQuestionsGoToTheRunner(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	run := w.runner()
	dev := w.device()
	req := w.requester()
	settle()

	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: w.decision()}})
	if f := run.recv(); f.Decision == nil {
		t.Fatalf("%+v", f)
	}

	// wait: the runner says "pending" with the ref and conn that it got.
	id := w.env() + ":1"
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: w.env(), ID: id, Seconds: 5}, Ref: u(8)})
	q := run.recv()
	if q.Wait == nil || q.Conn == nil || *q.Ref != 8 {
		t.Fatalf("%+v", q)
	}
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Error: &protocol.ErrorFrame{Code: protocol.ErrPending}})
	if f := req.expectError(protocol.ErrPending); *f.Ref != 8 || f.Conn != nil {
		t.Fatalf("%+v", f)
	}

	// get: the runner sends a blob.
	req.send(&protocol.Frame{Get: &protocol.GetFrame{Env: w.env(), Blob: hash("d")}, Ref: u(9)})
	q = run.recv()
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Sealed: sealedTo(t, protocol.SealedBlob, w.env(), w.req)})
	if f := req.recv(); f.Sealed == nil || *f.Ref != 9 {
		t.Fatalf("%+v", f)
	}

	// watch: the runner sends reviews to the device that asked.
	dev.send(&protocol.Frame{Watch: &protocol.WatchFrame{Env: w.env()}, Ref: u(3)})
	q = run.recv()
	if q.Watch == nil {
		t.Fatalf("%+v", q)
	}
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Sealed: sealedTo(t, protocol.SealedReview, w.env(), w.id.Device)})
	if f := dev.recv(); f.Sealed == nil || *f.Ref != 3 {
		t.Fatalf("%+v", f)
	}
}

// A key reaches only the keyrings of its own groups (ADR 0049).
func TestGroupsAreSeparate(t *testing.T) {
	_, addr := start(t)
	a := newWorld(t, addr, "alice")
	b := newWorld(t, addr, "bob")
	runA, runB := a.runner(), b.runner()
	devA, devB := a.device(), b.device()
	reqA, reqB := a.requester(), b.requester()
	advA, advB := a.advisor(), b.advisor()
	settle()

	// The list of online runners has only the runner of the group.
	for _, c := range []struct {
		c   *client
		env string
	}{{reqA, a.env()}, {reqB, b.env()}} {
		c.c.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
		if f := c.c.recv(); f.Online == nil || len(f.Online.Envs) != 1 || f.Online.Envs[0] != c.env {
			t.Fatalf("%+v", f)
		}
	}
	// A request, a question and a decision for the runner of another group are offline.
	reqB.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, a.env(), a.run), Ref: u(2)})
	reqB.expectError(protocol.ErrOffline)
	reqB.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: a.env(), ID: a.env() + ":1", Seconds: 5}, Ref: u(3)})
	reqB.expectError(protocol.ErrOffline)
	devB.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: a.env(), Envelope: b.decision()}})
	devB.expectError(protocol.ErrOffline)
	runA.expectNothing()

	// A review for the device of another group is not sent, even with its key in `to`.
	runA.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedReview, a.env(), a.id.Device, b.id.Device)})
	if f := devA.recv(); f.Sealed == nil {
		t.Fatal("alice")
	}
	devB.expectNothing()

	// A job goes to an advisor of the group of the runner only.
	runA.send(&protocol.Frame{Ref: u(7), Sealed: sealedTo(t, protocol.SealedAdviceRequest, a.env(), a.adv, b.adv)})
	if f := advA.recv(); f.Sealed == nil {
		t.Fatal("job")
	}
	advB.expectNothing()
	// Advice that names a runner of another group is dropped.
	runBConn := uint64(0)
	runB.send(&protocol.Frame{Ref: u(8), Sealed: sealedTo(t, protocol.SealedAdviceRequest, b.env(), b.adv)})
	job := advB.recv()
	runBConn = *job.Conn
	advA.send(&protocol.Frame{Conn: &runBConn, Sealed: sealedTo(t, protocol.SealedAdvice, b.env(), b.run)})
	runB.expectNothing()

	// A join goes to the devices of the keyring that it names, from any client: the joiner has
	// no key yet, and the device checks the invite. It does not go to the devices of the sender.
	reqA.send(&protocol.Frame{Join: &protocol.JoinFrame{Pin: b.id.User.Pin(), Envelope: a.decision()}, Ref: u(9)})
	if f := devB.recv(); f.Join == nil {
		t.Fatalf("%+v", f)
	}
	devA.expectNothing()
}

// A client with no proof can only join and ask for keyrings (ADR 0049).
func TestAnonymous(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	dev := w.device()
	run := w.runner()
	settle()
	anon := w.anonymous()
	settle()

	// A join goes to the devices of the keyring that it names.
	anon.send(&protocol.Frame{Join: &protocol.JoinFrame{Pin: w.id.User.Pin(), Envelope: w.decision()}, Ref: u(1)})
	if f := dev.recv(); f.Join == nil || f.Conn != nil {
		t.Fatalf("%+v", f)
	}
	anon.expectNothing()
	// It can ask for a keyring.
	anon.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: w.id.User.Pin(), After: 0}, Ref: u(2)})
	if f := anon.recv(); f.Keyrings == nil || len(f.Keyrings.Versions) != w.id.User.Version() {
		t.Fatalf("%+v", f)
	}
	// Nothing else.
	for _, f := range []*protocol.Frame{
		{Sealed: sealedTo(t, protocol.SealedRequest, w.env(), w.run)},
		{Environments: &protocol.Empty{}},
		{Wait: &protocol.WaitFrame{Env: w.env(), ID: w.env() + ":1", Seconds: 5}},
		{Get: &protocol.GetFrame{Env: w.env(), Blob: hash("d")}},
		{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: w.decision()}},
		{Watch: &protocol.WatchFrame{Env: w.env()}},
		{Ready: &protocol.Empty{}},
	} {
		f.Ref = u(3)
		anon.send(f)
		anon.expectError(protocol.ErrForbidden)
	}
	run.expectNothing()
}

func TestKeyringCopies(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	dev := w.device()
	req := w.requester()
	settle()
	ask := func(pin protocol.Hash, after int) []*protocol.Frame {
		req.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: pin, After: after}, Ref: u(1)})
		var out []*protocol.Frame
		for {
			f := req.recv()
			out = append(out, f)
			if f.Keyrings == nil || !f.Keyrings.More {
				return out
			}
		}
	}
	userPin := w.id.User.Pin()
	userEnvs := w.id.User.Envelopes()

	// The relay has the chain that clients sent.
	fs := ask(userPin, 0)
	if len(fs) != 1 || len(fs[0].Keyrings.Versions) != len(userEnvs) {
		t.Fatalf("%+v", fs[0])
	}
	fs = ask(userPin, 1)
	if fs[0].Keyrings.From != 2 || len(fs[0].Keyrings.Versions) != len(userEnvs)-1 {
		t.Fatalf("%+v", fs[0].Keyrings)
	}
	fs = ask(userPin, len(userEnvs))
	if len(fs[0].Keyrings.Versions) != 0 || fs[0].Keyrings.From != len(userEnvs)+1 {
		t.Fatalf("%+v", fs[0].Keyrings)
	}
	if f := ask(hash("e"), 0); f[0].Error == nil || f[0].Error.Code != protocol.ErrUnknownKeyring {
		t.Fatalf("%+v", f[0])
	}

	// A new version of a keyring: the relay accepts it, a device that signed it.
	n := newKeys(t)
	w.addRequester(n)
	dev.send(protocol.ChainFrames(userPin, len(userEnvs)+1, w.id.User.Envelopes()[len(userEnvs):])[0])
	settle()
	fs = ask(userPin, len(userEnvs))
	if len(fs[0].Keyrings.Versions) != 1 {
		t.Fatalf("a new version: %+v", fs[0].Keyrings)
	}

	// Bad copies. A version that is not signed by an allowed key: a new chain with one
	// signature that is wrong for the pin does not get in.
	other := newWorld(t, addr, "mallory")
	bad := other.id.User.Envelopes()[0]
	payload, _ := bad.Bytes()
	pinBad := protocol.HashOf(bad.PayloadType, payload)
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: hash("e"), From: 1, Versions: []protocol.Envelope{bad}}}) // wrong pin
	dev.expectError(protocol.ErrBadRequest)
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pinBad, From: 2, Versions: []protocol.Envelope{bad}}}) // starts in the middle
	dev.expectError(protocol.ErrBadRequest)
	// A version of another chain does not extend this one.
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: userPin, From: len(userEnvs) + 2, Versions: []protocol.Envelope{other.id.User.Envelopes()[1]}}})
	dev.expectError(protocol.ErrBadRequest)
	// An organization chain before the user chains of its members is not verified.
	fresh := newWorld(t, addr, "carol")
	orgFrame := protocol.ChainFrames(fresh.id.Org.Pin(), 1, fresh.id.Org.Envelopes())[0]
	dev.send(orgFrame)
	dev.expectError(protocol.ErrBadRequest)
	if f := ask(fresh.id.Org.Pin(), 0); f[0].Error == nil {
		t.Fatalf("stored an organization chain that it could not verify: %+v", f[0])
	}
	// The user chain first, then the organization chain: both are accepted.
	for _, f := range fresh.upload() {
		dev.send(f)
	}
	settle()
	if f := ask(fresh.id.Org.Pin(), 0); f[0].Keyrings == nil {
		t.Fatalf("%+v", f[0])
	}

	// Policies are kept for an organization that the relay knows: the newest one for each
	// environment, in the last frame.
	pol := func(org protocol.Hash, env string, version int) protocol.PolicyFrame {
		e, err := protocol.SignWith("pol", []byte(env+string(rune('0'+version))), w.id.Device.Signer())
		if err != nil {
			t.Fatal(err)
		}
		return protocol.PolicyFrame{Env: env, Org: org, Version: version, Envelope: e}
	}
	org := w.id.Org.Pin()
	for _, pf := range []protocol.PolicyFrame{pol(org, "prod", 1), pol(org, "prod", 3), pol(org, "prod", 2),
		pol(org, "staging", 1), pol(hash("f"), "other", 1)} {
		pf := pf
		dev.send(&protocol.Frame{Policy: &pf})
	}
	settle()
	fs = ask(org, 0)
	ps := fs[len(fs)-1].Keyrings.Policies
	if len(ps) != 2 || ps[0].Env != "prod" || ps[0].Version != 3 || ps[1].Env != "staging" {
		t.Fatalf("%+v", ps)
	}
}

// The answer to `keyring` is split in frames of at most MaxLine bytes. A
// signature of ML-DSA-44 is 2.4 KB, so 30 versions do not fit in one frame.
func TestKeyringAnswerIsSplitInFrames(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	for i := 0; i < 30; i++ {
		w.addRequester(newKeys(t))
	}
	dev := w.device() // it sends the chain in frames that fit
	req := w.requester()
	settle()
	want := w.id.User.Version()
	req.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: w.id.User.Pin(), After: 0}, Ref: u(1)})
	total, frames, next := 0, 0, 1
	for {
		f := req.recv()
		if f.Keyrings == nil || f.Keyrings.From != next {
			t.Fatalf("%+v", f)
		}
		frames++
		total += len(f.Keyrings.Versions)
		next += len(f.Keyrings.Versions)
		if !f.Keyrings.More {
			break
		}
	}
	if total != want || frames < 2 {
		t.Fatalf("total %d of %d in %d frames", total, want, frames)
	}
	_ = dev
}

// A key that a new version of a keyring removes loses its connection (ADR 0049).
func TestRemovedKeyIsDisconnected(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	dev := w.device()
	req := w.requester()
	settle()
	before := len(w.id.User.Envelopes())
	w.userChange(keyringRemoveRequester(w.req))
	dev.send(protocol.ChainFrames(w.id.User.Pin(), before+1, w.id.User.Envelopes()[before:])[0])
	req.expectError(protocol.ErrUnknownKey)
	req.expectClosed()
	// The key cannot connect again.
	c := dialRaw(t, addr)
	ch := c.challenge()
	env, _ := protocol.SignAuth(w.req.Signer(), w.addr, ch, protocol.RoleRequester)
	c.send(&protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
	c.expectError(protocol.ErrUnknownKey)
}

func TestConnectionLimit(t *testing.T) {
	_, addr := start(t)
	var cs []net.Conn
	for i := 0; i < maxConns+5; i++ {
		nc, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, nc)
		defer nc.Close()
	}
	settle()
	results := make(chan bool, len(cs))
	for _, nc := range cs {
		go func(nc net.Conn) {
			nc.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			// The first line of an accepted connection is its challenge: read it, then wait.
			buf := make([]byte, 4096)
			n, err := nc.Read(buf)
			if err == nil && n > 0 {
				_, err = nc.Read(buf)
			}
			ne, isNet := err.(net.Error)
			results <- err != nil && !(isNet && ne.Timeout()) // closed, not a timeout
		}(nc)
	}
	closed := 0
	for range cs {
		if <-results {
			closed++
		}
	}
	if closed != 5 {
		t.Fatalf("closed %d connections, want 5", closed)
	}
}

// The queue of a connection is limited in bytes, not only in frames (ADR 0042).
func TestSlowClientIsClosedByBytes(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	run := w.runner()
	slow := w.device() // never reads
	settle()
	_, x := w.id.Device.PublicKeys()
	big, err := protocol.Seal(protocol.SealedBlob, w.env(), []hpke.PublicKey{x}, make([]byte, 100<<10))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 400; i++ { // 400 frames of 130 KB are more than a TCP buffer and the queue hold
		run.send(&protocol.Frame{Sealed: big})
	}
	n := 0
	for {
		if _, err := slow.recvWithin(2 * time.Second); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("the slow device is still connected")
			}
			break
		}
		n++
	}
	if n >= 300 {
		t.Errorf("the slow device got %d frames of 130 KB", n)
	}
}

func TestSlowClientIsClosed(t *testing.T) {
	_, addr := start(t)
	w := newWorld(t, addr, "alice")
	run := w.runner()
	slow := w.device() // never reads
	settle()
	d2 := newKeys(t)
	w.addDevice(d2, "fast")
	fast := w.deviceOf(d2)
	settle()
	rev := &protocol.Frame{Sealed: sealedTo(t, protocol.SealedReview, w.env(), w.id.Device, d2)}
	for i := 0; i < 5000; i++ {
		run.send(rev)
		if i%50 == 0 {
			fast.recvWithin(time.Millisecond) // the fast one reads a little
		}
	}
	// The relay closed the slow device: after the lines in its queue, it
	// reads the end of the connection.
	n := 0
	for {
		if _, err := slow.recvWithin(2 * time.Second); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("the slow device is still connected")
			}
			break
		}
		n++
	}
	if n >= 5000 { // the buffers of the kernel hold some frames, but not all
		t.Errorf("the slow device got %d frames", n)
	}
	// The relay must still serve others.
	req := w.requester()
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
	if f := req.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
}

func keyringRemoveRequester(k *store.KeyPair) keyring.UserChange {
	return keyring.UserChange{Remove: "requester", Key: k.SigKey()}
}

// A device that the user removed signs a version of the organization keyring that names the user keyring
// from before the removal. The relay does not keep it (ADR 0062). A version that the other device signs is kept.
func TestRelayRefusesAnOrganizationVersionOfARemovedDevice(t *testing.T) {
	r, addr := start(t)
	w := newWorld(t, addr, "alice")
	old := protocol.KeyringRef{Pin: w.id.User.Pin(), Version: w.id.User.Version()}
	phone := newKeys(t)
	w.addDevice(phone, "phone")
	v, err := w.id.User.Propose(phone.Signer(), keyring.UserChange{Remove: "device", Key: w.id.Device.SigKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.id.User.Append(v); err != nil {
		t.Fatal(err)
	}
	c := dialRaw(t, addr)
	c.challenge()
	for _, f := range w.upload() {
		c.send(f)
	}
	settle()
	evil := newKeys(t)
	orgVersion := func() int {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.keys.orgs[w.id.Org.Pin()].Version()
	}
	// The relay holds nothing yet: it builds the chain from version 1, with the versions that the
	// device signed before its removal.
	base := w.id.Org.Version()
	if orgVersion() != base {
		t.Fatalf("the relay has version %d of the organization keyring, want %d", orgVersion(), base)
	}
	runnerProof, err := keyring.Prove(evil.Signer(), "runner", w.id.Org.Pin())
	if err != nil {
		t.Fatal(err)
	}
	forged, err := w.id.Org.Propose(w.id.Device.Signer(), old, keyring.OrgChange{Add: "runner", Key: evil.SigKey(), Enc: evil.EncKey(), Proof: runnerProof})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range protocol.ChainFrames(w.id.Org.Pin(), base+1, []protocol.Envelope{forged}) {
		c.send(f)
	}
	settle()
	if n := orgVersion(); n != base {
		t.Fatalf("the relay kept a version that a removed device signed: version %d", n)
	}
	good, err := w.id.Org.Propose(phone.Signer(), protocol.KeyringRef{Pin: w.id.User.Pin(), Version: w.id.User.Version()},
		keyring.OrgChange{Add: "runner", Key: evil.SigKey(), Enc: evil.EncKey(), Proof: runnerProof})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range protocol.ChainFrames(w.id.Org.Pin(), base+1, []protocol.Envelope{good}) {
		c.send(f)
	}
	settle()
	if n := orgVersion(); n != base+1 {
		t.Fatalf("the relay did not keep the version of the device that is in the keyring: version %d", n)
	}
}
