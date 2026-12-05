package relay

import (
	"bufio"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

func xkey(name string) hpke.PrivateKey {
	s := sha256.Sum256([]byte("x25519 relay test: " + name))
	k, _ := hpke.MLKEM768X25519().NewPrivateKey(s[:])
	return k
}

func edkey(name string) *mldsa.PrivateKey {
	s := sha256.Sum256([]byte("ed25519 relay test: " + name))
	k, _ := mldsa.NewPrivateKey(mldsa.MLDSA44(), s[:])
	return k
}

func xid(name string) protocol.EncID { return protocol.NewEncID(xkey(name).PublicKey()) }

func hash(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

func u(n uint64) *uint64 { return &n }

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

func dial(t *testing.T, path string, h *protocol.Hello) *client {
	c := dialRaw(t, path)
	c.send(&protocol.Frame{Hello: h})
	return c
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

func runnerHello(env string) *protocol.Hello {
	return &protocol.Hello{Protocol: []int{1}, Role: protocol.RoleRunner, Env: env}
}
func requesterHello() *protocol.Hello {
	return &protocol.Hello{Protocol: []int{1}, Role: protocol.RoleRequester}
}
func deviceHello(names ...string) *protocol.Hello {
	h := &protocol.Hello{Protocol: []int{1}, Role: protocol.RoleDevice}
	for _, n := range names {
		h.Keys = append(h.Keys, xid(n))
	}
	return h
}

func sealed(t *testing.T, kind, env string, to ...string) *protocol.Sealed {
	t.Helper()
	var pubs []hpke.PublicKey
	for _, n := range to {
		pubs = append(pubs, xkey(n).PublicKey())
	}
	s, err := protocol.Seal(kind, env, pubs, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signedDecision(t *testing.T) protocol.Envelope {
	t.Helper()
	x := hash("c")
	ref := protocol.KeyringRef{Pin: hash("a"), Version: 1}
	d := &protocol.Decision{Approve: &x, User: ref, Org: ref, At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, err := protocol.SignMessage(d, edkey("dev"))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// settle gives the relay time to read the hello frames.
// settle waits for the relay to process what clients sent. The relay has no
// answer to most frames, so the tests wait. A slow machine needs more time than
// a fast one: the value was 50 ms, and one test failed on a CI runner.
func settle() { time.Sleep(200 * time.Millisecond) }

func TestSocketsAndPermissions(t *testing.T) {
	_, p := start(t)
	for _, path := range []string{p.Requesters, p.Runners, p.UI, p.Advisors} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0o600 || st.Mode()&os.ModeSocket == 0 {
			t.Errorf("%s: %v %v", path, st, err)
		}
	}
	for _, d := range []string{p.Dir, p.Dir + "/requesters"} {
		if st, _ := os.Stat(d); st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v", d, st.Mode())
		}
	}
	// The directory that sandboxes mount holds only requesters.sock.
	es, _ := os.ReadDir(p.Dir + "/requesters")
	if len(es) != 1 || es[0].Name() != "requesters.sock" {
		t.Errorf("requesters dir: %v", es)
	}
}

func TestSocketPathTooLong(t *testing.T) {
	r := New(Config{Dir: "/tmp/" + strings.Repeat("a", 100)})
	err := r.Listen()
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("%v", err)
	}
	if _, statErr := os.Stat("/tmp/" + strings.Repeat("a", 100)); statErr == nil {
		t.Error("made a directory before the check")
	}
}

func TestSecondRelayAndStaleSocket(t *testing.T) {
	r, p := start(t)
	r2 := New(Config{Dir: p.Dir})
	if err := r2.Listen(); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second relay: %v", err)
	}
	r.Close()
	// A stale socket file does not stop a new relay.
	os.WriteFile(p.Runners, nil, 0o600)
	r3 := New(Config{Dir: p.Dir})
	if err := r3.Listen(); err != nil {
		t.Fatalf("stale: %v", err)
	}
	r3.Close()
}

func TestHelloRules(t *testing.T) {
	_, p := start(t)
	t.Run("role must match the socket", func(t *testing.T) {
		c := dial(t, p.Requesters, runnerHello("prod"))
		c.expectError(protocol.ErrForbidden)
		c.expectClosed()
		c = dial(t, p.Runners, requesterHello())
		c.expectError(protocol.ErrForbidden)
		c.expectClosed()
		c = dial(t, p.UI, requesterHello())
		c.expectError(protocol.ErrForbidden)
		c.expectClosed()
	})
	t.Run("a frame before hello", func(t *testing.T) {
		c := dialRaw(t, p.Requesters)
		c.send(&protocol.Frame{Environments: &protocol.Empty{}})
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("no common version", func(t *testing.T) {
		c := dial(t, p.Requesters, &protocol.Hello{Protocol: []int{7}, Role: protocol.RoleRequester})
		c.expectError(protocol.ErrUnsupportedVersion)
		c.expectClosed()
	})
	t.Run("hello twice", func(t *testing.T) {
		c := dial(t, p.Requesters, requesterHello())
		c.send(&protocol.Frame{Hello: requesterHello()})
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("garbage", func(t *testing.T) {
		c := dialRaw(t, p.Requesters)
		protocol.WriteLine(c.nc, []byte(`{"hello":{"protocol":[1],"role":"requester","keyrings":null},"x":1}`))
		c.expectError(protocol.ErrBadFrame)
		c.expectClosed()
	})
	t.Run("a line over 64 KiB", func(t *testing.T) {
		c := dial(t, p.Requesters, requesterHello())
		c.nc.Write([]byte(strings.Repeat("a", protocol.MaxLine+10) + "\n"))
		c.expectError(protocol.ErrTooLarge)
		c.expectClosed()
	})
	t.Run("a runner name that is taken", func(t *testing.T) {
		dial(t, p.Runners, runnerHello("dup"))
		settle()
		c := dial(t, p.Runners, runnerHello("dup"))
		c.expectError(protocol.ErrNameTaken)
		c.expectClosed()
	})
	t.Run("the name is free again after a runner leaves", func(t *testing.T) {
		a := dial(t, p.Runners, runnerHello("again"))
		settle()
		a.nc.Close()
		settle()
		b := dial(t, p.Runners, runnerHello("again"))
		settle()
		req := dial(t, p.Requesters, requesterHello())
		req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
		f := req.recv()
		found := false
		for _, e := range f.Online.Envs {
			found = found || e == "again"
		}
		if !found {
			t.Errorf("online: %v", f.Online.Envs)
		}
		_ = b
	})
}

func TestRequestAndStatus(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	req := dial(t, p.Requesters, requesterHello())
	other := dial(t, p.Requesters, requesterHello())
	settle()

	// A request goes to the runner, with conn.
	req.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedRequest, "prod", "runner"), Ref: u(5)})
	got := run.recv()
	if got.Sealed == nil || got.Ref == nil || *got.Ref != 5 || got.Conn == nil {
		t.Fatalf("runner got %+v", got)
	}
	// The runner answers with the status, and copies ref and conn.
	st := sealed(t, protocol.SealedStatus, "prod", "req")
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
	req.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedRequest, "prod", "runner"), Ref: u(6), Conn: u(9999)})
	got = run.recv()
	if got.Conn == nil || *got.Conn == 9999 {
		t.Fatalf("a client set conn: %+v", got)
	}
}

func TestOffline(t *testing.T) {
	_, p := start(t)
	req := dial(t, p.Requesters, requesterHello())
	req.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedRequest, "nowhere", "runner"), Ref: u(1)})
	f := req.expectError(protocol.ErrOffline)
	if *f.Ref != 1 {
		t.Error("ref")
	}
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: "nowhere", ID: "nowhere:1", Seconds: 5}, Ref: u(2)})
	req.expectError(protocol.ErrOffline)
	req.send(&protocol.Frame{Get: &protocol.GetFrame{Env: "nowhere", Blob: hash("d")}, Ref: u(3)})
	req.expectError(protocol.ErrOffline)
	// Join with no approval UI.
	req.send(&protocol.Frame{Join: &protocol.JoinFrame{Pin: hash("a"), Envelope: signedDecision(t)}, Ref: u(4)})
	req.expectError(protocol.ErrOffline)
	// A decision with no runner.
	dev := dial(t, p.UI, deviceHello("dev"))
	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: "nowhere", Envelope: signedDecision(t)}})
	dev.expectError(protocol.ErrOffline)
}

func TestForbiddenFrames(t *testing.T) {
	_, p := start(t)
	req := dial(t, p.Requesters, requesterHello())
	run := dial(t, p.Runners, runnerHello("prod"))
	dev := dial(t, p.UI, deviceHello("dev"))
	settle()
	env := signedDecision(t)

	// What an agent in a sandbox must not do.
	for name, f := range map[string]*protocol.Frame{
		"decision": {Decision: &protocol.DecisionFrame{Env: "prod", Envelope: env}},
		"watch":    {Watch: &protocol.WatchFrame{Env: "prod"}},
		"keyrings": {Keyrings: &protocol.KeyringsFrame{Pin: hash("a"), From: 1, Versions: []protocol.Envelope{env}}},
		"policy":   {Policy: &protocol.PolicyFrame{Env: "prod", Org: hash("a"), Version: 1, Envelope: env}},
		"review":   {Sealed: sealed(t, protocol.SealedReview, "prod", "dev")},
		"online":   {Online: &protocol.OnlineFrame{Envs: []string{"x"}}},
	} {
		f.Ref = u(1)
		req.send(f)
		req.expectError(protocol.ErrForbidden)
		_ = name
	}
	run.expectNothing()
	dev.expectNothing()

	// The connection stays open after a forbidden frame.
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(2)})
	if f := req.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
	// A runner must not decide, and a device must not send a request.
	run.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: "prod", Envelope: env}})
	run.expectError(protocol.ErrForbidden)
	dev.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedRequest, "prod", "runner")})
	dev.expectError(protocol.ErrForbidden)
}

func TestReviewsGoToTheirDevices(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	d1 := dial(t, p.UI, deviceHello("d1"))
	d2 := dial(t, p.UI, deviceHello("d2"))
	d3 := dial(t, p.UI, deviceHello("d3"))
	settle()
	run.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedReview, "prod", "d1", "d3")})
	if f := d1.recv(); f.Sealed == nil {
		t.Fatal("d1")
	}
	if f := d3.recv(); f.Sealed == nil {
		t.Fatal("d3")
	}
	d2.expectNothing()
}

func TestDecisionAndQuestionsGoToTheRunner(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	other := dial(t, p.Runners, runnerHello("staging"))
	dev := dial(t, p.UI, deviceHello("dev"))
	req := dial(t, p.Requesters, requesterHello())
	settle()

	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: "prod", Envelope: signedDecision(t)}})
	if f := run.recv(); f.Decision == nil {
		t.Fatalf("%+v", f)
	}
	other.expectNothing()

	// wait: the runner says "pending" with the ref and conn that it got.
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: "prod", ID: "prod:1", Seconds: 5}, Ref: u(8)})
	q := run.recv()
	if q.Wait == nil || q.Conn == nil || *q.Ref != 8 {
		t.Fatalf("%+v", q)
	}
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Error: &protocol.ErrorFrame{Code: protocol.ErrPending}})
	if f := req.expectError(protocol.ErrPending); *f.Ref != 8 || f.Conn != nil {
		t.Fatalf("%+v", f)
	}

	// get: the runner sends a blob.
	req.send(&protocol.Frame{Get: &protocol.GetFrame{Env: "prod", Blob: hash("d")}, Ref: u(9)})
	q = run.recv()
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Sealed: sealed(t, protocol.SealedBlob, "prod", "req")})
	if f := req.recv(); f.Sealed == nil || *f.Ref != 9 {
		t.Fatalf("%+v", f)
	}

	// watch: the runner sends reviews to the device that asked.
	dev.send(&protocol.Frame{Watch: &protocol.WatchFrame{Env: "prod"}, Ref: u(3)})
	q = run.recv()
	if q.Watch == nil {
		t.Fatalf("%+v", q)
	}
	run.send(&protocol.Frame{Ref: q.Ref, Conn: q.Conn, Sealed: sealed(t, protocol.SealedReview, "prod", "dev")})
	if f := dev.recv(); f.Sealed == nil || *f.Ref != 3 {
		t.Fatalf("%+v", f)
	}
	// A runner cannot send an answer to a runner.
	run.send(&protocol.Frame{Conn: u(1), Error: &protocol.ErrorFrame{Code: protocol.ErrPending}})
	other.expectNothing()
}

func TestJoinGoesToAllDevices(t *testing.T) {
	_, p := start(t)
	d1 := dial(t, p.UI, deviceHello("d1"))
	d2 := dial(t, p.UI, deviceHello("d2"))
	req := dial(t, p.Requesters, requesterHello())
	settle()
	req.send(&protocol.Frame{Join: &protocol.JoinFrame{Pin: hash("a"), Envelope: signedDecision(t)}, Ref: u(1)})
	for _, d := range []*client{d1, d2} {
		if f := d.recv(); f.Join == nil || f.Conn != nil {
			t.Fatalf("%+v", f)
		}
	}
	req.expectNothing()
}

func TestKeyringCopies(t *testing.T) {
	_, p := start(t)
	dev := dial(t, p.UI, deviceHello("dev"))
	req := dial(t, p.Requesters, requesterHello())
	settle()

	v1 := signedDecision(t) // any envelope will do: the relay opens nothing
	payload, _ := v1.Bytes()
	pin := protocol.HashOf(v1.PayloadType, payload)
	v2 := protocol.Sign("t2", []byte("v2"), edkey("dev"))
	v3 := protocol.Sign("t3", []byte("v3"), edkey("dev"))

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
	// Unknown.
	if f := ask(pin, 0); f[0].Error == nil || f[0].Error.Code != protocol.ErrUnknownKeyring {
		t.Fatalf("%+v", f[0])
	}
	// A first version that does not hash to the pin is ignored.
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: hash("e"), From: 1, Versions: []protocol.Envelope{v1}}})
	// A chain that starts in the middle is ignored.
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: 2, Versions: []protocol.Envelope{v2}}})
	settle()
	if f := ask(pin, 0); f[0].Error == nil {
		t.Fatalf("stored a bad copy: %+v", f[0])
	}
	// Good uploads, one with a gap.
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: 1, Versions: []protocol.Envelope{v1}}})
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: 3, Versions: []protocol.Envelope{v3}}}) // gap
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: 1, Versions: []protocol.Envelope{v1, v2}}})
	// Another version 2 does not replace the first one.
	other := protocol.Sign("t9", []byte("other"), edkey("dev"))
	dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: 2, Versions: []protocol.Envelope{other}}})
	settle()
	fs := ask(pin, 0)
	if len(fs) != 1 || fs[0].Keyrings.From != 1 || len(fs[0].Keyrings.Versions) != 2 ||
		fs[0].Keyrings.Versions[1].PayloadType != "t2" || fs[0].Keyrings.More {
		t.Fatalf("%+v", fs[0].Keyrings)
	}
	// After version 1.
	fs = ask(pin, 1)
	if fs[0].Keyrings.From != 2 || len(fs[0].Keyrings.Versions) != 1 {
		t.Fatalf("%+v", fs[0].Keyrings)
	}
	// After the last version: nothing new.
	fs = ask(pin, 2)
	if len(fs[0].Keyrings.Versions) != 0 || fs[0].Keyrings.From != 3 {
		t.Fatalf("%+v", fs[0].Keyrings)
	}

	// Policies: the newest one for each environment, in the last frame.
	pol := func(env string, version int) protocol.PolicyFrame {
		return protocol.PolicyFrame{Env: env, Org: pin, Version: version,
			Envelope: protocol.Sign("pol", []byte(env+string(rune('0'+version))), edkey("dev"))}
	}
	for _, pf := range []protocol.PolicyFrame{pol("prod", 1), pol("prod", 3), pol("prod", 2), pol("staging", 1)} {
		pf := pf
		dev.send(&protocol.Frame{Policy: &pf})
	}
	settle()
	fs = ask(pin, 2)
	ps := fs[len(fs)-1].Keyrings.Policies
	if len(ps) != 2 || ps[0].Env != "prod" || ps[0].Version != 3 || ps[1].Env != "staging" {
		t.Fatalf("%+v", ps)
	}
}

func TestKeyringAnswerIsSplitInFrames(t *testing.T) {
	_, p := start(t)
	dev := dial(t, p.UI, deviceHello("dev"))
	req := dial(t, p.Requesters, requesterHello())
	settle()
	// Versions of about 6 KB each: 30 of them do not fit in one frame.
	big := strings.Repeat("x", 6000)
	var chain []protocol.Envelope
	chain = append(chain, protocol.Sign("t", []byte(big+"0"), edkey("dev")))
	payload, _ := chain[0].Bytes()
	pin := protocol.HashOf("t", payload)
	for i := 1; i < 30; i++ {
		chain = append(chain, protocol.Sign("t", []byte(big+string(rune('a'+i))), edkey("dev")))
	}
	for i := 0; i < len(chain); i += 5 { // upload in pieces of 5
		dev.send(&protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: i + 1, Versions: chain[i : i+5]}})
	}
	// The relay has no answer to an upload: ask until it has all the versions.
	var total, frames int
	for attempt := uint64(1); ; attempt++ {
		req.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: pin, After: 0}, Ref: u(attempt)})
		total, frames = 0, 0
		next := 1
		for {
			f := req.recv()
			if f.Error != nil && f.Error.Code == protocol.ErrUnknownKeyring {
				break // the relay has not got the first piece yet
			}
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
		if total == 30 || attempt >= 100 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if total != 30 || frames < 2 {
		t.Fatalf("total %d in %d frames", total, frames)
	}
}

func TestConnectionLimit(t *testing.T) {
	_, p := start(t)
	var cs []net.Conn
	for i := 0; i < MaxOtherConns+5; i++ {
		nc, err := net.Dial("unix", p.UI)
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
			nc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			_, err := nc.Read(make([]byte, 1))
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
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	slow := dial(t, p.UI, deviceHello("slow")) // never reads
	settle()
	big, err := protocol.Seal(protocol.SealedBlob, "prod", []hpke.PublicKey{xkey("slow").PublicKey()}, make([]byte, 100<<10))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ { // 60 frames of 130 KB are more than any socket buffer and the queue hold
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
	if n >= 40 {
		t.Errorf("the slow device got %d frames of 130 KB", n)
	}
}

func TestSlowClientIsClosed(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	// A device that never reads.
	slow := dial(t, p.UI, deviceHello("slow"))
	settle()
	fast := dial(t, p.UI, deviceHello("slow"))
	settle()
	rev := &protocol.Frame{Sealed: sealed(t, protocol.SealedReview, "prod", "slow")}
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
	if n > queueSize+200 {
		t.Errorf("the slow device got %d frames", n)
	}
	// The relay must still serve others.
	req := dial(t, p.Requesters, requesterHello())
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(1)})
	if f := req.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
}
