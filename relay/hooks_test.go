package relay

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// The hooks of the caller (ADR 0059).

type hookCall struct {
	pin     protocol.Hash
	version int
	members []protocol.Hash
}

// hookLog is an AllowMembers that records its calls and answers with err.
type hookLog struct {
	mu    sync.Mutex
	calls []hookCall
	err   error
}

func (h *hookLog) allow(pin protocol.Hash, version int, members []protocol.Hash) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, hookCall{pin, version, members})
	return h.err
}

func (h *hookLog) answer(err error) {
	h.mu.Lock()
	h.err = err
	h.mu.Unlock()
}

// versions returns the version of each call since the last call of versions.
func (h *hookLog) versions() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []int
	for _, c := range h.calls {
		out = append(out, c.version)
	}
	h.calls = nil
	return out
}

// keyringLen asks the relay for the versions of a chain, on a connection with no
// proven key. It returns 0 for a chain that the relay does not have.
func keyringLen(t *testing.T, w *world, pin protocol.Hash) int {
	t.Helper()
	c := w.anonymous()
	defer c.nc.Close()
	c.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: pin}, Ref: u(1)})
	n := 0
	for {
		f := c.recv()
		if f.Error != nil {
			if f.Error.Code != protocol.ErrUnknownKeyring {
				t.Fatalf("%+v", f.Error)
			}
			return 0
		}
		n += len(f.Keyrings.Versions)
		if !f.Keyrings.More {
			return n
		}
	}
}

func sendFrames(c *client, fs []*protocol.Frame) {
	for _, f := range fs {
		c.send(f)
	}
}

// aliceAndBob makes a relay with AllowMembers h, a world with an organization
// that has the members alice and bob, and a connection with no proven key.
func aliceAndBob(t *testing.T, h *hookLog) (*world, []protocol.Envelope, *client) {
	t.Helper()
	_, addr := startConfig(t, Config{AllowMembers: h.allow})
	w := newWorld(t, addr, "alice")
	bob := newWorld(t, "", "bob")
	lookup := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		for _, c := range []*keyring.UserChain{w.id.User, bob.id.User} {
			if c.Pin() == pin && c.State(version) != nil {
				return c.State(version), nil
			}
		}
		return nil, keyring.ErrUnknownUser
	}
	v, err := w.id.Org.Propose(w.id.Device.Signer(), w.id.UserRef(),
		keyring.OrgChange{Add: "member", User: bob.id.User.Pin(), Name: "bob", Roles: []string{"sre"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.id.Org.Append(v, lookup); err != nil {
		t.Fatal(err)
	}
	envs := w.id.Org.Envelopes()
	if len(envs) < 4 {
		t.Fatalf("the test needs four versions, got %d", len(envs))
	}
	c := w.anonymous()
	sendFrames(c, protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes()))
	return w, envs, c
}

func TestAllowMembers(t *testing.T) {
	h := &hookLog{}
	w, envs, c := aliceAndBob(t, h)
	pin, last := w.id.Org.Pin(), len(envs)

	// A new chain: the hook gets the newest version of the frame.
	sendFrames(c, protocol.ChainFrames(pin, 1, envs[:2]))
	settle()
	if v := h.versions(); !slices.Equal(v, []int{2}) {
		t.Fatalf("calls %v", v)
	}
	if n := keyringLen(t, w, pin); n != 2 {
		t.Fatalf("the relay has %d versions", n)
	}

	// The hook refuses: the relay keeps none of the versions of the frame, and
	// answers forbidden with the text of the hook. The hook gets the pins of the
	// members, sorted.
	h.answer(errors.New("bob has no account"))
	sendFrames(c, protocol.ChainFrames(pin, 3, envs[2:]))
	if f := c.expectError(protocol.ErrForbidden); f.Error.Text != "bob has no account" {
		t.Fatalf("%+v", f.Error)
	}
	if n := keyringLen(t, w, pin); n != 2 {
		t.Fatalf("the relay has %d versions", n)
	}
	h.mu.Lock()
	got := h.calls[len(h.calls)-1]
	h.mu.Unlock()
	if got.pin != pin || got.version != last || len(got.members) != 2 ||
		!slices.IsSorted(got.members) || !slices.Contains(got.members, w.id.User.Pin()) {
		t.Fatalf("call %+v", got)
	}
	h.versions()

	// The hook accepts: the relay keeps the versions.
	h.answer(nil)
	sendFrames(c, protocol.ChainFrames(pin, 3, envs[2:]))
	settle()
	if v := h.versions(); !slices.Equal(v, []int{last}) {
		t.Fatalf("calls %v", v)
	}
	if n := keyringLen(t, w, pin); n != last {
		t.Fatalf("the relay has %d versions", n)
	}

	// Versions that the relay has: no call.
	sendFrames(c, protocol.ChainFrames(pin, 1, envs))
	settle()
	if v := h.versions(); len(v) != 0 {
		t.Fatalf("calls %v", v)
	}
}

func TestAllowMembersRefusesTheFrame(t *testing.T) {
	h := &hookLog{}
	w, envs, c := aliceAndBob(t, h)
	pin := w.id.Org.Pin()

	// The relay has version 1. A frame with the versions 2 to the end is refused:
	// the relay keeps none of them, and not the first of them.
	sendFrames(c, protocol.ChainFrames(pin, 1, envs[:1]))
	settle()
	h.answer(errors.New("no"))
	sendFrames(c, protocol.ChainFrames(pin, 2, envs[1:]))
	c.expectError(protocol.ErrForbidden)
	if n := keyringLen(t, w, pin); n != 1 {
		t.Fatalf("the relay has %d versions", n)
	}

	// A new chain that the hook refuses: the relay does not have it.
	h2 := &hookLog{err: errors.New("no")}
	w2, envs2, c2 := aliceAndBob(t, h2)
	sendFrames(c2, protocol.ChainFrames(w2.id.Org.Pin(), 1, envs2))
	c2.expectError(protocol.ErrForbidden)
	if n := keyringLen(t, w2, w2.id.Org.Pin()); n != 0 {
		t.Fatalf("the relay has %d versions", n)
	}
}

// The hook runs for a chain that comes in more than one frame, once for each
// frame, with the number of the newest version of the frame.
func TestAllowMembersForEachFrame(t *testing.T) {
	h := &hookLog{}
	w, envs, c := aliceAndBob(t, h)
	pin := w.id.Org.Pin()
	sendFrames(c, protocol.ChainFrames(pin, 1, envs[:2]))
	sendFrames(c, protocol.ChainFrames(pin, 3, envs[2:]))
	settle()
	if v := h.versions(); !slices.Equal(v, []int{2, len(envs)}) {
		t.Fatalf("calls %v", v)
	}
}

// The hook gets the versions that the relay verified: a frame with a version
// that is not valid keeps the valid ones before it, and the hook sees them.
func TestAllowMembersAfterTheChecks(t *testing.T) {
	h := &hookLog{}
	w, envs, c := aliceAndBob(t, h)
	pin := w.id.Org.Pin()
	sendFrames(c, protocol.ChainFrames(pin, 1, []protocol.Envelope{envs[0], envs[1], envs[1]}))
	c.expectError(protocol.ErrBadRequest)
	if v := h.versions(); !slices.Equal(v, []int{2}) {
		t.Fatalf("calls %v", v)
	}
	if n := keyringLen(t, w, pin); n != 2 {
		t.Fatalf("the relay has %d versions", n)
	}

	// The next version is not valid: the relay has nothing new, and no call.
	sendFrames(c, protocol.ChainFrames(pin, 3, []protocol.Envelope{envs[1]}))
	c.expectError(protocol.ErrBadRequest)
	if v := h.versions(); len(v) != 0 {
		t.Fatalf("calls %v", v)
	}

	// No version is valid: no call. The relay has no user chain here.
	w3 := newWorld(t, w.addr, "carol")
	c3 := w3.anonymous()
	sendFrames(c3, protocol.ChainFrames(w3.id.Org.Pin(), 1, w3.id.Org.Envelopes()))
	c3.expectError(protocol.ErrBadRequest)
	if v := h.versions(); len(v) != 0 {
		t.Fatalf("calls %v", v)
	}

	// The limits come first. With room for one version, the hook sees version 1.
	ks := newKeyStore()
	ks.allowMembers = h.allow
	if _, err := ks.add(&protocol.KeyringsFrame{Pin: w.id.User.Pin(), From: 1, Versions: w.id.User.Envelopes()}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(envs[0])
	ks.maxChain = len(b) + 10
	added, err := ks.add(&protocol.KeyringsFrame{Pin: pin, From: 1, Versions: envs})
	if err != errTooBig || !added || ks.orgs[pin].Version() != 1 {
		t.Fatalf("added %v, err %v", added, err)
	}
	if v := h.versions(); !slices.Equal(v, []int{1}) {
		t.Fatalf("calls %v", v)
	}
}

// A question that the caller sends after the hook returned nil is answered after
// the relay kept the version. The relay holds its lock from the hook until it
// kept the version and built the index again, and the answer needs the same
// lock. The test sends the question while the hook still runs. This is the worst
// case: the relay has not kept the version yet.
func TestQuestionAfterTheHook(t *testing.T) {
	hookRan, hookGo := make(chan struct{}), make(chan struct{})
	var once, free sync.Once
	_, addr := startConfig(t, Config{
		AllowMembers: func(protocol.Hash, int, []protocol.Hash) error {
			once.Do(func() { close(hookRan) })
			<-hookGo
			return nil
		},
	})
	t.Cleanup(func() { free.Do(func() { close(hookGo) }) })
	w := newWorld(t, addr, "alice")
	up := w.anonymous()
	ask := w.anonymous() // its hello is done: a new connection needs the lock too
	sendFrames(up, protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes()))
	settle()

	envs := w.id.Org.Envelopes()
	sendFrames(up, protocol.ChainFrames(w.id.Org.Pin(), 1, envs))
	select {
	case <-hookRan:
	case <-time.After(2 * time.Second):
		t.Fatal("the hook did not run")
	}
	ask.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: w.id.Org.Pin()}, Ref: u(1)})
	ask.expectNothing() // the relay has not kept the version: no answer yet
	free.Do(func() { close(hookGo) })
	f := ask.recv()
	if f.Keyrings == nil || len(f.Keyrings.Versions) != len(envs) {
		t.Fatalf("the answer has not the versions that the relay kept: %+v", f)
	}
}

func TestRoutes(t *testing.T) {
	var stopped atomic.Bool
	var user atomic.Value // the pin of the user chain
	r, addr := startConfig(t, Config{Routes: func(pin protocol.Hash, _ protocol.SigKey) bool {
		return !stopped.Load() || pin != user.Load() // a server stops a user with the pin of the user chain (ADR 0064)
	}})
	w := newWorld(t, addr, "alice")
	user.Store(w.id.User.Pin())

	dev := w.device()
	settle()
	dev.expectNothing()

	// The user stops. The relay keeps the chains, and a connection of a key of
	// the user closes with unknown-key.
	stopped.Store(true)
	r.Refresh()
	dev.expectError(protocol.ErrUnknownKey)
	dev.expectClosed()
	w.device().expectError(protocol.ErrUnknownKey)
	w.requester().expectError(protocol.ErrUnknownKey)
	if keyringLen(t, w, w.id.User.Pin()) == 0 || keyringLen(t, w, w.id.Org.Pin()) == 0 {
		t.Fatal("the relay forgot a chain")
	}
	// The keys of the organization route: the runner is not a key of the user.
	run := w.runner()
	settle()
	run.expectNothing()

	// The user routes again.
	stopped.Store(false)
	r.Refresh()
	back := w.device()
	settle()
	back.expectNothing()
}

// Routes decides for each key (ADR 0064). It gets the pin of the keyring that lists the key: the user
// chain for a device and a requester, and the organization chain for a runner and an advisor. A refused
// key is in no group, and the other keys of the same keyring keep their connections.
func TestRoutesDecidesForEachKey(t *testing.T) {
	var mu sync.Mutex
	refused := map[protocol.KeyID]bool{}
	pins := map[protocol.KeyID]map[protocol.Hash]bool{}
	r, addr := startConfig(t, Config{Routes: func(pin protocol.Hash, k protocol.SigKey) bool {
		mu.Lock()
		defer mu.Unlock()
		if pins[k.ID()] == nil {
			pins[k.ID()] = map[protocol.Hash]bool{}
		}
		pins[k.ID()][pin] = true
		return !refused[k.ID()]
	}})
	w := newWorld(t, addr, "alice")
	dev, req, run, adv := w.device(), w.requester(), w.runner(), w.advisor()
	settle()
	user, org := w.id.User.Pin(), w.id.Org.Pin()
	mu.Lock()
	for k, want := range map[protocol.KeyID]protocol.Hash{
		w.id.Device.KeyID(): user, w.req.KeyID(): user, w.run.KeyID(): org, w.adv.KeyID(): org,
	} {
		if len(pins[k]) != 1 || !pins[k][want] {
			t.Errorf("the pins for the key %s are %v, want only %s", k, pins[k], want)
		}
	}
	mu.Unlock()

	for _, c := range []struct {
		name string
		key  protocol.KeyID
		conn *client
	}{{"requester", w.req.KeyID(), req}, {"runner", w.run.KeyID(), run}, {"advisor", w.adv.KeyID(), adv}} {
		mu.Lock()
		refused[c.key] = true
		mu.Unlock()
		r.Refresh()
		c.conn.expectError(protocol.ErrUnknownKey)
		c.conn.expectClosed()
		dev.expectNothing() // the device of the same user is not stopped
		if keyringLen(t, w, user) == 0 || keyringLen(t, w, org) == 0 {
			t.Fatalf("the relay forgot a chain when it stopped the %s", c.name)
		}
	}
	w.requester().expectError(protocol.ErrUnknownKey)
	w.runner().expectError(protocol.ErrUnknownKey)
	w.advisor().expectError(protocol.ErrUnknownKey)

	mu.Lock()
	refused[w.id.Device.KeyID()] = true
	mu.Unlock()
	r.Refresh()
	dev.expectError(protocol.ErrUnknownKey)
}

// The caller stores the chains, and a new relay gets them from the caller, as
// a client with no key could send them. The keys of the user connect with no
// upload.
func TestReadAndReplay(t *testing.T) {
	_, addr := startConfig(t, Config{})
	w := newWorld(t, addr, "alice")
	up := w.anonymous()
	sendFrames(up, w.upload())
	settle()

	read := func(pin protocol.Hash) []protocol.Envelope {
		c := w.anonymous()
		defer c.nc.Close()
		c.send(&protocol.Frame{Keyring: &protocol.KeyringQuestion{Pin: pin}, Ref: u(1)})
		var out []protocol.Envelope
		for {
			f := c.recv()
			if f.Keyrings == nil {
				t.Fatalf("%+v", f)
			}
			out = append(out, f.Keyrings.Versions...)
			if !f.Keyrings.More {
				return out
			}
		}
	}
	userEnvs, orgEnvs := read(w.id.User.Pin()), read(w.id.Org.Pin())

	connect := func(addr string) *client {
		c := dialRaw(t, addr)
		ch := c.challenge()
		env, err := protocol.SignAuth(w.id.Device.Signer(), addr, ch, protocol.RoleDevice)
		if err != nil {
			t.Fatal(err)
		}
		c.send(&protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
		c.send(&protocol.Frame{Hello: w.hello(protocol.RoleDevice, w.id.Device)})
		return c
	}

	// A new relay with no chain refuses the device.
	_, empty := startConfig(t, Config{})
	connect(empty).expectError(protocol.ErrUnknownKey)

	// A new relay that gets the chains, the user chains first, accepts it.
	_, fresh := startConfig(t, Config{})
	w.addr = fresh
	replay := w.anonymous()
	sendFrames(replay, protocol.ChainFrames(w.id.User.Pin(), 1, userEnvs))
	sendFrames(replay, protocol.ChainFrames(w.id.Org.Pin(), 1, orgEnvs))
	settle()
	c := connect(fresh)
	settle()
	c.expectNothing()
}
