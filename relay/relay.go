// Package relay is the core of the relay (design 2.4, ADR 0007, ADR 0008, ADR
// 0049, ADR 0050). It forwards frames between the sandboxes, the runners, the
// advisors and the approval UIs. The relay has no listener and no address: the
// caller gives it each connection with Accept.
//
// What the caller must know:
//   - Each connection proves a key that a verified keyring contains, and the
//     relay forwards a frame only inside one group of keyrings. The relay opens
//     no sealed or signed message. Accept needs no check by the caller.
//   - Config.Hosts must hold the host names that clients dial, in lower case.
//     The `auth` of a client must name one of them (ADR 0046). New refuses an
//     empty list.
//   - A flood cannot make the relay run out of memory: it bounds the bytes of
//     the chains that it keeps, and what a connection with no proven key can
//     send (ADR 0051). It does not limit the connections of one address: the
//     caller of Accept does that. A relay that other users or other machines can
//     reach must also set Config.AllowPin, or anyone can fill it and make it refuse
//     new clients. A proxy or a tunnel on the same host makes a relay on loopback
//     reachable.
//   - A server that holds accounts sets Config.AllowMembers and Config.Routes
//     (ADR 0059). AllowMembers checks the members of an organization chain. The
//     relay calls it for the newest version of each `keyrings` frame, after its
//     other checks, so a chain that needs more than one frame makes more than one
//     call. The caller keeps the number and the members of the last version that
//     it accepted. It returns nil for a version that is not newer, and checks the
//     new members of a newer one. Routes says whether a key routes (ADR 0064).
//     After the caller changes an answer, it must call Refresh. It must keep
//     Config.AllowPin allowing the pin of a stopped user, so that the old chain
//     can come back after a restart. The hooks run while the relay holds
//     its lock. They must read memory only, must be fast, and must not call the
//     relay.
//   - A server that counts the requests of an organization sets Config.OnRequest,
//     and stops them with Block (ADR 0061). The relay calls OnRequest for each
//     request that it hands to the connection of a runner, after it queued the
//     frame, and with no lock. The hook can run for many requests at the same
//     time, so it must be fast and safe for concurrent use. It can call Block and
//     Unblock, and no other method of the relay. While the relay is blocked, it
//     refuses each request with `forbidden` and protocol.TextRequestsBlocked, for
//     all the organizations that it serves. It forwards everything else.
//   - A server that makes proposals of keyring changes calls SetProposal, and sets
//     Config.OnReject (ADR 0063). The relay keeps the text of a proposal for a pin that
//     it holds, does not read it, and answers the `proposal` question of a device that may
//     sign the keyring. It checks a `reject` frame and gives its ids to OnReject. The relay
//     holds the old text until the caller sets a new one, or sets an empty one, so the caller
//     sets a new proposal each time that the keyring moves.
//   - The relay keeps nothing on disk. The caller stores each organization chain
//     and the user chain of each signer of its versions. It reads a chain with a
//     `keyring` frame, on a connection that has no proven key and has sent
//     `hello`. Such a connection holds one of the slots of ADR 0051 while it
//     reads. A question that the caller sends after AllowMembers returned nil is
//     answered after the relay kept the version, because the relay holds its
//     lock until then.
//   - After a restart, and before it gives the relay a client, the caller opens a
//     connection with Accept and sends the stored chains in `keyrings` frames
//     (protocol.ChainFrames): the user chains first, then the organization
//     chains. One connection takes at most 128 frames (ADR 0051).
package relay

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Limits (ADR 0008).
const (
	maxConns      = 512
	queueSize     = 64
	maxQueueBytes = 1 << 20 // bytes in the output queue of one connection (ADR 0042)
	writeTimeout  = 10 * time.Second
	helloTimeout  = 10 * time.Second
	maxChains     = 1000
	maxPolicies   = 10000

	// Against a flood (ADR 0051).
	maxChainBytes = 8 << 20   // bytes of the versions of one chain
	maxStoreBytes = 128 << 20 // bytes of the versions of all chains
	maxAnonFrames = 128       // frames of a connection with no proven key
	maxAnon       = 64        // connections with no proven key, after hello
)

// Config configures a relay.
type Config struct {
	Hosts []string                         // the hosts that `auth` may name (ADR 0046). At least one
	Logf  func(format string, args ...any) // optional
	// AllowPin says whether the relay may keep a chain with this pin. The relay
	// calls it for each `keyrings` frame, and refuses the frame with `forbidden`
	// when it returns false. It must be fast and must not call the relay. With
	// nil, the relay keeps every chain (ADR 0051).
	AllowPin func(pin protocol.Hash) bool
	// AllowMembers checks the members of an organization chain (ADR 0059). A
	// `keyrings` frame can bring new versions of a chain. When the relay has
	// verified them, it calls AllowMembers for the newest one, with its number and
	// the pins of its members, sorted. It calls it once for each frame, and
	// after its other checks. With nil, the relay keeps the versions. With an
	// error, it keeps none of the versions of the frame, and answers `forbidden`
	// with the text of the error. A chain that is longer than one frame makes
	// more than one call, so the hook can see a version that it accepted before.
	// The hook must read memory only, must be fast, and must not call the relay.
	// With a nil AllowMembers, the relay keeps every version.
	AllowMembers func(pin protocol.Hash, version int, members []protocol.Hash) error
	// Routes says whether a key routes (ADR 0059, ADR 0064). When the relay builds
	// its index of keys, it calls Routes for each key that it would put in a group.
	// The argument pin is the pin of the keyring that lists the key: the user chain
	// for a device or a requester, also when the key comes in through a member of an
	// organization, and the organization chain for a runner or an advisor. With
	// false, the key is in no group and its connections get `unknown-key`. The relay
	// keeps the chains, so that the organizations verify. The caller calls Refresh
	// after it changes an answer. The hook runs while the relay holds its lock. It
	// must read memory only, must be fast, must not call the relay, and must give the
	// same answers after a restart. With a nil Routes, every key routes.
	Routes func(pin protocol.Hash, key protocol.SigKey) bool
	// OnRequest is called for each request that the relay hands to the connection
	// of a runner (ADR 0061): a `sealed` frame from a requester, after the relay
	// queued it for the runner of env. The argument is the environment ID of that
	// runner. The relay does not call it for a refused request, for a runner that
	// is offline or too slow, or for any other frame. The relay holds no lock when
	// it calls the hook, so the hook can run at the same time for many requests: it
	// must be fast and safe for concurrent use. It can call Block and Unblock, and
	// no other method of the relay. With a nil OnRequest, the relay does nothing.
	OnRequest func(env string)
	// OnReject is called when a device that may sign a keyring rejects items of its proposal
	// (ADR 0063). The relay has checked the signature and the signer. The message has no effect
	// on the keyring: the hook decides what to do with it, and may ignore it. The relay holds no
	// lock when it calls the hook. The hook must be fast and safe for concurrent use, and must
	// not call the relay. With a nil OnReject, the relay drops the message.
	OnReject func(pin protocol.Hash, ids []string)
}

// Relay is a relay.
type Relay struct {
	hosts     map[string]bool
	logf      func(string, ...any)
	allowPin  func(protocol.Hash) bool
	onRequest func(env string)
	onReject  func(pin protocol.Hash, ids []string)
	blocked   atomic.Bool // Block was called (ADR 0061)

	mu       sync.Mutex
	nextConn uint64
	nAnon    int // connections with anon set
	conns    map[uint64]*conn
	runners  map[string]*conn // environment ID -> runner
	keys     *keyStore
	policies map[policyKey]protocol.PolicyFrame
	proposal map[protocol.Hash]string // the proposal of each keyring (ADR 0063)
	closed   bool
	wg       sync.WaitGroup
}

type policyKey struct {
	org protocol.Hash
	env string
}

// New makes a relay. It returns an error when cfg.Hosts is empty: a relay with
// no host refuses every client with `bad-signature`, and that looks like a wrong
// key. Give each connection to Accept.
func New(cfg Config) (*Relay, error) {
	if len(cfg.Hosts) == 0 {
		return nil, errors.New("relay: no host in Config.Hosts")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	hosts := map[string]bool{}
	for _, h := range cfg.Hosts {
		hosts[strings.ToLower(h)] = true
	}
	keys := newKeyStore()
	keys.allowMembers, keys.routes = cfg.AllowMembers, cfg.Routes
	return &Relay{hosts: hosts, logf: logf, allowPin: cfg.AllowPin, onRequest: cfg.OnRequest, onReject: cfg.OnReject,
		proposal: map[protocol.Hash]string{},
		conns:    map[uint64]*conn{}, runners: map[string]*conn{},
		keys:     keys,
		policies: map[policyKey]protocol.PolicyFrame{}}, nil
}

// Block makes the relay refuse each request, for all the organizations that it
// serves (ADR 0061). The answer is a `forbidden` error with the text
// protocol.TextRequestsBlocked. The relay forwards everything else, and it closes
// no connection. A hook can call Block.
func (r *Relay) Block() { r.blocked.Store(true) }

// Unblock makes the relay forward requests again (ADR 0061). A hook can call it.
func (r *Relay) Unblock() { r.blocked.Store(false) }

// SetProposal gives the relay the proposal of a keyring: the text of a protocol.Proposal
// (ADR 0063). The relay keeps the text for the pin, and does not read it. An empty text
// removes the proposal. A caller sets a new proposal when the keyring moves. SetProposal
// returns an error when the relay holds no chain with this pin, or when the text is too large
// for a frame. A hook must not call SetProposal.
func (r *Relay) SetProposal(pin protocol.Hash, text string) error {
	f := &protocol.Frame{Proposal: &protocol.ProposalFrame{Pin: pin, Proposal: text}}
	if _, err := f.Line(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, user := r.keys.users[pin]
	_, org := r.keys.orgs[pin]
	if !user && !org {
		return errNoChain
	}
	if text == "" {
		delete(r.proposal, pin)
	} else {
		r.proposal[pin] = text
	}
	return nil
}

// Refresh builds the index of keys again and closes each connection whose key
// left, as a new version does (ADR 0049). The caller calls it after it changes
// an answer of Config.Routes. A hook must not call Refresh.
func (r *Relay) Refresh() {
	r.mu.Lock()
	stale := r.reindexLocked()
	r.mu.Unlock()
	closeStale(stale)
}

// reindexLocked builds the index of keys again. It returns the connections
// whose key is not in the new index.
func (r *Relay) reindexLocked() []*conn {
	r.keys.reindex()
	var stale []*conn
	for _, c := range r.conns {
		if c.key != "" && r.keys.keys[c.key] == nil {
			stale = append(stale, c)
		}
	}
	return stale
}

func closeStale(stale []*conn) {
	for _, c := range stale {
		c.sendErrorAndClose(nil, protocol.ErrUnknownKey, "the key left its keyrings")
	}
}

// Close closes all connections and waits until their loops end. After Close,
// Accept closes the connection that it gets. A connection that Accept took
// before Close is closed by Close.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	cs := make([]*conn, 0, len(r.conns))
	for _, c := range r.conns {
		cs = append(cs, c)
	}
	r.mu.Unlock()
	for _, c := range cs {
		c.close()
	}
	r.wg.Wait()
}

// ---- connections ----

type conn struct {
	r    *Relay
	id   uint64
	role protocol.Role  // set by hello
	key  protocol.KeyID // the key that the connection proved, or ""
	nc   net.Conn
	out  chan []byte
	// queued is the number of bytes in out. A connection with more than
	// maxQueueBytes is too slow.
	queued atomic.Int64

	once sync.Once
	done chan struct{}

	// anon is set under r.mu: the connection said hello with no proven key
	anon bool

	// set under r.mu, after hello
	env  string
	keys []protocol.EncID
	// An advisor is idle after its hello and after `ready`, and busy after it got a job (ADR 0021).
	busy      bool
	idleSince time.Time
}

// Accept gives the relay a connection. The relay owns it from now on, and closes
// it. The relay sends the challenge, and the client proves its key (ADR 0049).
// Accept does not wait: the connection runs in two goroutines.
func (r *Relay) Accept(nc net.Conn) {
	r.mu.Lock()
	if r.closed || len(r.conns) >= maxConns {
		r.mu.Unlock()
		nc.Close()
		return
	}
	r.nextConn++
	c := &conn{r: r, id: r.nextConn, nc: nc, out: make(chan []byte, queueSize), done: make(chan struct{})}
	r.conns[c.id] = c
	r.wg.Add(2) // under the lock: Close must see this connection, or not wait for it
	r.mu.Unlock()
	go func() { defer r.wg.Done(); c.writeLoop() }()
	go func() { defer r.wg.Done(); c.readLoop() }()
}

func (c *conn) close() {
	c.once.Do(func() {
		close(c.done)
		c.nc.Close()
		c.r.mu.Lock()
		delete(c.r.conns, c.id)
		if c.anon {
			c.r.nAnon--
		}
		if c.role == protocol.RoleRunner && c.env != "" && c.r.runners[c.env] == c {
			delete(c.r.runners, c.env)
		}
		c.r.mu.Unlock()
	})
}

func (c *conn) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case line := <-c.out:
			c.queued.Add(-int64(len(line)))
			if line == nil { // marker: close after the lines before it
				c.close()
				return
			}
			c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := protocol.WriteLine(c.nc, line); err != nil {
				c.close()
				return
			}
		}
	}
}

// send queues a frame. A client that does not read is disconnected.
func (c *conn) send(f *protocol.Frame) bool {
	line, err := f.Line()
	if err != nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
	}
	if c.queued.Add(int64(len(line))) > maxQueueBytes {
		c.queued.Add(-int64(len(line)))
		c.r.logf("relay: connection %d (%s) is too slow: closing", c.id, c.role)
		go c.close()
		return false
	}
	select {
	case c.out <- line:
		return true
	default:
		c.queued.Add(-int64(len(line)))
		c.r.logf("relay: connection %d (%s) is too slow: closing", c.id, c.role)
		go c.close()
		return false
	}
}

func (c *conn) sendError(ref *uint64, code, text string) {
	c.send(&protocol.Frame{Ref: ref, Error: &protocol.ErrorFrame{Code: code, Text: text}})
}

// anonymousMay says whether a connection with no proven key may send this frame
// after its hello (ADR 0049).
func anonymousMay(f *protocol.Frame) bool {
	switch f.Kind() {
	case protocol.KindJoin, protocol.KindKeyring, protocol.KindKeyrings:
		return true
	}
	return false
}

func newChallenge() string {
	b := make([]byte, protocol.ChallengeBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system has no random bytes
	}
	return hex.EncodeToString(b)
}

func (c *conn) readLoop() {
	defer c.close()
	br := bufio.NewReaderSize(c.nc, 32<<10)
	c.nc.SetReadDeadline(time.Now().Add(helloTimeout))
	challenge := newChallenge()
	if !c.send(&protocol.Frame{Challenge: &protocol.ChallengeFrame{Challenge: challenge}}) {
		return
	}
	helloDone, authDone := false, false
	frames := 0
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			if errors.Is(err, protocol.ErrLineTooLong) {
				c.sendErrorAndClose(nil, protocol.ErrTooLarge, "line over 256 KiB")
			}
			return
		}
		if c.key == "" {
			if frames++; frames > maxAnonFrames {
				c.sendErrorAndClose(nil, protocol.ErrForbidden, "too many frames before a proven key")
				return
			}
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			c.sendErrorAndClose(nil, protocol.ErrBadFrame, "not a valid frame")
			return
		}
		if !helloDone {
			switch {
			case f.Auth != nil:
				if authDone {
					c.sendErrorAndClose(f.Ref, protocol.ErrBadFrame, "auth is sent one time")
					return
				}
				authDone = true
				if !c.auth(f, challenge) {
					return
				}
			case f.Keyrings != nil, f.Policy != nil: // the chains that make the key known
				c.r.route(c, f)
			case f.Hello != nil:
				if !c.hello(f) {
					return
				}
				helloDone = true
				c.nc.SetReadDeadline(time.Time{})
			default:
				c.sendErrorAndClose(f.Ref, protocol.ErrBadFrame, "the first frame must be hello")
				return
			}
			continue
		}
		if f.Hello != nil {
			c.sendErrorAndClose(f.Ref, protocol.ErrBadFrame, "hello is sent one time")
			return
		}
		if c.key == "" && !anonymousMay(f) || c.key != "" && !f.MaySend(c.role) {
			c.sendError(f.Ref, protocol.ErrForbidden, "this connection must not send "+f.Kind())
			continue
		}
		if c.role != protocol.RoleRunner && c.role != protocol.RoleAdvisor {
			f.Conn = nil // only the relay sets conn for requesters and devices
		}
		c.r.route(c, f)
	}
}

// sendErrorAndClose queues the error, then a marker that makes the writer
// close the connection after it wrote the error. It waits a short time for
// that.
func (c *conn) sendErrorAndClose(ref *uint64, code, text string) {
	c.sendError(ref, code, text)
	select {
	case c.out <- nil:
	default:
		c.close()
		return
	}
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		c.close()
	}
}

// auth verifies the proof of a key (ADR 0046, ADR 0049). It returns false when
// the connection must close.
func (c *conn) auth(f *protocol.Frame, challenge string) bool {
	r := c.r
	env := f.Auth.Envelope
	if len(env.Signatures) != 1 {
		c.sendErrorAndClose(f.Ref, protocol.ErrBadSignature, "auth has one signature")
		return false
	}
	id := env.Signatures[0].KeyID
	r.mu.Lock()
	info := r.keys.keys[id]
	r.mu.Unlock()
	if info == nil {
		c.sendErrorAndClose(f.Ref, protocol.ErrUnknownKey, "no keyring that this relay holds has this key")
		return false
	}
	var a protocol.Auth
	_, err := env.Open(&a, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return info.pub, k == id })
	r.mu.Lock()
	hostOK := r.hosts[a.Host]
	r.mu.Unlock()
	if err != nil || a.Key != id || a.Challenge != challenge || !hostOK {
		c.sendErrorAndClose(f.Ref, protocol.ErrBadSignature, "the proof is not valid for this connection")
		return false
	}
	if a.Role != info.role {
		c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "the role in auth is not the role of the key")
		return false
	}
	r.mu.Lock() // other connections read the key under the lock
	c.key = id
	r.mu.Unlock()
	return true
}

// hello handles the first frame after the proof. It returns false when the
// connection must close.
func (c *conn) hello(f *protocol.Frame) bool {
	h := f.Hello
	if _, ok := protocol.Negotiate(protocol.Versions, h.Protocol); !ok {
		c.sendErrorAndClose(f.Ref, protocol.ErrUnsupportedVersion, "no common protocol version")
		return false
	}
	r := c.r
	if c.key == "" { // a client with no proven key: it may only join and ask for keyrings
		r.mu.Lock()
		full := r.nAnon >= maxAnon
		if !full {
			r.nAnon++
			c.anon = true
		}
		r.mu.Unlock()
		if full {
			c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "too many connections with no proven key")
			return false
		}
		c.role = h.Role
		return true
	}
	r.mu.Lock()
	info := r.keys.keys[c.key]
	switch {
	case info == nil:
		r.mu.Unlock()
		c.sendErrorAndClose(f.Ref, protocol.ErrUnknownKey, "the key is no longer in a keyring")
		return false
	case h.Role != info.role:
		r.mu.Unlock()
		c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "the role in hello is not the role of the key")
		return false
	case h.Role == protocol.RoleRunner && h.Env != string(c.key):
		r.mu.Unlock()
		c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "the environment of a runner is the ID of its key")
		return false
	}
	for _, k := range h.Keys {
		if k != info.enc {
			r.mu.Unlock()
			c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "a key in hello is not the encryption key of this key")
			return false
		}
	}
	c.role = h.Role
	var old *conn
	switch c.role {
	case protocol.RoleRunner:
		old = r.runners[h.Env]
		c.env = h.Env
		r.runners[h.Env] = c
	case protocol.RoleDevice:
		c.keys = h.Keys
	case protocol.RoleAdvisor:
		c.keys = h.Keys
		c.idleSince = time.Now()
	}
	r.mu.Unlock()
	if old != nil { // the newest connection with a key wins (ADR 0049)
		old.close()
	}
	return true
}

// ---- routing ----

// sharesGroup reports whether two connections have a group in common. It
// needs r.mu.
func (r *Relay) sharesGroup(a, b *conn) bool {
	return a.key != "" && b.key != "" && r.keys.shares(a.key, b.key)
}

// runnerFor returns the runner of env, if it is in a group of from.
func (r *Relay) runnerFor(from *conn, env string) *conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	run := r.runners[env]
	if run == nil || !r.sharesGroup(from, run) {
		return nil
	}
	return run
}

func (r *Relay) conn(id uint64) *conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns[id]
}

// device is a connected approval UI and the keys that it gave in hello.
type device struct {
	c    *conn
	keys []protocol.EncID
}

// devicesOf returns the connected approval UIs that are in a group of from, or in
// the group with this pin when pin is not empty.
func (r *Relay) devicesOf(from *conn, pin protocol.Hash) []device {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []device
	for _, c := range r.conns {
		if c.role != protocol.RoleDevice || c.key == "" {
			continue
		}
		if pin != "" && !r.keys.inGroup(c.key, pin) || pin == "" && !r.sharesGroup(from, c) {
			continue
		}
		out = append(out, device{c, c.keys})
	}
	return out
}

// forwardToRunner sends f to the runner of env, with conn set to the
// sender. It answers the sender with an error when it cannot. It returns true
// when it queued f for the runner.
func (r *Relay) forwardToRunner(from *conn, env string, f *protocol.Frame) bool {
	run := r.runnerFor(from, env)
	if run == nil {
		from.sendError(f.Ref, protocol.ErrOffline, "environment offline")
		return false
	}
	id := from.id
	f.Conn = &id
	if _, err := f.Line(); err != nil {
		from.sendError(f.Ref, protocol.ErrTooLarge, "frame too large to forward")
		return false
	}
	return run.send(f)
}

// request forwards the request f of a requester (ADR 0061). A blocked relay
// refuses it before it looks for a runner. OnRequest runs after the relay queued
// f for the runner, and the relay holds no lock then.
func (r *Relay) request(from *conn, f *protocol.Frame) {
	if r.blocked.Load() {
		from.sendError(f.Ref, protocol.ErrForbidden, protocol.TextRequestsBlocked)
		return
	}
	env := f.Sealed.Env
	if r.forwardToRunner(from, env, f) && r.onRequest != nil {
		r.onRequest(env)
	}
}

func (r *Relay) route(from *conn, f *protocol.Frame) {
	switch f.Kind() {
	case protocol.KindSealed:
		r.routeSealed(from, f)
	case protocol.KindDecision:
		r.forwardToRunner(from, f.Decision.Env, f)
	case protocol.KindWait:
		r.forwardToRunner(from, f.Wait.Env, f)
	case protocol.KindGet:
		r.forwardToRunner(from, f.Get.Env, f)
	case protocol.KindWatch:
		r.forwardToRunner(from, f.Watch.Env, f)
	case protocol.KindJoin:
		n := 0
		for _, d := range r.devicesOf(from, f.Join.Pin) {
			if d.c.send(f) {
				n++
			}
		}
		if n == 0 {
			from.sendError(f.Ref, protocol.ErrOffline, "no approval UI is connected")
		}
	case protocol.KindEnvironments:
		from.send(&protocol.Frame{Ref: f.Ref, Online: &protocol.OnlineFrame{Envs: r.online(from)}})
	case protocol.KindKeyrings:
		r.storeKeyrings(from, f)
	case protocol.KindPolicy:
		r.storePolicy(*f.Policy)
	case protocol.KindKeyring:
		r.answerKeyring(from, f)
	case protocol.KindProposal:
		r.answerProposal(from, f)
	case protocol.KindReject:
		r.reject(from, f)
	case protocol.KindReady:
		r.mu.Lock()
		from.busy, from.idleSince = false, time.Now()
		r.mu.Unlock()
	case protocol.KindError:
		if from.role == protocol.RoleRunner { // an advisor has nobody to tell
			r.deliverFromRunner(from, f)
		}
	}
}

func (r *Relay) routeSealed(from *conn, f *protocol.Frame) {
	s := f.Sealed
	if from.role == protocol.RoleRequester {
		r.request(from, f)
		return
	}
	if from.role == protocol.RoleAdvisor {
		r.deliverAdvice(from, f)
		return
	}
	if s.Type == protocol.SealedAdviceRequest {
		r.routeJob(from, f)
		return
	}
	// From a runner. With conn: an answer to one connection.
	if f.Conn != nil {
		r.deliverFromRunner(from, f)
		return
	}
	if s.Type == protocol.SealedStatus {
		return // a status goes to the connection that asked, and to nobody else
	}
	for _, d := range r.devicesOf(from, "") {
		if hasKey(d.keys, s.To) {
			d.c.send(f)
		}
	}
}

// routeJob gives a job to the idle advisor that has been idle the longest, among the advisors
// that share a group with the runner and whose key is in `to` (ADR 0021). It keeps nothing about
// the job. It answers the runner at once when it cannot give the job.
func (r *Relay) routeJob(from *conn, f *protocol.Frame) {
	r.mu.Lock()
	var pick *conn
	known := false
	for _, c := range r.conns {
		if c.role != protocol.RoleAdvisor || !r.sharesGroup(from, c) || !hasKey(c.keys, f.Sealed.To) {
			continue
		}
		known = true
		if !c.busy && (pick == nil || c.idleSince.Before(pick.idleSince)) {
			pick = c
		}
	}
	if pick != nil {
		pick.busy = true
	}
	r.mu.Unlock()
	switch {
	case !known:
		from.sendError(f.Ref, protocol.ErrNoAdvisor, "no advisor is connected")
	case pick == nil:
		from.sendError(f.Ref, protocol.ErrBusy, "all advisors are busy")
	default:
		id := from.id
		f.Conn = &id
		if !pick.send(f) {
			from.sendError(f.Ref, protocol.ErrBusy, "the advisor did not take the job")
		}
	}
}

// deliverAdvice sends the advice of an advisor to the runner that conn names, and removes conn.
// It drops the frame when conn names no runner of the group of the advisor (ADR 0021).
func (r *Relay) deliverAdvice(from *conn, f *protocol.Frame) {
	if f.Conn == nil {
		return
	}
	to := r.conn(*f.Conn)
	if to == nil || to.role != protocol.RoleRunner {
		return
	}
	r.mu.Lock()
	ok := r.sharesGroup(from, to)
	r.mu.Unlock()
	if !ok {
		return
	}
	f.Conn = nil
	to.send(f)
}

func hasKey(have, to []protocol.EncID) bool {
	for _, a := range have {
		for _, b := range to {
			if a == b {
				return true
			}
		}
	}
	return false
}

// deliverFromRunner sends an answer of a runner to the connection in conn,
// and removes conn. It drops the frame when that connection is not in a group
// of the runner.
func (r *Relay) deliverFromRunner(from *conn, f *protocol.Frame) {
	if f.Conn == nil {
		return
	}
	to := r.conn(*f.Conn)
	if to == nil || to.role == protocol.RoleRunner {
		return
	}
	r.mu.Lock()
	ok := r.sharesGroup(from, to)
	r.mu.Unlock()
	if !ok {
		return
	}
	f.Conn = nil
	to.send(f)
}

// online returns the environments of the runners that are connected and in a
// group of from.
func (r *Relay) online(from *conn) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.runners))
	for env, run := range r.runners {
		if r.sharesGroup(from, run) {
			out = append(out, env)
		}
	}
	sort.Strings(out)
	return out
}

// ---- copies of keyrings and policies ----

// storeKeyrings verifies the versions of a frame and keeps the valid ones. When
// a version is new, it builds the index of keys again, and closes the
// connections whose key left its keyrings (ADR 0049).
func (r *Relay) storeKeyrings(from *conn, f *protocol.Frame) {
	k := f.Keyrings
	if r.allowPin != nil && !r.allowPin(k.Pin) {
		r.logf("relay: keyrings %s: the pin is not allowed", k.Pin)
		from.sendError(f.Ref, protocol.ErrForbidden, "this relay does not keep this keyring")
		return
	}
	r.mu.Lock()
	_, known := r.keys.users[k.Pin]
	if _, ok := r.keys.orgs[k.Pin]; ok {
		known = true
	}
	var err error
	added := false
	if !known && len(r.keys.users)+len(r.keys.orgs) >= maxChains {
		err = errors.New("relay: too many keyrings")
	} else {
		added, err = r.keys.add(k)
	}
	var stale []*conn
	if added {
		stale = r.reindexLocked()
	}
	for _, p := range k.Policies {
		r.storePolicyLocked(p)
	}
	r.mu.Unlock()
	var ref refused
	switch {
	case errors.As(err, &ref):
		r.logf("relay: keyrings %s: refused: %v", k.Pin, err)
		from.sendError(f.Ref, protocol.ErrForbidden, ref.Error())
	case err != nil:
		r.logf("relay: keyrings %s: %v", k.Pin, err)
		from.sendError(f.Ref, protocol.ErrBadRequest, "the keyring versions are not valid here")
	}
	closeStale(stale)
}

func (r *Relay) storePolicy(p protocol.PolicyFrame) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.storePolicyLocked(p)
}

func (r *Relay) storePolicyLocked(p protocol.PolicyFrame) {
	if _, ok := r.keys.orgs[p.Org]; !ok {
		return // a policy of an organization that the relay does not know
	}
	key := policyKey{p.Org, p.Env}
	old, known := r.policies[key]
	if known && old.Version >= p.Version {
		return
	}
	if !known && len(r.policies) >= maxPolicies {
		return
	}
	r.policies[key] = p
}

// answerKeyring answers `keyring` with frames of at most MaxLine bytes.
func (r *Relay) answerKeyring(to *conn, f *protocol.Frame) {
	q := f.Keyring
	r.mu.Lock()
	chain, ok := r.keys.envelopes(q.Pin)
	var policies []protocol.PolicyFrame
	for k, p := range r.policies {
		if k.org == q.Pin {
			policies = append(policies, p)
		}
	}
	r.mu.Unlock()
	if !ok {
		to.sendError(f.Ref, protocol.ErrUnknownKeyring, "unknown keyring")
		return
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Env < policies[j].Env })
	from := q.After + 1
	var rest []protocol.Envelope
	if from <= len(chain) {
		rest = chain[from-1:]
	} else {
		from = len(chain) + 1
	}
	for {
		frame := &protocol.Frame{Ref: f.Ref, Keyrings: &protocol.KeyringsFrame{Pin: q.Pin, From: from,
			Versions: []protocol.Envelope{}, Policies: []protocol.PolicyFrame{}}}
		n := 0
		for n < len(rest) {
			frame.Keyrings.Versions = rest[:n+1]
			if _, err := frame.Line(); err != nil {
				break
			}
			n++
		}
		if n == 0 && len(rest) > 0 {
			to.sendError(f.Ref, protocol.ErrTooLarge, "a version is too large for a frame")
			return
		}
		frame.Keyrings.Versions = rest[:n]
		rest = rest[n:]
		from += n
		if len(rest) == 0 {
			frame.Keyrings.Policies = policies
			if _, err := frame.Line(); err != nil { // policies do not fit with the last versions
				frame.Keyrings.Policies = []protocol.PolicyFrame{}
				frame.Keyrings.More = true
				to.send(frame)
				for _, p := range policies {
					to.send(&protocol.Frame{Ref: f.Ref, Keyrings: &protocol.KeyringsFrame{Pin: q.Pin, From: from,
						Versions: []protocol.Envelope{}, Policies: []protocol.PolicyFrame{p}, More: true}})
				}
				to.send(&protocol.Frame{Ref: f.Ref, Keyrings: &protocol.KeyringsFrame{Pin: q.Pin, From: from,
					Versions: []protocol.Envelope{}, Policies: []protocol.PolicyFrame{}}})
				return
			}
			to.send(frame)
			return
		}
		frame.Keyrings.More = true
		to.send(frame)
	}
}

// answerProposal answers `proposal` for a device that may sign the keyring (ADR 0063).
func (r *Relay) answerProposal(to *conn, f *protocol.Frame) {
	pin := f.Proposal.Pin
	r.mu.Lock()
	ok := r.keys.mayWrite(to.key, pin)
	text := r.proposal[pin]
	r.mu.Unlock()
	if !ok {
		to.sendError(f.Ref, protocol.ErrForbidden, "this key may not sign the keyring")
		return
	}
	to.send(&protocol.Frame{Ref: f.Ref, Proposal: &protocol.ProposalFrame{Pin: pin, Proposal: text}})
}

// reject checks a `reject` frame and gives its message to Config.OnReject (ADR 0063).
func (r *Relay) reject(from *conn, f *protocol.Frame) {
	rj := f.Reject
	r.mu.Lock()
	info := r.keys.keys[from.key]
	ok := r.keys.mayWrite(from.key, rj.Pin)
	r.mu.Unlock()
	if !ok {
		from.sendError(f.Ref, protocol.ErrForbidden, "this key may not sign the keyring")
		return
	}
	var m protocol.ProposalReject
	_, err := rj.Envelope.Open(&m, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return info.pub, k == from.key })
	if err != nil || m.Pin != rj.Pin {
		from.sendError(f.Ref, protocol.ErrBadSignature, "the message is not signed by this key for this keyring")
		return
	}
	if r.onReject != nil {
		r.onReject(m.Pin, m.IDs)
	}
}
