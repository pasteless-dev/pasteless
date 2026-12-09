// Package relay is the local relay (design 2.4, ADR 0007, ADR 0008, ADR 0049). It
// forwards frames between the sandboxes, the runners, the advisors and the
// approval UIs of a machine. Each connection proves a key that a verified
// keyring contains, and the relay forwards a frame only inside one group of
// keyrings. It opens no sealed or signed message.
package relay

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// Limits (ADR 0008).
const (
	MaxConns      = 512
	queueSize     = 64
	maxQueueBytes = 1 << 20 // bytes in the output queue of one connection (ADR 0042)
	writeTimeout  = 10 * time.Second
	helloTimeout  = 10 * time.Second
	maxChains     = 1000
	maxPolicies   = 10000

	// Host is the host in `auth` on a unix socket (ADR 0046, ADR 0049).
	Host = "localhost"
)

// Paths is the socket of a relay.
type Paths struct {
	Dir    string // $XDG_RUNTIME_DIR/pasteless
	Socket string // Dir/requesters/relay.sock
}

// PathsIn returns the socket path for a relay directory. The socket is alone in
// its directory, so that a sandbox can mount that directory and see nothing else.
func PathsIn(dir string) Paths {
	return Paths{Dir: dir, Socket: filepath.Join(dir, "requesters", "relay.sock")}
}

// Config configures a relay.
type Config struct {
	Dir  string
	Logf func(format string, args ...any) // optional
}

// Relay is a local relay.
type Relay struct {
	paths Paths
	logf  func(string, ...any)

	mu       sync.Mutex
	nextConn uint64
	conns    map[uint64]*conn
	runners  map[string]*conn // environment ID -> runner
	keys     *keyStore
	policies map[policyKey]protocol.PolicyFrame
	listener net.Listener
	closed   bool
	wg       sync.WaitGroup
}

type policyKey struct {
	org protocol.Hash
	env string
}

// New makes a relay. Call Listen, then Serve.
func New(cfg Config) *Relay {
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Relay{paths: PathsIn(cfg.Dir), logf: logf,
		conns: map[uint64]*conn{}, runners: map[string]*conn{},
		keys:     newKeyStore(),
		policies: map[policyKey]protocol.PolicyFrame{}}
}

// Paths returns the socket path.
func (r *Relay) Paths() Paths { return r.paths }

// ErrAlreadyRunning is returned by Listen when a relay answers on the socket.
var ErrAlreadyRunning = errors.New("relay: already running")

func listenUnix(path string) (net.Listener, error) {
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, ErrAlreadyRunning
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	old := setUmask(0o177)
	defer setUmask(old)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

// maxSocketPath is the longest path of a Unix socket on Linux (107 bytes and
// the final zero byte).
const maxSocketPath = 107

// Check says whether the path of the socket is short enough. The relay
// starts in its own process, so a caller that starts it must check first:
// the caller cannot see the error of that process.
func (p Paths) Check() error {
	if len(p.Socket) > maxSocketPath {
		return fmt.Errorf("relay: the socket path is too long (%d bytes, the most is %d): use a shorter directory: %s",
			len(p.Socket), maxSocketPath, p.Socket)
	}
	return nil
}

// Listen creates the directories and the socket.
func (r *Relay) Listen() error {
	if err := r.paths.Check(); err != nil {
		return err
	}
	for _, d := range []string{r.paths.Dir, filepath.Dir(r.paths.Socket)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	l, err := listenUnix(r.paths.Socket)
	if err != nil {
		return fmt.Errorf("%s: %w", r.paths.Socket, err)
	}
	r.mu.Lock()
	r.listener = l
	r.mu.Unlock()
	return nil
}

// Serve accepts connections until ctx ends or Close is called.
func (r *Relay) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); r.Close() }()
	r.mu.Lock()
	l := r.listener
	r.mu.Unlock()
	if l == nil {
		return errors.New("relay: not listening")
	}
	for {
		nc, err := l.Accept()
		if err != nil {
			break
		}
		r.accept(nc)
	}
	r.wg.Wait()
	return nil
}

// Close stops the relay, closes all connections and removes the socket.
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	l := r.listener
	cs := make([]*conn, 0, len(r.conns))
	for _, c := range r.conns {
		cs = append(cs, c)
	}
	r.mu.Unlock()
	if l != nil {
		l.Close()
	}
	for _, c := range cs {
		c.close()
	}
	_ = os.Remove(r.paths.Socket)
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

	// set under r.mu, after hello
	env  string
	keys []protocol.EncID
	// An advisor is idle after its hello and after `ready`, and busy after it got a job (ADR 0021).
	busy      bool
	idleSince time.Time
}

func (r *Relay) accept(nc net.Conn) {
	r.mu.Lock()
	if r.closed || len(r.conns) >= MaxConns {
		r.mu.Unlock()
		nc.Close()
		return
	}
	r.nextConn++
	c := &conn{r: r, id: r.nextConn, nc: nc, out: make(chan []byte, queueSize), done: make(chan struct{})}
	r.conns[c.id] = c
	r.mu.Unlock()
	r.wg.Add(2)
	go func() { defer r.wg.Done(); c.writeLoop() }()
	go func() { defer r.wg.Done(); c.readLoop() }()
}

func (c *conn) close() {
	c.once.Do(func() {
		close(c.done)
		c.nc.Close()
		c.r.mu.Lock()
		delete(c.r.conns, c.id)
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
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			if errors.Is(err, protocol.ErrLineTooLong) {
				c.sendErrorAndClose(nil, protocol.ErrTooLarge, "line over 64 KiB")
			}
			return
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
	if err != nil || a.Key != id || a.Challenge != challenge || a.Host != Host {
		c.sendErrorAndClose(f.Ref, protocol.ErrBadSignature, "the proof is not valid for this connection")
		return false
	}
	if a.Role != info.role {
		c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "the role in auth is not the role of the key")
		return false
	}
	c.key = id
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
// sender. It answers the sender with an error when it cannot.
func (r *Relay) forwardToRunner(from *conn, env string, f *protocol.Frame) {
	run := r.runnerFor(from, env)
	if run == nil {
		from.sendError(f.Ref, protocol.ErrOffline, "environment offline")
		return
	}
	id := from.id
	f.Conn = &id
	if _, err := f.Line(); err != nil {
		from.sendError(f.Ref, protocol.ErrTooLarge, "frame too large to forward")
		return
	}
	run.send(f)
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
		r.forwardToRunner(from, s.Env, f) // a request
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
		r.keys.reindex()
		for _, c := range r.conns {
			if c.key != "" && r.keys.keys[c.key] == nil {
				stale = append(stale, c)
			}
		}
	}
	for _, p := range k.Policies {
		r.storePolicyLocked(p)
	}
	r.mu.Unlock()
	if err != nil {
		r.logf("relay: keyrings %s: %v", k.Pin, err)
		from.sendError(f.Ref, protocol.ErrBadRequest, "the keyring versions are not valid here")
	}
	for _, c := range stale {
		c.sendErrorAndClose(nil, protocol.ErrUnknownKey, "the key left its keyrings")
	}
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
