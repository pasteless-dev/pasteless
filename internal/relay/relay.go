// Package relay is the local relay (design 2.4, ADR 0007, ADR 0008). It
// forwards frames between the sandboxes, the runners and the approval UIs
// of one user on one machine. It verifies no signature, and it opens no
// sealed or signed message.
package relay

import (
	"bufio"
	"context"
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
	MaxRequesterConns = 256
	MaxOtherConns     = 64
	queueSize         = 64
	maxQueueBytes     = 1 << 20 // bytes in the output queue of one connection (ADR 0042)
	writeTimeout      = 10 * time.Second
	helloTimeout      = 10 * time.Second
	maxChains         = 1000
	maxVersions       = 100000
	maxPolicies       = 10000
)

// Paths are the sockets of a relay.
type Paths struct {
	Dir        string // $XDG_RUNTIME_DIR/pasteless
	Requesters string // Dir/requesters/requesters.sock
	Runners    string // Dir/runners.sock
	UI         string // Dir/ui.sock
	Advisors   string // Dir/advisors.sock (ADR 0021)
}

// PathsIn returns the socket paths for a relay directory.
func PathsIn(dir string) Paths {
	return Paths{Dir: dir,
		Requesters: filepath.Join(dir, "requesters", "requesters.sock"),
		Runners:    filepath.Join(dir, "runners.sock"),
		UI:         filepath.Join(dir, "ui.sock"),
		Advisors:   filepath.Join(dir, "advisors.sock")}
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

	mu        sync.Mutex
	nextConn  uint64
	conns     map[uint64]*conn
	runners   map[string]*conn // environment ID -> runner
	chains    map[protocol.Hash][]protocol.Envelope
	policies  map[policyKey]protocol.PolicyFrame
	listeners []net.Listener
	closed    bool
	wg        sync.WaitGroup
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
		chains:   map[protocol.Hash][]protocol.Envelope{},
		policies: map[policyKey]protocol.PolicyFrame{}}
}

// Paths returns the socket paths.
func (r *Relay) Paths() Paths { return r.paths }

// ErrAlreadyRunning is returned by Listen when a relay answers on a socket.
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

// Check says whether the paths of the sockets are short enough. The relay
// starts in its own process, so a caller that starts it must check first:
// the caller cannot see the error of that process.
func (p Paths) Check() error {
	for _, s := range []string{p.Requesters, p.Runners, p.UI, p.Advisors} {
		if len(s) > maxSocketPath {
			return fmt.Errorf("relay: the socket path is too long (%d bytes, the most is %d): use a shorter directory: %s",
				len(s), maxSocketPath, s)
		}
	}
	return nil
}

// Listen creates the directories and the four sockets.
func (r *Relay) Listen() error {
	if err := r.paths.Check(); err != nil {
		return err
	}
	for _, d := range []string{r.paths.Dir, filepath.Dir(r.paths.Requesters)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	for _, p := range []string{r.paths.Requesters, r.paths.Runners, r.paths.UI, r.paths.Advisors} {
		l, err := listenUnix(p)
		if err != nil {
			r.Close()
			return fmt.Errorf("%s: %w", p, err)
		}
		r.mu.Lock()
		r.listeners = append(r.listeners, l)
		r.mu.Unlock()
	}
	return nil
}

// Serve accepts connections until ctx ends or Close is called.
func (r *Relay) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); r.Close() }()
	roles := []protocol.Role{protocol.RoleRequester, protocol.RoleRunner, protocol.RoleDevice, protocol.RoleAdvisor}
	r.mu.Lock()
	ls := append([]net.Listener(nil), r.listeners...)
	r.mu.Unlock()
	if len(ls) != len(roles) {
		return errors.New("relay: not listening")
	}
	for i, l := range ls {
		r.wg.Add(1)
		go func(l net.Listener, role protocol.Role) {
			defer r.wg.Done()
			for {
				nc, err := l.Accept()
				if err != nil {
					return
				}
				r.accept(nc, role)
			}
		}(l, roles[i])
	}
	r.wg.Wait()
	return nil
}

// Close stops the relay, closes all connections and removes the sockets.
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	ls := r.listeners
	cs := make([]*conn, 0, len(r.conns))
	for _, c := range r.conns {
		cs = append(cs, c)
	}
	r.mu.Unlock()
	for _, l := range ls {
		l.Close()
	}
	for _, c := range cs {
		c.close()
	}
	for _, p := range []string{r.paths.Requesters, r.paths.Runners, r.paths.UI, r.paths.Advisors} {
		_ = os.Remove(p)
	}
}

// ---- connections ----

type conn struct {
	r    *Relay
	id   uint64
	role protocol.Role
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

func (r *Relay) accept(nc net.Conn, role protocol.Role) {
	max := MaxOtherConns
	if role == protocol.RoleRequester {
		max = MaxRequesterConns
	}
	r.mu.Lock()
	n := 0
	for _, c := range r.conns {
		if c.role == role {
			n++
		}
	}
	if r.closed || n >= max {
		r.mu.Unlock()
		nc.Close()
		return
	}
	r.nextConn++
	c := &conn{r: r, id: r.nextConn, role: role, nc: nc, out: make(chan []byte, queueSize), done: make(chan struct{})}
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

func (c *conn) readLoop() {
	defer c.close()
	br := bufio.NewReaderSize(c.nc, 32<<10)
	c.nc.SetReadDeadline(time.Now().Add(helloTimeout))
	helloDone := false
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
			if f.Hello == nil {
				c.sendErrorAndClose(f.Ref, protocol.ErrBadFrame, "the first frame must be hello")
				return
			}
			if !c.hello(f) {
				return
			}
			helloDone = true
			c.nc.SetReadDeadline(time.Time{})
			continue
		}
		if f.Hello != nil {
			c.sendErrorAndClose(f.Ref, protocol.ErrBadFrame, "hello is sent one time")
			return
		}
		if !f.MaySend(c.role) {
			c.sendError(f.Ref, protocol.ErrForbidden, "this role must not send "+f.Kind())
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

// hello handles the first frame. It returns false when the connection must
// close.
func (c *conn) hello(f *protocol.Frame) bool {
	h := f.Hello
	if !f.MaySend(c.role) {
		c.sendErrorAndClose(f.Ref, protocol.ErrForbidden, "the role in hello is not the role of this socket")
		return false
	}
	if _, ok := protocol.Negotiate(protocol.Versions, h.Protocol); !ok {
		c.sendErrorAndClose(f.Ref, protocol.ErrUnsupportedVersion, "no common protocol version")
		return false
	}
	r := c.r
	r.mu.Lock()
	taken := false
	switch c.role {
	case protocol.RoleRunner:
		if _, taken = r.runners[h.Env]; !taken {
			c.env = h.Env
			r.runners[h.Env] = c
		}
	case protocol.RoleDevice:
		c.keys = h.Keys
	case protocol.RoleAdvisor:
		c.keys = h.Keys
		c.idleSince = time.Now()
	}
	r.mu.Unlock()
	if taken {
		c.sendErrorAndClose(f.Ref, protocol.ErrNameTaken, "a runner with this ID is connected")
		return false
	}
	return true
}

// ---- routing ----

func (r *Relay) runnerFor(env string) *conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runners[env]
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

func (r *Relay) devices() []device {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []device
	for _, c := range r.conns {
		if c.role == protocol.RoleDevice {
			out = append(out, device{c, c.keys})
		}
	}
	return out
}

// forwardToRunner sends f to the runner of env, with conn set to the
// sender. It answers the sender with an error when it cannot.
func (r *Relay) forwardToRunner(from *conn, env string, f *protocol.Frame) {
	run := r.runnerFor(env)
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
		for _, d := range r.devices() {
			if d.c.send(f) {
				n++
			}
		}
		if n == 0 {
			from.sendError(f.Ref, protocol.ErrOffline, "no approval UI is connected")
		}
	case protocol.KindEnvironments:
		from.send(&protocol.Frame{Ref: f.Ref, Online: &protocol.OnlineFrame{Envs: r.online()}})
	case protocol.KindKeyrings:
		r.storeKeyrings(f.Keyrings)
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
			r.deliverFromRunner(f)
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
		r.deliverAdvice(f)
		return
	}
	if s.Type == protocol.SealedAdviceRequest {
		r.routeJob(from, f)
		return
	}
	// From a runner. With conn: an answer to one connection.
	if f.Conn != nil {
		r.deliverFromRunner(f)
		return
	}
	if s.Type == protocol.SealedStatus {
		return // a status goes to the connection that asked, and to nobody else
	}
	for _, d := range r.devices() {
		if hasKey(d.keys, s.To) {
			d.c.send(f)
		}
	}
}

// routeJob gives a job to the idle advisor that has been idle the longest, and among the advisors
// whose key is in `to` (ADR 0021). It keeps nothing about the job. It answers the runner at once
// when it cannot give the job.
func (r *Relay) routeJob(from *conn, f *protocol.Frame) {
	r.mu.Lock()
	var pick *conn
	known := false
	for _, c := range r.conns {
		if c.role != protocol.RoleAdvisor || !hasKey(c.keys, f.Sealed.To) {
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
// It drops the frame when conn names no runner (ADR 0021).
func (r *Relay) deliverAdvice(f *protocol.Frame) {
	if f.Conn == nil {
		return
	}
	to := r.conn(*f.Conn)
	if to == nil || to.role != protocol.RoleRunner {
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
// and removes conn.
func (r *Relay) deliverFromRunner(f *protocol.Frame) {
	if f.Conn == nil {
		return
	}
	to := r.conn(*f.Conn)
	if to == nil || to.role == protocol.RoleRunner {
		return
	}
	f.Conn = nil
	to.send(f)
}

func (r *Relay) online() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.runners))
	for env := range r.runners {
		out = append(out, env)
	}
	sort.Strings(out)
	return out
}

// ---- copies of keyrings and policies ----

func (r *Relay) storeKeyrings(k *protocol.KeyringsFrame) {
	r.mu.Lock()
	defer r.mu.Unlock()
	have := r.chains[k.Pin]
	if k.From == 1 && len(k.Versions) > 0 {
		p, err := k.Versions[0].Bytes()
		if err != nil || protocol.HashOf(k.Versions[0].PayloadType, p) != k.Pin {
			return
		}
	}
	if len(have) == 0 && k.From != 1 {
		return
	}
	if k.From > len(have)+1 { // a gap
		return
	}
	if _, known := r.chains[k.Pin]; !known && len(r.chains) >= maxChains {
		return
	}
	skip := len(have) + 1 - k.From // versions of the frame that the relay has
	if skip < len(k.Versions) {
		add := k.Versions[skip:]
		if len(have)+len(add) <= maxVersions {
			r.chains[k.Pin] = append(have, add...)
		}
	}
	for _, p := range k.Policies {
		r.storePolicyLocked(p)
	}
}

func (r *Relay) storePolicy(p protocol.PolicyFrame) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.storePolicyLocked(p)
}

func (r *Relay) storePolicyLocked(p protocol.PolicyFrame) {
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
	chain, ok := r.chains[q.Pin]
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
