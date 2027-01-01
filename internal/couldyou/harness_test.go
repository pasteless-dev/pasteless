package couldyou

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

// world is a relay, the identity of a user, an approver that signs joins,
// and a fake runner.
type world struct {
	t      *testing.T
	addr   string
	pl     net.Listener // the listener of the proxy of a test
	id     *store.Identity
	runner *fakeRunner
	reqDir string
	now    func() time.Time
	inv    *invite.Inviter
	delay  time.Duration // the time that the approver waits before it handles a join
	ignore bool          // the approver does not answer a join

	devMu sync.Mutex
	dev   net.Conn
}

func tempDir(t *testing.T, prefix string) string {
	t.Helper()
	d, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: time.Now}
	w.inv = invite.NewInviter(nil)

	var err error
	if w.pl, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.pl.Close() })
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{Hosts: []string{w.pl.Addr().String()}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	w.addr = r.Addr()

	st, err := store.Open(tempDir(t, "cd"), true)
	if err != nil {
		t.Fatal(err)
	}
	if w.id, err = store.FirstStart(st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	w.reqDir = tempDir(t, "cr")

	w.runner = newFakeRunner(w)
	if err := w.id.AddLocalRunner("dev", w.runner.key); err != nil {
		t.Fatal(err)
	}
	w.startApprover()
	return w
}

// ---- the approver: publishes the chains and signs joins ----

func (w *world) publish(pin protocol.Hash, from int, envs []protocol.Envelope) {
	w.t.Helper()
	f := &protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: from, Versions: envs,
		Policies: []protocol.PolicyFrame{}}}
	w.devMu.Lock()
	defer w.devMu.Unlock()
	line, err := f.Line()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := protocol.WriteLine(w.dev, line); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) startApprover() {
	nc, err := net.Dial("tcp", w.addr)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { nc.Close() })
	w.dev = nc
	if err := relaynet.Start(nc, w.addr, protocol.RoleDevice, w.id.Device.Signer(),
		protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes())); err != nil {
		w.t.Fatal(err)
	}
	_, x := w.id.Device.PublicKeys()
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleDevice,
		Keys: []protocol.EncID{protocol.NewEncID(x)}, Keyrings: []protocol.KeyringRef{}}
	line, _ := (&protocol.Frame{Hello: h}).Line()
	protocol.WriteLine(nc, line)
	w.publish(w.id.User.Pin(), 1, w.id.User.Envelopes())
	w.publish(w.id.Org.Pin(), 1, w.id.Org.Envelopes())

	// The relay has stored the keyrings when it answers a question: it handles the frames of
	// one connection in order. A join that comes before that finds no approval UI.
	br := bufio.NewReader(nc)
	ref := uint64(1)
	line, _ = (&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}}).Line()
	protocol.WriteLine(nc, line)
	nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			w.t.Fatalf("the approver: no answer from the relay: %v", err)
		}
		if f, err := protocol.ParseFrame(line); err == nil && f.Online != nil && f.Ref != nil && *f.Ref == ref {
			break
		}
	}
	nc.SetReadDeadline(time.Time{})

	go func() {
		for {
			line, err := protocol.ReadLine(br)
			if err != nil {
				return
			}
			f, err := protocol.ParseFrame(line)
			if err != nil || f.Join == nil || w.ignore {
				continue
			}
			exists := func(k protocol.SigKey) bool {
				s := w.id.User.Latest()
				_, dev := s.Device(k.ID())
				for _, r := range s.Requesters {
					if r.Key == k {
						return true
					}
				}
				return dev
			}
			time.Sleep(w.delay)
			acc, err := w.inv.Handle(f.Join, exists)
			if err != nil {
				continue
			}
			changes, err := acc.UserChanges()
			if err != nil {
				continue
			}
			v, err := w.id.User.Propose(w.id.Device.Signer(), changes...)
			if err != nil || w.id.User.Append(v) != nil {
				continue
			}
			w.publish(w.id.User.Pin(), w.id.User.Version(), []protocol.Envelope{v})
		}
	}()
}

// newInvite makes an invite string for a requester that uses env.
func (w *world) newInvite(env string) string {
	iv, err := w.inv.New(invite.Request{Kind: invite.KindRequester, Pin: w.id.User.Pin(), Connect: w.id.Org.Pin(), Env: env})
	if err != nil {
		w.t.Fatal(err)
	}
	return iv.String()
}

func (w *world) config() Config {
	return Config{Dir: w.reqDir, Relays: relaynet.MustParseList(w.addr), Now: w.now, Every: 20 * time.Millisecond}
}

// join makes the requester join, with a real run of couldyou --join.
func (w *world) join() {
	w.t.Helper()
	var out, errb bytes.Buffer
	if code := Execute([]string{"--join", w.newInvite(devEnv), "--name", "test sandbox"}, &out, &errb, w.config()); code != 0 {
		w.t.Fatalf("join: exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "couldyou --resume ID") {
		w.t.Fatalf("join did not print the paragraph: %q", out.String())
	}
}

// couldyou runs the command line and returns its streams and exit code.
func (w *world) couldyou(args ...string) (stdout, stderr string, code int) {
	var out, errb bytes.Buffer
	code = Execute(withWhy(args), &out, &errb, w.config())
	return out.String(), errb.String(), code
}

// withWhy adds --why to a command line that runs a command: couldyou refuses a
// command that has no reason. A test that is about the missing reason does not
// use the helpers.
func withWhy(args []string) []string {
	for _, a := range args {
		switch a {
		case "--why", "--join", "--resume", "--environments", "--help":
			return args
		}
	}
	return append([]string{"--why", "a test"}, args...)
}

// ---- the fake runner ----

// answer is what the fake runner does with a command.
type answer struct {
	status string // done (default), declined, rejected, withheld, ignored
	exit   int
	stdout string
	stderr string
	reason string
	flags  []string
	hold   chan struct{} // if set, the runner answers when it is closed
	// error code: the runner sends an error frame, with no ID. Its text is errText,
	// or "refused".
	errCode string
	errText string
}

type fakeRunner struct {
	w    *world
	env  string
	key  *store.KeyPair
	nc   net.Conn
	mu   sync.Mutex
	next int
	byID map[string]*protocol.Sealed
	ids  map[protocol.Hash]string
	blob map[protocol.Hash]*protocol.Sealed
	// script decides what to do with a command
	script func(cmd string) answer
	// requests keeps the requests that the runner verified
	requests []protocol.Request
	// junkBlob makes the runner send a wrong blob before the right one
	junkBlob bool
	// before sends these frames to the asker before the real answer
	extra func(req *protocol.Request, reqHash protocol.Hash, to hpke.PublicKey) []*protocol.Sealed
}

// devEnv is the ID of the environment of the fake runner: the ID of its key (ADR 0048). The key
// comes from fixed seeds, so that the ID is the same in each test.
var devEnv = string(fixedKey().KeyID())

func fixedKey() *store.KeyPair {
	dir, err := os.MkdirTemp("", "ck")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := dir + "/key.json"
	sign, enc := strings.Repeat("11", 32), strings.Repeat("22", 32)
	body := `{"format":"pasteless-key-v1","signing":"` + sign + `","encryption":"` + enc + `"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		panic(err)
	}
	k, err := store.ReadKey(path)
	if err != nil {
		panic(err)
	}
	return k
}

func newFakeRunner(w *world) *fakeRunner {
	k := fixedKey()
	return &fakeRunner{w: w, env: devEnv, key: k, byID: map[string]*protocol.Sealed{},
		ids: map[protocol.Hash]string{}, blob: map[protocol.Hash]*protocol.Sealed{},
		script: func(string) answer { return answer{stdout: "ok\n"} }}
}

func (r *fakeRunner) send(f *protocol.Frame) {
	line, err := f.Line()
	if err != nil {
		r.w.t.Errorf("runner: %v", err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	protocol.WriteLine(r.nc, line)
}

// connect connects the runner to the relay and serves in the background.
func (r *fakeRunner) connect() {
	nc, err := net.Dial("tcp", r.w.addr)
	if err != nil {
		r.w.t.Fatal(err)
	}
	r.w.t.Cleanup(func() { nc.Close() })
	r.nc = nc
	id := r.w.id
	up := protocol.ChainFrames(id.User.Pin(), 1, id.User.Envelopes())
	up = append(up, protocol.ChainFrames(id.Org.Pin(), 1, id.Org.Envelopes())...)
	if err := relaynet.Start(nc, r.w.addr, protocol.RoleRunner, r.key.Signer(), up); err != nil {
		r.w.t.Fatal(err)
	}
	r.send(&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRunner,
		Env: r.env, Keyrings: []protocol.KeyringRef{}}})
	go r.serve(bufio.NewReader(nc))
	// the relay has no answer to hello: wait until it lists this runner
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.w.online(r.env) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.w.t.Fatal("the relay did not list the runner")
}

// addOrg gives the user a second organization, with one runner that has this name. The runner is
// not connected. Call it before w.join, so that the keyrings of the servers have the requester.
func (w *world) addOrg(orgName, runnerName string) (*keyring.OrgChain, *fakeRunner) {
	w.t.Helper()
	signer, ref := w.id.Device.Signer(), w.id.UserRef()
	v1, err := keyring.NewOrgKeyring(signer, ref, orgName, "alice")
	if err != nil {
		w.t.Fatal(err)
	}
	org, err := keyring.NewOrgChain(v1, w.id.Lookup)
	if err != nil {
		w.t.Fatal(err)
	}
	k, err := store.NewKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	proof, err := keyring.Prove(k.Signer(), "runner", org.Pin())
	if err != nil {
		w.t.Fatal(err)
	}
	v2, err := org.Propose(signer, ref, keyring.OrgChange{Add: "runner", Key: k.SigKey(), Enc: k.EncKey(), Name: runnerName, Proof: proof})
	if err == nil {
		err = org.Append(v2, w.id.Lookup)
	}
	had := w.id.User.Version()
	if err == nil {
		err = w.id.ApplyUser([]keyring.UserChange{{Add: "org", Pin: org.Pin(), Name: orgName}})
	}
	if err != nil {
		w.t.Fatal(err)
	}
	w.publish(w.id.User.Pin(), had+1, w.id.User.Envelopes()[had:]) // the local relay has the new version
	r := newFakeRunner(w)
	r.key, r.env = k, string(k.KeyID())
	return org, r
}

// connectTo connects the runner to the relay of an organization on a server (ADR 0053).
func (r *fakeRunner) connectTo(e relaynet.Entry, pin protocol.Hash) {
	r.w.t.Helper()
	nc, err := relaynet.ConnectEntry(e, pin, protocol.RoleRunner, r.key.Signer(), nil)
	if err != nil {
		r.w.t.Fatal(err)
	}
	r.w.t.Cleanup(func() { nc.Close() })
	r.nc = nc
	r.send(&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRunner,
		Env: r.env, Keyrings: []protocol.KeyringRef{}}})
	go r.serve(bufio.NewReader(nc))
}

func (w *world) online(env string) bool {
	nc, err := net.Dial("tcp", w.addr)
	if err != nil {
		return false
	}
	defer nc.Close()
	// A device asks: the relay lists the runners of the group of the asker (ADR 0049).
	if err := relaynet.Start(nc, w.addr, protocol.RoleDevice, w.id.Device.Signer(),
		protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes())); err != nil {
		return false
	}
	br := bufio.NewReader(nc)
	hello, _ := (&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions,
		Role: protocol.RoleDevice, Keyrings: []protocol.KeyringRef{}}}).Line()
	protocol.WriteLine(nc, hello)
	ref := uint64(1)
	q, _ := (&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}}).Line()
	protocol.WriteLine(nc, q)
	nc.SetReadDeadline(time.Now().Add(time.Second))
	line, err := protocol.ReadLine(br)
	if err != nil {
		return false
	}
	f, err := protocol.ParseFrame(line)
	if err != nil || f.Online == nil {
		return false
	}
	for _, e := range f.Online.Envs {
		if e == env {
			return true
		}
	}
	return false
}

func (r *fakeRunner) reply(in *protocol.Frame, body protocol.Frame) {
	body.Ref, body.Conn = in.Ref, in.Conn
	r.send(&body)
}

func (r *fakeRunner) org() protocol.KeyringRef {
	return protocol.KeyringRef{Pin: r.w.id.Org.Pin(), Version: r.w.id.Org.Version()}
}

func (r *fakeRunner) requesterKey(k protocol.KeyID) (*mldsa.PublicKey, hpke.PublicKey, bool) {
	for _, q := range r.w.id.User.Latest().Requesters {
		if q.Key.ID() == k {
			p, _ := q.Key.PublicKey()
			x, _ := q.Enc.PublicKey()
			return p, x, true
		}
	}
	return nil, nil, false
}

func (r *fakeRunner) signStatus(st *protocol.Status) protocol.Envelope {
	e, err := protocol.SignMessage(st, r.key.Signer())
	if err != nil {
		r.w.t.Errorf("runner: %v", err)
	}
	return e
}

func (r *fakeRunner) sealStatus(st *protocol.Status, to hpke.PublicKey) *protocol.Sealed {
	s, err := protocol.SealEnvelope(protocol.SealedStatus, r.env, []hpke.PublicKey{to}, r.signStatus(st))
	if err != nil {
		r.w.t.Errorf("runner: %v", err)
	}
	return s
}

func (r *fakeRunner) sealBlob(data string, to hpke.PublicKey) *protocol.BlobRef {
	if data == "" {
		return nil
	}
	s, err := protocol.Seal(protocol.SealedBlob, r.env, []hpke.PublicKey{to}, []byte(data))
	if err != nil {
		r.w.t.Errorf("runner: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(s.Sealed)
	h := protocol.HashBytes(raw)
	r.mu.Lock()
	r.blob[h] = s
	r.mu.Unlock()
	return &protocol.BlobRef{Blob: h, Bytes: len(data)}
}

func (r *fakeRunner) serve(br *bufio.Reader) {
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			return
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			continue
		}
		switch {
		case f.Sealed != nil:
			go r.request(f)
		case f.Get != nil:
			r.mu.Lock()
			s := r.blob[f.Get.Blob]
			r.mu.Unlock()
			if s == nil {
				r.reply(f, protocol.Frame{Error: &protocol.ErrorFrame{Code: protocol.ErrUnknownBlob, Text: "no blob"}})
			} else {
				if r.junkBlob {
					req, _ := r.w.id.User.Latest().Requesters[0].Enc.PublicKey()
					junk, _ := protocol.Seal(protocol.SealedBlob, r.env, []hpke.PublicKey{req}, []byte("junk"))
					r.reply(f, protocol.Frame{Sealed: junk})
				}
				r.reply(f, protocol.Frame{Sealed: s})
			}
		case f.Wait != nil:
			go r.wait(f)
		}
	}
}

func (r *fakeRunner) wait(f *protocol.Frame) {
	deadline := time.Now().Add(time.Duration(f.Wait.Seconds) * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		s := r.byID[f.Wait.ID]
		r.mu.Unlock()
		if s != nil {
			r.reply(f, protocol.Frame{Sealed: s})
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.reply(f, protocol.Frame{Error: &protocol.ErrorFrame{Code: protocol.ErrPending, Text: "no status yet"}})
}

func (r *fakeRunner) request(f *protocol.Frame) {
	env, err := f.Sealed.OpenEnvelope(r.key.Opener())
	if err != nil {
		r.reply(f, protocol.Frame{Error: &protocol.ErrorFrame{Code: protocol.ErrBadRequest, Text: "cannot open"}})
		return
	}
	var req protocol.Request
	var rpub *mldsa.PublicKey
	var rx hpke.PublicKey
	signers, err := env.Open(&req, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		p, x, ok := r.requesterKey(k)
		rpub, rx = p, x
		return p, ok
	})
	if err != nil || len(signers) != 1 || rpub == nil {
		r.reply(f, protocol.Frame{Error: &protocol.ErrorFrame{Code: protocol.ErrUnknownKey, Text: "unknown key"}})
		return
	}
	hash, _ := env.Hash()
	r.mu.Lock()
	r.requests = append(r.requests, req)
	r.mu.Unlock()
	a := r.script(req.Command)
	if a.errCode != "" {
		r.reply(f, protocol.Frame{Error: &protocol.ErrorFrame{Code: a.errCode, Text: cmp.Or(a.errText, "refused")}})
		return
	}

	r.mu.Lock()
	id, seen := r.ids[hash]
	if !seen {
		r.next++
		id = fmt.Sprintf("%s:%d", r.env, r.next)
		r.ids[hash] = id
	}
	r.mu.Unlock()

	to := protocol.NewKeyID(rpub)
	queued := &protocol.Status{ID: id, Request: hash, To: to, Status: protocol.StatusQueued,
		Flags: []string{}, Org: r.org()}
	r.reply(f, protocol.Frame{Sealed: r.sealStatus(queued, rx)})
	if r.extra != nil {
		for _, s := range r.extra(&req, hash, rx) {
			r.reply(f, protocol.Frame{Sealed: s})
		}
	}
	if a.hold != nil {
		<-a.hold
	}

	st := &protocol.Status{ID: id, Request: hash, To: to, Status: a.status, Reason: a.reason,
		Flags: append([]string{}, a.flags...), Org: r.org()}
	if st.Status == "" {
		st.Status = protocol.StatusDone
	}
	if st.Status == protocol.StatusDone || st.Status == protocol.StatusWithheld {
		e := a.exit
		st.Exit = &e
	}
	if st.Status == protocol.StatusDone {
		st.Stdout = r.sealBlob(a.stdout, rx)
		st.Stderr = r.sealBlob(a.stderr, rx)
	}
	final := r.sealStatus(st, rx)
	r.mu.Lock()
	r.byID[id] = final
	r.mu.Unlock()
	r.reply(f, protocol.Frame{Sealed: final})
}

// reqPub returns the public key of the requester of the world.
func (w *world) reqPub() *mldsa.PublicKey {
	k, err := store.ReadKey(store.RequesterKeyPath(w.reqDir))
	if err != nil {
		w.t.Fatal(err)
	}
	pub, _ := k.PublicKeys()
	return pub
}
