package runner_test

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/couldyou"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

// These tests run the whole path: couldyou, the relay, `pasteless serve` with
// the real bwrap sandbox, and an approval UI that the test plays.

func tmp(t *testing.T, prefix string) string {
	t.Helper()
	d, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	os.Chmod(d, 0o700)
	return d
}

type e2e struct {
	t      *testing.T
	addr   string
	st     *store.Store
	id     *store.Identity
	reqDir string
	name   string

	stopRelay1 func()   // stops the first relay
	addr2      string   // a second relay: the runner connects to both (ADR 0054). "": none
	ui2        net.Conn // a device on the second relay that only gives the keyrings
	ui         net.Conn
	uiMu       sync.Mutex
	decide     func(rv *protocol.Review) string // "approve", "decline" or "ignore"

	cancel context.CancelFunc
	done   chan error
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	if err := (sandbox.Bwrap{}).Check(); err != nil {
		t.Skipf("bwrap does not work here: %v", err)
	}
	e := &e2e{t: t, decide: func(*protocol.Review) string { return "approve" }}

	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() { r.Serve(ctx); close(rdone) }()
	e.stopRelay1 = sync.OnceFunc(func() { cancel(); r.Close(); <-rdone })
	t.Cleanup(e.stopRelay1)
	e.addr = r.Addr()

	if e.st, err = store.Open(tmp(t, "ed"), true); err != nil {
		t.Fatal(err)
	}
	if e.id, err = store.FirstStart(e.st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	rd, err := runner.NewRunner(e.st) // the ID of the environment is the key ID of the runner (ADR 0048)
	if err != nil {
		t.Fatal(err)
	}
	e.name = rd.Name
	e.reqDir = tmp(t, "er")
	e.startUI()
	return e
}

func (e *e2e) send(f *protocol.Frame) {
	e.t.Helper()
	line, err := f.Line()
	if err != nil {
		e.t.Fatal(err)
	}
	e.uiMu.Lock()
	defer e.uiMu.Unlock()
	if err := protocol.WriteLine(e.ui, line); err != nil {
		e.t.Fatal(err)
	}
}

func (e *e2e) publish(pin protocol.Hash, from int, envs []protocol.Envelope) {
	f := &protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: from, Versions: envs,
		Policies: []protocol.PolicyFrame{}}}
	e.send(f)
	if e.ui2 != nil {
		line, err := f.Line()
		if err != nil {
			e.t.Fatal(err)
		}
		e.uiMu.Lock()
		defer e.uiMu.Unlock()
		if err := protocol.WriteLine(e.ui2, line); err != nil {
			e.t.Fatal(err)
		}
	}
}

// secondRelay starts another relay, and a device on it that gives it the keyrings and answers no
// review. The UI of the test is on the first relay only. Call it before ready.
func (e *e2e) secondRelay() {
	e.t.Helper()
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() { r.Serve(ctx); close(rdone) }()
	e.t.Cleanup(func() { cancel(); r.Close(); <-rdone })
	e.addr2 = r.Addr()
	nc, err := net.Dial("tcp", e.addr2)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { nc.Close() })
	if err := relaynet.Start(nc, e.addr2, protocol.RoleDevice, e.id.Device.Signer(),
		protocol.ChainFrames(e.id.User.Pin(), 1, e.id.User.Envelopes())); err != nil {
		e.t.Fatal(err)
	}
	_, x := e.id.Device.PublicKeys()
	line, _ := (&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleDevice,
		Keys: []protocol.EncID{protocol.NewEncID(x)}, Keyrings: []protocol.KeyringRef{}}}).Line()
	if err := protocol.WriteLine(nc, line); err != nil {
		e.t.Fatal(err)
	}
	e.ui2 = nc
	e.publish(e.id.User.Pin(), 1, e.id.User.Envelopes())
	e.publish(e.id.Org.Pin(), 1, e.id.Org.Envelopes())
}

// startUI connects an approval UI that follows e.decide.
func (e *e2e) startUI() {
	nc, err := net.Dial("tcp", e.addr)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { nc.Close() })
	e.ui = nc
	if err := relaynet.Start(nc, e.addr, protocol.RoleDevice, e.id.Device.Signer(),
		protocol.ChainFrames(e.id.User.Pin(), 1, e.id.User.Envelopes())); err != nil {
		e.t.Fatal(err)
	}
	_, x := e.id.Device.PublicKeys()
	e.send(&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleDevice,
		Keys: []protocol.EncID{protocol.NewEncID(x)}, Keyrings: []protocol.KeyringRef{}}})
	e.publish(e.id.User.Pin(), 1, e.id.User.Envelopes())
	e.publish(e.id.Org.Pin(), 1, e.id.Org.Envelopes())

	go func() {
		br := bufio.NewReader(nc)
		for {
			line, err := protocol.ReadLine(br)
			if err != nil {
				return
			}
			f, err := protocol.ParseFrame(line)
			if err != nil || f.Sealed == nil || f.Sealed.Type != protocol.SealedReview {
				continue
			}
			env, err := f.Sealed.OpenEnvelope(e.id.Device.Opener())
			if err != nil {
				continue
			}
			var rv protocol.Review
			payload, _ := env.Bytes()
			if protocol.Unmarshal(payload, &rv) != nil {
				continue
			}
			hash, _ := env.Hash()
			go e.answer(&rv, hash)
		}
	}()
}

func (e *e2e) answer(rv *protocol.Review, hash protocol.Hash) {
	d := protocol.Decision{User: protocol.KeyringRef{Pin: e.id.User.Pin(), Version: e.id.User.Version()},
		Org: protocol.KeyringRef{Pin: e.id.Org.Pin(), Version: e.id.Org.Version()}, At: time.Now().UTC().Truncate(time.Second)}
	switch e.decide(rv) {
	case "approve":
		d.Approve = &hash
	case "decline":
		d.Decline = &rv.Request
	default:
		return
	}
	env, err := protocol.SignMessage(&d, e.id.Device.Signer())
	if err != nil {
		e.t.Error(err)
		return
	}
	e.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: e.name, Envelope: env}})
}

// startRunner starts `pasteless serve`, and plays the approval UI that adds the
// runner to the keyring when it asks (design 5.9).
func (e *e2e) startRunner() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.done = make(chan error, 1)
	relays := e.addr
	if e.addr2 != "" {
		relays += "," + e.addr2
	}
	opts := runner.ServeOptions{ID: e.name, DataDir: e.st.Dir(), Relays: relaynet.MustParseList(relays),
		RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond, Logf: e.t.Logf,
		// Not the default: the program of a test is not `pasteless`.
		AuditLog: "off"}
	go func() { e.done <- runner.Serve(ctx, opts) }()
	e.t.Cleanup(func() { e.stopRunner() })

	// The runner writes its public keys, and waits for a keyring that has them.
	rd, err := e.st.Runner(e.name)
	if err != nil {
		e.t.Fatal(err)
	}
	pubPath := filepath.Join(rd.Path, "public.json")
	var b []byte
	waitFor(e.t, "public.json", func() bool { b, _ = os.ReadFile(pubPath); return len(b) > 0 })
	var pf struct {
		Signing    protocol.SigKey `json:"signing"`
		Encryption protocol.EncKey `json:"encryption"`
	}
	if err := protocol.Decode(b, &pf); err != nil {
		e.t.Fatal(err)
	}
	if _, ok := e.id.Org.Latest().RunnerKey(protocol.KeyID(e.name)); !ok {
		pub, _ := pf.Signing.PublicKey()
		x, _ := pf.Encryption.PublicKey()
		if err := e.id.AddLocalRunner("", pub, x); err != nil {
			e.t.Fatal(err)
		}
		e.publish(e.id.Org.Pin(), e.id.Org.Version(), e.id.Org.Envelopes()[e.id.Org.Version()-1:])
	}
}

func (e *e2e) stopRunner() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	select {
	case err := <-e.done:
		if err != nil {
			e.t.Errorf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		e.t.Error("the runner did not stop")
	}
	e.cancel = nil
}

// joinRequester gives the requester of couldyou a key in the user keyring.
func (e *e2e) joinRequester() {
	e.t.Helper()
	k, _, err := store.LoadOrCreateKey(store.RequesterKeyPath(e.reqDir))
	if err != nil {
		e.t.Fatal(err)
	}
	pub, x := k.PublicKeys()
	v, err := e.id.User.Propose(e.id.Device.Signer(), keyring.UserChange{Add: "requester",
		Key: protocol.NewSigKey(pub), Enc: protocol.NewEncKey(x), Name: "sandbox"})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.id.User.Append(v); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SaveUserChain(e.id.User); err != nil {
		e.t.Fatal(err)
	}
	e.publish(e.id.User.Pin(), e.id.User.Version(), []protocol.Envelope{v})
	rf, err := store.NewRequesterFile(e.id.User.Pin(), e.id.Org.Pin(), e.name)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := store.WriteRequester(e.reqDir, rf); err != nil {
		e.t.Fatal(err)
	}
}

func (e *e2e) couldyou(args ...string) (stdout, stderr string, code int) {
	var out, errb bytes.Buffer
	code = couldyou.Execute(withWhy(args), &out, &errb, couldyou.Config{Dir: e.reqDir, Relays: relaynet.MustParseList(e.addr), Every: 20 * time.Millisecond})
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

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// ready starts everything, and waits until a request goes through.
func (e *e2e) ready() {
	e.startRunner()
	e.joinRequester()
	waitFor(e.t, "the runner online", func() bool {
		out, _, _ := e.couldyou("--environments")
		return strings.Contains(out, e.name+" online")
	})
}

func TestEndToEnd(t *testing.T) {
	e := newE2E(t)
	t.Setenv("BASH_ENV", filepath.Join(tmp(t, "eb"), "bashenv"))
	e.ready()

	// The normal path: a user approves, the command runs, the output returns.
	out, errs, code := e.couldyou("echo", "hello", "from", "the", "sandbox")
	if out != "hello from the sandbox\n" || errs != "" || code != 0 {
		t.Fatalf("stdout %q, stderr %q, exit %d", out, errs, code)
	}
	// The streams and the exit code of the command.
	out, errs, code = e.couldyou("sh", "-c", "'echo out; echo err >&2; exit 3'")
	if out != "out\n" || errs != "err\n" || code != 3 {
		t.Fatalf("stdout %q, stderr %q, exit %d", out, errs, code)
	}
	// A read request cannot change the host. The verb rules do not see this write (a
	// redirection is only a probable write), so the sandbox stops it: the write fails, or, with the
	// layer of ADR 0032, it works and is lost.
	_, _, code = e.couldyou("sh", "-c", "'echo x > ./pasteless-e2e-file'")
	_, probe := (sandbox.Bwrap{}).ProbeLayer()
	if layer := probe == nil; (code == 0) != layer {
		os.Remove("pasteless-e2e-file")
		t.Fatalf("exit %d, and the layer is %v", code, layer)
	}
	if _, err := os.Stat("pasteless-e2e-file"); err == nil {
		os.Remove("pasteless-e2e-file")
		t.Fatal("the file exists")
	}
	// A sure write that is declared read is rejected by the verb rules, and
	// nothing runs (ADR 0014).
	_, errs, code = e.couldyou("touch", "pasteless-e2e-file")
	if code != couldyou.NoResult || !strings.Contains(errs, "rejected "+e.name+":") ||
		!strings.Contains(errs, "(declared read, but touch writes)") {
		t.Fatalf("the verb rules did not reject: %q exit %d", errs, code)
	}
	if _, err := os.Stat("pasteless-e2e-file"); err == nil {
		os.Remove("pasteless-e2e-file")
		t.Fatal("a rejected command ran")
	}
	// BASH_ENV does not reach a command (ADR 0014).
	if out, _, _ := e.couldyou("sh", "-c", "'echo [$BASH_ENV]'"); out != "[]\n" {
		t.Fatalf("the command got BASH_ENV: %q", out)
	}
	// A write request can.
	dir := tmp(t, "ew")
	if _, errs, code = e.couldyou("--write", "cd", dir, "&&", "touch", "made"); code != 0 {
		t.Fatalf("write: %q exit %d", errs, code)
	}
	if _, err := os.Stat(filepath.Join(dir, "made")); err != nil {
		t.Fatalf("the write did not happen: %v", err)
	}
	// The commands do not see the state of Pasteless. The names of the entries of
	// a hidden directory show, with a notice, and no key file is there.
	out, _, _ = e.couldyou("sh", "-c", "'ls "+e.st.Dir()+"/device; cat "+e.st.Dir()+"/device/key.json "+e.st.Dir()+"/self.json'")
	if strings.Contains(out, "key.json") || strings.Contains(out, "signing") || strings.Contains(out, "personal_org") ||
		!strings.Contains(out, "hidden by Pasteless") {
		t.Fatalf("a command sees the data directory: %q", out)
	}
	// The history has one record for each request.
	rd, _ := e.st.Runner(e.name)
	b, err := os.ReadFile(filepath.Join(rd.Path, "history.jsonl"))
	if err != nil || bytes.Count(b, []byte("\n")) != 7 { // seven requests, one of them rejected
		t.Fatalf("history: %d lines, %v", bytes.Count(b, []byte("\n")), err)
	}
}

func TestEndToEndDeclineAndResume(t *testing.T) {
	e := newE2E(t)
	hold := make(chan struct{})
	e.decide = func(rv *protocol.Review) string {
		switch rv.Command {
		case "echo no":
			return "decline"
		case "echo later":
			<-hold
		}
		return "approve"
	}
	e.ready()

	_, errs, code := e.couldyou("echo", "no")
	if !strings.HasPrefix(errs, "couldyou: declined "+e.name+":") || code != couldyou.NoResult {
		t.Fatalf("decline: %q exit %d", errs, code)
	}
	// Nobody has decided yet: couldyou says pending, and --resume gets the result later.
	_, errs, code = e.couldyou("-t", "1", "echo", "later")
	if !strings.HasPrefix(errs, "couldyou: pending "+e.name+":") || code != couldyou.NoResult {
		t.Fatalf("pending: %q exit %d", errs, code)
	}
	id := strings.Fields(strings.SplitN(errs, "\n", 2)[0])[2]
	close(hold)
	waitFor(t, "the command to finish", func() bool {
		out, _, _ := e.couldyou("--resume", id, "-t", "1")
		return out == "later\n"
	})
}

func TestEndToEndRestart(t *testing.T) {
	e := newE2E(t)
	hold := make(chan struct{})
	e.decide = func(rv *protocol.Review) string {
		if rv.Command == "echo open" {
			<-hold // never decided before the stop
		}
		return "approve"
	}
	e.ready()
	_, errs, _ := e.couldyou("-t", "1", "echo", "open")
	id := strings.Fields(strings.SplitN(errs, "\n", 2)[0])[2]

	e.stopRunner()
	close(hold)
	e.startRunner()
	waitFor(t, "the runner online", func() bool {
		out, _, _ := e.couldyou("--environments")
		return strings.Contains(out, e.name+" online")
	})
	// The request that was open got the status ignored. IDs go on after it.
	_, errs, code := e.couldyou("--resume", id)
	if !strings.Contains(errs, "ignored "+id) || code != couldyou.NoResult {
		t.Fatalf("resume: %q exit %d", errs, code)
	}
	out, _, code := e.couldyou("echo", "again")
	if out != "again\n" || code != 0 {
		t.Fatalf("after the restart: %q exit %d", out, code)
	}
}

func TestEndToEndExposure(t *testing.T) {
	e := newE2E(t)
	var seen []string
	var mu sync.Mutex
	e.decide = func(rv *protocol.Review) string {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, strings.Join(rv.Expose, ","))
		return "approve"
	}
	e.ready()
	out, _, code := e.couldyou("--expose", "processes", "sh", "-c", "'ps -e | wc -l'")
	if code != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("%q exit %d", out, code)
	}
	var n int
	for _, c := range strings.TrimSpace(out) {
		n = n*10 + int(c-'0')
	}
	if n < 30 {
		t.Errorf("a command with the exposure sees %d processes", n)
	}
	out, _, _ = e.couldyou("sh", "-c", "'ps -e | wc -l'")
	var m int
	for _, c := range strings.TrimSpace(out) {
		m = m*10 + int(c-'0')
	}
	if m > 20 {
		t.Errorf("a command with no exposure sees %d processes", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "processes" || seen[1] != "" {
		t.Errorf("the reviews had these exposures: %q", seen)
	}
}

// A secret file of the project is hidden, the request can name it, and the output that has its
// values does not leave the runner (design 6.4, ADR 0029). This runs the real sandbox.
func TestEndToEndSecrets(t *testing.T) {
	dir := tmp(t, "es")
	t.Chdir(dir)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("DB_HOST=localhost\nDB_PASSWORD=hunter2-hunter2\n"), 0o600)
	e := newE2E(t)
	e.ready()

	// Hidden: the command reads the notice, and not the file.
	out, errs, code := e.couldyou("cat", ".env")
	if code != 0 || !strings.Contains(out, "This file is hidden by Pasteless") || strings.Contains(out, "hunter2") {
		t.Fatalf("hidden: stdout %q, stderr %q, exit %d", out, errs, code)
	}
	// Named: the command sees the file, and a command that does not print a value works.
	out, errs, code = e.couldyou("--unhide", ".env", "grep", "-c", "'^DB_PASSWORD='", ".env")
	if out != "1\n" || code != 0 {
		t.Fatalf("named: stdout %q, stderr %q, exit %d", out, errs, code)
	}
	// Named, and the output has a value: the output is withheld.
	for _, cmd := range []string{"cat .env", "sh -c 'cat .env | base64 -w0'", "sh -c 'echo $(sed -n 2p .env) >&2'"} {
		out, errs, code = e.couldyou(append([]string{"--unhide", ".env"}, strings.Fields(cmd)...)...)
		if code != couldyou.NoResult || !strings.Contains(errs, "withheld") || strings.Contains(out+errs, "hunter2") {
			t.Errorf("%q: stdout %q, stderr %q, exit %d", cmd, out, errs, code)
		}
	}
}

// A read command can write in the working directory, and the write is lost (ADR 0032). This runs the
// real sandbox, where bwrap can make the layer.
func TestEndToEndReadModeLayer(t *testing.T) {
	if _, err := (sandbox.Bwrap{}).ProbeLayer(); err != nil {
		if os.Getenv("SANDBOX_LAYER") == "yes" {
			t.Fatalf("SANDBOX_LAYER=yes, and the probe failed: %v", err)
		}
		t.Skipf("no layer here: %v", err)
	}
	dir := tmp(t, "el")
	t.Chdir(dir)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o600)
	e := newE2E(t)
	e.ready()

	out, errs, code := e.couldyou("sh", "-c", "'echo two >> a.txt; echo new > b.txt; cat a.txt b.txt'")
	if out != "one\ntwo\nnew\n" || code != 0 {
		t.Fatalf("stdout %q, stderr %q, exit %d", out, errs, code)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "one\n" {
		t.Errorf("a.txt on the host: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.txt")); err == nil {
		t.Error("b.txt reached the host")
	}
	// Mode write is not changed.
	out, errs, code = e.couldyou("--write", "sh", "-c", "'echo kept > c.txt'")
	if code != 0 {
		t.Fatalf("write: stdout %q, stderr %q, exit %d", out, errs, code)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "c.txt")); string(b) != "kept\n" {
		t.Errorf("c.txt on the host: %q", b)
	}
}

// The runner connects to both relays. A request arrives on the second one, and the UI is on the
// first one: the runner sends the review through both, the decision comes back on the first, and
// the status goes to the asker on the second (ADR 0054).
func TestEndToEndTwoRelays(t *testing.T) {
	e := newE2E(t)
	e.secondRelay()
	e.ready()

	cfg := couldyou.Config{Dir: e.reqDir, Relays: relaynet.MustParseList(e.addr2), Every: 20 * time.Millisecond}
	var out, errb bytes.Buffer
	if code := couldyou.Execute(withWhy([]string{"echo", "two", "relays"}), &out, &errb, cfg); out.String() != "two relays\n" || errb.String() != "" || code != 0 {
		t.Fatalf("stdout %q, stderr %q, exit %d", out.String(), errb.String(), code)
	}

	// The same through the first relay, where the UI is: the review went through both relays, and
	// the UI answers once.
	if out, errs, code := e.couldyou("echo", "one"); out != "one\n" || errs != "" || code != 0 {
		t.Fatalf("first relay: stdout %q, stderr %q, exit %d", out, errs, code)
	}

	// The first relay stops. The runner goes on with the second one.
	e.stopRelay1()
	out.Reset()
	errb.Reset()
	if code := couldyou.Execute(withWhy([]string{"--environments"}), &out, &errb, cfg); !strings.Contains(out.String(), e.name+" online") || code != 0 {
		t.Fatalf("environments: %q %q exit %d", out.String(), errb.String(), code)
	}
}
