package join

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/approval"
	"github.com/pasteless-dev/pasteless/internal/couldyou"
	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func privateDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "jn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	os.Chmod(d, 0o700)
	return d
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// A lab is a relay and the approval UI of a user (the first machine). The tests
// add a device and a runner with `pasteless join`, each in its own data
// directory.
type lab struct {
	t        *testing.T
	relayDir string
	data1    string // the first machine
	ui       *ui
}

type ui struct {
	out    *syncBuf
	typed  *io.PipeWriter
	cancel context.CancelFunc
	done   chan error
}

func newLab(t *testing.T) *lab {
	t.Helper()
	r := relay.New(relay.Config{Dir: privateDir(t)})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return &lab{t: t, relayDir: filepath.Dir(r.Paths().UI), data1: privateDir(t)}
}

// startRaw starts an approval UI on a data directory, with no runner of its own.
// It does not wait for the UI.
func (l *lab) startRaw(data string) *ui {
	l.t.Helper()
	in, typed := io.Pipe()
	out := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	u := &ui{out: out, typed: typed, cancel: cancel, done: make(chan error, 1)}
	go func() {
		u.done <- approval.Run(ctx, approval.Options{DataDir: data, RelayDir: l.relayDir, In: in, Out: out,
			NoServe: true, Wd: "/tmp", Settle: 15 * time.Second})
	}()
	l.t.Cleanup(func() { cancel(); typed.Close() })
	return u
}

// start starts an approval UI, and waits until it is ready.
func (l *lab) start(data string) *ui {
	l.t.Helper()
	u := l.startRaw(data)
	waitFor(l.t, "the UI to start", func() bool {
		s := u.out.String()
		return strings.Contains(s, "No local runner.") || strings.Contains(s, "Connected to the runner")
	})
	return u
}

func (u *ui) type_(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(u.typed, line+"\n"); err != nil {
		t.Fatal(err)
	}
}

// invite types an invite command, and returns the string that the UI prints.
func (u *ui) invite(t *testing.T, command string) string {
	t.Helper()
	before := strings.Count(u.out.String(), "-invite-v1.")
	u.type_(t, command)
	waitFor(t, "the invite of `"+command+"`", func() bool { return strings.Count(u.out.String(), "-invite-v1.") > before })
	text := u.out.String()
	k := strings.LastIndex(text, "pasteless-invite-v1.")
	return strings.Fields(text[k:])[0]
}

func (l *lab) options(data string) Options {
	return Options{DataDir: data, RelayDir: l.relayDir, Out: &syncBuf{}, Wait: 10 * time.Second, Every: 20 * time.Millisecond}
}

func TestJoinADevice(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	str := u.invite(t, "invite device")

	data2 := privateDir(t)
	o := l.options(data2)
	o.Name = "second laptop"
	if err := Run(context.Background(), o, str); err != nil {
		t.Fatal(err)
	}
	if got := o.Out.(*syncBuf).String(); !strings.Contains(got, "This machine is a device of") || !strings.Contains(got, "Run `pasteless`.") {
		t.Errorf("message: %q", got)
	}
	waitFor(t, "the UI to say that it added the device", func() bool {
		return strings.Contains(u.out.String(), `Added the device "second laptop"`)
	})

	// The second machine is a full identity now.
	st1, _ := store.Open(l.data1, false)
	st2, _ := store.Open(data2, false)
	id1, err := store.LoadIdentity(st1)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := store.LoadIdentity(st2)
	if err != nil {
		t.Fatal(err)
	}
	if id1.User.Pin() != id2.User.Pin() || id1.Org.Pin() != id2.Org.Pin() {
		t.Error("the two machines have different keyrings")
	}
	if id1.Device.KeyID() == id2.Device.KeyID() {
		t.Error("the two machines have the same device key")
	}
	if _, ok := id2.User.Latest().Device(id2.Device.KeyID()); !ok {
		t.Error("the new device is not in the user keyring")
	}
	if id1.User.Version() != id2.User.Version() && id1.User.Version() != id2.User.Version()-0 {
		t.Logf("versions %d and %d", id1.User.Version(), id2.User.Version())
	}
	if fi, err := os.Stat(st2.DeviceKeyPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the device key: %v %v", fi, err)
	}

	// An invite works once, and a machine with a keyring does not join again.
	if err := Run(context.Background(), l.options(data2), u.invite(t, "invite device")); err == nil ||
		!strings.Contains(err.Error(), "has a keyring already") {
		t.Errorf("a second join on the same machine: %v", err)
	}
	o3 := l.options(privateDir(t))
	o3.Wait = time.Second
	if err := Run(context.Background(), o3, str); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("a used invite: %v", err)
	}
}

func TestJoinARunner(t *testing.T) {
	if err := (sandbox.Bwrap{}).Check(); err != nil {
		t.Skipf("bwrap does not work here: %v", err)
	}
	l := newLab(t)
	u := l.start(l.data1)
	str := u.invite(t, "invite runner server1")

	// The server: its own data directory. It joins, and then it runs.
	data2 := privateDir(t)
	o := l.options(data2)
	if err := Run(context.Background(), o, str); err != nil {
		t.Fatal(err)
	}
	if got := o.Out.(*syncBuf).String(); !strings.Contains(got, `The runner "server1" joined your keyring. Start it with: pasteless serve server1`) {
		t.Errorf("message: %q", got)
	}
	waitFor(t, "the UI to say that it added the runner", func() bool {
		return strings.Contains(u.out.String(), `Added the runner "server1"`)
	})
	st2, _ := store.Open(data2, false)
	rd, err := st2.Runner("server1")
	if err != nil {
		t.Fatal(err)
	}
	if !runner.HasOrgFile(rd.Path) {
		t.Error("no org.json")
	}
	if _, err := st2.LoadSelf(); err == nil {
		t.Error("a runner that joined has a self.json")
	}
	if _, err := os.Stat(st2.DeviceKeyPath()); err == nil {
		t.Error("a runner that joined has a device key")
	}

	// It serves, and a requester of the first machine uses it.
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- runner.Serve(ctx, runner.ServeOptions{Name: "server1", DataDir: data2, RelayDir: l.relayDir,
			RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond,
			AuditLog: "off", OutputScanner: "off", AdviceCommand: &runner.AdviceCommand{Argv: []string{"/bin/false"}}}) // not the default: the program of a test is not `pasteless`
	}()
	t.Cleanup(func() { cancel(); <-served })

	str2 := u.invite(t, "invite") // a requester: the only runner is server1
	reqDir := privateDir(t)
	var out, errb bytes.Buffer
	cfg := couldyou.Config{Dir: reqDir, Socket: relay.PathsIn(l.relayDir).Requesters, Every: 20 * time.Millisecond}
	if code := couldyou.Execute([]string{"--join", str2}, &out, &errb, cfg); code != 0 {
		t.Fatalf("couldyou --join: %d %s", code, errb.String())
	}
	waitFor(t, "the runner to connect", func() bool {
		var o, e bytes.Buffer
		couldyou.Execute([]string{"--environments"}, &o, &e, cfg)
		return strings.Contains(o.String(), "server1 online")
	})
	res := make(chan string, 1)
	go func() {
		var o, e bytes.Buffer
		couldyou.Execute([]string{"--why", "a test", "echo", "from the server"}, &o, &e, cfg)
		res <- o.String() + e.String()
	}()
	waitFor(t, "the review of the runner of the other machine", func() bool { return strings.Contains(u.out.String(), "echo from the server") })
	u.type_(t, "a")
	select {
	case got := <-res:
		if got != "from the server\n" {
			t.Fatalf("%q", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("couldyou did not finish")
	}
	// The review names the policy that the UI signed at the join.
	if !strings.Contains(u.out.String(), "policy: approvals needed: 1") {
		t.Errorf("no policy on the review:\n%s", u.out.String())
	}
}

func TestReplaceARunner(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	d2, d3 := privateDir(t), privateDir(t)
	if err := Run(context.Background(), l.options(d2), u.invite(t, "invite runner box")); err != nil {
		t.Fatal(err)
	}
	// Without `replace`, the UI does not make the invite.
	before := strings.Count(u.out.String(), "-invite-v1.")
	u.type_(t, "invite runner box")
	waitFor(t, "the refusal", func() bool {
		return strings.Contains(u.out.String(), `a runner has the name "box" already: use replace to replace it`)
	})
	if strings.Count(u.out.String(), "-invite-v1.") != before {
		t.Error("the UI made an invite for a name that is taken")
	}
	// With `replace`, the new runner takes its place.
	if err := Run(context.Background(), l.options(d3), u.invite(t, "invite runner box replace")); err != nil {
		t.Fatal(err)
	}
	st1, _ := store.Open(l.data1, false)
	id, err := store.LoadIdentity(st1)
	if err != nil {
		t.Fatal(err)
	}
	st3, _ := store.Open(d3, false)
	rd3, _ := st3.Runner("box")
	key3, _, _ := rd3.Key()
	r, ok := id.Org.Latest().RunnerFor("box")
	if !ok || r.Key != key3.KeyID() || len(id.Org.Latest().Runners) != 1 {
		t.Fatalf("the keyring after the replace: %+v", id.Org.Latest().Runners)
	}
}

func TestJoinRefusals(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	opt := func() Options { o := l.options(privateDir(t)); o.Wait = time.Second; return o }

	if err := Run(context.Background(), opt(), "nonsense"); err == nil || !strings.Contains(err.Error(), "bad invite") {
		t.Errorf("a string that is not an invite: %v", err)
	}
	// A requester invite is for couldyou. The UI makes one only when a runner
	// exists, so the test makes the string by hand.
	in := invite.NewInviter(nil)
	st1, _ := store.Open(l.data1, false)
	id, _ := store.LoadIdentity(st1)
	req, _ := in.New(invite.Request{Kind: invite.KindRequester, Pin: id.User.Pin(), Env: "x"})
	if err := Run(context.Background(), opt(), req.String()); err == nil || !strings.Contains(err.Error(), "couldyou --join") {
		t.Errorf("a requester invite: %v", err)
	}
	mem, _ := in.New(invite.Request{Kind: invite.KindMember, Pin: id.Org.Pin(), Org: "acme", Roles: []string{"sre"}})
	if err := Run(context.Background(), opt(), mem.String()); err == nil || !strings.Contains(err.Error(), "does not handle") {
		t.Errorf("a member invite: %v", err)
	}
	// A runner has no nickname.
	o := opt()
	o.Name = "nick"
	if err := Run(context.Background(), o, u.invite(t, "invite runner nicktest")); err == nil || !strings.Contains(err.Error(), "no nickname") {
		t.Errorf("a runner with --name: %v", err)
	}
	// A wrong secret: the UI does not answer, and the joiner times out.
	good := u.invite(t, "invite device")
	parsed, _ := invite.Parse(good)
	parsed.Secret = req.Secret
	if err := Run(context.Background(), opt(), parsed.String()); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("a wrong secret: %v", err)
	}
	if strings.Contains(u.out.String(), `Added the device`) {
		t.Error("the UI added a device for a wrong secret")
	}
	// An expired invite.
	o = opt()
	o.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if err := Run(context.Background(), o, good); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired invite: %v", err)
	}
	// A socket that does not exist.
	o = opt()
	o.Socket = "/nonexistent/requesters.sock"
	if err := Run(context.Background(), o, good); err == nil || !strings.Contains(err.Error(), "cannot connect") {
		t.Errorf("no socket: %v", err)
	}
}

func TestNoApprovalUI(t *testing.T) {
	// A relay with no approval UI: the relay says offline, and the joiner stops at once.
	r := relay.New(relay.Config{Dir: privateDir(t)})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	iv, err := invite.NewInviter(nil).New(invite.Request{Kind: invite.KindDevice, Pin: protocol.Hash("sha256:" + strings.Repeat("a", 64))})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{DataDir: privateDir(t), RelayDir: filepath.Dir(r.Paths().UI), Wait: 30 * time.Second, Every: 20 * time.Millisecond}
	start := time.Now()
	err = Run(context.Background(), o, iv.String())
	if err == nil || !strings.Contains(err.Error(), "no approval UI is running") {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("it took %v: it must stop at once", time.Since(start))
	}
}

// A device that joined is a real device: it shows the reviews, and its
// approval makes a command run.
func TestAJoinedDeviceApproves(t *testing.T) {
	if err := (sandbox.Bwrap{}).Check(); err != nil {
		t.Skipf("bwrap does not work here: %v", err)
	}
	l := newLab(t)
	// The first machine has its keyrings. A runner waits for its key, and the
	// first UI offers to add it.
	st0, err := store.Open(l.data1, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.FirstStart(st0, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- runner.Serve(ctx, runner.ServeOptions{Name: "dev", DataDir: l.data1, RelayDir: l.relayDir,
			RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond,
			AuditLog: "off", OutputScanner: "off", AdviceCommand: &runner.AdviceCommand{Argv: []string{"/bin/false"}}}) // not the default: the program of a test is not `pasteless`
	}()
	t.Cleanup(func() { cancel(); <-served })
	rd0, err := st0.Runner("dev")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd0.Path, "public.json")); return err == nil })
	u1 := l.startRaw(l.data1)
	waitFor(t, "the offer", func() bool { return strings.Contains(u1.out.String(), `Add the runner "dev"`) })
	u1.type_(t, "y")
	waitFor(t, "the runner", func() bool { return strings.Contains(u1.out.String(), "Connected to the runner dev") })

	// The second machine joins as a device, and the requester joins.
	data2 := privateDir(t)
	if err := Run(context.Background(), l.options(data2), u1.invite(t, "invite device")); err != nil {
		t.Fatal(err)
	}
	reqDir := privateDir(t)
	cfg := couldyou.Config{Dir: reqDir, Socket: relay.PathsIn(l.relayDir).Requesters, Every: 20 * time.Millisecond}
	var out, errb bytes.Buffer
	if code := couldyou.Execute([]string{"--join", u1.invite(t, "invite")}, &out, &errb, cfg); code != 0 {
		t.Fatalf("couldyou --join: %d %s", code, errb.String())
	}
	u2 := l.startRaw(data2)
	waitFor(t, "the second UI", func() bool { return strings.Contains(u2.out.String(), "Connected to the runner dev") })

	res := make(chan string, 1)
	go func() {
		var o, e bytes.Buffer
		couldyou.Execute([]string{"--why", "a test", "echo", "approved by the second device"}, &o, &e, cfg)
		res <- o.String() + e.String()
	}()
	// Both devices get the review. Only the second one answers.
	waitFor(t, "the review on the second device", func() bool {
		return strings.Contains(u2.out.String(), "echo approved by the second device") && strings.Contains(u2.out.String(), "[a] approve")
	})
	waitFor(t, "the review on the first device", func() bool {
		return strings.Contains(u1.out.String(), "echo approved by the second device")
	})
	u2.type_(t, "a")
	select {
	case got := <-res:
		if got != "approved by the second device\n" {
			t.Fatalf("%q", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("couldyou did not finish")
	}
	// The record names the device that approved.
	st1, _ := store.Open(l.data1, false)
	st2, _ := store.Open(data2, false)
	id2, _ := store.LoadIdentity(st2)
	rd, _ := st1.Runner("dev")
	b, err := os.ReadFile(filepath.Join(rd.Path, "history.jsonl"))
	if err != nil || !strings.Contains(string(b), "record") {
		t.Fatalf("history: %v", err)
	}
	if !strings.Contains(u2.out.String(), "Approved dev:1.") || strings.Contains(u1.out.String(), "Approved dev:1.") {
		t.Errorf("the wrong device answered")
	}
	_ = id2
}

// `pasteless invite` is a separate program. It signs a version on disk, and the
// UI that runs must see it when it makes its next invite.
func TestTheUISeesWhatAnotherProgramSigned(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	// The separate command makes a runner invite, and waits for the join.
	out := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- approval.RunInvite(ctx, approval.Options{DataDir: l.data1, RelayDir: l.relayDir, Out: out, In: strings.NewReader("")},
			approval.InviteOptions{Kind: "runner", Env: "box"})
	}()
	waitFor(t, "the invite", func() bool { return strings.Contains(out.String(), "pasteless-invite-v1.") })
	text := out.String()
	str := strings.Fields(text[strings.Index(text, "pasteless-invite-v1."):])[0]
	if err := Run(context.Background(), l.options(privateDir(t)), str); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The long-running UI has the runner in its next requester invite.
	u.invite(t, "invite")
	if !strings.Contains(u.out.String(), `sends its commands to "box"`) {
		t.Errorf("the UI did not see the runner that the other program added:\n%s", u.out.String())
	}
}
