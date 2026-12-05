package join

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/approval"
	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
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

// ui is the approval UI of a user, as far as an invite goes: each invite is
// `pasteless invite`, a program that makes the invite and waits for the join.
type ui struct {
	l    *lab
	data string
	out  *syncBuf // what all the invites print
}

// start makes the keyrings of the user on this machine, as the first start does.
func (l *lab) start(data string) *ui {
	st, err := store.Open(data, true)
	if err != nil {
		l.t.Fatal(err)
	}
	if _, err := store.LoadIdentity(st); err != nil {
		if _, err := store.FirstStart(st, "alice", "laptop"); err != nil {
			l.t.Fatal(err)
		}
	}
	return &ui{l: l, data: data, out: &syncBuf{}}
}

// inviteOptions reads the words that a test gives: "invite", "invite device",
// "invite runner NAME" and "invite runner NAME replace".
func inviteOptions(command string) approval.InviteOptions {
	f := strings.Fields(command)[1:]
	switch {
	case len(f) == 0:
		return approval.InviteOptions{}
	case f[0] == "device":
		return approval.InviteOptions{Kind: "device"}
	case f[0] == "advisor":
		return approval.InviteOptions{Kind: "advisor"}
	}
	return approval.InviteOptions{Kind: "runner", Env: f[1], Replace: len(f) == 3}
}

// run starts the invite. It returns a channel for the end of the program.
func (u *ui) run(t *testing.T, command string) chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		done <- approval.RunInvite(ctx, approval.Options{DataDir: u.data, RelayDir: u.l.relayDir, Out: u.out,
			In: strings.NewReader(""), Wd: "/tmp", Settle: 15 * time.Second}, inviteOptions(command))
	}()
	return done
}

// invite makes an invite, and returns the string that the program prints.
func (u *ui) invite(t *testing.T, command string) string {
	t.Helper()
	before := strings.Count(u.out.String(), "-invite-v1.")
	u.run(t, command)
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

func TestReplaceARunner(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	d2, d3 := privateDir(t), privateDir(t)
	if err := Run(context.Background(), l.options(d2), u.invite(t, "invite runner box")); err != nil {
		t.Fatal(err)
	}
	// Without `replace`, the program makes no invite.
	err := <-u.run(t, "invite runner box")
	if err == nil || !strings.Contains(err.Error(), `a runner has the name "box" already: use replace to replace it`) {
		t.Errorf("the refusal: %v", err)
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
	if !ok || r.Key != key3.SigKey() || len(id.Org.Latest().Runners) != 1 {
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

// An advisor joins with an invite: it gets a key in its own directory, and the organization keyring lists it
// with the name that it gave (ADR 0044). A second advisor with the same name is refused.
func TestJoinAnAdvisor(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	d2 := privateDir(t)
	o := l.options(d2)
	o.Name = "gpu-box"
	if err := Run(context.Background(), o, u.invite(t, "invite advisor")); err != nil {
		t.Fatal(err)
	}
	st1, _ := store.Open(l.data1, false)
	id, err := store.LoadIdentity(st1)
	if err != nil {
		t.Fatal(err)
	}
	st2, _ := store.Open(d2, false)
	ad, _ := st2.AdvisorDir()
	key, _, err := store.LoadOrCreateKey(filepath.Join(ad, "key.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, ok := id.Org.Latest().AdvisorKey(key.KeyID())
	if !ok || a.Name != "gpu-box" || a.Enc != key.EncKey() {
		t.Fatalf("the keyring: %+v", id.Org.Latest().Advisors)
	}
	if !runner.HasOrgFile(ad) {
		t.Error("the advisor has no org.json")
	}
	// The same machine cannot join twice.
	if err := Run(context.Background(), o, u.invite(t, "invite advisor")); err == nil {
		t.Error("an advisor joined twice")
	}
	// Another machine with the same name: the UI does not add it, and the join ends with no answer.
	o3 := l.options(privateDir(t))
	o3.Name = "gpu-box"
	o3.Wait = 600 * time.Millisecond
	if err := Run(context.Background(), o3, u.invite(t, "invite advisor")); err == nil {
		t.Error("two advisors with one name")
	}
}
