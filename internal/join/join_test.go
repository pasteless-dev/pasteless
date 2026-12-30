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
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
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
	relayDir string // the address of the relay
	data1    string // the first machine
}

func newLab(t *testing.T) *lab {
	t.Helper()
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return &lab{t: t, relayDir: r.Addr(), data1: privateDir(t)}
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
// "invite runner" and "invite runner NAME". The name is what the admin types when the runner
// joins.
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
	return approval.InviteOptions{Kind: "runner"}
}

// answer is what the admin types when the runner joins: the name that the test gives, or enter
// to keep the name that the runner proposes.
func answer(command string) string {
	f := strings.Fields(command)
	if len(f) > 2 && f[1] == "runner" {
		return f[2] + "\n"
	}
	return "\n"
}

// run starts the invite. It returns a channel for the end of the program.
func (u *ui) run(t *testing.T, command string) chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		done <- approval.RunInvite(ctx, approval.Options{DataDir: u.data, Relays: relaynet.MustParseList(u.l.relayDir), Out: u.out,
			In: strings.NewReader(answer(command)), Wd: "/tmp", Settle: 15 * time.Second}, inviteOptions(command))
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
	return Options{DataDir: data, Relays: relaynet.MustParseList(l.relayDir), Out: &syncBuf{}, Wait: 10 * time.Second, Every: 20 * time.Millisecond}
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

// Each runner that joins is a new environment: its ID is the ID of its key, and two runners never
// clash (ADR 0048). A runner that fails to join leaves no directory, because a directory with no
// `org.json` would serve the personal organization.
func TestRunnersJoinWithTheirKeyID(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	d2, d3 := privateDir(t), privateDir(t)
	o2 := l.options(d2)
	if err := Run(context.Background(), o2, u.invite(t, "invite runner box")); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), l.options(d3), u.invite(t, "invite runner")); err != nil {
		t.Fatal(err)
	}
	st1, _ := store.Open(l.data1, false)
	id, err := store.LoadIdentity(st1)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Org.Latest().Runners) != 2 {
		t.Fatalf("the keyring: %+v", id.Org.Latest().Runners)
	}
	st2, _ := store.Open(d2, false)
	rs, err := st2.ListRunners()
	if err != nil || len(rs) != 1 {
		t.Fatalf("%v %v", rs, err)
	}
	rd2, _ := st2.Runner(rs[0].Name)
	key2, err := rd2.Key()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := id.Org.Latest().RunnerKey(key2.KeyID())
	if !ok || r.Key != key2.SigKey() || r.Name != "box" {
		t.Fatalf("the keyring: %+v", id.Org.Latest().Runners)
	}
	if got := o2.Out.(*syncBuf).String(); !strings.Contains(got, string(key2.KeyID())) {
		t.Errorf("the message does not say the ID of the runner: %q", got)
	}

	// The runner of d3 kept the name that it proposed.
	st3, _ := store.Open(d3, false)
	rs3, _ := st3.ListRunners()
	rd3, _ := st3.Runner(rs3[0].Name)
	key3, _ := rd3.Key()
	if r3, _ := id.Org.Latest().RunnerKey(key3.KeyID()); !strings.Contains(r3.Name, "@") {
		t.Errorf("the name that the runner proposed: %q", r3.Name)
	}

	// A name that a runner has is refused when the runner joins. The admin gives no other
	// answer, so the program stops, and the runner is not added.
	d5 := privateDir(t)
	before := u.out.String()
	done := u.run(t, "invite runner box")
	waitFor(t, "the invite", func() bool {
		return strings.Count(u.out.String(), "-invite-v1.") > strings.Count(before, "-invite-v1.")
	})
	text := u.out.String()
	str := strings.Fields(text[strings.LastIndex(text, "pasteless-invite-v1."):])[0]
	o5 := l.options(d5)
	o5.Wait = time.Second
	if err := Run(context.Background(), o5, str); err == nil {
		t.Error("a runner joined with a name that is taken")
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "no answer to the question about the name") ||
		!strings.Contains(u.out.String(), `a runner has the name "box" already`) {
		t.Errorf("a name that is taken: %v", err)
	}
	if rs, _ := st3.ListRunners(); len(rs) != 1 {
		t.Errorf("runners of d3: %v", rs)
	}

	// `--name` is the proposal, and the admin keeps it with enter.
	d6 := privateDir(t)
	o6 := l.options(d6)
	o6.Name = "dbserver"
	if err := Run(context.Background(), o6, u.invite(t, "invite runner")); err != nil {
		t.Fatal(err)
	}
	st6, _ := store.Open(d6, false)
	rs6, _ := st6.ListRunners()
	rd6, _ := st6.Runner(rs6[0].Name)
	key6, _ := rd6.Key()
	id, _ = store.LoadIdentity(st1)
	if r6, _ := id.Org.Latest().RunnerKey(key6.KeyID()); r6.Name != "dbserver" {
		t.Errorf("the name that --name proposed: %q", r6.Name)
	}

	// A join that fails leaves no runner behind.
	d4 := privateDir(t)
	o4 := l.options(d4)
	o4.Wait = time.Second
	bad, _ := invite.Parse(u.invite(t, "invite runner"))
	other, _ := invite.NewInviter(nil).New(invite.Request{Kind: invite.KindDevice, Pin: id.User.Pin(), Connect: id.Org.Pin()})
	bad.Secret = other.Secret
	if err := Run(context.Background(), o4, bad.String()); err == nil {
		t.Fatal("a wrong secret joined")
	}
	st4, _ := store.Open(d4, false)
	if rs, _ := st4.ListRunners(); len(rs) != 0 {
		t.Errorf("a runner that did not join stays: %v", rs)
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
	req, _ := in.New(invite.Request{Kind: invite.KindRequester, Pin: id.User.Pin(), Connect: id.Org.Pin(), Env: "x"})
	if err := Run(context.Background(), opt(), req.String()); err == nil || !strings.Contains(err.Error(), "couldyou --join") {
		t.Errorf("a requester invite: %v", err)
	}
	mem, _ := in.New(invite.Request{Kind: invite.KindMember, Pin: id.Org.Pin(), Org: "acme", Name: "alice", Roles: []string{"sre"}})
	if err := Run(context.Background(), opt(), mem.String()); err == nil || !strings.Contains(err.Error(), "does not handle") {
		t.Errorf("a member invite: %v", err)
	}
	// `--name` is the name that a runner proposes. The admin confirms it. A name that a runner
	// cannot have stops the join before it makes a key.
	o := opt()
	o.Name = "acme/prod"
	if err := Run(context.Background(), o, u.invite(t, "invite runner")); err == nil || !strings.Contains(err.Error(), "slash") {
		t.Errorf("a runner name with a slash: %v", err)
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
	o.Relays = relaynet.MustParseList("127.0.0.1:1")
	if err := Run(context.Background(), o, good); err == nil || !strings.Contains(err.Error(), "cannot connect") {
		t.Errorf("no socket: %v", err)
	}
}

func TestNoApprovalUI(t *testing.T) {
	// A relay with no approval UI: the relay says offline, and the joiner stops at once.
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	iv, err := invite.NewInviter(nil).New(invite.Request{Kind: invite.KindDevice, Pin: protocol.Hash("sha256:" + strings.Repeat("a", 64)), Connect: protocol.Hash("sha256:" + strings.Repeat("b", 64))})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{DataDir: privateDir(t), Relays: relaynet.MustParseList(r.Addr()), Wait: 30 * time.Second, Every: 20 * time.Millisecond}
	start := time.Now()
	err = Run(context.Background(), o, iv.String())
	if err == nil || !strings.Contains(err.Error(), "no approval UI is running") {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("it took %v: it must stop at once", time.Since(start))
	}
}

// bareRelay starts a relay that no approval UI is connected to.
func bareRelay(t *testing.T) string {
	t.Helper()
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return r.Addr()
}

// A relay that does not run, and a relay with no approval UI, refuse the join. The joiner goes
// on to the next relay of the list (ADR 0054). When every relay refuses, the error lists the answers.
func TestJoinRelayList(t *testing.T) {
	l := newLab(t)
	u := l.start(l.data1)
	str := u.invite(t, "invite device")
	bare := bareRelay(t)

	o := l.options(privateDir(t))
	o.Relays = relaynet.MustParseList("127.0.0.1:1," + bare + "," + l.relayDir)
	if err := Run(context.Background(), o, str); err != nil {
		t.Fatalf("the third relay has the UI: %v", err)
	}

	o = l.options(privateDir(t))
	o.Relays = relaynet.MustParseList("127.0.0.1:1," + bare)
	err := Run(context.Background(), o, u.invite(t, "invite device"))
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:1: cannot connect") ||
		!strings.Contains(err.Error(), bare+": no approval UI is running") {
		t.Fatalf("every relay refuses: %v", err)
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

// A name that has a character that the shell reads is quoted, and a quote in it too.
func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"laptop":     "laptop",
		"a@b-1.c/d":  "a@b-1.c/d",
		"my laptop":  "'my laptop'",
		"it's":       `'it'\''s'`,
		"$HOME":      "'$HOME'",
		"a;rm -rf /": "'a;rm -rf /'",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %s, want %s", in, got, want)
		}
	}
}
