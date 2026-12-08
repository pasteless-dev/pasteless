package approval

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/pasteless-dev/pasteless/internal/couldyou"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// syncBuf is a terminal that the test reads while the UI writes to it.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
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

// lab is a relay, a data directory, and a terminal for the UI.
type lab struct {
	t       *testing.T
	paths   relay.Paths
	dataDir string
	reqDir  string
	out     *syncBuf
	done    chan error
	cancel  context.CancelFunc

	mu sync.Mutex
	d  *tuiDriver // the model of the TUI, when the UI has started

	dev string // the ID of the runner of startWithRunner: the ID of its key (ADR 0048)
}

// tuiDriver runs a model of the TUI with no terminal. It runs the commands of
// the model in goroutines, as Bubble Tea does, and gives their messages to
// Update one at a time.
type tuiDriver struct {
	mu sync.Mutex
	m  *tuiModel
}

func (d *tuiDriver) run(cmd tea.Cmd) {
	if cmd != nil {
		go func() { d.send(cmd()) }()
	}
}

func (d *tuiDriver) send(msg tea.Msg) {
	switch msg := msg.(type) {
	case nil, tea.QuitMsg:
		return
	case tea.BatchMsg:
		for _, c := range msg {
			d.run(c)
		}
		return
	}
	d.mu.Lock()
	_, cmd := d.m.Update(msg)
	d.mu.Unlock()
	d.run(cmd)
}

// screen is the text that the TUI shows now.
func (d *tuiDriver) screen() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m.View()
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if err := (sandbox.Bwrap{}).Check(); err != nil {
		t.Skipf("bwrap does not work here: %v", err)
	}
	r := relay.New(relay.Config{Dir: privateDir(t)})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() { r.Serve(ctx); close(rdone) }()
	t.Cleanup(func() { cancel(); r.Close(); <-rdone })
	l := &lab{t: t, paths: r.Paths(), dataDir: privateDir(t), reqDir: privateDir(t), out: &syncBuf{}}
	return l
}

func (l *lab) options() Options {
	return Options{DataDir: l.dataDir, RelayDir: filepath.Dir(l.paths.UI), In: strings.NewReader(""), Out: l.out,
		Wd: "/tmp", Settle: 15 * time.Second}
}

// startWithRunner runs the runner dev, starts the UI, and answers yes to the
// question that offers to add the runner to the keyring.
func (l *lab) startWithRunner(o Options) {
	l.t.Helper()
	st, _ := store.Open(l.dataDir, true)
	if _, err := store.FirstStart(st, "alice", "laptop"); err != nil { // a runner needs the keyring of the user
		l.t.Fatal(err)
	}
	rd, err := runner.NewRunner(st)
	if err != nil {
		l.t.Fatal(err)
	}
	l.dev = rd.Name
	l.serve(l.dev)
	waitFor(l.t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd.Path, "public.json")); return err == nil })
	l.start(o)
	waitFor(l.t, "the question", func() bool {
		return strings.Contains(l.screen(), l.dev+`)" to your environments?`)
	})
	l.key("y")
	waitFor(l.t, "the connection", func() bool { return l.online(l.dev) })
}

// serve runs a runner in this process, as `pasteless serve` does.
func (l *lab) serve(id string) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := runner.Serve(ctx, runner.ServeOptions{ID: id, DataDir: l.dataDir, RelayDir: filepath.Dir(l.paths.UI),
			RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond, Logf: l.t.Logf,
			AuditLog: "off"})
		if err != nil {
			l.t.Logf("serve %s: %v", id, err)
		}
	}()
	stop := func() { cancel(); <-done }
	l.t.Cleanup(stop)
	return stop
}

func (l *lab) start(o Options) {
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.done = make(chan error, 1)
	go func() { l.done <- l.run(ctx, o) }()
	l.t.Cleanup(func() { cancel() })
}

// run does what Run does, with the model of the TUI in a driver, and no terminal.
func (l *lab) run(ctx context.Context, o Options) error {
	u, ctx, done, err := open(ctx, o)
	if err != nil {
		return err
	}
	defer done()
	if err := u.connect(true); err != nil {
		return err
	}
	nb := &noticeBuffer{}
	u.o.Out = nb // as runTUI does: what the UI prints goes to the status line
	m := newTUIModel(u, nb, io.Discard)
	m.ctx = ctx
	if err := m.askToAdd(); err != nil {
		return err
	}
	m.width, m.height = 160, 100
	d := &tuiDriver{m: m}
	l.mu.Lock()
	l.d = d
	l.mu.Unlock()
	d.run(m.Init())
	<-ctx.Done()
	return nil
}

func (l *lab) driver() *tuiDriver {
	l.t.Helper()
	var d *tuiDriver
	waitFor(l.t, "the TUI to start", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		d = l.d
		select {
		case err := <-l.done:
			l.t.Fatalf("the UI ended: %v", err)
		default:
		}
		return d != nil
	})
	return d
}

// screen is what the user sees: the lines of the start, and then the TUI.
func (l *lab) screen() string {
	s := l.out.String()
	l.mu.Lock()
	d := l.d
	l.mu.Unlock()
	if d != nil {
		s += "\n" + d.screen()
	}
	return s
}

// key presses a key in the TUI.
func (l *lab) key(k string) {
	l.t.Helper()
	l.driver().send(keyMsg(k))
}

// online tells if the relay says that this runner is connected. The ID is on the screen for other
// reasons too, for example in the notice that the UI added the runner.
func (l *lab) online(id string) bool {
	l.mu.Lock()
	d := l.d
	l.mu.Unlock()
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Contains(d.m.online, id)
}

// invite makes an invite of the UI, as the key i does, and returns its text and
// its string.
func (l *lab) invite(o InviteOptions) (string, string) {
	l.t.Helper()
	d := l.driver()
	d.mu.Lock()
	defer d.mu.Unlock()
	text, str, err := d.m.u.newInvite(o)
	if err != nil {
		l.t.Fatal(err)
	}
	return text, str
}

// join makes the requester of couldyou join, with an invite of the UI and
// `couldyou --join`, as a user does: the sandbox suggests "test sandbox", and the user
// presses enter. It returns the invite string.
func (l *lab) join() string {
	l.t.Helper()
	return l.joinAs("test sandbox", func() { l.key("enter") }, "test sandbox")
}

// joinAs is join with a suggestion of the sandbox, and the keys of the user: answer presses them.
// It waits for the UI to add the requester with the name `want`.
func (l *lab) joinAs(suggestion string, answer func(), want string) string {
	l.t.Helper()
	_, str := l.invite(InviteOptions{})
	type result struct {
		code      int
		out, errb string
	}
	done := make(chan result, 1)
	go func() {
		var out, errb bytes.Buffer
		code := couldyou.Execute([]string{"--join", str, "--name", suggestion}, &out, &errb,
			couldyou.Config{Dir: l.reqDir, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
		done <- result{code, out.String(), errb.String()}
	}()
	waitFor(l.t, "the question about the name", func() bool {
		return strings.Contains(l.screen(), "Your invitation was used")
	})
	answer()
	select {
	case r := <-done:
		if r.code != 0 || !strings.Contains(r.out, "couldyou --resume ID") {
			l.t.Fatalf("join: exit %d\nstdout: %s\nstderr: %s", r.code, r.out, r.errb)
		}
	case <-time.After(30 * time.Second):
		l.t.Fatal("join: no end")
	}
	waitFor(l.t, "the UI to say it added the requester", func() bool {
		return strings.Contains(l.screen(), `Added the requester "`+want+`"`)
	})
	return str
}

func (l *lab) couldyou(args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	code := couldyou.Execute(withWhy(args), &out, &errb, couldyou.Config{Dir: l.reqDir, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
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

// asyncCouldyou runs couldyou in the background.
type result struct {
	out, errs string
	code      int
}

func (l *lab) asyncCouldyou(args ...string) chan result {
	ch := make(chan result, 1)
	go func() {
		o, e, c := l.couldyou(args...)
		ch <- result{o, e, c}
	}()
	return ch
}

// waitReview waits until the UI shows text, or couldyou ends. If couldyou ends
// first, the test fails with what couldyou said: it was refused.
func waitReview(t *testing.T, l *lab, res chan result, text string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(l.screen(), text) {
			return
		}
		select {
		case r := <-res:
			t.Fatalf("couldyou ended before the UI showed %q: %+v\nterminal:\n%s", text, r, l.screen())
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("timeout: the UI did not show %q\nterminal:\n%s", text, l.screen())
}

func get(t *testing.T, ch chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(20 * time.Second):
		t.Fatal("couldyou did not finish")
	}
	return result{}
}

func TestApprove(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	waitFor(t, "the runner to start", func() bool { return l.online(l.dev) })
	l.join()

	res := l.asyncCouldyou("echo", "hello")
	waitReview(t, l, res, "a approve")
	review := l.screen()
	for _, want := range []string{strings.ToUpper(l.dev), "— READ", "echo hello", "request " + l.dev + ":1", "Requested by: test sandbox (owner:"} {
		if !strings.Contains(review, want) {
			t.Errorf("missing %q in the review:\n%s", want, review)
		}
	}
	l.key("a")
	r := get(t, res)
	if r.out != "hello\n" || r.errs != "" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
	waitFor(t, "the answer on the terminal", func() bool { return strings.Contains(l.screen(), "Approved "+l.dev+":1.") })
}

func TestDecline(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	l.join()

	res := l.asyncCouldyou("echo", "no")
	waitReview(t, l, res, "echo no")
	l.key("d")
	r := get(t, res)
	if !strings.HasPrefix(r.errs, "couldyou: declined "+l.dev+":1") || r.code != couldyou.NoResult {
		t.Fatalf("%+v", r)
	}
}

func TestOffersToAddARunnerThatWaits(t *testing.T) {
	l := newLab(t)
	// A first start makes the keyrings, then stops.
	st, _ := store.Open(l.dataDir, true)
	if _, err := store.FirstStart(st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	// `pasteless serve other` runs by itself, and waits for the keyring.
	rd, err := runner.NewRunner(st)
	if err != nil {
		t.Fatal(err)
	}
	l.serve(rd.Name)
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd.Path, "public.json")); return err == nil })

	l.start(l.options())
	waitFor(t, "the question", func() bool {
		return strings.Contains(l.screen(), rd.Name+`)" to your environments?`)
	})
	l.key("y")
	waitFor(t, "the connection", func() bool { return l.online(rd.Name) })
}

func TestIgnoresAReviewThatIsNotValid(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	waitFor(t, "the runner to start", func() bool { return l.online(l.dev) })

	st, _ := store.Open(l.dataDir, false)
	id, _ := store.LoadIdentity(st)
	// A runner with another name, and a key that is in no keyring, sends a review.
	nc, err := net.Dial("unix", l.paths.Runners)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	send := func(f *protocol.Frame) {
		line, err := f.Line()
		if err != nil {
			t.Fatal(err)
		}
		protocol.WriteLine(nc, line)
	}
	send(&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRunner, Env: "evil",
		Keyrings: []protocol.KeyringRef{}}})
	w := &reviewWorld{t: t, id: id}
	evil, _ := store.NewKeyPair()
	send(&protocol.Frame{Sealed: w.review(evil, "evil", []protocol.KeyID{id.Device.KeyID()}, nil)})
	waitFor(t, "the warning", func() bool { return strings.Contains(l.screen(), "I ignored a review that is not valid") })
	if strings.Contains(l.screen(), "kubectl get pods") {
		t.Error("the UI showed a review that the runner did not sign")
	}
}

func TestTheUIStopsWhenTheContextEnds(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	waitFor(t, "the runner to start", func() bool { return l.online(l.dev) })
	l.cancel()
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the UI did not stop")
	}
}

func TestAnInviteWorksOnce(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	text, _ := l.invite(InviteOptions{})
	if !strings.Contains(text, `sends its commands to "`+l.dev+`"`) {
		t.Errorf("the invite does not name the environment:\n%s", text)
	}
	str := l.join()

	// Another sandbox uses the same invite: the UI does not sign a second key.
	other := privateDir(t)
	var out, errb bytes.Buffer
	code := couldyou.Execute([]string{"--join", str, "-t", "1"}, &out, &errb,
		couldyou.Config{Dir: other, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	if code != couldyou.NoResult || !strings.Contains(errb.String(), "not approved in time") {
		t.Fatalf("a second use of an invite: exit %d: %q", code, errb.String())
	}
	if strings.Count(l.screen(), "Added the requester") != 1 {
		t.Errorf("the UI added a second requester:\n%s", l.screen())
	}
}

func TestRunInvite(t *testing.T) {
	l := newLab(t)
	st, _ := store.Open(l.dataDir, true)
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	runnerKey, _ := store.NewKeyPair()
	pub, x := runnerKey.PublicKeys()
	if err := id.AddLocalRunner("dev", pub, x); err != nil {
		t.Fatal(err)
	}
	o := l.options()
	o.In = strings.NewReader("\n") // enter: the name that the sandbox suggests
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunInvite(ctx, o, InviteOptions{}) }()

	waitFor(t, "the invite", func() bool { return strings.Contains(l.out.String(), "couldyou --join ") })
	text := l.out.String()
	str := strings.Fields(text[strings.Index(text, "couldyou --join ")+len("couldyou --join "):])[0]
	var out, errb bytes.Buffer
	code := couldyou.Execute([]string{"--join", str}, &out, &errb,
		couldyou.Config{Dir: l.reqDir, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	if code != 0 {
		t.Fatalf("join: exit %d: %s", code, errb.String())
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pasteless invite did not stop after the join")
	}
	if !strings.Contains(l.out.String(), "Added the requester") {
		t.Errorf("no message about the new requester:\n%s", l.out.String())
	}
	// The key is in the keyring on disk.
	id2, err := store.LoadIdentity(st)
	if err != nil || len(id2.User.Latest().Requesters) != 1 {
		t.Fatalf("%v %+v", err, id2.User.Latest().Requesters)
	}
}

func TestRunInviteNeedsARunnerOrAName(t *testing.T) {
	l := newLab(t)
	st, _ := store.Open(l.dataDir, true)
	if _, err := store.FirstStart(st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	err := RunInvite(context.Background(), l.options(), InviteOptions{})
	if err == nil || !strings.Contains(err.Error(), "no runner") {
		t.Fatalf("%v", err)
	}
}

func TestRunInviteExpires(t *testing.T) {
	l := newLab(t)
	st, _ := store.Open(l.dataDir, true)
	id, _ := store.FirstStart(st, "alice", "laptop")
	k, _ := store.NewKeyPair()
	pub, x := k.PublicKeys()
	id.AddLocalRunner("dev", pub, x)
	o := l.options()
	// A clock that jumps: the invite expires at once.
	now := time.Now()
	calls := 0
	o.Now = func() time.Time {
		calls++
		if calls > 3 {
			return now.Add(time.Hour)
		}
		return now
	}
	err := RunInvite(context.Background(), o, InviteOptions{Life: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "the invite is gone") {
		t.Fatalf("%v", err)
	}
}

func TestRunNameSetsTheNameOfARunner(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	waitFor(t, "the runner to start", func() bool { return l.online(l.dev) })
	o := l.options()
	o.In, o.Out = strings.NewReader(""), io.Discard
	if err := RunName(context.Background(), o, l.dev, "laptop, project b"); err != nil {
		t.Fatal(err)
	}
	if err := RunName(context.Background(), o, "nobody", "x"); err == nil {
		t.Error("a name for a runner that is not in the keyring")
	}
	st, _ := store.Open(l.dataDir, true)
	id, err := store.LoadIdentity(st)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := id.Org.Latest().RunnerKey(protocol.KeyID(l.dev)); r.Name != "laptop, project b" {
		t.Errorf("name %q", r.Name)
	}
	if err := RunName(context.Background(), o, l.dev, ""); err != nil { // none removes it
		t.Fatal(err)
	}
	id, _ = store.LoadIdentity(st)
	if r, _ := id.Org.Latest().RunnerKey(protocol.KeyID(l.dev)); r.Name != "" {
		t.Errorf("name %q after the removal", r.Name)
	}
}

func TestTheEndOfTheUIStopsTheRunnersThatItStarted(t *testing.T) {
	l := newLab(t)
	u, _, done, err := open(context.Background(), l.options())
	if err != nil {
		t.Fatal(err)
	}
	stopped := 0
	u.stops = append(u.stops, func() { stopped++ }, func() { stopped++ })
	done()
	if stopped != 2 {
		t.Errorf("the UI stopped %d of its 2 runners", stopped)
	}
}
