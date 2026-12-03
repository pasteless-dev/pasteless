package approval

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	typed   *io.PipeWriter
	in      *io.PipeReader
	done    chan error
	cancel  context.CancelFunc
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
	l.in, l.typed = io.Pipe()
	t.Cleanup(func() { l.typed.Close() })
	return l
}

func (l *lab) options() Options {
	return Options{DataDir: l.dataDir, RelayDir: filepath.Dir(l.paths.UI), In: l.in, Out: l.out,
		Wd: "/tmp", RunnerName: "dev", Settle: 15 * time.Second,
		Spawn: func(ctx context.Context, name, dir string) (func(), error) {
			return l.serve(name), nil
		}}
}

// startAndAccept starts the UI, and answers yes to the question that offers to
// start a runner.
func (l *lab) startAndAccept(o Options) {
	l.start(o)
	waitFor(l.t, "the question", func() bool { return strings.Contains(l.out.String(), "Start the runner dev in /tmp? [y/N]") })
	l.type_("y")
}

// serve runs a runner in this process, as `pasteless serve` does.
func (l *lab) serve(name string) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := runner.Serve(ctx, runner.ServeOptions{Name: name, DataDir: l.dataDir, RelayDir: filepath.Dir(l.paths.UI),
			RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond, Logf: l.t.Logf,
			AuditLog: "off", AdviceCommand: &runner.AdviceCommand{Argv: []string{"/bin/false"}}}) // not the default: the program of a test is not `pasteless`
		if err != nil {
			l.t.Logf("serve %s: %v", name, err)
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
	go func() { l.done <- Run(ctx, o) }()
	l.t.Cleanup(func() { cancel() })
}

func (l *lab) type_(line string) {
	l.t.Helper()
	if _, err := io.WriteString(l.typed, line+"\n"); err != nil {
		l.t.Fatal(err)
	}
}

// join makes the requester of couldyou join, with the command `invite` of the
// UI and `couldyou --join`, as a user does.
func (l *lab) join() {
	l.t.Helper()
	before := strings.Count(l.out.String(), "couldyou --join ")
	l.type_("invite")
	waitFor(l.t, "the invite", func() bool { return strings.Count(l.out.String(), "couldyou --join ") > before })
	text := l.out.String()
	k := strings.LastIndex(text, "couldyou --join ")
	str := strings.Fields(text[k+len("couldyou --join "):])[0]
	var out, errb bytes.Buffer
	code := couldyou.Execute([]string{"--join", str, "--name", "test sandbox"}, &out, &errb,
		couldyou.Config{Dir: l.reqDir, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	if code != 0 || !strings.Contains(out.String(), "couldyou --resume ID") {
		l.t.Fatalf("join: exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	waitFor(l.t, "the UI to say it added the requester", func() bool {
		return strings.Contains(l.out.String(), `Added the requester "test sandbox"`)
	})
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
		if strings.Contains(l.out.String(), text) {
			return
		}
		select {
		case r := <-res:
			t.Fatalf("couldyou ended before the UI showed %q: %+v\nterminal:\n%s", text, r, l.out.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("timeout: the UI did not show %q\nterminal:\n%s", text, l.out.String())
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

func TestFirstStartStartsARunnerAndApproves(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	text := l.out.String()
	for _, want := range []string{"First start:", "No pasteless runner is currently receiving commands. Start the runner dev in /tmp? [y/N]"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	l.join()

	res := l.asyncCouldyou("echo", "hello")
	waitReview(t, l, res, "[a] approve")
	review := l.out.String()
	for _, want := range []string{"ON DEV — READ", "echo hello", "request dev:1", "Requested by: test sandbox (owner:"} {
		if !strings.Contains(review, want) {
			t.Errorf("missing %q in the review:\n%s", want, review)
		}
	}
	l.type_("a")
	r := get(t, res)
	if r.out != "hello\n" || r.errs != "" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
	waitFor(t, "the answer on the terminal", func() bool { return strings.Contains(l.out.String(), "Approved dev:1.") })
}

func TestDeclineAndSkip(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	l.join()

	res := l.asyncCouldyou("echo", "no")
	waitReview(t, l, res, "echo no")
	l.type_("d")
	r := get(t, res)
	if !strings.HasPrefix(r.errs, "couldyou: declined dev:1") || r.code != couldyou.NoResult {
		t.Fatalf("%+v", r)
	}

	// Skip: the request waits at the runner. r brings the review back.
	res = l.asyncCouldyou("echo", "later")
	waitReview(t, l, res, "echo later")
	l.type_("s")
	waitFor(t, "the skip", func() bool { return strings.Contains(l.out.String(), "Skipped dev:2") })
	select {
	case r := <-res:
		t.Fatalf("a skipped request finished: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	before := strings.Count(l.out.String(), "ON DEV")
	l.type_("r")
	waitFor(t, "the review again", func() bool { return strings.Count(l.out.String(), "ON DEV") > before })
	l.type_("a")
	if r := get(t, res); r.out != "later\n" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestWrongAnswerAsksAgain(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	l.join()
	res := l.asyncCouldyou("echo", "x")
	waitReview(t, l, res, "[a] approve")
	l.type_("maybe")
	waitFor(t, "the question again", func() bool { return strings.Contains(l.out.String(), "Type a, d or s") })
	select {
	case r := <-res:
		t.Fatalf("a wrong answer decided: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	l.type_("A") // a capital letter counts
	if r := get(t, res); r.out != "x\n" {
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
	l.serve("other")
	rd, _ := st.Runner("other")
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd.Path, "public.json")); return err == nil })

	o := l.options()
	o.Spawn = func(context.Context, string, string) (func(), error) {
		t.Error("the UI started a runner, but one runs")
		return func() {}, nil
	}
	l.start(o)
	waitFor(t, "the question", func() bool {
		return strings.Contains(l.out.String(), `Add the runner "other" to your environments? [y/N]`)
	})
	l.type_("y")
	waitFor(t, "the connection", func() bool { return strings.Contains(l.out.String(), "Connected to the runner other") })
	if strings.Contains(l.out.String(), "No pasteless runner is currently") {
		t.Error("the UI says that no runner runs")
	}
}

func TestNoServe(t *testing.T) {
	l := newLab(t)
	o := l.options()
	o.NoServe = true
	o.Spawn = func(context.Context, string, string) (func(), error) {
		t.Error("a runner was started with --no-serve")
		return func() {}, nil
	}
	l.start(o)
	waitFor(t, "the message", func() bool { return strings.Contains(l.out.String(), "No local runner.") })
	l.typed.Close() // the input ends: the UI stops
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the UI did not stop at the end of the input")
	}
}

func TestIgnoresAReviewThatIsNotValid(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })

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
	waitFor(t, "the warning", func() bool { return strings.Contains(l.out.String(), "I ignored a review that is not valid") })
	if strings.Contains(l.out.String(), "kubectl get pods") {
		t.Error("the UI showed a review that the runner did not sign")
	}
}

func TestStopsWhenTheContextEnds(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	l.cancel()
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the UI did not stop")
	}
	// The runner that the UI started stops too: it leaves the relay.
	waitFor(t, "the runner to leave the relay", func() bool {
		nc, err := net.Dial("unix", l.paths.Requesters)
		if err != nil {
			return false
		}
		defer nc.Close()
		for _, f := range []*protocol.Frame{
			{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRequester, Keyrings: []protocol.KeyringRef{}}},
			{Ref: ptr(1), Environments: &protocol.Empty{}},
		} {
			line, _ := f.Line()
			protocol.WriteLine(nc, line)
		}
		nc.SetReadDeadline(time.Now().Add(time.Second))
		line, err := protocol.ReadLine(bufio.NewReader(nc))
		if err != nil {
			return false
		}
		f, err := protocol.ParseFrame(line)
		return err == nil && f.Online != nil && len(f.Online.Envs) == 0
	})
}

func ptr(n uint64) *uint64 { return &n }

func TestInviteCommand(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })

	l.type_("invite nowhere")
	waitFor(t, "the error", func() bool {
		return strings.Contains(l.out.String(), `no runner of your keyring has the environment "nowhere"`)
	})
	l.type_("invite a b")
	waitFor(t, "the usage", func() bool { return strings.Contains(l.out.String(), "Use: invite [ENVIRONMENT]") })

	l.join()
	if !strings.Contains(l.out.String(), `sends its commands to "dev"`) {
		t.Errorf("the invite does not name the environment:\n%s", l.out.String())
	}
	// The requester works: a command goes through with an approval.
	res := l.asyncCouldyou("echo", "joined")
	waitReview(t, l, res, "Requested by: test sandbox")
	l.type_("a")
	if r := get(t, res); r.out != "joined\n" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestAnInviteWorksOnce(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	l.join()
	text := l.out.String()
	k := strings.LastIndex(text, "couldyou --join ")
	str := strings.Fields(text[k+len("couldyou --join "):])[0]

	// Another sandbox uses the same invite: the UI does not sign a second key.
	other := privateDir(t)
	var out, errb bytes.Buffer
	code := couldyou.Execute([]string{"--join", str, "-t", "1"}, &out, &errb,
		couldyou.Config{Dir: other, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	if code != couldyou.NoResult || !strings.Contains(errb.String(), "not approved in time") {
		t.Fatalf("a second use of an invite: exit %d: %q", code, errb.String())
	}
	if strings.Count(l.out.String(), "Added the requester") != 1 {
		t.Errorf("the UI added a second requester:\n%s", l.out.String())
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
	if err := id.AddLocalRunner("dev", pub, x, false); err != nil {
		t.Fatal(err)
	}
	o := l.options()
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
	id.AddLocalRunner("dev", pub, x, false)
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

func TestDeclineStartsNoRunnerAndOffersTheOthers(t *testing.T) {
	l := newLab(t)
	st, _ := store.Open(l.dataDir, true)
	rd, _ := st.Runner("old")
	if err := rd.SetWorkingDirectory("/nowhere/at/all"); err != nil {
		t.Fatal(err)
	}
	o := l.options()
	o.Spawn = func(context.Context, string, string) (func(), error) {
		t.Error("a runner was started, but the user declined")
		return func() {}, nil
	}
	l.start(o)
	waitFor(t, "the question", func() bool { return strings.Contains(l.out.String(), "Start the runner dev in /tmp? [y/N]") })
	l.type_("n")
	waitFor(t, "the list", func() bool {
		return strings.Contains(l.out.String(), "1. old, in /nowhere/at/all (this directory does not exist)")
	})
	l.type_("")
	waitFor(t, "the end", func() bool { return strings.Contains(l.out.String(), "No runner started.") })
}

func TestRunLabelSetsTheLabelOfARunner(t *testing.T) {
	l := newLab(t)
	l.startAndAccept(l.options())
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	o := l.options()
	o.In, o.Out = strings.NewReader(""), io.Discard
	if err := RunLabel(context.Background(), o, "dev", "laptop, project b"); err != nil {
		t.Fatal(err)
	}
	if err := RunLabel(context.Background(), o, "nobody", "x"); err == nil {
		t.Error("a label for a runner that is not in the keyring")
	}
	st, _ := store.Open(l.dataDir, true)
	id, err := store.LoadIdentity(st)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := id.Org.Latest().RunnerFor("dev"); r.Label != "laptop, project b" {
		t.Errorf("label %q", r.Label)
	}
	if err := RunLabel(context.Background(), o, "dev", ""); err != nil { // none removes it
		t.Fatal(err)
	}
	id, _ = store.LoadIdentity(st)
	if r, _ := id.Org.Latest().RunnerFor("dev"); r.Label != "" {
		t.Errorf("label %q after the removal", r.Label)
	}
}
