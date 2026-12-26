package runner

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// fakeExec is a sandbox.Executor for the tests.
type watchCall struct {
	stdout, stderr string
	done           bool
}

type fakeExec struct {
	mu      sync.Mutex
	specs   []sandbox.Spec
	result  sandbox.Result
	err     error
	watch   []watchCall   // the calls of Spec.Watch that Run makes before it ends
	block   chan struct{} // if set, Run waits for it
	entered chan struct{}
}

func (f *fakeExec) Run(ctx context.Context, s sandbox.Spec) (*sandbox.Result, error) {
	f.mu.Lock()
	f.specs = append(f.specs, s)
	r, err, block, entered := f.result, f.err, f.block, f.entered
	f.mu.Unlock()
	if s.Watch != nil {
		for _, w := range f.watch {
			s.Watch([]byte(w.stdout), []byte(w.stderr), w.done)
		}
	}
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	return &r, err
}

func (f *fakeExec) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.specs)
}

// runnerWorld is a world with a Core that has a fake executor.
func (w *world) runnerCore() (*Core, *fakeExec) {
	c := w.coreAt(w.now)
	ex := &fakeExec{result: sandbox.Result{Stdout: []byte("hello\n"), Stderr: []byte("warn\n")}}
	c.Exec = ex
	c.Run = RunConfig{Dir: "/srv/app", Env: []string{"A=b"}, Hide: []string{"/hidden"}, Timeout: time.Minute}
	return c, ex
}

// decide signs a decision with a device key of a user.
func (w *world) decide(device *store.KeyPair, user *keyring.UserChain, mutate func(*protocol.Decision), d protocol.Decision) protocol.Envelope {
	w.t.Helper()
	d.User = protocol.KeyringRef{Pin: user.Pin(), Version: user.Version()}
	d.Org = protocol.KeyringRef{Pin: w.id.Org.Pin(), Version: w.id.Org.Version()}
	d.At = w.now.UTC().Truncate(time.Second)
	if mutate != nil {
		mutate(&d)
	}
	e, err := protocol.SignMessage(&d, device.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}

func (w *world) approveBy(device *store.KeyPair, user *keyring.UserChain, review protocol.Hash) protocol.Envelope {
	return w.decide(device, user, nil, protocol.Decision{Approve: &review})
}

func (w *world) declineBy(device *store.KeyPair, user *keyring.UserChain, request protocol.Hash) protocol.Envelope {
	return w.decide(device, user, nil, protocol.Decision{Decline: &request})
}

func handle(t *testing.T, c *Core, e protocol.Envelope) *DecisionResult {
	t.Helper()
	r, err := c.HandleDecision(e)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func runNext(t *testing.T, c *Core) (*Effects, bool) {
	t.Helper()
	eff, ran, err := c.RunNext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return eff, ran
}

func TestApproveAndRun(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	in, _ := c.HandleRequest(w.request(func(r *protocol.Request) {
		r.Command, r.Mode, r.Expose = "make deploy", protocol.ModeWrite, []string{"processes"}
	}))
	second, _ := c.HandleRequest(w.request(func(r *protocol.Request) { r.Command = "make next" }))
	_, hash := w.openReview(in.Reviews[0], w.id.Device)

	// Nothing runs before the approval.
	if _, ran := runNext(t, c); ran || ex.calls() != 0 {
		t.Fatal("a command ran with no approval")
	}
	res := handle(t, c, w.approveBy(w.id.Device, w.id.User, hash))
	if res.Why != "approved" {
		t.Fatalf("%q", res.Why)
	}
	eff, ran := runNext(t, c)
	if !ran || ex.calls() != 1 {
		t.Fatalf("ran=%v calls=%d", ran, ex.calls())
	}
	spec := ex.specs[0]
	if spec.Command != "make deploy" || !spec.Writable || spec.Dir != "/srv/app" || !slices.Equal(spec.Env, []string{"A=b"}) ||
		!slices.Equal(spec.Hide, []string{"/hidden"}) || !slices.Equal(spec.Expose, []string{"processes"}) || spec.Timeout != time.Minute {
		t.Fatalf("%+v", spec)
	}
	// The final status, the outputs and the history.
	final, _ := c.StatusFor(in.Entry.ID)
	st := w.open(final)
	if st.Status != protocol.StatusDone || st.Exit == nil || *st.Exit != 0 || st.Stdout == nil || st.Stderr == nil ||
		st.Stdout.Bytes != 6 || len(st.Flags) != 0 {
		t.Fatalf("%+v", st)
	}
	for ref, want := range map[*protocol.BlobRef]string{st.Stdout: "hello\n", st.Stderr: "warn\n"} {
		b, ok := c.State.Blob(ref.Blob)
		if !ok {
			t.Fatal("blob not kept")
		}
		if plain, err := b.Open(w.req.Opener()); err != nil || string(plain) != want {
			t.Fatalf("%q %v", plain, err)
		}
	}
	recs, _ := c.State.RecordsAfter(0)
	if len(recs) != 1 || recs[0].Status != protocol.StatusDone || recs[0].Review == nil || *recs[0].Review != hash ||
		!slices.Equal(recs[0].DecidedBy, []protocol.KeyID{w.id.Device.KeyID()}) || recs[0].OutputBytes != 11 ||
		!slices.Equal(recs[0].Expose, []string{"processes"}) {
		t.Fatalf("%+v", recs)
	}
	// The queue moves: the second request has its review now.
	if len(eff.Finished) != 1 || len(eff.Reviews) != 1 {
		t.Fatalf("%+v", eff)
	}
	if rv, _ := w.openReview(eff.Reviews[0], w.id.Device); rv.ID != second.Entry.ID || rv.AfterRecord != 1 {
		t.Fatalf("%+v", rv)
	}
	// A second approval of the same review is ignored.
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, hash)); !strings.HasPrefix(r.Why, "ignored") {
		t.Errorf("%q", r.Why)
	}
}

func TestNonZeroExitAndFlags(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	ex.result = sandbox.Result{Exit: 124, TimedOut: true, Truncated: true, Stdout: []byte("x")}
	in, _ := c.HandleRequest(w.request(nil))
	_, h := w.openReview(in.Reviews[0], w.id.Device)
	handle(t, c, w.approveBy(w.id.Device, w.id.User, h))
	runNext(t, c)
	st := w.open(mustFinal(t, c, in.Entry.ID))
	if st.Status != protocol.StatusDone || *st.Exit != 124 || !slices.Equal(st.Flags, []string{"truncated", "timeout"}) || st.Stderr != nil {
		t.Fatalf("%+v", st)
	}
}

func TestSandboxFailureRejects(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	ex.err = errors.New("no bwrap")
	in, _ := c.HandleRequest(w.request(nil))
	_, h := w.openReview(in.Reviews[0], w.id.Device)
	handle(t, c, w.approveBy(w.id.Device, w.id.User, h))
	runNext(t, c)
	st := w.open(mustFinal(t, c, in.Entry.ID))
	if st.Status != protocol.StatusRejected || st.Reason != "the sandbox did not start" || st.Exit != nil {
		t.Fatalf("%+v", st)
	}
}

func TestDecline(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	c, ex := w.runnerCore()
	a1, _ := c.HandleRequest(w.request(nil))
	a2, _ := c.HandleRequest(w.request(nil))
	_, h := w.openReview(a1.Reviews[0], w.id.Device)

	// A member who may approve declines: the request stops, the next one moves up.
	res := handle(t, c, w.declineBy(bob.device, bob.chain, a1.Entry.Hash))
	if res.Why != "declined" || len(res.Finished) != 1 || len(res.Reviews) != 1 {
		t.Fatalf("%+v", res)
	}
	if st := w.open(mustFinal(t, c, a1.Entry.ID)); st.Status != protocol.StatusDeclined || st.Exit != nil || st.Stdout != nil {
		t.Fatalf("%+v", st)
	}
	if rv, _ := w.openReview(res.Reviews[0], w.id.Device); rv.ID != a2.Entry.ID {
		t.Fatalf("%+v", rv)
	}
	// The record names the review and the decliner.
	recs, _ := c.State.RecordsAfter(0)
	if len(recs) != 1 || recs[0].Status != protocol.StatusDeclined || *recs[0].Review != h ||
		!slices.Equal(recs[0].DecidedBy, []protocol.KeyID{bob.device.KeyID()}) {
		t.Fatalf("%+v", recs)
	}
	// The user of the requester declines a request that waits behind another.
	a3, _ := c.HandleRequest(w.request(nil))
	res = handle(t, c, w.declineBy(w.id.Device, w.id.User, a3.Entry.Hash))
	if res.Why != "declined" || len(res.Reviews) != 0 {
		t.Fatalf("%+v", res)
	}
	// A decline of a request that is decided already is ignored.
	if r := handle(t, c, w.declineBy(w.id.Device, w.id.User, a3.Entry.Hash)); !strings.HasPrefix(r.Why, "ignored") {
		t.Errorf("%q", r.Why)
	}
	if ex.calls() != 0 {
		t.Error("a command ran")
	}
	// Someone who may not approve and is not the user cannot decline.
	w.rules.Approve.Read.Roles = []string{"nobody"}
	b1, _ := c.HandleRequest(w.requestOf(bob, nil))
	if r := handle(t, c, w.declineBy(w.id.Device, w.id.User, b1.Entry.Hash)); !strings.HasPrefix(r.Why, "ignored: this user may not decline") {
		t.Errorf("%q", r.Why)
	}
	if r := handle(t, c, w.declineBy(bob.device, bob.chain, b1.Entry.Hash)); r.Why != "declined" {
		t.Errorf("the user of the requester: %q", r.Why)
	}
}

func TestDecisionsThatAreIgnored(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	in, _ := c.HandleRequest(w.request(nil))
	c.HandleRequest(w.request(nil)) // waits behind the first
	_, h := w.openReview(in.Reviews[0], w.id.Device)
	stranger := newKey(t)
	var otherHash = protocol.Hash("sha256:" + strings.Repeat("9", 64))

	cases := map[string]protocol.Envelope{
		"a device that is not in the keyring": w.approveBy(stranger, w.id.User, h),
		"a user keyring version that does not exist": w.decide(w.id.Device, w.id.User, func(d *protocol.Decision) {
			d.User.Version = 99
		}, protocol.Decision{Approve: &h}),
		"another organization": w.decide(w.id.Device, w.id.User, func(d *protocol.Decision) {
			d.Org.Pin = otherHash
		}, protocol.Decision{Approve: &h}),
		"a newer organization version than the runner has": w.decide(w.id.Device, w.id.User, func(d *protocol.Decision) {
			d.Org.Version = 99
		}, protocol.Decision{Approve: &h}),
		"a user that is not a member": w.decide(w.id.Device, w.id.User, func(d *protocol.Decision) {
			d.User.Pin = otherHash
		}, protocol.Decision{Approve: &h}),
		"a review that does not exist":               w.approveBy(w.id.Device, w.id.User, otherHash),
		"the hash of the request, not of the review": w.approveBy(w.id.Device, w.id.User, in.Entry.Hash),
	}
	for name, e := range cases {
		if r := handle(t, c, e); !strings.HasPrefix(r.Why, "ignored") || len(r.Reviews) != 0 || len(r.Finished) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// A changed signature.
	bad := w.approveBy(w.id.Device, w.id.User, h)
	bad.Signatures[0].Sig = flipSig(bad.Signatures[0].Sig)
	if r := handle(t, c, bad); r.Why != "ignored: the signature is not valid" {
		t.Errorf("signature: %q", r.Why)
	}
	// A payload that is not a decision.
	req := w.request(nil)
	re, _ := req.OpenEnvelope(w.runner.Opener())
	if r := handle(t, c, re); !strings.HasPrefix(r.Why, "ignored") {
		t.Errorf("request as a decision: %q", r.Why)
	}
	if _, ran := runNext(t, c); ran || ex.calls() != 0 {
		t.Fatal("an ignored decision made a command run")
	}
	// The real decision still works after all this.
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, h)); r.Why != "approved" {
		t.Fatalf("%q", r.Why)
	}
}

func TestApprovalOfAWaitingRequestIsIgnored(t *testing.T) {
	// Only the review at the head of a queue can be approved. The second
	// request has no review, so no hash names it.
	w := newWorld(t)
	c, _ := w.runnerCore()
	c.HandleRequest(w.request(nil))
	second, _ := c.HandleRequest(w.request(nil))
	if len(second.Reviews) != 0 {
		t.Fatal("the second request got a review")
	}
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, second.Entry.Hash)); !strings.HasPrefix(r.Why, "ignored") {
		t.Errorf("%q", r.Why)
	}
}

func TestRemovedDeviceIsIgnored(t *testing.T) {
	w := newWorld(t)
	c, _ := w.runnerCore()
	in, _ := c.HandleRequest(w.request(nil))
	_, h := w.openReview(in.Reviews[0], w.id.Device)
	// A second device joins and signs; then the user removes it.
	extra := newKey(t)
	pub, x := extra.PublicKeys()
	v, _ := w.id.User.Propose(w.id.Device.Signer(), keyring.UserChange{Add: "device", Key: protocol.NewSigKey(pub), Enc: protocol.NewEncKey(x), Name: "phone", Proof: prove(t, extra, "device", w.id.User.Pin())})
	if err := w.id.User.Append(v); err != nil {
		t.Fatal(err)
	}
	old := w.approveBy(extra, w.id.User, h)
	v2, _ := w.id.User.Propose(w.id.Device.Signer(), keyring.UserChange{Remove: "device", Key: protocol.NewSigKey(pub)})
	if err := w.id.User.Append(v2); err != nil {
		t.Fatal(err)
	}
	if r := handle(t, c, old); r.Why != "ignored: the key is not a device of the user" && r.Why != "ignored: the device was removed" {
		t.Errorf("%q", r.Why)
	}
}

func TestTwoApprovalsAreNeeded(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	w.rules.Approve.Read.Count = 2
	c, ex := w.runnerCore()
	in, _ := c.HandleRequest(w.request(nil))
	_, h := w.openReview(in.Reviews[0], w.id.Device)

	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, h)); r.Why != "counted: more approvals are needed" {
		t.Fatalf("%q", r.Why)
	}
	// The same user again does not count twice.
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, h)); r.Why != "ignored: this user approved already" {
		t.Fatalf("%q", r.Why)
	}
	if _, ran := runNext(t, c); ran {
		t.Fatal("a command ran with one approval of two")
	}
	if r := handle(t, c, w.approveBy(bob.device, bob.chain, h)); r.Why != "approved" {
		t.Fatalf("%q", r.Why)
	}
	runNext(t, c)
	recs, _ := c.State.RecordsAfter(0)
	if ex.calls() != 1 || len(recs) != 1 || len(recs[0].DecidedBy) != 2 {
		t.Fatalf("calls %d, records %+v", ex.calls(), recs)
	}
}

func TestExpiredReviewMakesANewOne(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	now := w.now
	c.Now = func() time.Time { return now }
	in, _ := c.HandleRequest(w.request(nil))
	_, h1 := w.openReview(in.Reviews[0], w.id.Device)

	now = w.now.Add(61 * time.Minute) // by the clock of the runner
	res := handle(t, c, w.approveBy(w.id.Device, w.id.User, h1))
	if len(res.Reviews) != 1 || !strings.Contains(res.Why, "expired") {
		t.Fatalf("%+v", res)
	}
	rv2, h2 := w.openReview(res.Reviews[0], w.id.Device)
	if h2 == h1 || !rv2.Expires.After(now) {
		t.Fatalf("the new review is not new: %+v", rv2)
	}
	// The old review no longer exists for decisions.
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, h1)); !strings.HasPrefix(r.Why, "ignored") {
		t.Errorf("%q", r.Why)
	}
	if r := handle(t, c, w.approveBy(w.id.Device, w.id.User, h2)); r.Why != "approved" {
		t.Fatalf("%q", r.Why)
	}
	runNext(t, c)
	if ex.calls() != 1 {
		t.Fatalf("calls %d", ex.calls())
	}
	// A review can also expire while the approval waits for its turn to run.
	in2, _ := c.HandleRequest(w.request(nil))
	_, h3 := w.openReview(in2.Reviews[0], w.id.Device)
	handle(t, c, w.approveBy(w.id.Device, w.id.User, h3))
	now = now.Add(2 * time.Hour)
	eff, ran := runNext(t, c)
	if !ran || ex.calls() != 1 || len(eff.Reviews) != 1 {
		t.Fatalf("ran=%v calls=%d %+v", ran, ex.calls(), eff)
	}
}

func TestStateChangedAfterTheReview(t *testing.T) {
	// Alice and bob have requests at the heads of two queues. Alice's command
	// runs. Bob's review is old: his approval does not count, and he decides again.
	w := newWorld(t)
	bob := w.addMember("bob")
	c, ex := w.runnerCore()
	a, _ := c.HandleRequest(w.request(func(r *protocol.Request) { r.Command = "alice" }))
	b, _ := c.HandleRequest(w.requestOf(bob, func(r *protocol.Request) { r.Command = "bob" }))
	_, ha := w.openReview(a.Reviews[0], w.id.Device)
	_, hb := w.openReview(b.Reviews[0], w.id.Device)

	handle(t, c, w.approveBy(w.id.Device, w.id.User, hb)) // bob's request is approved first, and waits
	handle(t, c, w.approveBy(w.id.Device, w.id.User, ha))
	// Alice runs first: pins order decides between queues, so check what ran.
	runNext(t, c)
	first := ex.specs[0].Command
	eff, ran := runNext(t, c)
	if !ran || ex.calls() != 1 || len(eff.Reviews) != 1 {
		t.Fatalf("the second command must not run on an old review: ran=%v calls=%d eff=%+v", ran, ex.calls(), eff)
	}
	rv, h2 := w.openReview(eff.Reviews[0], w.id.Device)
	if rv.Command == first || rv.AfterRecord != 1 {
		t.Fatalf("%+v", rv)
	}
	// The old approval is void: nothing runs until a new decision comes.
	if _, ran := runNext(t, c); ran {
		t.Fatal("ran with no new approval")
	}
	handle(t, c, w.approveBy(w.id.Device, w.id.User, h2))
	runNext(t, c)
	if ex.calls() != 2 || ex.specs[1].Command == first {
		t.Fatalf("calls %d", ex.calls())
	}
}

func TestOneCommandAtATime(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	c, ex := w.runnerCore()
	ex.block = make(chan struct{})
	ex.entered = make(chan struct{}, 2)
	a, _ := c.HandleRequest(w.request(nil))
	b, _ := c.HandleRequest(w.requestOf(bob, nil))
	_, ha := w.openReview(a.Reviews[0], w.id.Device)
	_, hb := w.openReview(b.Reviews[0], w.id.Device)
	handle(t, c, w.approveBy(w.id.Device, w.id.User, ha))
	handle(t, c, w.approveBy(w.id.Device, w.id.User, hb))

	done := make(chan struct{})
	go func() { runNext(t, c); close(done) }()
	<-ex.entered
	// While one command runs, a second RunNext does nothing, and a decline of
	// the running request is ignored.
	if _, ran := runNext(t, c); ran {
		t.Fatal("two commands run at the same time")
	}
	running := a.Entry.Hash
	if ex.specs[0].Command == "ls" && c.itemByRequest(b.Entry.Hash).Running {
		running = b.Entry.Hash
	}
	if r := handle(t, c, w.declineBy(w.id.Device, w.id.User, running)); !strings.Contains(r.Why, "runs already") {
		t.Errorf("decline of a running command: %q", r.Why)
	}
	close(ex.block)
	<-done
	// The second command was approved before the first one ran, so its review is
	// old (design 6.2): the runner asks again instead of running it.
	eff, ran := runNext(t, c)
	if !ran || ex.calls() != 1 || len(eff.Reviews) != 1 {
		t.Fatalf("ran=%v calls=%d %+v", ran, ex.calls(), eff)
	}
	_, h2 := w.openReview(eff.Reviews[0], w.id.Device)
	handle(t, c, w.approveBy(w.id.Device, w.id.User, h2))
	if _, ran := runNext(t, c); !ran || ex.calls() != 2 {
		t.Fatalf("the second command did not run after the new approval: calls %d", ex.calls())
	}
}

func TestWaitingAsker(t *testing.T) {
	// StatusFor has no final status for an open request.
	w := newWorld(t)
	c, _ := w.runnerCore()
	in, _ := c.HandleRequest(w.request(nil))
	if got, err := c.StatusFor(in.Entry.ID); err != nil || got != nil {
		t.Fatalf("%v %v", got, err)
	}
}
