package runner

import (
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// fakeAdvisors is the connection of the runner to the advisors, with one advisor behind it.
type fakeAdvisors struct {
	t     *testing.T
	w     *world
	adv   *store.KeyPair
	mu    sync.Mutex
	calls int
	// busy is the number of `busy` answers before the advice. block makes Ask wait for the context.
	busy  int
	block bool
	// mutate changes the answer: it gets the job hash and returns the hash that the advice names.
	hash func(protocol.Hash) protocol.Hash
	// signer signs the advice. nil: the advisor.
	signer *store.KeyPair
}

func (f *fakeAdvisors) Ask(ctx context.Context, job *protocol.Sealed) (*protocol.Sealed, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if n <= f.busy {
		return nil, ErrBusy
	}
	env, err := job.OpenEnvelope(f.adv.Opener())
	if err != nil {
		f.t.Fatalf("the advisor cannot open the job: %v", err)
	}
	var j protocol.Job
	pub, _ := f.w.runner.PublicKeys()
	if _, err := env.Open(&j, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == f.w.runner.KeyID() }); err != nil {
		f.t.Fatalf("the job does not verify: %v", err)
	}
	if j.Command != "kubectl get pods" || j.ID != "dev:1" {
		f.t.Errorf("the job: %+v", j)
	}
	h, _ := env.Hash()
	if f.hash != nil {
		h = f.hash(h)
	}
	signer := f.adv
	if f.signer != nil {
		signer = f.signer
	}
	signed, err := protocol.SignMessage(&protocol.AdviceAnswer{Job: h, Advice: protocol.Advice{Name: "fake", Recommendation: "accept",
		Strength: "strong", ModeCorrect: true, ModeStrength: "strong", Explanation: "fine"}}, signer.Signer())
	if err != nil {
		f.t.Fatal(err)
	}
	_, rx := f.w.runner.PublicKeys()
	return protocol.SealEnvelope(protocol.SealedAdvice, "dev", []hpke.PublicKey{rx}, signed)
}

func (w *world) withAdvisor(inKeyring bool) (*Core, *fakeAdvisors) {
	w.t.Helper()
	adv, err := store.NewKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	pub, x := adv.PublicKeys()
	if inKeyring {
		if err := w.id.AddLocalAdvisor("gpu-box", pub, x); err != nil {
			w.t.Fatal(err)
		}
	}
	c := w.coreAt(w.now)
	f := &fakeAdvisors{t: w.t, w: w, adv: adv}
	c.SetAdvisors(f)
	return c, f
}

func (w *world) askForReview(c *Core) *Intake {
	w.t.Helper()
	in, err := c.HandleRequest(w.request(func(r *protocol.Request) { r.Command, r.Why = "kubectl get pods", "check the pods" }))
	if err != nil {
		w.t.Fatal(err)
	}
	return in
}

// The runner sends a job, checks the signature of the advisor, and puts the advice and the key of the advisor in
// the review and in the record.
func TestReviewHasTheAdviceOfAnAdvisor(t *testing.T) {
	w := newWorld(t)
	c, f := w.withAdvisor(true)
	in := w.askForReview(c)
	if len(in.Reviews) != 1 {
		t.Fatalf("%d reviews", len(in.Reviews))
	}
	rv, _ := w.openReview(in.Reviews[0], w.id.Device)
	if rv.Advice == nil || rv.Advice.Name != "fake" || rv.Origin != protocol.OriginAdvisor || rv.Advisor != f.adv.KeyID() {
		t.Fatalf("%+v %v", rv.Advice, rv.Advisor)
	}
}

// After `busy`, the runner sends the job again (1 second each time, 5 times at most).
func TestBusyIsRetried(t *testing.T) {
	w := newWorld(t)
	c, f := w.withAdvisor(true)
	f.busy = 1
	start := time.Now()
	in := w.askForReview(c)
	rv, _ := w.openReview(in.Reviews[0], w.id.Device)
	if rv.Advice == nil || f.calls != 2 || time.Since(start) < busyPause {
		t.Errorf("%v %d %v", rv.Advice, f.calls, time.Since(start))
	}
}

// Every other end gives a review with no advice, and the record says why.
func TestNoAdviceReasons(t *testing.T) {
	cases := map[string]struct {
		set  func(*world, *Core, *fakeAdvisors)
		want string
	}{
		"no advisor in the keyring": {func(w *world, c *Core, f *fakeAdvisors) {}, protocol.NoAdviceNoAdvisor},
		"no connection":             {func(w *world, c *Core, f *fakeAdvisors) { c.SetAdvisors(nil) }, protocol.NoAdviceNoAdvisor},
		"timeout": {func(w *world, c *Core, f *fakeAdvisors) {
			f.block = true
			c.AdviceTimeout = 200 * time.Millisecond
		}, protocol.NoAdviceTimeout},
		"advice for another job": {func(w *world, c *Core, f *fakeAdvisors) {
			f.hash = func(protocol.Hash) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat("1", 64)) }
		}, protocol.NoAdviceBadOutput},
		"signed by a key that is no advisor": {func(w *world, c *Core, f *fakeAdvisors) {
			f.signer = w.req
		}, protocol.NoAdviceBadOutput},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c, f := w.withAdvisor(name != "no advisor in the keyring")
			tc.set(w, c, f)
			in := w.askForReview(c)
			if len(in.Reviews) != 1 {
				t.Fatalf("%d reviews", len(in.Reviews))
			}
			rv, _ := w.openReview(in.Reviews[0], w.id.Device)
			if rv.Advice != nil || rv.Origin != "" {
				t.Fatalf("advice: %+v", rv.Advice)
			}
			if got := c.queues[w.id.User.Pin()][0].Review.NoAdvice; got != tc.want {
				t.Errorf("reason %q, want %q", got, tc.want)
			}
		})
	}
}

// The requester gets `queued` before the runner waits for the advice: Accept returns the answer at once,
// and Enqueue waits.
func TestQueuedComesBeforeTheAdvice(t *testing.T) {
	w := newWorld(t)
	c, f := w.withAdvisor(true)
	f.block = true
	c.AdviceTimeout = 400 * time.Millisecond
	in, err := c.Accept(w.request(func(r *protocol.Request) { r.Command, r.Why = "kubectl get pods", "check the pods" }))
	if err != nil || len(in.Answers) != 1 || in.Answers[0].Sealed == nil || len(in.Reviews) != 0 {
		t.Fatalf("%+v %v", in, err)
	}
	if st := w.open(in.Answers[0].Sealed); st.Status != protocol.StatusQueued {
		t.Fatalf("%s", st.Status)
	}
	start := time.Now()
	if err := c.Enqueue(in); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 300*time.Millisecond || len(in.Reviews) != 1 {
		t.Errorf("%v, %d reviews", time.Since(start), len(in.Reviews))
	}
}
