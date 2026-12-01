package runner

import (
	"crypto/ed25519"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

func (w *world) core(dir string) *Core {
	w.t.Helper()
	st, err := OpenState(dir, "dev")
	if err != nil {
		w.t.Fatal(err)
	}
	return &Core{Env: "dev", Key: w.runner, State: st, Verifier: w.verifier(), Keys: testKeys{w}}
}

// open opens a sealed status as the requester does, and checks the signature
// of the runner.
func (w *world) open(s *protocol.Sealed) *protocol.Status {
	w.t.Helper()
	if s.Type != protocol.SealedStatus || s.Env != "dev" {
		w.t.Fatalf("not a status of dev: %s %s", s.Type, s.Env)
	}
	env, err := s.OpenEnvelope(w.req.Opener())
	if err != nil {
		w.t.Fatal(err)
	}
	pub, _ := w.runner.PublicKeys()
	var st protocol.Status
	if _, err := env.Open(&st, func(k protocol.KeyID) (ed25519.PublicKey, bool) {
		return pub, k == w.runner.KeyID()
	}); err != nil {
		w.t.Fatal(err)
	}
	if st.To != w.req.KeyID() {
		w.t.Fatal("the status is for another requester")
	}
	return &st
}

func TestIntakeAcceptsAndQueues(t *testing.T) {
	w := newWorld(t)
	c := w.core(privateDir(t))
	s := w.request(nil)
	in, err := c.HandleRequest(s)
	if err != nil {
		t.Fatal(err)
	}
	if in.Entry == nil || in.Entry.ID != "dev:1" || !in.Fresh || len(in.Answers) != 1 || len(in.Reviews) != 1 {
		t.Fatalf("%+v", in)
	}
	st := w.open(in.Answers[0].Sealed)
	if st.Status != protocol.StatusQueued || st.ID != "dev:1" || st.Request != in.Entry.Hash ||
		st.Exit != nil || st.Org.Pin != w.id.Org.Pin() {
		t.Fatalf("%+v", st)
	}
	// The same bytes again: the same ID, a `queued` answer, and no second entry in the queue.
	again, err := c.HandleRequest(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Reviews) != 0 || again.Fresh || len(again.Answers) != 1 ||
		w.open(again.Answers[0].Sealed).ID != "dev:1" || w.open(again.Answers[0].Sealed).Status != protocol.StatusQueued {
		t.Fatalf("%+v", again)
	}
	// Another request gets the next ID.
	in2, _ := c.HandleRequest(w.request(nil))
	if in2.Entry == nil || in2.Entry.ID != "dev:2" || len(in2.Reviews) != 0 {
		t.Fatalf("the second request of a user waits behind the first: %+v", in2)
	}
}

func TestIntakeRefusesWithAnErrorFrame(t *testing.T) {
	w := newWorld(t)
	c := w.core(privateDir(t))
	in, err := c.HandleRequest(w.requestWith(newKey(t), w.runner, "dev", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Answers) != 1 || in.Answers[0].Error == nil || in.Answers[0].Error.Code != protocol.ErrUnknownKey ||
		len(in.Reviews) != 0 || in.Entry != nil {
		t.Fatalf("%+v", in)
	}
	if fr := in.Answers[0].Frame(); fr.Error == nil || fr.Validate() != nil {
		t.Errorf("the frame is not valid: %v", fr.Validate())
	}
	if len(c.State.Open()) != 0 {
		t.Error("a refused request was kept")
	}
}

func TestIntakeRejectsWithAnIDAndAFinalStatus(t *testing.T) {
	w := newWorld(t)
	c := w.core(privateDir(t))
	s := w.request(func(r *protocol.Request) { r.Expose = []string{"device:/dev/nope"} })
	in, err := c.HandleRequest(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Reviews) != 0 || len(in.Answers) != 2 || len(in.Finished) != 1 {
		t.Fatalf("%+v", in)
	}
	if q := w.open(in.Answers[0].Sealed); q.Status != protocol.StatusQueued || q.ID != "dev:1" {
		t.Fatalf("first answer: %+v", q)
	}
	f := w.open(in.Answers[1].Sealed)
	if f.Status != protocol.StatusRejected || f.Reason != "device not found" || f.ID != "dev:1" || f.Exit != nil {
		t.Fatalf("final: %+v", f)
	}
	// Asked again, also after a restart: the final status only.
	dir := c.State.dir
	c2 := w.core(dir)
	again, err := c2.HandleRequest(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Answers) != 1 || w.open(again.Answers[0].Sealed).Status != protocol.StatusRejected || len(again.Reviews) != 0 {
		t.Fatalf("%+v", again)
	}
	if got, err := c2.StatusFor("dev:1"); err != nil || got == nil {
		t.Fatalf("StatusFor: %v %v", got, err)
	}
	if _, err := c2.StatusFor("dev:9"); err != ErrUnknownID {
		t.Fatalf("unknown ID: %v", err)
	}
}

func TestFinishOnlyOnce(t *testing.T) {
	w := newWorld(t)
	c := w.core(privateDir(t))
	in, _ := c.HandleRequest(w.request(nil))
	exit := 0
	first, ok, err := c.Finish(in.Entry, protocol.Status{Status: protocol.StatusDone, Exit: &exit})
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	second, ok, err := c.Finish(in.Entry, protocol.Status{Status: protocol.StatusDeclined})
	if err != nil || ok || second != first {
		t.Fatalf("a second final status: %v %v", ok, err)
	}
	if st := w.open(first); st.Status != protocol.StatusDone || st.Exit == nil || *st.Exit != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestIgnoreOpenAtStart(t *testing.T) {
	w := newWorld(t)
	dir := privateDir(t)
	c := w.core(dir)
	a, _ := c.HandleRequest(w.request(nil))
	b, _ := c.HandleRequest(w.request(nil))
	exit := 0
	c.Finish(a.Entry, protocol.Status{Status: protocol.StatusDone, Exit: &exit})

	// The runner stops and starts again.
	c2 := w.core(dir)
	open, err := c2.IgnoreOpen()
	if err != nil || len(open) != 1 || open[0].ID != b.Entry.ID {
		t.Fatalf("%+v %v", open, err)
	}
	got, _ := c2.StatusFor(b.Entry.ID)
	if st := w.open(got); st.Status != protocol.StatusIgnored || st.Exit != nil {
		t.Fatalf("%+v", st)
	}
	if st := w.open(mustFinal(t, c2, a.Entry.ID)); st.Status != protocol.StatusDone {
		t.Fatalf("the finished request changed: %+v", st)
	}
	if more, _ := c2.IgnoreOpen(); len(more) != 0 {
		t.Error("a second start ignored more requests")
	}
}

func mustFinal(t *testing.T, c *Core, id string) *protocol.Sealed {
	t.Helper()
	s, err := c.StatusFor(id)
	if err != nil || s == nil {
		t.Fatalf("%s: %v", id, err)
	}
	return s
}
