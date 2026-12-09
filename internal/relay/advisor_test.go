package relay

import (
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

func (w *world) jobFrame(ref uint64, to ...*store.KeyPair) *protocol.Frame {
	return &protocol.Frame{Ref: u(ref), Sealed: sealedTo(w.t, protocol.SealedAdviceRequest, w.env(), to...)}
}

// A second advisor in the organization of the world.
func (w *world) moreAdvisor() (*store.KeyPair, *client) {
	w.t.Helper()
	k := newKeys(w.t)
	s, x := k.PublicKeys()
	if err := w.id.AddLocalAdvisor("advisor-"+string(k.KeyID())[8:16], s, x); err != nil {
		w.t.Fatal(err)
	}
	return k, w.connect(protocol.RoleAdvisor, k, w.hello(protocol.RoleAdvisor, k))
}

// A job goes to one idle advisor with a key in `to`, with conn. The advice goes back to the runner,
// without conn (ADR 0021).
func TestJobAndAdvice(t *testing.T) {
	_, p := start(t)
	w := newWorld(t, p, "alice")
	run := w.runner()
	adv := w.advisor()
	settle()
	run.send(w.jobFrame(7, w.adv))
	job := adv.recv()
	if job.Sealed == nil || job.Sealed.Type != protocol.SealedAdviceRequest || job.Conn == nil || *job.Ref != 7 {
		t.Fatalf("%+v", job)
	}
	adv.send(&protocol.Frame{Ref: job.Ref, Conn: job.Conn, Sealed: sealedTo(t, protocol.SealedAdvice, w.env(), w.run)})
	got := run.recv()
	if got.Sealed == nil || got.Sealed.Type != protocol.SealedAdvice || got.Conn != nil || *got.Ref != 7 {
		t.Fatalf("%+v", got)
	}
}

func TestNoAdvisorAndBusy(t *testing.T) {
	_, p := start(t)
	w := newWorld(t, p, "alice")
	run := w.runner()
	// None connected.
	run.send(w.jobFrame(1, w.adv))
	run.expectError(protocol.ErrNoAdvisor)
	// One connected, with another key.
	b, other := w.moreAdvisor()
	settle()
	run.send(w.jobFrame(2, w.adv))
	run.expectError(protocol.ErrNoAdvisor)
	_ = b
	// The advisor with the key takes a job, and is busy until it sends `ready`.
	adv := w.advisor()
	settle()
	run.send(w.jobFrame(3, w.adv))
	adv.recv()
	run.send(w.jobFrame(4, w.adv))
	run.expectError(protocol.ErrBusy)
	adv.send(&protocol.Frame{Ready: &protocol.Empty{}})
	settle()
	run.send(w.jobFrame(5, w.adv))
	if j := adv.recv(); *j.Ref != 5 {
		t.Fatalf("%+v", j)
	}
	other.expectNothing()
}

// The advisor that has been idle the longest gets the job.
func TestLongestIdleAdvisor(t *testing.T) {
	_, p := start(t)
	w := newWorld(t, p, "alice")
	run := w.runner()
	first := w.advisor()
	time.Sleep(50 * time.Millisecond)
	k2, second := w.moreAdvisor()
	settle()
	run.send(w.jobFrame(1, w.adv, k2))
	first.recv()
	second.expectNothing()
	run.send(w.jobFrame(2, w.adv, k2))
	second.recv()
}

// An advisor cannot send anything to another connection but advice to a runner. Advice with a wrong
// conn is dropped.
func TestAdvisorCannotReachOthers(t *testing.T) {
	_, p := start(t)
	w := newWorld(t, p, "alice")
	run := w.runner()
	dev := w.device()
	req := w.requester()
	adv := w.advisor()
	settle()
	// conn of a device or a requester: dropped. The ids are 1 to 4 in order of connection.
	for id := uint64(1); id <= 4; id++ {
		id := id
		adv.send(&protocol.Frame{Conn: &id, Sealed: sealedTo(t, protocol.SealedAdvice, w.env(), w.run)})
	}
	dev.expectNothing()
	req.expectNothing()
	adv.expectNothing()
	// Only the runner (id 1) gets it.
	if got := run.recv(); got.Sealed.Type != protocol.SealedAdvice {
		t.Fatalf("%+v", got)
	}
	// Frames that an advisor must not send.
	adv.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedReview, w.env(), w.id.Device)})
	adv.expectError(protocol.ErrForbidden)
	adv.send(&protocol.Frame{Sealed: sealedTo(t, protocol.SealedAdviceRequest, w.env(), w.adv)})
	adv.expectError(protocol.ErrForbidden)
	// The other roles must not send a job or advice, or ready.
	for _, f := range []*protocol.Frame{{Ready: &protocol.Empty{}}, w.jobFrame(1, w.adv), {Sealed: sealedTo(t, protocol.SealedAdvice, w.env(), w.run)}} {
		req.send(f)
		req.expectError(protocol.ErrForbidden)
		dev.send(f)
		dev.expectError(protocol.ErrForbidden)
	}
}
