package relay

import (
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

func advisorHello(name string) *protocol.Hello {
	return &protocol.Hello{Protocol: []int{1}, Role: protocol.RoleAdvisor, Keys: []protocol.EncID{xid(name)}}
}

func jobFrame(t *testing.T, ref uint64, to ...string) *protocol.Frame {
	return &protocol.Frame{Ref: u(ref), Sealed: sealed(t, protocol.SealedAdviceRequest, "prod", to...)}
}

// A job goes to one idle advisor with a key in `to`, with conn. The advice goes back to the runner,
// without conn (ADR 0021).
func TestJobAndAdvice(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	adv := dial(t, p.Advisors, advisorHello("a1"))
	settle()
	run.send(jobFrame(t, 7, "a1"))
	job := adv.recv()
	if job.Sealed == nil || job.Sealed.Type != protocol.SealedAdviceRequest || job.Conn == nil || *job.Ref != 7 {
		t.Fatalf("%+v", job)
	}
	adv.send(&protocol.Frame{Ref: job.Ref, Conn: job.Conn, Sealed: sealed(t, protocol.SealedAdvice, "prod", "run")})
	got := run.recv()
	if got.Sealed == nil || got.Sealed.Type != protocol.SealedAdvice || got.Conn != nil || *got.Ref != 7 {
		t.Fatalf("%+v", got)
	}
}

func TestNoAdvisorAndBusy(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	// None connected.
	run.send(jobFrame(t, 1, "a1"))
	run.expectError(protocol.ErrNoAdvisor)
	// One connected, with another key.
	other := dial(t, p.Advisors, advisorHello("b1"))
	settle()
	run.send(jobFrame(t, 2, "a1"))
	run.expectError(protocol.ErrNoAdvisor)
	// The advisor with the key takes a job, and is busy until it sends `ready`.
	adv := dial(t, p.Advisors, advisorHello("a1"))
	settle()
	run.send(jobFrame(t, 3, "a1"))
	adv.recv()
	run.send(jobFrame(t, 4, "a1"))
	run.expectError(protocol.ErrBusy)
	adv.send(&protocol.Frame{Ready: &protocol.Empty{}})
	settle()
	run.send(jobFrame(t, 5, "a1"))
	if j := adv.recv(); *j.Ref != 5 {
		t.Fatalf("%+v", j)
	}
	other.expectNothing()
}

// The advisor that has been idle the longest gets the job.
func TestLongestIdleAdvisor(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	first := dial(t, p.Advisors, advisorHello("a1"))
	time.Sleep(50 * time.Millisecond)
	second := dial(t, p.Advisors, advisorHello("a2"))
	settle()
	run.send(jobFrame(t, 1, "a1", "a2"))
	first.recv()
	second.expectNothing()
	run.send(jobFrame(t, 2, "a1", "a2"))
	second.recv()
}

// An advisor cannot send anything to another connection but advice to a runner. Advice with a wrong
// conn is dropped.
func TestAdvisorCannotReachOthers(t *testing.T) {
	_, p := start(t)
	run := dial(t, p.Runners, runnerHello("prod"))
	dev := dial(t, p.UI, deviceHello("d1"))
	req := dial(t, p.Requesters, requesterHello())
	adv := dial(t, p.Advisors, advisorHello("a1"))
	settle()
	// conn of a device or a requester: dropped. The ids are 1 to 4 in order of connection.
	for id := uint64(1); id <= 4; id++ {
		id := id
		adv.send(&protocol.Frame{Conn: &id, Sealed: sealed(t, protocol.SealedAdvice, "prod", "run")})
	}
	dev.expectNothing()
	req.expectNothing()
	adv.expectNothing()
	// Only the runner (id 1) gets it.
	if got := run.recv(); got.Sealed.Type != protocol.SealedAdvice {
		t.Fatalf("%+v", got)
	}
	// Frames that an advisor must not send.
	adv.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedReview, "prod", "d1")})
	adv.expectError(protocol.ErrForbidden)
	adv.send(&protocol.Frame{Sealed: sealed(t, protocol.SealedAdviceRequest, "prod", "a1")})
	adv.expectError(protocol.ErrForbidden)
	// The other roles must not send a job or advice, or ready.
	for _, f := range []*protocol.Frame{{Ready: &protocol.Empty{}}, jobFrame(t, 1, "a1"), {Sealed: sealed(t, protocol.SealedAdvice, "prod", "run")}} {
		req.send(f)
		req.expectError(protocol.ErrForbidden)
		dev.send(f)
		dev.expectError(protocol.ErrForbidden)
	}
}

func TestAdvisorHello(t *testing.T) {
	_, p := start(t)
	// The role in hello is the role of the socket.
	c := dial(t, p.Advisors, deviceHello("d1"))
	c.expectError(protocol.ErrForbidden)
	c = dial(t, p.Runners, advisorHello("a1"))
	c.expectError(protocol.ErrForbidden)
}
