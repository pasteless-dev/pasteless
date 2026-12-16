package runner

import (
	"crypto/mldsa"
	"slices"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/protocol"
)

// The output is sealed for the requester and for the devices of the user that decided, the
// record names it, and the runner keeps the sealed record to send (ADR 0057).
func TestTheDecidersReadTheOutputAndGetTheRecord(t *testing.T) {
	s := newSecretsWorld(t)
	s.ex.result = sandbox.Result{Stdout: []byte("hello\n"), Stderr: []byte("warn\n")}
	st, _, _ := s.run(t, "echo hello")
	if st.Status != protocol.StatusDone || st.Stdout == nil || st.Stderr == nil {
		t.Fatalf("%+v", st)
	}
	sealed := s.c.TakeRecord(st.ID)
	if sealed == nil || sealed.Type != protocol.SealedRecord {
		t.Fatalf("no record to send: %+v", sealed)
	}
	if s.c.TakeRecord(st.ID) != nil {
		t.Error("the record is sent once")
	}
	env, err := sealed.OpenEnvelope(s.w.id.Device.Opener())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := s.w.runner.PublicKeys()
	var rec protocol.Record
	if _, err := env.Open(&rec, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == s.w.runner.KeyID() }); err != nil {
		t.Fatal(err)
	}
	if rec.Stdout == nil || *rec.Stdout != *st.Stdout || rec.Stderr == nil || *rec.Stderr != *st.Stderr || rec.OutputBytes != 11 {
		t.Errorf("the record: %+v, the status: %+v", rec, st)
	}
	if !slices.Contains(rec.DecidedBy, s.w.id.Device.KeyID()) {
		t.Errorf("decided by %v", rec.DecidedBy)
	}
	// The device reads the blob that the status names, and the requester reads the same one.
	for _, c := range []struct {
		ref  *protocol.BlobRef
		want string
	}{{rec.Stdout, "hello\n"}, {rec.Stderr, "warn\n"}} {
		blob, ok := s.c.State.Blob(c.ref.Blob)
		if !ok {
			t.Fatal("no blob")
		}
		if got := s.blob(t, c.ref); got != c.want {
			t.Errorf("the requester reads %q, want %q", got, c.want)
		}
		b, err := blob.Open(s.w.id.Device.Opener())
		if err != nil || string(b) != c.want {
			t.Errorf("the device reads %q (%v), want %q", b, err, c.want)
		}
	}
}

// A request that was not run has a record for the deciders too, with no output.
func TestADeclinedRequestSendsARecordWithNoOutput(t *testing.T) {
	s := newSecretsWorld(t)
	in, err := s.c.HandleRequest(s.w.request(func(r *protocol.Request) { r.Command = "echo hi" }))
	if err != nil || len(in.Reviews) != 1 {
		t.Fatal(err)
	}
	rv, _ := s.w.openReview(in.Reviews[0], s.w.id.Device)
	handle(t, s.c, s.w.declineBy(s.w.id.Device, s.w.id.User, rv.Request))
	if rec := s.c.TakeRecord(in.Entry.ID); rec == nil {
		t.Error("no record for a declined request")
	}
}
