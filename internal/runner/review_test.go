package runner

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// openReview opens a sealed review as a device does, and checks the signature
// of the runner.
func (w *world) openReview(s *protocol.Sealed, device *store.KeyPair) (*protocol.Review, protocol.Hash) {
	w.t.Helper()
	if s.Type != protocol.SealedReview || s.Env != "dev" {
		w.t.Fatalf("not a review of dev: %s %s", s.Type, s.Env)
	}
	env, err := s.OpenEnvelope(device.Opener())
	if err != nil {
		w.t.Fatal(err)
	}
	pub, _ := w.runner.PublicKeys()
	var rv protocol.Review
	if _, err := env.Open(&rv, func(k protocol.KeyID) (ed25519.PublicKey, bool) {
		return pub, k == w.runner.KeyID()
	}); err != nil {
		w.t.Fatal(err)
	}
	h, _ := env.Hash()
	return &rv, h
}

func (w *world) coreAt(t time.Time) *Core {
	c := w.core(privateDir(w.t))
	c.Now = func() time.Time { return t }
	c.Place = Place{Host: "laptop", User: "chmd", Dir: "/srv/app"}
	return c
}

func TestHeadOfAQueueGetsAReview(t *testing.T) {
	w := newWorld(t)
	c := w.coreAt(w.now)
	in, err := c.HandleRequest(w.request(func(r *protocol.Request) {
		r.Command, r.Label = "kubectl get pods", "check"
		r.Expose = []string{"processes"}
	}))
	if err != nil || len(in.Reviews) != 1 {
		t.Fatalf("%v %+v", err, in)
	}
	rv, hash := w.openReview(in.Reviews[0], w.id.Device)
	if rv.ID != "dev:1" || rv.Request != in.Entry.Hash || rv.Env != "dev" || rv.Command != "kubectl get pods" ||
		rv.Mode != protocol.ModeRead || !slices.Equal(rv.Expose, []string{"processes"}) {
		t.Fatalf("%+v", rv)
	}
	if !slices.Equal(rv.To, []protocol.KeyID{w.id.Device.KeyID()}) {
		t.Errorf("to: %v", rv.To)
	}
	if rv.Requester.Key != w.req.KeyID() || rv.Requester.Name != "sandbox" || rv.Requester.UserName != "alice" ||
		!slices.Equal(rv.Requester.Roles, []string{"admin"}) || rv.Requester.User != w.id.User.Pin() {
		t.Errorf("requester: %+v", rv.Requester)
	}
	if rv.Eligible || !slices.Equal(rv.Reasons, []string{"no advisor"}) || rv.Advisor != nil || rv.Diff != nil || rv.History != nil {
		t.Errorf("eligibility: %+v", rv)
	}
	if rv.Policy != 1 || rv.Org.Pin != w.id.Org.Pin() || rv.AfterRecord != 0 {
		t.Errorf("refs: %+v", rv)
	}
	if want := w.now.UTC().Add(time.Hour).Truncate(time.Second); !rv.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", rv.Expires, want)
	}
	facts := map[string]string{}
	for _, f := range rv.Facts {
		facts[f.Group+"/"+f.Name] = f.Value
	}
	for k, want := range map[string]string{"location/host": "laptop", "location/user": "chmd", "location/directory": "/srv/app",
		"enforcement/file system": "read-only", "enforcement/host processes": "visible",
		"enforcement/devices": "none", "policy/version": "1", "policy/approvals needed": "1"} {
		if facts[k] != want {
			t.Errorf("fact %s = %q, want %q", k, facts[k], want)
		}
	}
	if hash == "" {
		t.Error("no hash")
	}
	// Only the devices in `to` can open it.
	if _, err := in.Reviews[0].OpenEnvelope(w.req.Opener()); err == nil {
		t.Error("a requester opened a review")
	}
	// A device gets the reviews at the heads when it asks.
	if heads := c.Heads(); len(heads) != 1 || heads[0] != in.Reviews[0] {
		t.Errorf("heads: %v", heads)
	}
}

func TestOneQueueForEachUser(t *testing.T) {
	w := newWorld(t)
	bob := w.addMember("bob")
	c := w.coreAt(w.now)

	a1, _ := c.HandleRequest(w.request(nil))
	a2, _ := c.HandleRequest(w.request(nil))
	b1, _ := c.HandleRequest(w.requestOf(bob, nil))
	if len(a1.Reviews) != 1 || len(a2.Reviews) != 0 {
		t.Fatalf("alice: %d and %d reviews; the second request waits behind the first", len(a1.Reviews), len(a2.Reviews))
	}
	if len(b1.Reviews) != 1 {
		t.Fatalf("a request of bob waits for the requests of alice: %d reviews", len(b1.Reviews))
	}
	// Both approvers get both reviews: each one is admin.
	rv, _ := w.openReview(b1.Reviews[0], bob.device)
	if rv.Requester.UserName != "bob" || len(rv.To) != 2 {
		t.Errorf("%+v", rv)
	}
	if rv2, _ := w.openReview(b1.Reviews[0], w.id.Device); rv2.ID != rv.ID {
		t.Error("the devices of alice and bob get the same review")
	}
	if heads := c.Heads(); len(heads) != 2 {
		t.Errorf("heads: %d", len(heads))
	}
	if a2.Entry.ID != "dev:2" || b1.Entry.ID != "dev:3" {
		t.Errorf("IDs: %s %s", a2.Entry.ID, b1.Entry.ID)
	}
}

func TestEligibilityReasons(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		name   string
		mutate func(*protocol.Request)
		want   []string
	}{
		{"plain", nil, []string{"no advisor"}},
		{"irreversible", func(r *protocol.Request) { r.Mode = protocol.ModeIrreversible },
			[]string{"the mode is irreversible", "no advisor"}},
		{"a device", func(r *protocol.Request) { r.Expose = []string{"device:/dev/sda"} },
			[]string{"exposes a device", "no advisor"}},
		{"processes only", func(r *protocol.Request) { r.Expose = []string{"processes"} }, []string{"no advisor"}},
		{"sudo", func(r *protocol.Request) { r.Command = "sudo systemctl restart x" },
			[]string{"the command is on the always-ask list", "no advisor"}},
		{"sudo in a pipe", func(r *protocol.Request) { r.Command = "echo y|sudo tee /x" },
			[]string{"the command is on the always-ask list", "no advisor"}},
		{"a word that contains sudo", func(r *protocol.Request) { r.Command = "pseudo-sudoku" }, []string{"no advisor"}},
		{"two words", func(r *protocol.Request) { r.Command = "boltctl authorize abc" },
			[]string{"the command is on the always-ask list", "no advisor"}},
		{"the first word only", func(r *protocol.Request) { r.Command = "boltctl list" }, []string{"no advisor"}},
	}
	for _, tc := range cases {
		c := w.coreAt(w.now)
		in, err := c.HandleRequest(w.request(tc.mutate))
		if err != nil || len(in.Reviews) != 1 {
			t.Errorf("%s: %v %+v", tc.name, err, in)
			continue
		}
		rv, _ := w.openReview(in.Reviews[0], w.id.Device)
		if rv.Eligible || !slices.Equal(rv.Reasons, tc.want) {
			t.Errorf("%s: reasons %v, want %v", tc.name, rv.Reasons, tc.want)
		}
	}
	// The always-ask list of the policy adds to the built-in list.
	w.rules.AlwaysAsk = []string{"terraform apply"}
	c := w.coreAt(w.now)
	in, _ := c.HandleRequest(w.request(func(r *protocol.Request) { r.Command = "cd x && terraform apply -auto-approve" }))
	rv, _ := w.openReview(in.Reviews[0], w.id.Device)
	if !strings.Contains(strings.Join(rv.Reasons, "|"), "always-ask") {
		t.Errorf("the policy entry did not count: %v", rv.Reasons)
	}
}

func TestTheUserOfTheRequesterGetsTheReviewEvenIfThePolicyNamesNoApprover(t *testing.T) {
	w := newWorld(t)
	c := w.coreAt(w.now)
	w.rules.Approve.Write.Roles = []string{"nobody"}
	in, err := c.HandleRequest(w.request(func(r *protocol.Request) { r.Mode = protocol.ModeWrite }))
	if err != nil || len(in.Reviews) != 1 {
		t.Fatalf("%v %+v", err, in)
	}
}

// noDevices is a Keyrings that cannot read any user keyring: nobody can get a review.
type noDevices struct{ testKeys }

func (noDevices) UserLatest(protocol.Hash) (*keyring.UserState, error) {
	return nil, keyring.ErrUnknownUser
}

func TestNoApproverRejectsAndTheNextRequestMoves(t *testing.T) {
	w := newWorld(t)
	c := w.coreAt(w.now)
	c.Keys = noDevices{testKeys{w}}
	in, err := c.HandleRequest(w.request(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Reviews) != 0 || len(in.Finished) != 1 || len(in.Answers) != 1 {
		t.Fatalf("%+v", in)
	}
	got, _ := c.StatusFor("dev:1")
	if st := w.open(got); st.Status != protocol.StatusRejected || st.Reason != "no approver" {
		t.Fatalf("%+v", st)
	}
	if len(c.Heads()) != 0 {
		t.Error("a rejected request stays in the queue")
	}
	// The next request of the user is not blocked by the rejected one.
	c.Keys = testKeys{w}
	in2, _ := c.HandleRequest(w.request(nil))
	if len(in2.Reviews) != 1 {
		t.Fatalf("the next request got no review: %+v", in2)
	}
}

func TestReviewAndRecordOfRejection(t *testing.T) {
	w := newWorld(t)
	c := w.coreAt(w.now)
	in, _ := c.HandleRequest(w.request(func(r *protocol.Request) { r.Secrets = []string{".env"} }))
	if len(in.Finished) != 1 {
		t.Fatalf("%+v", in)
	}
	recs, err := c.State.RecordsAfter(0)
	if err != nil || len(recs) != 1 {
		t.Fatalf("records: %v %v", recs, err)
	}
	r := recs[0]
	if r.Seq != 1 || r.ID != "dev:1" || r.Status != protocol.StatusRejected || r.Command != "ls" || r.Review != nil ||
		r.Exit != nil || r.Verdict != "none" || r.Requester != w.req.KeyID() || r.User != w.id.User.Pin() {
		t.Fatalf("%+v", r)
	}
	// The next review names the last record.
	in2, _ := c.HandleRequest(w.request(nil))
	rv, _ := w.openReview(in2.Reviews[0], w.id.Device)
	if rv.AfterRecord != 1 {
		t.Errorf("after_record %d, want 1", rv.AfterRecord)
	}
	// The history survives a restart, and its numbers go on.
	c2 := w.core(c.State.dir)
	if c2.State.LastSeq() != 1 {
		t.Errorf("seq after a restart: %d", c2.State.LastSeq())
	}
}
