package approval

import (
	"bufio"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// secondLink gives the UI of the harness a second link. The frames that the UI sends on it arrive
// in the channel.
func (h *tuiHarness) secondLink() (*link, chan *protocol.Frame) {
	h.t.Helper()
	server, client := net.Pipe()
	h.t.Cleanup(func() { server.Close(); client.Close() })
	got := make(chan *protocol.Frame, 16)
	go func() {
		br := bufio.NewReaderSize(server, 64<<10)
		for {
			line, err := protocol.ReadLine(br)
			if err != nil {
				return
			}
			if f, err := protocol.ParseFrame(line); err == nil {
				got <- f
			}
		}
	}()
	l := &link{nc: client, org: h.m.u.id.Org.Pin()}
	h.m.u.links = append(h.m.u.links, l)
	return l, got
}

// A runner is on one relay (ADR 0055). The decision goes back on the link of its review, and on no
// other link. When that link is down, the decision fails, and the review stays.
func TestTheDecisionGoesBackOnTheLinkOfTheReview(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	review := func(n int, command string) *protocol.Sealed {
		return h.w.review(h.w.runner, h.w.dev, []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
			rv.ID = h.w.dev + ":" + strconv.Itoa(n)
			rv.Expires = h.now.Add(time.Hour)
			rv.Command = command
		})
	}
	h.update(h.frame(&protocol.Frame{Sealed: review(1, "first")}))
	h.update(frameMsg{&protocol.Frame{Sealed: review(2, "second")}, l2})
	h.update(h.frame(&protocol.Frame{Sealed: review(3, "third")}))
	h.frames()

	h.key("a") // the first review came on the first link
	if fs := h.frames(); len(fs) != 1 || h.decision(fs[0]).Approve == nil {
		t.Fatalf("the decision did not go on the link of the review: %+v", fs)
	}
	select {
	case f := <-got2:
		t.Fatalf("the decision went on the other link too: %+v", f)
	case <-time.After(100 * time.Millisecond):
	}

	h.key("a") // the second review came on the second link
	select {
	case f := <-got2:
		if f.Decision == nil {
			t.Fatalf("%+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the decision did not go on the link of the review")
	}
	if fs := h.frames(); len(fs) != 0 {
		t.Fatalf("the decision went on the first link too: %+v", fs)
	}

	// The link of the third review goes down: the decision fails, and the other link gets nothing.
	h.link.wmu.Lock()
	h.link.nc = nil
	h.link.wmu.Unlock()
	h.key("a")
	if !strings.Contains(h.m.notice, "I could not send the decision") || len(h.m.reviews) != 1 {
		t.Errorf("notice %q, %d reviews", h.m.notice, len(h.m.reviews))
	}
	select {
	case f := <-got2:
		t.Fatalf("the decision went on the other link: %+v", f)
	case <-time.After(100 * time.Millisecond):
	}
}

// A runner is on one relay (ADR 0055). The UI shows the runners of every link, and asks each one
// for its reviews on the link where it is online.
func TestOnlineThroughTwoLinks(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}))
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"prod"}}}, l2})
	want := []string{h.w.dev, "prod"}
	sort.Strings(want)
	if !slices.Equal(h.m.online, want) {
		t.Fatalf("online %q, want %q", h.m.online, want)
	}
	for _, f := range h.frames() {
		if f.Watch == nil || f.Watch.Env != h.w.dev {
			t.Errorf("the first link got %+v: it must get only the watch of %s", f, h.w.dev)
		}
	}
	select {
	case f := <-got2:
		if f.Watch == nil || f.Watch.Env != "prod" {
			t.Fatalf("the second link got %+v: it must get only the watch of prod", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the UI did not watch the runner of the second link")
	}
	// The second link says that nobody is online: the runners of the first link stay.
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{}}, l2})
	if len(h.m.online) != 1 || h.m.online[0] != h.w.dev {
		t.Errorf("online %v", h.m.online)
	}
}

// A frame of the keyring of an organization goes on the links of this organization only (ADR 0053).
// The UI knows the keyring of the personal organization only.
func TestAnOrganizationFrameGoesOnItsLinks(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	other := protocol.HashOf(protocol.TypeJob, []byte("other"))
	l2.org = other
	f := protocol.ChainFrames(h.w.id.Org.Pin(), 1, h.w.id.Org.Envelopes())[0]
	if err := h.m.u.broadcastOrg(h.w.id.Org.Pin())(f); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got2:
		t.Error("a frame of the personal organization went on a link of another organization")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := h.m.u.chainOf(h.w.id, l2); err == nil {
		t.Error("the UI has no chain for a shared organization")
	}
	if c, err := h.m.u.chainOf(h.w.id, h.link); err != nil || c != h.w.id.Org {
		t.Errorf("the personal chain: %v", err)
	}
}

// A review that comes on the link of a shared organization is checked with the chain of that organization,
// and the decision names it and goes back on the link (ADR 0053). The personal chain does not list the runner.
func TestAReviewOfASharedOrganization(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	id := h.w.id
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	shared, err := keyring.NewOrgChain(v1, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := keyring.Prove(rk.Signer(), "runner", shared.Pin())
	if err != nil {
		t.Fatal(err)
	}
	v2, err := shared.Propose(id.Device.Signer(), id.UserRef(),
		keyring.OrgChange{Add: "runner", Key: rk.SigKey(), Enc: rk.EncKey(), Name: "prod", Proof: proof})
	if err != nil || shared.Append(v2, id.Lookup) != nil {
		t.Fatal(err)
	}
	l2.org = shared.Pin()
	h.m.u.shared = map[protocol.Hash]*keyring.OrgChain{shared.Pin(): shared}
	env := string(rk.KeyID())
	review := h.w.review(rk, env, []protocol.KeyID{id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Org = protocol.KeyringRef{Pin: shared.Pin(), Version: shared.Version()}
		rv.Expires = h.now.Add(time.Hour)
	})

	h.update(h.frame(&protocol.Frame{Sealed: review})) // on the personal link: the runner is not in its keyring
	if len(h.m.reviews) != 0 || !strings.Contains(h.m.notice, "ignored a review") {
		t.Fatalf("a review of a shared runner on the personal link: %d reviews, notice %q", len(h.m.reviews), h.m.notice)
	}
	h.update(frameMsg{&protocol.Frame{Sealed: review}, l2})
	if len(h.m.reviews) != 1 || h.m.reviews[0].Name != "prod" || h.m.reviews[0].from != l2 {
		t.Fatalf("%d reviews", len(h.m.reviews))
	}
	h.m.active = env // the runner of the harness is online too, and the keys of two runners sort at random
	if got := h.m.titleOf(env); got != "prod" {
		t.Errorf("the title of a shared runner is %q", got)
	}
	h.key("a")
	select {
	case f := <-got2:
		if d := h.decision(f); f.Decision == nil || d.Approve == nil || d.Org.Pin != shared.Pin() || d.Org.Version != shared.Version() {
			t.Errorf("%+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("the decision did not go on the link of the review: notice %q, %d reviews", h.m.notice, len(h.m.reviews))
	}
}
