package approval

import (
	"bufio"
	"net"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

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
	l := &link{nc: client}
	h.m.u.links = append(h.m.u.links, l)
	return l, got
}

// A review that comes through two relays is one review. The decision goes back on the relay
// where the review came first. When that link is down, it goes on the other one (ADR 0054).
func TestTheSameReviewThroughTwoLinks(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	s := h.w.review(h.w.runner, h.w.dev, []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Expires = h.now.Add(time.Hour)
		rv.Command = "first"
	})
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.update(frameMsg{&protocol.Frame{Sealed: s}, l2}) // the same bytes, through the other relay
	if len(h.m.reviews) != 1 || h.m.reviews[0].from != h.link {
		t.Fatalf("the reviews: %+v", h.m.reviews)
	}
	if strings.Contains(h.m.notice, "new review") {
		t.Errorf("the UI says that the review is new: %q", h.m.notice)
	}
	h.frames()

	h.key("a")
	if fs := h.frames(); len(fs) != 1 || h.decision(fs[0]).Approve == nil {
		t.Fatalf("the decision did not go on the link of the review: %+v", fs)
	}
	select {
	case f := <-got2:
		t.Fatalf("the decision went on the other link too: %+v", f)
	case <-time.After(100 * time.Millisecond):
	}

	// The link of the review goes down: the decision of the next review goes on the other link.
	h.review(func(rv *protocol.Review) { rv.ID, rv.Command = h.w.dev+":2", "second" })
	h.frames()
	h.link.wmu.Lock()
	h.link.nc = nil
	h.link.wmu.Unlock()
	h.key("a")
	select {
	case f := <-got2:
		if f.Decision == nil {
			t.Fatalf("%+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the decision did not go on the other link")
	}
}

// A runner that is online on two relays is watched on each of them, and it is one runner.
func TestOnlineThroughTwoLinks(t *testing.T) {
	h := newTUIHarness(t)
	l2, got2 := h.secondLink()
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev, "prod"}}}, l2})
	want := []string{h.w.dev, "prod"}
	sort.Strings(want)
	if !slices.Equal(h.m.online, want) {
		t.Fatalf("online %q, want %q", h.m.online, want)
	}
	time.Sleep(50 * time.Millisecond)
	n := 0
	for len(got2) > 0 {
		if f := <-got2; f.Watch != nil {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the UI sent %d watch frames on the link that says that two runners are online", n)
	}
	// The first link says that only dev is online: the list is the union of the two.
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}))
	if len(h.m.online) != 2 {
		t.Errorf("online %v", h.m.online)
	}
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{}}, l2})
	if len(h.m.online) != 1 || h.m.online[0] != h.w.dev {
		t.Errorf("online %v", h.m.online)
	}
}
