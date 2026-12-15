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
