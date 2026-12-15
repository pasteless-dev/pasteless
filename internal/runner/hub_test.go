package runner

import (
	"bufio"
	"context"
	"crypto/hpke"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// relayStub plays the relay of one session of a hub: it answers each job with the answer in its
// script, and counts the jobs.
type relayStub struct {
	s     *session
	jobs  int
	reply func(ref uint64) *protocol.Frame
}

func newStubSession(t *testing.T, h *Hub, rank int, reply func(ref uint64) *protocol.Frame) *relayStub {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := &Loop{Hub: h, Rank: rank}
	s := &session{l: l, ctx: ctx, nc: a, pending: map[uint64]chan *protocol.Frame{}, sem: make(chan struct{}, 1)}
	st := &relayStub{s: s, reply: reply}
	go func() {
		br := bufio.NewReader(b)
		for {
			line, err := protocol.ReadLine(br)
			if err != nil {
				return
			}
			f, err := protocol.ParseFrame(line)
			if err != nil || f.Ref == nil {
				continue
			}
			st.jobs++
			ans := st.reply(*f.Ref)
			ans.Ref = f.Ref
			if err := s.dispatch(ans); err != nil {
				t.Error(err)
			}
		}
	}()
	return st
}

func errorFrame(code string) func(uint64) *protocol.Frame {
	return func(uint64) *protocol.Frame {
		return &protocol.Frame{Error: &protocol.ErrorFrame{Code: code, Text: code}}
	}
}

func adviceFrame(uint64) *protocol.Frame {
	return &protocol.Frame{Sealed: &protocol.Sealed{Type: protocol.SealedAdvice}}
}

// A job goes to one session at a time, in the order of the list. The next session gets it only
// after no-advisor or busy (ADR 0054).
func TestHubAsk(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []func(uint64) *protocol.Frame
		asked   []int
		err     error
		text    string
	}{
		{"the first answers", []func(uint64) *protocol.Frame{adviceFrame, errorFrame(protocol.ErrBusy)}, []int{1, 0}, nil, ""},
		{"no advisor, busy, advice", []func(uint64) *protocol.Frame{errorFrame(protocol.ErrNoAdvisor), errorFrame(protocol.ErrBusy), adviceFrame}, []int{1, 1, 1}, nil, ""},
		{"no advisor twice", []func(uint64) *protocol.Frame{errorFrame(protocol.ErrNoAdvisor), errorFrame(protocol.ErrNoAdvisor)}, []int{1, 1}, ErrNoAdvisor, ""},
		{"busy, then no advisor", []func(uint64) *protocol.Frame{errorFrame(protocol.ErrBusy), errorFrame(protocol.ErrNoAdvisor)}, []int{1, 1}, ErrBusy, ""},
		{"another error stops", []func(uint64) *protocol.Frame{errorFrame(protocol.ErrBadFrame), adviceFrame}, []int{1, 0}, nil, protocol.ErrBadFrame},
		{"no session", nil, nil, ErrNoAdvisor, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Hub{Core: &Core{}, Keys: &ChainKeys{}}
			var stubs []*relayStub
			// the sessions join in the wrong order: the rank decides
			for i := len(tc.answers) - 1; i >= 0; i-- {
				st := newStubSession(t, h, i, tc.answers[i])
				h.add(st.s)
				stubs = append(stubs, st)
			}
			advice, err := h.Ask(context.Background(), testJob(t))
			switch {
			case tc.text != "":
				if err == nil || !strings.Contains(err.Error(), tc.text) {
					t.Fatalf("error %v, want %q", err, tc.text)
				}
			case !errors.Is(err, tc.err):
				t.Fatalf("error %v, want %v", err, tc.err)
			case tc.err == nil && advice == nil:
				t.Fatal("no advice")
			}
			for _, st := range stubs {
				want := tc.asked[st.s.l.Rank]
				if st.jobs != want {
					t.Errorf("session %d got %d jobs, want %d", st.s.l.Rank, st.jobs, want)
				}
			}
		})
	}
}

// testJob makes a sealed job that passes the checks of a frame.
func testJob(t *testing.T) *protocol.Sealed {
	t.Helper()
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := protocol.SignMessage(&protocol.AdviceAnswer{Job: protocol.HashBytes([]byte("job")), Advice: protocol.Advice{Name: "fake",
		Recommendation: "accept", Strength: "strong", ModeCorrect: true, ModeStrength: "strong", Explanation: "fine"}}, k.Signer())
	if err != nil {
		t.Fatal(err)
	}
	_, x := k.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedAdviceRequest, "dev", []hpke.PublicKey{x}, signed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
