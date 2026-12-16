package runner

import (
	"bufio"
	"context"
	"crypto/hpke"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// stubSession makes a session on one end of a pipe. The test plays the relay on the other end.
func stubSession(t *testing.T) (*session, *bufio.Reader) {
	t.Helper()
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); a.Close(); b.Close() })
	s := &session{l: &Loop{}, ctx: ctx, nc: a, pending: map[uint64]chan *protocol.Frame{}, sem: make(chan struct{}, 1)}
	return s, bufio.NewReader(b)
}

func readFrame(br *bufio.Reader) (*protocol.Frame, error) {
	line, err := protocol.ReadLine(br)
	if err != nil {
		return nil, err
	}
	return protocol.ParseFrame(line)
}

// Ask sends the job and gives back the advice, or the error that the relay answers: no-advisor and
// busy have their own errors (ADR 0021).
func TestSessionAsk(t *testing.T) {
	errorFrame := func(code string) *protocol.Frame {
		return &protocol.Frame{Error: &protocol.ErrorFrame{Code: code, Text: "text of " + code}}
	}
	advice := &protocol.Frame{Sealed: &protocol.Sealed{Type: protocol.SealedAdvice}}
	for _, tc := range []struct {
		name   string
		answer *protocol.Frame
		err    string // "": no error
	}{
		{"advice", advice, ""},
		{"no advisor", errorFrame(protocol.ErrNoAdvisor), ErrNoAdvisor.Error()},
		{"busy", errorFrame(protocol.ErrBusy), ErrBusy.Error()},
		{"another error", errorFrame(protocol.ErrBadRequest), protocol.ErrBadRequest + ": text of " + protocol.ErrBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, relay := stubSession(t)
			go func() {
				f, err := readFrame(relay)
				if err != nil {
					t.Error(err)
					return
				}
				ans := *tc.answer
				ans.Ref = f.Ref
				if err := s.dispatch(&ans); err != nil {
					t.Error(err)
				}
			}()
			got, err := s.Ask(context.Background(), testJob(t))
			switch {
			case tc.err == "" && (err != nil || got == nil):
				t.Fatalf("%v", err)
			case tc.err != "" && (err == nil || err.Error() != tc.err):
				t.Fatalf("the error is %v, want %q", err, tc.err)
			}
			if len(s.pending) != 0 {
				t.Errorf("%d questions still wait", len(s.pending))
			}
		})
	}

	// The relay does not answer: Ask stops with the context.
	s, relay := stubSession(t)
	go func() { _, _ = readFrame(relay) }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.Ask(ctx, testJob(t)); err != context.DeadlineExceeded {
		t.Errorf("the error is %v", err)
	}
}

// An error goes back to the client that asked, with the same ref and conn.
func TestSessionErrorReply(t *testing.T) {
	s, relay := stubSession(t)
	ref, conn := uint64(7), uint64(3)
	go s.errorReply(&protocol.Frame{Ref: &ref, Conn: &conn}, protocol.ErrBadRequest, "no good")
	f, err := readFrame(relay)
	if err != nil {
		t.Fatal(err)
	}
	if f.Error == nil || f.Error.Code != protocol.ErrBadRequest || !strings.Contains(f.Error.Text, "no good") ||
		f.Ref == nil || *f.Ref != ref || f.Conn == nil || *f.Conn != conn {
		t.Errorf("%+v", f)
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

// A snapshot of a running command goes to the relay as a frame (ADR 0058).
func TestSessionSendsALiveSnapshot(t *testing.T) {
	s, relay := stubSession(t)
	got := make(chan *protocol.Frame, 1)
	go func() {
		f, err := readFrame(relay)
		if err != nil {
			t.Error(err)
		}
		got <- f
	}()
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, x := k.PublicKeys()
	sealed, err := protocol.Seal(protocol.SealedProgress, "dev", []hpke.PublicKey{x}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	s.sendLive(sealed)
	if f := <-got; f == nil || f.Sealed == nil || f.Sealed.Type != protocol.SealedProgress {
		t.Errorf("the frame: %+v", f)
	}
}
