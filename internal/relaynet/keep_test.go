package relaynet

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestKeep(t *testing.T) {
	firstPause, lastPause = time.Millisecond, 2*time.Millisecond
	t.Cleanup(func() { firstPause, lastPause = time.Second, 10*time.Second })
	e := MustParseList("localhost:7785")[0]
	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	log := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(lines, "|")
	}

	// A relay that does not answer: one line for the same answer, and a new line for a new answer.
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	answers := []error{Refused(errors.New("no one there")), Refused(errors.New("no one there")), Refused(errors.New("no one there")),
		Refused(errors.New("a 503")), Refused(errors.New("a 503"))}
	done := make(chan struct{})
	go func() {
		_ = Keep(ctx, e, "runner", logf, func(context.Context) error {
			calls++
			if calls > len(answers) {
				cancel()
				return errors.New("stop")
			}
			return answers[calls-1]
		})
		close(done)
	}()
	<-done
	if got := log(); got != "runner: no one there|runner: a 503" {
		t.Fatalf("lines: %q", got)
	}

	// A lost connection is a line each time, with the relay. It starts the dedup again.
	lines = nil
	ctx, cancel = context.WithCancel(context.Background())
	calls = 0
	answers = []error{Refused(errors.New("no one there")), errors.New("closed"), errors.New("closed"), Refused(errors.New("no one there"))}
	done = make(chan struct{})
	go func() {
		_ = Keep(ctx, e, "advisor", logf, func(context.Context) error {
			calls++
			if calls > len(answers) {
				cancel()
				return errors.New("stop")
			}
			return answers[calls-1]
		})
		close(done)
	}()
	<-done
	want := "advisor: no one there|advisor: localhost:7785: closed|advisor: localhost:7785: closed|advisor: no one there"
	if got := log(); got != want {
		t.Fatalf("lines: %q", got)
	}

	// An unknown organization: no line, no more tries, and the error comes back.
	lines = nil
	calls = 0
	err := Keep(context.Background(), e, "runner", logf, func(context.Context) error {
		calls++
		return Refused(fmt.Errorf("https://x: %w", ErrUnknownOrg))
	})
	if calls != 1 || !errors.Is(err, ErrUnknownOrg) || log() != "" {
		t.Fatalf("%d calls, error %v, lines %q", calls, err, log())
	}
}
