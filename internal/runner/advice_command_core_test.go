package runner

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

func (w *world) advised(body string, args ...string) (*Core, string) {
	c := w.coreAt(w.now)
	count := filepath.Join(w.t.TempDir(), "count")
	c.AdviceCommand = &AdviceCommand{Argv: append([]string{script(w.t, `echo x >> "$1"; shift; `+body), count}, args...),
		Timeout: 5 * time.Second}
	return c, count
}

func runs(t *testing.T, count string) int {
	b, _ := os.ReadFile(count)
	return strings.Count(string(b), "x")
}

func TestReviewHasTheAdviceOfTheAdviceCommand(t *testing.T) {
	w := newWorld(t)
	c, count := w.advised(`cat >/dev/null; echo '` + goodAdvice + `'`)
	in, err := c.HandleRequest(w.request(func(r *protocol.Request) { r.Command = "kubectl get pods" }))
	if err != nil || len(in.Reviews) != 1 {
		t.Fatalf("%v %+v", err, in)
	}
	rv, _ := w.openReview(in.Reviews[0], w.id.Device)
	if rv.Advice == nil || rv.Advice.Name != "fake" || rv.Advice.Recommendation != "accept" || rv.Origin != protocol.OriginCommand {
		t.Fatalf("advice: %+v origin %q", rv.Advice, rv.Origin)
	}
	for _, b := range rv.Blockers {
		if b == "no advice" {
			t.Errorf("blockers: %v", rv.Blockers)
		}
	}
	// A read command that the rules classify, with advice: no fact blocks auto-accept.
	if !rv.AutoAcceptable || len(rv.Blockers) != 0 {
		t.Errorf("auto_acceptable %v, blockers %v", rv.AutoAcceptable, rv.Blockers)
	}
	if runs(t, count) != 1 {
		t.Errorf("the advice command ran %d times", runs(t, count))
	}
}

func TestReviewWithoutAdviceWhenTheAdviceCommandFails(t *testing.T) {
	w := newWorld(t)
	for name, body := range map[string]string{"exit": `exit 1`, "garbage": `echo no`} {
		c, _ := w.advised(body)
		in, err := c.HandleRequest(w.request(nil))
		if err != nil || len(in.Reviews) != 1 {
			t.Fatalf("%s: %v %+v", name, err, in)
		}
		rv, _ := w.openReview(in.Reviews[0], w.id.Device)
		if rv.Advice != nil || rv.Origin != "" || rv.AutoAcceptable || !contains(rv.Blockers, "no advice") {
			t.Errorf("%s: %+v", name, rv)
		}
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// While the advice command works, the runner is free for other work, and a second
// request of the same user does not start a second advice command for the head.
func TestTheLockIsFreeWhileTheAdviceCommandRuns(t *testing.T) {
	w := newWorld(t)
	c, count := w.advised(`cat >/dev/null; sleep 1; echo '` + goodAdvice + `'`)
	first := w.request(nil)
	second := w.request(func(r *protocol.Request) { r.Command = "ls" })
	var wg sync.WaitGroup
	var in1 *Intake
	var err1 error
	wg.Add(1)
	go func() { defer wg.Done(); in1, err1 = c.HandleRequest(first) }()
	time.Sleep(300 * time.Millisecond) // the advice command of the first request runs

	start := time.Now()
	c.Heads() // takes the lock
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("the lock was held for %v", d)
	}
	in2, err := c.HandleRequest(second)
	if err != nil {
		t.Fatal(err)
	}
	if len(in2.Reviews) != 0 {
		t.Error("a second review while the first advice command runs")
	}
	wg.Wait()
	if err1 != nil || len(in1.Reviews) != 1 {
		t.Fatalf("%v %+v", err1, in1)
	}
	if n := runs(t, count); n != 1 {
		t.Errorf("the advice command ran %d times", n)
	}
	if h := c.Heads(); len(h) != 1 {
		t.Errorf("heads: %d", len(h))
	}
}

// A decline while the advice command runs ends the item. The review is not made, and
// the next request gets its own advice command.
func TestDeclineWhileTheAdviceCommandRuns(t *testing.T) {
	w := newWorld(t)
	c, _ := w.advised(`cat >/dev/null; sleep 1; echo '` + goodAdvice + `'`)
	first := w.request(nil)
	var wg sync.WaitGroup
	var in1 *Intake
	wg.Add(1)
	go func() { defer wg.Done(); in1, _ = c.HandleRequest(first) }()
	time.Sleep(300 * time.Millisecond)

	e, ok := c.State.ByID("dev:1")
	if !ok {
		t.Fatal("no entry")
	}
	res, err := c.HandleDecision(w.declineBy(w.id.Device, w.id.User, e.Hash))
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if len(in1.Reviews) != 0 {
		t.Errorf("a review for a declined request: %d", len(in1.Reviews))
	}
	if c.State.Final(e) == nil || len(res.Finished) != 1 {
		t.Errorf("the request did not end: %+v", res)
	}
}

// The record of a request keeps the advice, or the reason for none (ADR 0020).
func TestRecordKeepsTheAdviceOrTheReason(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		name, body string
		timeout    time.Duration
		noCommand  bool
		reason     string
	}{
		{"advice", `cat >/dev/null; echo '` + goodAdvice + `'`, 0, false, ""},
		{"failed", `exit 1`, 0, false, protocol.NoAdviceFailed},
		{"bad output", `echo no`, 0, false, protocol.NoAdviceBadOutput},
		{"timeout", `sleep 5`, 300 * time.Millisecond, false, protocol.NoAdviceTimeout},
		{"a Core with no command (only a test)", ``, 0, true, protocol.NoAdviceFailed},
	}
	for _, tc := range cases {
		c, ex := w.runnerCore()
		if !tc.noCommand {
			c.AdviceCommand = &AdviceCommand{Argv: []string{script(t, tc.body)}, Timeout: 5 * time.Second}
			if tc.timeout > 0 {
				c.AdviceCommand.Timeout = tc.timeout
			}
		}
		in, err := c.HandleRequest(w.request(nil))
		if err != nil || len(in.Reviews) != 1 {
			t.Fatalf("%s: %v %+v", tc.name, err, in)
		}
		_, hash := w.openReview(in.Reviews[0], w.id.Device)
		handle(t, c, w.approveBy(w.id.Device, w.id.User, hash))
		if _, ran := runNext(t, c); !ran || ex.calls() != 1 {
			t.Fatalf("%s: the command did not run", tc.name)
		}
		recs, _ := c.State.RecordsAfter(0)
		if len(recs) != 1 {
			t.Fatalf("%s: %d records", tc.name, len(recs))
		}
		r := recs[0]
		if tc.reason == "" {
			if r.Advice == nil || r.NoAdvice != "" || r.Advice.Name != "fake" || r.Advice.Recommendation != "accept" ||
				r.Advice.Strength != "strong" || !r.Advice.ModeCorrect || r.Advice.Origin != protocol.OriginCommand {
				t.Errorf("%s: %+v", tc.name, r)
			}
		} else if r.Advice != nil || r.NoAdvice != tc.reason {
			t.Errorf("%s: advice %+v, no_advice %q, want %q", tc.name, r.Advice, r.NoAdvice, tc.reason)
		}
	}
}

// A record that a decline writes keeps the advice of the review that was declined.
func TestDeclinedRecordKeepsTheAdvice(t *testing.T) {
	w := newWorld(t)
	c, _ := w.runnerCore()
	c.AdviceCommand = &AdviceCommand{Argv: []string{script(t, `cat >/dev/null; echo '`+goodAdvice+`'`)}, Timeout: 5 * time.Second}
	in, _ := c.HandleRequest(w.request(nil))
	handle(t, c, w.declineBy(w.id.Device, w.id.User, in.Entry.Hash))
	recs, _ := c.State.RecordsAfter(0)
	if len(recs) != 1 || recs[0].Status != protocol.StatusDeclined || recs[0].Advice == nil ||
		recs[0].Advice.Recommendation != "accept" || recs[0].Review == nil {
		t.Fatalf("%+v", recs)
	}
}
