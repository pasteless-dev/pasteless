package runner

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/audit"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
)

// lines gives the lines of the audit log.
func auditLines(buf *bytes.Buffer) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// An audit log has one line for each step of a request: the request, the review, the decision,
// the status (design 6.12). A line has what the runner can verify, and not the outputs.
func TestAuditLogHasEachStep(t *testing.T) {
	w := newWorld(t)
	c, ex := w.runnerCore()
	var buf bytes.Buffer
	c.Audit = slog.New(audit.Handler(&buf, false))
	c.AdviceCommand = &AdviceCommand{Argv: []string{script(t, `cat >/dev/null; echo '`+goodAdvice+`'`)}}
	ex.result = sandbox.Result{Stdout: []byte("the-output-must-not-be-in-the-log\n")}

	in, _ := c.HandleRequest(w.request(func(r *protocol.Request) {
		r.Command, r.Why, r.Secrets = `echo "x" event=status`, "a reason that is not in the log", []string{".env"}
	}))
	_, hash := w.openReview(in.Reviews[0], w.id.Device)
	dec := w.approveBy(w.id.Device, w.id.User, hash)
	handle(t, c, dec)
	runNext(t, c)

	got := auditLines(&buf)
	if len(got) != 4 {
		t.Fatalf("%d lines:\n%s", len(got), buf.String())
	}
	for i, ev := range []string{"event=request ", "event=review ", "event=decision ", "event=status "} {
		if !strings.HasPrefix(got[i], ev) {
			t.Errorf("line %d: %q", i, got[i])
		}
	}
	for _, want := range []string{
		// the request
		`id=dev:1`, `request=` + string(in.Entry.Hash), `requester=` + string(w.req.KeyID()), `user=` + string(w.id.User.Pin()),
		`mode=read`, `command="echo \"x\" event=status"`, `secrets=.env`,
		// the review
		`review=` + string(hash), `facts="`, `enforcement/file system=read-only`, `auto_acceptable=`, `advice="accept strong"`,
		`mode_correct=true`, `origin=command`,
		// the decision
		`kind=approve`, `hash=` + string(hash), `device=` + string(w.id.Device.KeyID()), `result=approved`, `user_version=`, `org_version=`,
		// the status
		`status=done`, `exit=0`, `output_bytes=34`,
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the log has no %s:\n%s", want, buf.String())
		}
	}
	// What must not be in the log: the output, the reason of the agent, the time of the device.
	for _, not := range []string{"the-output-must-not-be-in-the-log", "a reason that is not in the log", " at=", "time="} {
		if strings.Contains(buf.String(), not) {
			t.Errorf("the log has %q:\n%s", not, buf.String())
		}
	}
	// The command cannot make a line or a field of its own: it is quoted, in one line.
	if strings.Count(buf.String(), "\n") != 4 || !strings.Contains(got[0], `command="echo \"x\" event=status"`) {
		t.Errorf("the command broke a line: %q", got[0])
	}
}

func TestAuditLogHasADecisionThatWasIgnoredAndARequestThatWasRefused(t *testing.T) {
	w := newWorld(t)
	c, _ := w.runnerCore()
	var buf bytes.Buffer
	c.Audit = slog.New(audit.Handler(&buf, false))
	// A request that the runner rejects at once: the request and the status.
	c.HandleRequest(w.request(func(r *protocol.Request) { r.Command = "kubectl delete pod x" })) // declared read
	// A decision for a review that does not exist: it is ignored, and the log says so.
	handle(t, c, w.approveBy(w.id.Device, w.id.User, protocol.Hash("sha256:"+strings.Repeat("e", 64))))
	got := buf.String()
	for _, want := range []string{"event=request ", "event=status ", "status=rejected", `reason="declared read, but kubectl delete writes"`,
		"event=decision ", `result="ignored: no review at the head of a queue has this hash"`, "kind=approve"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log has no %s:\n%s", want, got)
		}
	}
	// A decision that is not valid: the log has the result, and it has no key that nobody checked.
	buf.Reset()
	handle(t, c, protocol.Envelope{PayloadType: "text/plain"})
	if !strings.Contains(buf.String(), `result="ignored: not a signed decision"`) || strings.Contains(buf.String(), "device=") {
		t.Errorf("a decision that is not a decision:\n%s", buf.String())
	}
}

func TestAuditLogHasAWithheldStatus(t *testing.T) {
	s := newSecretsWorld(t)
	var buf bytes.Buffer
	s.c.Audit = slog.New(audit.Handler(&buf, false))
	s.ex.result = sandbox.Result{Stdout: []byte("DB_PASSWORD=hunter2-hunter2\n")}
	s.run(t, "cat .env", ".env")
	got := buf.String()
	if !strings.Contains(got, "status=withheld") || !strings.Contains(got, `reason="`+WithheldReason+`"`) || strings.Contains(got, "hunter2") {
		t.Errorf("%s", got)
	}
	if !strings.Contains(got, "exposed: .env") {
		t.Errorf("the review line has no fact about the exposed secret:\n%s", got)
	}
}
