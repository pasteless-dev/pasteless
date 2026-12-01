package runner

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// The audit log (design 6.12, ADR 0030): one line for each step of a request. A line has what
// the runner knows and can verify: the hashes, the keys, the facts, the status. It does not have
// the outputs. It has no time of a device: the time is the time of the runner, and the log adds it.

var discardLog = slog.New(slog.DiscardHandler)

func (c *Core) audit() *slog.Logger {
	if c.Audit != nil {
		return c.Audit
	}
	return discardLog
}

func list(s []string) string { return strings.Join(s, ",") }

// auditRequest logs a request that the runner accepted for the first time.
func (c *Core) auditRequest(e *Entry, v *Verified) {
	r := &v.Request
	c.audit().Info("request", "env", c.Env, "id", e.ID, "request", string(e.Hash),
		"requester", string(e.Envelope.Signatures[0].KeyID), "user", string(v.Member.User),
		"mode", string(r.Mode), "command", r.Command, "secrets", list(r.Secrets), "expose", list(r.Expose))
}

// auditReview logs a review that the runner signed.
func (c *Core) auditReview(rv *protocol.Review, hash protocol.Hash) {
	var facts []string
	for _, f := range rv.Facts {
		facts = append(facts, f.Group+"/"+f.Name+"="+f.Value)
	}
	attrs := []any{"env", c.Env, "id", rv.ID, "review", string(hash), "request", string(rv.Request),
		"approvers", len(rv.To), "facts", strings.Join(facts, "; "),
		"auto_acceptable", rv.AutoAcceptable, "blockers", strings.Join(rv.Blockers, "; ")}
	if a := rv.Advice; a != nil {
		attrs = append(attrs, "advice", a.Recommendation+" "+a.Strength, "mode_correct", a.ModeCorrect,
			"mode_strength", a.ModeStrength, "origin", rv.Origin, "advice_name", a.Name)
	} else {
		attrs = append(attrs, "advice", "none")
	}
	attrs = append(attrs, "expires", rv.Expires.Format("2006-01-02T15:04:05Z"))
	c.audit().Info("review", attrs...)
}

// auditDecision logs a decision that came to the runner, and what the runner did with it. The
// time is the time of the runner when the decision arrived: the time that the device wrote in it
// is a claim of the device, and it is not in the log.
func (c *Core) auditDecision(env protocol.Envelope, res *DecisionResult) {
	attrs := []any{"env", c.Env, "result", res.Why}
	payload, err := env.Bytes()
	var d protocol.Decision
	if err == nil && len(env.Signatures) == 1 && protocol.Unmarshal(payload, &d) == nil {
		kind, hash := "approve", ""
		if d.Decline != nil {
			kind, hash = "decline", string(*d.Decline)
		} else if d.Approve != nil {
			hash = string(*d.Approve)
		}
		attrs = append(attrs, "kind", kind, "hash", hash, "device", string(env.Signatures[0].KeyID),
			"user", string(d.User.Pin), "user_version", d.User.Version, "org_version", d.Org.Version)
	}
	c.audit().Info("decision", attrs...)
}

// auditStatus logs the final status of a request.
func (c *Core) auditStatus(e *Entry, st protocol.Status, outBytes int) {
	attrs := []any{"env", c.Env, "id", e.ID, "request", string(e.Hash), "status", st.Status}
	if st.Exit != nil {
		attrs = append(attrs, "exit", strconv.Itoa(*st.Exit))
	}
	if st.Reason != "" {
		attrs = append(attrs, "reason", st.Reason)
	}
	if len(st.Flags) > 0 {
		attrs = append(attrs, "flags", list(st.Flags))
	}
	attrs = append(attrs, "output_bytes", outBytes)
	c.audit().Info("status", attrs...)
}

// auditStart logs the start of a runner.
func auditStart(l *slog.Logger, env string, key protocol.KeyID, org protocol.KeyringRef, policy int, advice []string) {
	l.Info("start", "env", env, "runner", string(key), "org", string(org.Pin), "org_version", org.Version,
		"policy_version", policy, "advice_command", fmt.Sprint(advice))
}
