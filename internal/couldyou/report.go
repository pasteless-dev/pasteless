package couldyou

import (
	"fmt"
	"io"
	"slices"

	"github.com/pasteless-dev/pasteless/protocol"
)

// NoResult is the exit code when there is no result (ADR 0012, like the 125
// of env and timeout).
const NoResult = 125

// relayBlocked is the reason of a request that a blocked relay refused (ADR 0061). The relay
// sends the code `forbidden` with a fixed text, so couldyou makes a reason of its own.
const relayBlocked = "relay-blocked"

// reasons maps the error codes of a runner to the text of `rejected (...)`.
var reasons = map[string]string{
	protocol.ErrOffline:        "environment offline",
	protocol.ErrBadRequest:     "bad request",
	protocol.ErrBadSignature:   "bad signature",
	protocol.ErrUnknownKey:     "unknown key",
	protocol.ErrNotMember:      "not a member",
	protocol.ErrUnknownID:      "unknown id",
	protocol.ErrLoginExpired:   "login expired",
	protocol.ErrBlocked:        "key blocked",
	protocol.ErrUnknownKeyring: "unknown keyring",
	relayBlocked:               "relay blocked",
}

// reason is the reason of an error that the other side sent. A blocked relay sends `forbidden`
// with the text protocol.TextRequestsBlocked: couldyou compares the text and shows its own
// words, never the text of the other side.
func reason(we *wireError) string {
	if we.Code == protocol.ErrForbidden && we.Text == protocol.TextRequestsBlocked {
		return relayBlocked
	}
	return we.Code
}

func parens(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// Report returns the lines that couldyou writes to stderr after the output,
// and the exit code (ADR 0012). A plain `done` has no line.
func Report(r *Result) (lines []string, exit int) {
	const p = "couldyou: "
	switch {
	case r.Pending:
		return []string{p + "pending " + r.ID,
			p + "run couldyou --resume " + r.ID + "; do not send the request again"}, NoResult
	case r.Status == nil:
		why, ok := reasons[r.Reason]
		if !ok {
			why = r.Reason
		}
		lines := []string{p + "rejected" + parens(why)}
		if r.Reason == protocol.ErrLoginExpired {
			lines = append(lines, p+"ask the user to run pasteless login")
		}
		return lines, NoResult
	}
	st := r.Status
	switch st.Status {
	case protocol.StatusDone:
		for _, f := range []struct{ flag, line string }{
			{"truncated", "output truncated"},
			{"redacted", "output redacted"},
			{"timeout", "stopped after the time limit"},
		} {
			if slices.Contains(st.Flags, f.flag) {
				lines = append(lines, p+f.line)
			}
		}
		return lines, *st.Exit
	case protocol.StatusWithheld:
		return []string{fmt.Sprintf("%swithheld %s exit=%d%s", p, st.ID, *st.Exit, parens(st.Reason)),
			p + "the output is not shown; do not try to read it another way"}, NoResult
	case protocol.StatusDeclined:
		return []string{p + "declined " + st.ID + parens(st.Reason)}, NoResult
	case protocol.StatusRejected:
		return []string{p + "rejected " + st.ID + parens(st.Reason)}, NoResult
	case protocol.StatusIgnored:
		return []string{p + "ignored " + st.ID + " (runner stopped)",
			p + "nothing ran; you can send the request again"}, NoResult
	}
	return []string{p + "unexpected status " + st.Status}, NoResult
}

// Render writes the output of the command, then the lines of couldyou, and
// returns the exit code.
func Render(r *Result, stdout, stderr io.Writer) int {
	_, _ = stdout.Write(r.Stdout)
	_, _ = stderr.Write(r.Stderr)
	lines, exit := Report(r)
	for _, l := range lines {
		fmt.Fprintln(stderr, l)
	}
	return exit
}
