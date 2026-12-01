// Package audit makes the audit log of a runner (design 6.12, ADR 0030): one line for each
// step of a request, in the form key=value, sent to syslog with the tag `pasteless`.
package audit

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"strings"
	"unicode/utf8"
)

// Tag is the program name in the syslog line.
const Tag = "pasteless"

// Destinations of the log.
const (
	Auto   = ""       // syslog, or stderr when there is no syslog
	Syslog = "syslog" // the syslog of the machine
	Stderr = "stderr"
	Off    = "off"
	file   = "file:" // file:PATH
)

// New makes the logger for a destination. close frees the connection. warn gets a line when the
// automatic choice falls back to stderr. An explicit choice that cannot work is an error.
func New(dest string, warn func(format string, args ...any)) (log *slog.Logger, closeFn func() error, err error) {
	noop := func() error { return nil }
	switch {
	case dest == Off:
		return slog.New(slog.DiscardHandler), noop, nil
	case dest == Stderr:
		return slog.New(Handler(os.Stderr, true)), noop, nil
	case strings.HasPrefix(dest, file):
		f, err := os.OpenFile(strings.TrimPrefix(dest, file), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, nil, fmt.Errorf("audit log: %w", err)
		}
		return slog.New(Handler(f, true)), f.Close, nil
	case dest == Syslog || dest == Auto:
		w, err := syslog.New(syslog.LOG_INFO|syslog.LOG_AUTHPRIV, Tag)
		if err == nil {
			return slog.New(Handler(w, false)), w.Close, nil
		}
		if dest == Syslog {
			return nil, nil, fmt.Errorf("audit log: no syslog: %w", err)
		}
		if warn != nil {
			warn("runner: no syslog (%v): the audit log goes to stderr", err)
		}
		return slog.New(Handler(os.Stderr, true)), noop, nil
	}
	return nil, nil, errors.New("audit log: use syslog, stderr, off, or file:PATH")
}

// Handler writes one line for each record. The syslog daemon adds the time, so a line that goes
// to syslog has none. The message is the name of the event.
func Handler(w io.Writer, withTime bool) slog.Handler {
	return slog.NewTextHandler(w, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) > 0 {
			return a
		}
		switch a.Key {
		case slog.LevelKey:
			return slog.Attr{}
		case slog.TimeKey:
			if !withTime {
				return slog.Attr{}
			}
		case slog.MessageKey:
			a.Key = "event"
		}
		if max, ok := maxValue[a.Key]; ok && a.Value.Kind() == slog.KindString {
			a.Value = slog.StringValue(Cut(a.Value.String(), max))
		}
		return a
	}})
}

// maxValue are the limits of the values that can be long, in bytes. A syslog daemon can cut a
// line (rsyslog: 8 KiB by default), and the socket of journald refuses a message that is more
// than 212,992 bytes. The Go library gives that error to the logger, and the logger drops it: the
// line would be lost with no trace (ADR 0030). The command has no limit: it is what the log is for,
// and the protocol limits it to 2000 characters.
var maxValue = map[string]int{"facts": 3000, "blockers": 1000, "reason": 500, "advice_name": 128}

// Cut shortens a text to at most max bytes, at the end of a character. It says how much it cut.
func Cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return fmt.Sprintf("%s…[cut %d bytes]", s[:n], len(s)-n)
}
