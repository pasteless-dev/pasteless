package relaynet

import (
	"context"
	"errors"
	"time"
)

// firstPause and lastPause are the pauses between two tries: the first, and the longest.
var (
	firstPause = time.Second
	lastPause  = 10 * time.Second
)

// Keep calls run for the relay e, and calls it again after it returns, until the context ends. The
// pause between two tries grows to 10 seconds, and starts again after a run of one minute. A
// program that connects to a list of relays has one Keep for each entry (ADR 0054).
//
// Keep writes a line to logf for an error that is new. A relay that does not accept the
// connection gets one line for the same answer, and not one line for each try. who is the name of
// the program, for the lines.
//
// Keep returns nil when the context ends. It returns the error when a server does not know the
// organization: there are no more tries, and the caller says what it does.
func Keep(ctx context.Context, e Entry, who string, logf func(format string, args ...any), run func(context.Context) error) error {
	pause := firstPause
	last := ""
	for ctx.Err() == nil {
		start := time.Now()
		err := run(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case errors.Is(err, ErrUnknownOrg):
			return err
		case IsRefused(err): // the error says which relay
			if msg := err.Error(); msg != last {
				logf("%s: %v", who, err)
				last = msg
			}
		default:
			logf("%s: %s: %v", who, e, err)
			last = ""
		}
		if time.Since(start) > time.Minute {
			pause = firstPause
		}
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return nil
		}
		pause = min(pause*2, lastPause)
	}
	return nil
}
