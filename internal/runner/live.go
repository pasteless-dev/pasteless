package runner

import (
	"bytes"
	"log"

	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/secrets"
	"github.com/pasteless-dev/pasteless/protocol"
)

// SetLive sets the function that sends the snapshots of a running command (ADR 0058). nil: the
// runner sends none.
func (c *Core) SetLive(send func(*protocol.Sealed)) {
	c.liveMu.Lock()
	c.live = send
	c.liveMu.Unlock()
}

// watcher returns the function that the sandbox calls with the output of a running command, and
// nil when there is nobody to send it to. It must run with c.mu held. It replaces the secrets
// as the final output does, and it seals each snapshot for the devices of the deciders. A
// snapshot that it cannot make is lost, and the command does not notice.
func (c *Core) watcher(it *Item, values *[][]byte) func(stdout, stderr []byte, done bool) {
	c.liveMu.Lock()
	send := c.live
	c.liveMu.Unlock()
	id := it.Entry.ID
	if send == nil {
		log.Printf("runner: the output of %s is not sent while it runs: no connection to a relay", id)
		return nil
	}
	readers, err := c.deciderKeys(it.decidedBy(), protocol.MaxRecipients)
	if err != nil || len(readers) == 0 {
		log.Printf("runner: the output of %s is not sent while it runs: no device to send it to (%v)", id, err)
		return nil
	}
	var seq int64
	var failed bool
	return func(stdout, stderr []byte, done bool) {
		if !done { // a line that is not complete may hold half of a secret
			stdout, stderr = wholeLines(stdout), wholeLines(stderr)
		}
		res := &sandbox.Result{Stdout: stdout, Stderr: stderr}
		res.Stdout, _ = secrets.Redact(*values, res.Stdout)
		res.Stderr, _ = secrets.Redact(*values, res.Stderr)
		out, _, err := c.scanOutput(res)
		if err == nil {
			seq++
			p := &protocol.Progress{Env: c.Env, ID: id, Seq: seq, Org: c.orgRef(),
				Stdout: lastBytes(out.stdout), Stderr: lastBytes(out.stderr)}
			var signed protocol.Envelope
			if signed, err = protocol.SignMessage(p, c.Key.Signer()); err == nil {
				var sealed *protocol.Sealed
				if sealed, err = protocol.SealEnvelope(protocol.SealedProgress, c.Env, readers, signed); err == nil {
					if seq == 1 {
						log.Printf("runner: the output of %s goes to %d devices while it runs", id, len(readers))
					}
					send(sealed)
				}
			}
		}
		if err != nil && !failed { // one line in the log, not one for each snapshot
			failed = true
			log.Printf("runner: cannot send the output of %s while it runs: %v", id, err)
		}
	}
}

// wholeLines cuts a stream after its last newline.
func wholeLines(b []byte) []byte {
	return b[:bytes.LastIndexByte(b, '\n')+1]
}

// lastBytes returns the text of a stream, and its last MaxProgressText bytes when it is longer.
func lastBytes(b []byte) string {
	if len(b) > protocol.MaxProgressText {
		b = b[len(b)-protocol.MaxProgressText:]
	}
	return string(b)
}
