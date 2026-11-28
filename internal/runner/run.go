package runner

import (
	"context"
	"crypto/ecdh"
	"log"
	"sort"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
)

// RunConfig says how the commands run (design 2.1, 6.3).
type RunConfig struct {
	Dir     string        // the working directory ("": the current directory)
	Env     []string      // the process environment (nil: the one of the runner)
	Hide    []string      // paths that no command may see
	Timeout time.Duration // 0: no limit
}

// nextReady returns the head of a queue whose approvals are complete. When
// several are ready, the one that became ready first is not known: the order
// of the pins of the users is fixed, and enough (design 6.2: no order between
// queues).
func (c *Core) nextReady() *Item {
	pins := make([]protocol.Hash, 0, len(c.queues))
	for p := range c.queues {
		pins = append(pins, p)
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i] < pins[j] })
	for _, p := range pins {
		if q := c.queues[p]; len(q) > 0 && q[0].Ready && !q[0].Running {
			return q[0]
		}
	}
	return nil
}

// stale reports whether a command ran after the review, so that the review
// can show an old state (design 6.2). The skeleton counts every command that
// ran, because it cannot show that a command in mode `read` is fully
// enforced. It also counts a review that has expired while it waited.
func (c *Core) stale(it *Item) (bool, error) {
	if !c.now().Before(it.Review.Expires) {
		return true, nil
	}
	recs, err := c.State.RecordsAfter(it.Review.Msg.AfterRecord)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Status == protocol.StatusDone || r.Status == protocol.StatusWithheld {
			return true, nil
		}
	}
	return false, nil
}

// RunNext runs one approved command, if there is one and no command runs. It
// returns false when it did nothing. A runner runs one command at a time.
// If a command ran after the review, it makes a new review instead: the
// devices decide again (design 6.2).
func (c *Core) RunNext(ctx context.Context) (*Effects, bool, error) {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil, false, nil
	}
	it := c.nextReady()
	if it == nil {
		c.mu.Unlock()
		return nil, false, nil
	}
	eff := &Effects{}
	old, err := c.stale(it)
	if err != nil {
		c.mu.Unlock()
		return nil, false, err
	}
	if old {
		err := c.renew(it, eff)
		c.mu.Unlock()
		return eff, true, err
	}
	c.running, it.Running = true, true
	req := &it.V.Request
	spec := sandbox.Spec{Command: req.Command, Writable: req.Mode != protocol.ModeRead,
		Dir: c.Run.Dir, Env: c.Run.Env, Hide: c.Run.Hide, Expose: req.Expose, Timeout: c.Run.Timeout}
	c.mu.Unlock()

	res, runErr := c.Exec.Run(ctx, spec)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.running, it.Running = false, false
	info := settle{decidedBy: it.decidedBy()}
	h := it.Review.Hash
	info.review = &h

	st := protocol.Status{Status: protocol.StatusDone}
	if runErr != nil {
		log.Printf("runner: the sandbox did not start for %s: %v", it.Entry.ID, runErr)
		st = rejected("the sandbox did not start")
	} else {
		exit := res.Exit
		st.Exit, st.Flags = &exit, res.Flags()
		if st.Stdout, err = c.putOutput(it.Entry, res.Stdout); err != nil {
			return nil, true, err
		}
		if st.Stderr, err = c.putOutput(it.Entry, res.Stderr); err != nil {
			return nil, true, err
		}
		info.outBytes = len(res.Stdout) + len(res.Stderr)
	}
	if err := c.drop(it, st, info, eff); err != nil {
		return nil, true, err
	}
	if err := c.advance(it.V.Member.User, eff); err != nil {
		return nil, true, err
	}
	return eff, true, nil
}

// putOutput seals one output stream for the requester, keeps it, and returns
// the reference that the status carries. An empty stream has none.
func (c *Core) putOutput(e *Entry, data []byte) (*protocol.BlobRef, error) {
	if len(data) == 0 {
		return nil, nil
	}
	x, err := e.Requester.PublicKey()
	if err != nil {
		return nil, err
	}
	sealed, err := protocol.Seal(protocol.SealedBlob, c.Env, []*ecdh.PublicKey{x}, data)
	if err != nil {
		return nil, err
	}
	h, err := c.State.PutBlob(sealed)
	if err != nil {
		return nil, err
	}
	return &protocol.BlobRef{Blob: h, Bytes: len(data)}, nil
}
