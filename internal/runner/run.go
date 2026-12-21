package runner

import (
	"context"
	"crypto/hpke"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/redact"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/secrets"
	"github.com/pasteless-dev/pasteless/protocol"
)

// RunConfig says how the commands run (design 2.1, 6.3).
type RunConfig struct {
	Dir        string                                 // the working directory ("": the current directory)
	Env        []string                               // the process environment (nil: the one of the runner)
	Hide       []string                               // the secret files of the list: a request can show them with --unhide
	Always     []string                               // the state of Pasteless: no request can show it
	Home       string                                 // the home directory: `~` in the names of the secrets
	Timeout    time.Duration                          // 0: no limit
	WatchEvery time.Duration                          // the time between two snapshots of a running command (ADR 0058). 0: 2 seconds
	Redact     func([]byte) ([]byte, []string, error) // replaces the secrets in the output (ADR 0031). nil: redact.Redact. A test sets it
}

// secretPlan says what a command of this request sees of the secret files (design 6.4).
func (c *Core) secretPlan(req *protocol.Request) secrets.Plan {
	dir := c.Run.Dir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	return secrets.Make(c.Run.Always, c.Run.Hide, dir, c.Run.Home, os.Getenv("SSH_AUTH_SOCK"), req.Unhide)
}

// UncheckedReason is the reason of a withheld status when the engine cannot say that the output is
// clean (ADR 0031).
const UncheckedReason = "the output could not be checked for secrets"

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
	plan := c.secretPlan(req)
	spec := sandbox.Spec{Command: req.Command, Writable: req.Mode != protocol.ModeRead,
		Dir: c.Run.Dir, Env: c.Run.Env, Hide: plan.Hide, Expose: req.Expose, Timeout: c.Run.Timeout,
		Runtime: sandbox.RuntimeDirs(), RuntimeShow: plan.Exposed}
	// The values are read after the unlock and before the command starts: the watcher runs later.
	var values [][]byte
	spec.Watch, spec.WatchEvery = c.watcher(it, &values), c.Run.WatchEvery
	c.mu.Unlock()

	// The values of the files that the command can see, read before it runs.
	if len(plan.Exposed) > 0 {
		values = secrets.Values(plan.Exposed)
	}
	res, runErr := c.Exec.Run(ctx, spec)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.running, it.Running = false, false
	info := settle{decidedBy: it.decidedBy()}
	info.forReview(it.Review)

	st := protocol.Status{Status: protocol.StatusDone}
	if runErr != nil {
		log.Printf("runner: the sandbox did not start for %s: %v", it.Entry.ID, runErr)
		st = rejected("the sandbox did not start")
	} else {
		exit := res.Exit
		st.Exit, st.Flags = &exit, res.Flags()
		info.outBytes = len(res.Stdout) + len(res.Stderr)
		// The output does not keep the values of the files that the command could see (ADR 0056).
		var cut1, cut2 bool
		res.Stdout, cut1 = secrets.Redact(values, res.Stdout)
		res.Stderr, cut2 = secrets.Redact(values, res.Stderr)
		if cut1 || cut2 {
			log.Printf("runner: the output of %s had a value of a secret file: redacted", it.Entry.ID)
		}
		if out, err2 := c.redactOutput(it.Entry.ID, res); err2 != nil {
			st.Status, st.Reason = protocol.StatusWithheld, UncheckedReason
			log.Printf("runner: the output of %s could not be checked for secrets: withheld: %v", it.Entry.ID, err2)
		} else {
			if out.changed || cut1 || cut2 {
				st.Flags = append(st.Flags, "redacted")
			}
			res.Stdout, res.Stderr = out.stdout, out.stderr
			readers, err := c.deciderKeys(info.decidedBy, protocol.MaxRecipients-1)
			if err != nil {
				return nil, true, err
			}
			if st.Stdout, err = c.putOutput(it.Entry, res.Stdout, readers); err != nil {
				return nil, true, err
			}
			if st.Stderr, err = c.putOutput(it.Entry, res.Stderr, readers); err != nil {
				return nil, true, err
			}
		}
	}
	if err := c.drop(it, st, info, eff); err != nil {
		return nil, true, err
	}
	if err := c.advance(it.V.Member.User, eff); err != nil {
		return nil, true, err
	}
	return eff, true, nil
}

// putOutput seals one output stream for the requester and for the devices of the deciders
// (ADR 0057), keeps it, and returns the reference that the status and the record carry. An empty
// stream has none.
func (c *Core) putOutput(e *Entry, data []byte, readers []hpke.PublicKey) (*protocol.BlobRef, error) {
	if len(data) == 0 {
		return nil, nil
	}
	x, err := e.Requester.PublicKey()
	if err != nil {
		return nil, err
	}
	sealed, err := protocol.Seal(protocol.SealedBlob, c.Env, append([]hpke.PublicKey{x}, readers...), data)
	if err != nil {
		return nil, err
	}
	h, err := c.State.PutBlob(sealed)
	if err != nil {
		return nil, err
	}
	return &protocol.BlobRef{Blob: h, Bytes: len(data)}, nil
}

type redacted struct {
	stdout, stderr []byte
	changed        bool
}

// redactOutput replaces the secrets in each stream. It gives an
// error when the engine cannot say that a stream is clean: the output is then withheld. The log
// has the names of the rules, and never a value.
func (c *Core) redactOutput(id string, res *sandbox.Result) (redacted, error) {
	out, found, err := c.scanOutput(res)
	if err != nil {
		return redacted{}, err
	}
	if out.changed {
		log.Printf("runner: the output of %s had secrets (rules: %s): redacted", id, strings.Join(found, ", "))
	}
	return out, nil
}

// scanOutput runs the scanner on each stream, and returns the names of the rules that matched.
func (c *Core) scanOutput(res *sandbox.Result) (redacted, []string, error) {
	out := redacted{stdout: res.Stdout, stderr: res.Stderr}
	scan := c.Run.Redact
	if scan == nil {
		scan = redact.Redact
	}
	var found []string
	for _, s := range []*[]byte{&out.stdout, &out.stderr} {
		clean, rules, err := scan(*s)
		if err != nil {
			return redacted{}, nil, err
		}
		if len(rules) > 0 {
			out.changed = true
			found = append(found, rules...)
		}
		*s = clean
	}
	return out, found, nil
}
