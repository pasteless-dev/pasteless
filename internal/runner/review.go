package runner

import (
	"crypto/ecdh"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// DefaultReviewLife is how long a review lasts, by the clock of the runner
// (ADR 0004).
const DefaultReviewLife = 60 * time.Minute

// Place is where the commands of this runner run (design 6.6). The review
// shows it as facts.
type Place struct {
	Host string
	User string
	Dir  string
}

// builtinAlwaysAsk is the list of design 6.8. A command that has one of
// these makes the review not eligible for auto-accept.
var builtinAlwaysAsk = []string{"sudo", "doas", "pkexec", "reboot", "poweroff", "boltctl authorize"}

// Item is a request in a queue.
type Item struct {
	Entry   *Entry
	V       *Verified
	Review  *ReviewState // the current review, or nil while the item waits behind another
	Decided map[protocol.Hash]Approval
	Running bool
}

// Approval is one approval of a review: a user counts once.
type Approval struct {
	Key   protocol.KeyID // the device that signed
	Roles []string       // the roles of the user in the organization
}

// ReviewState is a review that the runner signed.
type ReviewState struct {
	Msg     protocol.Review
	Hash    protocol.Hash // the hash of the review message: a decision names it
	Sealed  *protocol.Sealed
	Expires time.Time
}

// errNoApprover and errTooManyApprovers make the status `rejected`.
var (
	errNoApprover       = errors.New("no approver")
	errTooManyApprovers = errors.New("too many approvers")
)

func (c *Core) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Core) life() time.Duration {
	if c.ReviewLife > 0 {
		return c.ReviewLife
	}
	return DefaultReviewLife
}

type device struct {
	key protocol.KeyID
	x   protocol.X25519ID
}

// approvers returns the devices that get the review of a request: the devices
// of the members who may approve its mode, and the devices of the user of the
// requester (design 4.5). A key that the organization excluded is left out.
func (c *Core) approvers(it *Item) ([]device, error) {
	rules := c.Keys.Rules()
	org := c.Keys.Org().Latest()
	seen := map[protocol.KeyID]bool{}
	var out []device
	for _, m := range org.Members {
		if m.User != it.V.Member.User && (rules == nil || !rules.CanApprove(m.Roles, it.V.Request.Mode)) {
			continue
		}
		us, err := c.Keys.UserLatest(m.User)
		if err != nil {
			continue // a member whose keyring we cannot read gets nothing
		}
		for _, d := range us.Devices {
			if m.KeyAllowed(d.Key) && !seen[d.Key] {
				seen[d.Key] = true
				out = append(out, device{d.Key, d.X25519})
			}
		}
	}
	if len(out) == 0 {
		return nil, errNoApprover
	}
	if len(out) > protocol.MaxApprover {
		return nil, errTooManyApprovers
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

// alwaysAsk reports whether the command has an entry of the always-ask list.
// The match is wide on purpose: the words of the entry must follow each other
// as words of the command, anywhere in it. This can only make a review not
// eligible. A better rule is an open question (ADR 0009).
func alwaysAsk(command string, entries []string) bool {
	words := strings.FieldsFunc(command, func(r rune) bool {
		return strings.ContainsRune(" \t\n;|&()<>`$'\"{}", r)
	})
	for _, e := range entries {
		want := strings.Fields(e)
		if len(want) == 0 {
			continue
		}
		for i := 0; i+len(want) <= len(words); i++ {
			if slices.Equal(words[i:i+len(want)], want) {
				return true
			}
		}
	}
	return false
}

// eligibility applies design 6.8 to a review (ADR 0012 and ADR 0013). The
// skeleton has no advisor, so no review is eligible.
func (c *Core) eligibility(req *protocol.Request) []string {
	reasons := []string{}
	if req.Mode == protocol.ModeIrreversible {
		reasons = append(reasons, "the mode is irreversible")
	}
	for _, e := range req.Expose {
		if protocol.ExposeKind(e) == "devices" {
			reasons = append(reasons, "exposes a device")
			break
		}
	}
	entries := slices.Clone(builtinAlwaysAsk)
	if r := c.Keys.Rules(); r != nil {
		entries = append(entries, r.AlwaysAsk...)
	}
	if alwaysAsk(req.Command, entries) {
		reasons = append(reasons, "the command is on the always-ask list")
	}
	return append(reasons, "no advisor")
}

func (c *Core) facts(req *protocol.Request) []protocol.Fact {
	fsValue := "writable"
	if req.Mode == protocol.ModeRead {
		fsValue = "read-only"
	}
	procs, devs := "hidden", []string{}
	for _, e := range req.Expose {
		if e == protocol.ExposeProcesses {
			procs = "visible"
		}
		if p, ok := protocol.ExposeDevice(e); ok {
			devs = append(devs, p)
		}
	}
	devices := "none"
	if len(devs) > 0 {
		devices = strings.Join(devs, ", ")
	}
	need := "none"
	if r := c.Keys.Rules(); r != nil {
		if a, ok := r.ApproveFor(req.Mode); ok {
			need = strconv.Itoa(a.Count)
		}
	}
	return []protocol.Fact{
		{Group: "location", Name: "host", Value: c.Place.Host},
		{Group: "location", Name: "user", Value: c.Place.User},
		{Group: "location", Name: "directory", Value: c.Place.Dir},
		{Group: "enforcement", Name: "file system", Value: fsValue},
		{Group: "enforcement", Name: "remote writes", Value: "not enforced"},
		{Group: "enforcement", Name: "host processes", Value: procs},
		{Group: "enforcement", Name: "devices", Value: devices},
		{Group: "enforcement", Name: "secret files", Value: "none exposed; the default list is hidden"},
		{Group: "policy", Name: "version", Value: strconv.Itoa(c.Keys.PolicyVersion())},
		{Group: "policy", Name: "approvals needed", Value: need},
	}
}

// makeReview signs a review of the request and seals it for the approvers. It
// returns errNoApprover or errTooManyApprovers when nobody can approve.
func (c *Core) makeReview(it *Item) (*ReviewState, error) {
	devs, err := c.approvers(it)
	if err != nil {
		return nil, err
	}
	req := &it.V.Request
	to := make([]protocol.KeyID, len(devs))
	xs := make([]*ecdh.PublicKey, len(devs))
	for i, d := range devs {
		to[i] = d.key
		if xs[i], err = d.x.PublicKey(); err != nil {
			return nil, err
		}
	}
	reasons := c.eligibility(req)
	expires := c.now().UTC().Add(c.life()).Truncate(time.Second)
	rv := protocol.Review{
		ID: it.Entry.ID, Request: it.Entry.Hash, To: to,
		Requester: protocol.ReviewRequester{Key: it.V.Requester.Key, Name: it.V.Requester.Name,
			User: it.V.Member.User, UserName: it.V.Member.Name, Roles: slices.Clone(it.V.Member.Roles)},
		Env: c.Env, Command: req.Command, Mode: req.Mode,
		Expose: slices.Clone(req.Expose), Facts: c.facts(req),
		Eligible: false, Reasons: reasons,
		Policy: c.Keys.PolicyVersion(), Org: c.orgRef(),
		AfterRecord: c.State.LastSeq(), Expires: expires,
	}
	if rv.Expose == nil {
		rv.Expose = []string{}
	}
	env, err := protocol.SignMessage(&rv, c.Key.Signer())
	if err != nil {
		return nil, fmt.Errorf("runner: cannot sign the review: %w", err)
	}
	hash, err := env.Hash()
	if err != nil {
		return nil, err
	}
	sealed, err := protocol.SealEnvelope(protocol.SealedReview, c.Env, xs, env)
	if err != nil {
		return nil, err
	}
	return &ReviewState{Msg: rv, Hash: hash, Sealed: sealed, Expires: expires}, nil
}

// roleSet is a helper for the tests and the decisions.
func memberRoles(m keyring.Member) []string { return slices.Clone(m.Roles) }
