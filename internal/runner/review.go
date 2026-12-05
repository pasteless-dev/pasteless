package runner

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/secrets"
	"github.com/pasteless-dev/pasteless/internal/verbs"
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

// Item is a request in a queue.
type Item struct {
	Entry   *Entry
	V       *Verified
	Review  *ReviewState               // the current review, or nil while the item waits behind another
	Decided map[protocol.Hash]Approval // by the pin of the user: a user counts once
	Ready   bool                       // the approvals are complete
	Running bool

	advising bool               // the runner waits for advice for this item: the lock is free
	cancel   context.CancelFunc // stops the wait when the item ends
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
	// NoAdvice says why Msg has no advice (ADR 0020). The runner keeps it for the
	// record: the review does not show it.
	NoAdvice string
}

// recordAdvice gives what the history record keeps about the advice of a review
// (ADR 0020): the advice, or the reason for none.
func (rs *ReviewState) recordAdvice() (*protocol.RecordAdvice, string) {
	a := rs.Msg.Advice
	if a == nil {
		return nil, rs.NoAdvice
	}
	return &protocol.RecordAdvice{Name: a.Name, Recommendation: a.Recommendation, Strength: a.Strength,
		ModeCorrect: a.ModeCorrect, ModeStrength: a.ModeStrength, Origin: rs.Msg.Origin, Advisor: rs.Msg.Advisor}, ""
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
	x   protocol.EncKey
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
			id := d.Key.ID()
			if m.KeyAllowed(id) && !seen[id] {
				seen[id] = true
				out = append(out, device{id, d.Enc})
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

// autoAcceptCheck applies design 6.8 to a review (ADR 0012, ADR 0013, ADR 0014).
// A review with no advice is not auto-acceptable.
func (c *Core) autoAcceptCheck(req *protocol.Request, an *verbs.Result, advice bool) []string {
	blockers := []string{}
	if req.Mode == protocol.ModeIrreversible {
		blockers = append(blockers, "the mode is irreversible")
	}
	for _, e := range req.Expose {
		if protocol.ExposeKind(e) == "devices" {
			blockers = append(blockers, "exposes a device")
			break
		}
	}
	if f, ok := an.FirstUnknown(); ok {
		why := f.Why
		if f.Program != "" {
			why = f.Program + ": " + f.Why
		}
		blockers = append(blockers, "the command cannot be classified ("+why+")")
	}
	if len(an.AlwaysAsk) > 0 {
		blockers = append(blockers, "the command is on the always-ask list ("+strings.Join(an.AlwaysAsk, ", ")+")")
	}
	if f, ok := an.FirstSure(modeClass(req.Mode)); ok {
		blockers = append(blockers, "the verbs of the command are above the declared mode ("+f.Text()+")")
	} else if an.Class > modeClass(req.Mode) {
		for _, f := range an.Findings {
			if !f.Unknown && f.Class > modeClass(req.Mode) {
				blockers = append(blockers, "the verbs of the command may be above the declared mode ("+f.Text()+")")
				break
			}
		}
	}
	if tw := tripwireOf(req); tw != "" {
		blockers = append(blockers, "the text of the request speaks to the reviewer ("+tw+")")
	}
	if !advice {
		blockers = append(blockers, "no advice")
	}
	return blockers
}

// ruleFacts are the facts of the verb rules (ADR 0014).
func ruleFacts(req *protocol.Request, an *verbs.Result) []protocol.Fact {
	declared := modeClass(req.Mode)
	v := "read"
	if an.Class > verbs.Read {
		var parts []string
		for _, f := range an.Findings {
			if !f.Unknown && f.Class == an.Class && len(parts) < 3 {
				parts = append(parts, f.Text())
			}
		}
		v = an.Class.String() + ": " + strings.Join(parts, ", ")
	}
	classified := "yes"
	if f, ok := an.FirstUnknown(); ok {
		why := f.Why
		if f.Program != "" {
			why = f.Program + ": " + f.Why
		}
		classified = "no: " + why
	}
	match := "yes"
	switch {
	case an.Class > declared:
		match = "no"
	case !an.Classified:
		match = "unknown"
	}
	ask := "none"
	if len(an.AlwaysAsk) > 0 {
		ask = strings.Join(an.AlwaysAsk, ", ")
	}
	return []protocol.Fact{
		{Group: "rules", Name: "verbs", Value: v},
		{Group: "rules", Name: "classified", Value: classified},
		{Group: "rules", Name: "declared mode matches the verbs", Value: match},
		{Group: "rules", Name: "always-ask", Value: ask},
	}
}

func (c *Core) facts(req *protocol.Request, an *verbs.Result) []protocol.Fact {
	fsValue := "writable"
	if req.Mode == protocol.ModeRead {
		fsValue = "read-only"
		if c.discards() {
			fsValue = "read-only; writes to the working directory are discarded"
		}
	}
	procs, network, devs := "hidden", "none", []string{}
	for _, e := range req.Expose {
		if e == protocol.ExposeProcesses {
			procs = "visible"
		}
		if e == protocol.ExposeNetwork {
			network = "exposed"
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
	facts := []protocol.Fact{
		{Group: "location", Name: "host", Value: c.Place.Host},
		{Group: "location", Name: "user", Value: c.Place.User},
		{Group: "location", Name: "directory", Value: c.Place.Dir},
		{Group: "enforcement", Name: "file system", Value: fsValue},
		{Group: "enforcement", Name: "remote writes", Value: "not enforced"},
		{Group: "enforcement", Name: "host processes", Value: procs},
		{Group: "enforcement", Name: "devices", Value: devices},
		{Group: "enforcement", Name: "network", Value: network},
		{Group: "policy", Name: "version", Value: strconv.Itoa(c.Keys.PolicyVersion())},
		{Group: "policy", Name: "approvals needed", Value: need},
	}
	facts = append(facts[:8:8], append(c.secretFacts(req), facts[8:]...)...)
	return append(append(facts, ruleFacts(req, an)...), textFacts(req)...)
}

// tripwireOf checks the text that the agent wrote: the command, the reason and the names of the
// hidden files that it shows.
func tripwireOf(req *protocol.Request) string {
	return Tripwire(append([]string{req.Command, req.Why}, req.Unhide...)...)
}

// textFacts are the facts about the text of the request (design 6.6).
func textFacts(req *protocol.Request) []protocol.Fact {
	tw := tripwireOf(req)
	if tw == "" {
		tw = "none"
	}
	return []protocol.Fact{{Group: "text", Name: "tripwire", Value: tw}}
}

// secretFacts are the facts about the secret files (design 6.4): which ones the command can
// see, and if the scan of the project is complete.
func (c *Core) secretFacts(req *protocol.Request) []protocol.Fact {
	plan := c.secretPlan(req)
	dir := c.Run.Dir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	show := func(paths []string) string {
		var out []string
		for _, p := range paths {
			out = append(out, secrets.Display(p, dir, c.Run.Home))
		}
		return strings.Join(out, ", ")
	}
	value := "none exposed; the files of the list and of the project are hidden"
	if len(plan.Exposed) > 0 {
		value = "exposed: " + show(plan.Exposed) + ". The others are hidden"
	}
	if len(plan.NotHidden) > 0 {
		value += ". Named, but not on the list: " + strings.Join(plan.NotHidden, ", ")
	}
	if len(plan.Refused) > 0 {
		value += ". Named, but never shown (the state of Pasteless): " + strings.Join(plan.Refused, ", ")
	}
	out := []protocol.Fact{{Group: "enforcement", Name: "secret files", Value: value}}
	if plan.Truncated {
		out = append(out, protocol.Fact{Group: "enforcement", Name: "secret scan",
			Value: fmt.Sprintf("stopped at the limit of %d entries: a secret file that it did not see is not hidden", secrets.MaxEntries)})
	}
	return out
}

// prepared is what the runner computes before it asks for advice. The facts and
// the record number belong to the time of the question (design 6.2).
type prepared struct {
	an          *verbs.Result
	facts       []protocol.Fact
	afterRecord int64
}

// prepare computes the facts of the request.
func (c *Core) prepare(it *Item) *prepared {
	req := &it.V.Request
	var ask []string
	if r := c.Keys.Rules(); r != nil {
		ask = r.AlwaysAsk
	}
	an := verbs.Analyze(req.Command, ask)
	p := &prepared{an: an, facts: c.facts(req, an), afterRecord: c.State.LastSeq()}
	return p
}

// makeReview signs a review of the request, with the advice if there is some
// (else noAdvice says why), and seals it for the approvers. It returns
// errNoApprover or errTooManyApprovers when nobody can approve.
func (c *Core) makeReview(it *Item, p *prepared, advice *protocol.Advice, advisor protocol.KeyID, noAdvice string) (*ReviewState, error) {
	devs, err := c.approvers(it)
	if err != nil {
		return nil, err
	}
	req := &it.V.Request
	to := make([]protocol.KeyID, len(devs))
	xs := make([]hpke.PublicKey, len(devs))
	for i, d := range devs {
		to[i] = d.key
		if xs[i], err = d.x.PublicKey(); err != nil {
			return nil, err
		}
	}
	if p == nil {
		p = c.prepare(it)
	}
	blockers := c.autoAcceptCheck(req, p.an, advice != nil)
	expires := c.now().UTC().Add(c.life()).Truncate(time.Second)
	rv := protocol.Review{
		ID: it.Entry.ID, Request: it.Entry.Hash, To: to,
		Requester: protocol.ReviewRequester{Key: it.V.Requester.Key.ID(), Name: it.V.Requester.Name,
			User: it.V.Member.User, UserName: it.V.Member.Name, Roles: slices.Clone(it.V.Member.Roles)},
		Env: c.Env, Command: req.Command, Mode: req.Mode,
		Expose: slices.Clone(req.Expose), Why: req.Why, Facts: p.facts,
		AutoAcceptable: len(blockers) == 0, Blockers: blockers,
		Policy: c.Keys.PolicyVersion(), Org: c.orgRef(),
		AfterRecord: p.afterRecord, Expires: expires, Advice: advice,
	}
	if advice != nil {
		rv.Origin, rv.Advisor = protocol.OriginAdvisor, advisor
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
	c.auditReview(&rv, hash)
	return &ReviewState{Msg: rv, Hash: hash, Sealed: sealed, Expires: expires, NoAdvice: noAdvice}, nil
}

// discards says if the sandbox gives a command of mode read a layer that it throws away (ADR 0032).
func (c *Core) discards() bool {
	l, ok := c.Exec.(interface{ Discards() bool })
	return ok && l.Discards()
}
