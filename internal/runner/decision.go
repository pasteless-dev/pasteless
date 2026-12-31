package runner

import (
	"crypto/mldsa"
	"slices"

	"github.com/pasteless-dev/pasteless/protocol"
)

// DecisionResult is what a decision did. Why says it in a few words, for the
// log of the runner: the runner sends no answer to a decision.
type DecisionResult struct {
	Why string
	Effects
}

func ignored(why string) *DecisionResult { return &DecisionResult{Why: "ignored: " + why} }

// HandleDecision verifies a signed decision, and applies it (design 6.10). A
// decision that is not valid, or that is too late, changes nothing.
func (c *Core) HandleDecision(env protocol.Envelope) (*DecisionResult, error) {
	res, err := c.handleDecision(env)
	if err == nil {
		c.auditDecision(env, res)
	}
	return res, err
}

func (c *Core) handleDecision(env protocol.Envelope) (*DecisionResult, error) {
	payload, err := env.Bytes()
	if err != nil || env.PayloadType != protocol.TypeDecision || len(env.Signatures) != 1 {
		return ignored("not a signed decision"), nil
	}
	var d protocol.Decision
	if err := protocol.Unmarshal(payload, &d); err != nil {
		return ignored("not a valid decision"), nil
	}
	key := env.Signatures[0].KeyID

	// 1. The device key (design 5.6): a member, a device of the user keyring at
	// the version that the decision names, and still a device in the latest
	// version that the runner knows.
	org := c.Keys.Org()
	if d.Org.Version > org.Version() && refreshOrg(c.Keys) {
		org = c.Keys.Org()
	}
	member, ok := org.Latest().Member(d.User.Pin)
	if !ok && refreshOrg(c.Keys) {
		org = c.Keys.Org()
		member, ok = org.Latest().Member(d.User.Pin)
	}
	if !ok {
		return ignored("the user is not a member"), nil
	}
	us, err := c.Keys.User(d.User.Pin, d.User.Version)
	if err != nil {
		return ignored("the user keyring is not known"), nil
	}
	dev, ok := us.Device(key)
	if !ok || !member.KeyAllowed(key) {
		return ignored("the key is not a device of the user"), nil
	}
	if latest, err := c.Keys.UserLatest(d.User.Pin); err != nil {
		return ignored("the user keyring is not known"), nil
	} else if _, ok := latest.Device(key); !ok {
		return ignored("the device was removed"), nil
	} else if !latest.ListsOrg(org.Pin()) {
		return ignored("the user is not a member"), nil
	}
	// 2. The organization keyring that the decision names (design 5.13).
	if d.Org.Pin != org.Pin() || d.Org.Version > org.Version() {
		return ignored("the decision names an organization keyring that the runner does not have"), nil
	}
	pub, err := dev.Key.PublicKey()
	if err != nil {
		return ignored("bad key"), nil
	}
	if _, signers, err := env.Verify(protocol.TypeDecision, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		return pub, k == key
	}); err != nil || len(signers) != 1 {
		return ignored("the signature is not valid"), nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if d.Decline != nil {
		return c.decline(&d, key, member.User, member.Roles)
	}
	return c.approve(&d, key, member.User, member.Roles)
}

// itemByReview finds the item whose current review has this hash. Only the
// head of a queue has a review.
func (c *Core) itemByReview(h protocol.Hash) *Item {
	for _, q := range c.queues {
		if len(q) > 0 && q[0].Review != nil && q[0].Review.Hash == h {
			return q[0]
		}
	}
	return nil
}

func (c *Core) itemByRequest(h protocol.Hash) *Item {
	for _, q := range c.queues {
		for _, it := range q {
			if it.Entry.Hash == h {
				return it
			}
		}
	}
	return nil
}

// decline stops a request in any queue, at any time. It can come from a member
// who may approve the mode, or from the user of the requester.
func (c *Core) decline(d *protocol.Decision, key protocol.KeyID, user protocol.Hash, roles []string) (*DecisionResult, error) {
	it := c.itemByRequest(*d.Decline)
	if it == nil {
		return ignored("no open request has this hash: already decided"), nil
	}
	if it.Running {
		return ignored("the command runs already"), nil
	}
	rules := c.Keys.Rules()
	if user != it.V.Member.User && (rules == nil || !rules.CanApprove(roles, it.V.Request.Mode)) {
		return ignored("this user may not decline this request"), nil
	}
	info := settle{decidedBy: []protocol.KeyID{key}}
	info.forReview(it.Review)
	res := &DecisionResult{Why: "declined"}
	if err := c.drop(it, protocol.Status{Status: protocol.StatusDeclined}, info, &res.Effects); err != nil {
		return nil, err
	}
	if err := c.advance(it.V.Member.User, &res.Effects); err != nil {
		return nil, err
	}
	return res, nil
}

// approve counts an approval of the review at the head of a queue.
func (c *Core) approve(d *protocol.Decision, key protocol.KeyID, user protocol.Hash, roles []string) (*DecisionResult, error) {
	it := c.itemByReview(*d.Approve)
	if it == nil {
		return ignored("no review at the head of a queue has this hash"), nil
	}
	if it.Ready || it.Running {
		return ignored("already decided"), nil
	}
	if !c.now().Before(it.Review.Expires) {
		res := &DecisionResult{Why: "the review has expired: the runner makes a new review"}
		if err := c.renew(it, &res.Effects); err != nil {
			return nil, err
		}
		return res, nil
	}
	rules := c.Keys.Rules()
	if rules == nil || !rules.CanApprove(roles, it.V.Request.Mode) {
		return ignored("this user may not approve this mode"), nil
	}
	if _, again := it.Decided[user]; again {
		return ignored("this user approved already"), nil
	}
	it.Decided[user] = Approval{Key: key, Roles: slices.Clone(roles)}
	var who [][]string
	for _, a := range it.Decided {
		who = append(who, a.Roles)
	}
	if !rules.Complete(it.V.Request.Mode, who) {
		return &DecisionResult{Why: "counted: more approvals are needed"}, nil
	}
	it.Ready = true
	return &DecisionResult{Why: "approved"}, nil
}

// renew drops the review of an item and makes a new one. The old decisions
// are no longer valid (design 6.2, ADR 0004).
func (c *Core) renew(it *Item, eff *Effects) error {
	it.Review, it.Ready = nil, false
	it.Decided = map[protocol.Hash]Approval{}
	return c.advance(it.V.Member.User, eff)
}

// decidedBy returns the keys of the approvals of an item, in a fixed order.
func (it *Item) decidedBy() []protocol.KeyID {
	out := []protocol.KeyID{}
	for _, a := range it.Decided {
		out = append(out, a.Key)
	}
	slices.Sort(out)
	return out
}
