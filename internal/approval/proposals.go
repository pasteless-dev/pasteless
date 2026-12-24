package approval

import (
	"bufio"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// proposalWait is how long `pasteless proposals` waits for the answers of the relays.
const proposalWait = 5 * time.Second

// RunProposals is `pasteless proposals`: it asks the relays for the proposals of the user keyring
// and of the personal organization keyring, and lets the signer accept, reject or skip each item
// (ADR 0063, design 5.15).
func RunProposals(ctx context.Context, o Options) error {
	u, ctx, done, err := open(ctx, o, false)
	if err != nil {
		return err
	}
	defer done()
	if u.in == nil {
		u.in = bufio.NewReader(u.o.In)
	}
	return u.proposals(ctx)
}

type proposalAnswer struct {
	l    *link
	pin  protocol.Hash
	text string
}

type proposalQuestion struct {
	l   *link
	pin protocol.Hash
}

// sendProposalQuestions sends the question for each keyring to each link that is up. It returns the
// questions by their ref. A relay that refuses the question has no proposal for this device.
func (u *UI) sendProposalQuestions() map[uint64]proposalQuestion {
	asked := map[uint64]proposalQuestion{}
	for _, l := range u.links {
		for _, pin := range []protocol.Hash{u.id.User.Pin(), u.id.Org.Pin()} {
			u.nextRef++
			ref := u.nextRef
			if l.send(&protocol.Frame{Ref: &ref, Proposal: &protocol.ProposalFrame{Pin: pin}}) == nil {
				asked[ref] = proposalQuestion{l, pin}
			}
		}
	}
	return asked
}

// askProposals asks the relays, and collects the answers that come in time.
func (u *UI) askProposals(ctx context.Context) []proposalAnswer {
	asked := u.sendProposalQuestions()
	var out []proposalAnswer
	timeout := time.After(proposalWait)
	for len(asked) > 0 {
		select {
		case m, ok := <-u.frames:
			if !ok || m.f.Ref == nil {
				continue
			}
			q, ok := asked[*m.f.Ref]
			if !ok || q.l != m.from {
				continue
			}
			delete(asked, *m.f.Ref)
			if m.f.Proposal != nil && m.f.Proposal.Proposal != "" {
				out = append(out, proposalAnswer{q.l, q.pin, m.f.Proposal.Proposal})
			}
		case <-timeout:
			return out
		case <-ctx.Done():
			return out
		}
	}
	return out
}

func (u *UI) proposals(ctx context.Context) error {
	answers := u.askProposals(ctx)
	if len(answers) == 0 {
		u.printf("No relay has a proposal for your keyrings.\n")
		return nil
	}
	for _, a := range answers {
		if err := u.decideProposal(a); err != nil {
			return err
		}
	}
	return nil
}

// change is one line of the difference between a keyring and the keyring with an item.
type change struct {
	text      string
	authority bool // it gives authority
	own       bool // it removes the device that signs
}

func (c change) line() string {
	s := "  " + c.text
	if c.authority {
		s += "   [gives authority]"
	}
	if c.own {
		s += "   [removes THIS device]"
	}
	return s
}

// item is an item of a proposal, with what the client computed from its changes.
type item struct {
	id, reason string
	user       []keyring.UserChange
	org        []keyring.OrgChange
	diff       []change
	invalid    string // why the item cannot be chosen
}

func (u *UI) decideProposal(a proposalAnswer) error {
	p, err := protocol.ParseProposal(a.text)
	if err != nil {
		u.printf("The relay %s sent a proposal that is not valid: %v\n", a.l.e, err)
		return nil
	}
	if p.Expired(u.now()) {
		return nil
	}
	isUser := a.pin == u.id.User.Pin()
	head := func() (int, protocol.Hash) {
		if isUser {
			return u.id.User.Version(), u.id.User.Head()
		}
		return u.id.Org.Version(), u.id.Org.Head()
	}
	if v, h := head(); v != p.Base.Version || h != p.Base.Hash {
		u.reload() // another program can have signed a version
		if v, h = head(); v != p.Base.Version || h != p.Base.Hash {
			u.printf("The proposal of %s is out of date: it is for version %d of the keyring, and you have version %d.\n",
				a.l.e, p.Base.Version, v)
			return nil
		}
	}
	items := make([]*item, len(p.Items))
	for i := range p.Items {
		items[i] = u.preview(isUser, &p.Items[i])
	}
	what := "your personal organization keyring"
	if isUser {
		what = "your user keyring"
	}
	v, _ := head()
	u.printf("\nThe relay %s proposes %d changes of %s (version %d).\n", a.l.e, len(items), what, v)
	u.printf("The reasons are what the server wrote. The changes are what I computed.\n")
	var accepted, rejected []*item
	for n, it := range items {
		u.printf("\nItem %d of %d [%s]\n  Reason (from the server): %s\n", n+1, len(items), safe(it.id), safe(it.reason))
		if it.invalid != "" {
			u.printf("  This item is not valid: %s\n", it.invalid)
			continue
		}
		for _, c := range it.diff {
			u.printf("%s\n", c.line())
		}
		ans, err := u.askItem()
		if err != nil {
			u.printf("\nNo answer: I skip the other items.\n")
			break
		}
		switch ans {
		case "accept":
			accepted = append(accepted, it)
		case "reject":
			rejected = append(rejected, it)
		}
	}
	uploaded := true
	if len(accepted) > 0 {
		uploaded = u.signAccepted(isUser, accepted) == nil
	}
	if uploaded && len(rejected) > 0 {
		u.sendReject(a, rejected)
	}
	return nil
}

// askItem asks what to do with an item. The default is skip.
func (u *UI) askItem() (string, error) {
	for {
		u.printf("  accept, reject or skip? [skip] ")
		line, err := u.in.ReadString('\n')
		if line == "" && err != nil {
			return "", err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "a", "accept":
			return "accept", nil
		case "r", "reject":
			return "reject", nil
		case "", "s", "skip":
			return "skip", nil
		}
	}
}

// preview computes the difference that the changes of an item make, with no signature.
func (u *UI) preview(isUser bool, p *protocol.ProposalItem) *item {
	it := &item{id: p.ID, reason: p.Reason}
	if p.ReasonTooLong() {
		it.invalid = "the reason is longer than 500 bytes"
		return it
	}
	if isUser {
		ch, err := keyring.ParseUserChanges(p.Changes)
		if err == nil {
			var st *keyring.UserState
			if st, err = u.id.User.Preview(ch...); err == nil {
				it.user, it.diff = ch, diffUser(u.id.User.Latest(), st, u.id.Device.SigKey())
			}
		}
		if err != nil {
			it.invalid = err.Error()
		}
		return it
	}
	ch, err := keyring.ParseOrgChanges(p.Changes)
	if err == nil {
		var st *keyring.OrgState
		if st, err = u.id.Org.Preview(ch...); err == nil {
			it.org, it.diff = ch, diffOrg(u.id.Org.Latest(), st)
		}
	}
	if err != nil {
		it.invalid = err.Error()
	}
	return it
}

// signAccepted signs one version with the changes of the accepted items, in the order of the list,
// and sends it to the relays. It refuses when the items do not apply together.
func (u *UI) signAccepted(isUser bool, accepted []*item) error {
	var err error
	if isUser {
		var ch []keyring.UserChange
		for _, it := range accepted {
			ch = append(ch, it.user...)
		}
		have := u.id.User.Version()
		if err = u.id.ApplyUser(ch); err == nil {
			for _, f := range protocol.ChainFrames(u.id.User.Pin(), have+1, u.id.User.Envelopes()[have:]) {
				if e := u.broadcast(f); e != nil {
					err = e
				}
			}
		}
	} else {
		var ch []keyring.OrgChange
		for _, it := range accepted {
			ch = append(ch, it.org...)
		}
		have := u.id.Org.Version()
		if err = u.id.ApplyOrg(ch); err == nil {
			err = u.publishOrg(u.id, u.broadcast, have)
		}
	}
	if err != nil {
		u.printf("\nI did not sign the accepted items: %v\n", err)
		return err
	}
	u.printf("\nI signed version %d with %d accepted items and sent it to the relays.\n", u.versionOf(isUser), len(accepted))
	return nil
}

func (u *UI) versionOf(isUser bool) int {
	if isUser {
		return u.id.User.Version()
	}
	return u.id.Org.Version()
}

// sendReject tells the relay that gave the proposal which items the signer rejected.
func (u *UI) sendReject(a proposalAnswer, rejected []*item) {
	ids := make([]string, len(rejected))
	for i, it := range rejected {
		ids[i] = it.id
	}
	env, err := protocol.SignMessage(&protocol.ProposalReject{Pin: a.pin, IDs: ids}, u.id.Device.Signer())
	if err == nil {
		err = a.l.send(&protocol.Frame{Reject: &protocol.RejectFrame{Pin: a.pin, Envelope: env}})
	}
	if err != nil {
		u.printf("I could not tell the relay about the rejected items: %v\n", err)
		return
	}
	u.printf("I told the relay about %d rejected items.\n", len(rejected))
}

// ---- the difference between two states ----

func diffUser(old, now *keyring.UserState, self protocol.SigKey) []change {
	var out []change
	if old.Name != now.Name {
		out = append(out, change{text: fmt.Sprintf("name: %q -> %q", safe(old.Name), safe(now.Name))})
	}
	keys := func(s *keyring.UserState, devices bool) map[protocol.SigKey]string {
		m := map[protocol.SigKey]string{}
		if devices {
			for _, d := range s.Devices {
				m[d.Key] = d.Name
			}
		} else {
			for _, r := range s.Requesters {
				m[r.Key] = r.Name
			}
		}
		return m
	}
	for _, kind := range []string{"device", "requester"} {
		o, n := keys(old, kind == "device"), keys(now, kind == "device")
		for _, k := range sortedSigKeys(n) {
			if _, ok := o[k]; !ok {
				out = append(out, change{text: "add " + kind + " " + titleWithID(string(k.ID()), n[k]), authority: true})
			}
		}
		for _, k := range sortedSigKeys(o) {
			if _, ok := n[k]; !ok {
				out = append(out, change{text: "remove " + kind + " " + titleWithID(string(k.ID()), o[k]), own: k == self})
			}
		}
	}
	return out
}

func diffOrg(old, now *keyring.OrgState) []change {
	var out []change
	if old.Name != now.Name {
		out = append(out, change{text: fmt.Sprintf("name: %q -> %q", safe(old.Name), safe(now.Name))})
	}
	om := map[protocol.Hash]keyring.Member{}
	for _, m := range old.Members {
		om[m.User] = m
	}
	nm := map[protocol.Hash]keyring.Member{}
	for _, m := range now.Members {
		nm[m.User] = m
	}
	for _, m := range now.Members {
		o, ok := om[m.User]
		switch {
		case !ok:
			out = append(out, change{text: fmt.Sprintf("add member %s (%s) with the roles %s", safe(m.Name), m.User, roles(m.Roles)), authority: true})
		case !slices.Equal(o.Roles, m.Roles) || !slices.Equal(o.Excluded, m.Excluded):
			out = append(out, change{text: fmt.Sprintf("member %s (%s): roles %s -> %s", safe(m.Name), m.User, roles(o.Roles), roles(m.Roles)),
				authority: m.HasRole(keyring.RoleAdmin) && !o.HasRole(keyring.RoleAdmin)})
		}
	}
	for _, m := range old.Members {
		if _, ok := nm[m.User]; !ok {
			out = append(out, change{text: fmt.Sprintf("remove member %s (%s)", safe(m.Name), m.User)})
		}
	}
	or, nr := map[protocol.SigKey]string{}, map[protocol.SigKey]string{}
	for _, r := range old.Runners {
		or[r.Key] = r.Name
	}
	for _, r := range now.Runners {
		nr[r.Key] = r.Name
	}
	for _, k := range sortedSigKeys(nr) {
		if _, ok := or[k]; !ok {
			out = append(out, change{text: "add runner " + titleWithID(string(k.ID()), nr[k]), authority: true})
		}
	}
	for _, k := range sortedSigKeys(or) {
		if _, ok := nr[k]; !ok {
			out = append(out, change{text: "remove runner " + titleWithID(string(k.ID()), or[k])})
		}
	}
	oa, na := map[protocol.SigKey]string{}, map[protocol.SigKey]string{}
	for _, a := range old.Advisors {
		oa[a.Key] = a.Name
	}
	for _, a := range now.Advisors {
		na[a.Key] = a.Name
	}
	for _, k := range sortedSigKeys(na) {
		if _, ok := oa[k]; !ok {
			out = append(out, change{text: "add advisor " + titleWithID(string(k.ID()), na[k]), authority: true})
		}
	}
	for _, k := range sortedSigKeys(oa) {
		if _, ok := na[k]; !ok {
			out = append(out, change{text: "remove advisor " + titleWithID(string(k.ID()), oa[k])})
		}
	}
	return out
}

func roles(r []string) string { return "[" + strings.Join(r, " ") + "]" }

func sortedSigKeys(m map[protocol.SigKey]string) []protocol.SigKey {
	out := make([]protocol.SigKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
