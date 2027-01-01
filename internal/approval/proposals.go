package approval

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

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
		for _, pin := range u.proposalPins(l) {
			u.nextRef++
			ref := u.nextRef
			if l.send(&protocol.Frame{Ref: &ref, Proposal: &protocol.ProposalFrame{Pin: pin}}) == nil {
				asked[ref] = proposalQuestion{l, pin}
			}
		}
	}
	return asked
}

// proposalPins gives the keyrings that the UI asks a link about (design 5.15). The personal link
// gets the user keyring and the personal organization keyring. The link of a shared organization
// gets the keyring of the organization, when this user is an admin there: the relay answers an
// admin only.
func (u *UI) proposalPins(l *link) []protocol.Hash {
	if l.org == u.id.Org.Pin() {
		return []protocol.Hash{u.id.User.Pin(), u.id.Org.Pin()}
	}
	org, err := u.chainOf(u.id, l)
	if err != nil {
		return nil
	}
	if m, ok := org.Latest().Member(u.id.User.Pin()); !ok || !m.HasRole(keyring.RoleAdmin) {
		return nil
	}
	return []protocol.Hash{org.Pin()}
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
	create     string // the name of the organization that the item asks to create (ADR 0067). "": no
	diff       []change
	invalid    string // why the item cannot be chosen
}

// loadProposal reads the proposal of an answer and computes the difference of each item. It
// returns why when the proposal cannot be shown: it is not valid, it ended, or it is for another
// head than the one of the keyring. Another program can have signed a version, so it reads the
// keyring from the data directory once before it says that (ADR 0063).
func (u *UI) loadProposal(a proposalAnswer) (items []*item, isUser bool, why string) {
	p, err := protocol.ParseProposal(a.text)
	if err != nil {
		return nil, false, fmt.Sprintf("the relay %s sent a proposal that is not valid: %v", a.l.e, err)
	}
	if p.Expired(u.now()) {
		return nil, false, fmt.Sprintf("the proposal of %s ended", a.l.e)
	}
	isUser = a.pin == u.id.User.Pin()
	org, err := u.chainOf(u.id, a.l) // the keyring of an organization: the one of the link
	if !isUser && (err != nil || org.Pin() != a.pin) {
		return nil, false, fmt.Sprintf("the proposal of %s is for a keyring that the UI does not have", a.l.e)
	}
	head := func() (int, protocol.Hash) {
		if isUser {
			return u.id.User.Version(), u.id.User.Head()
		}
		return org.Version(), org.Head()
	}
	if v, h := head(); v != p.Base.Version || h != p.Base.Hash {
		u.reload()
		if !isUser && a.l.org != u.id.Org.Pin() {
			a.l.resync(u.now()) // the admin can have signed a version elsewhere
		}
		org, _ = u.chainOf(u.id, a.l)
		if v, h = head(); v != p.Base.Version || h != p.Base.Hash {
			return nil, false, fmt.Sprintf("the proposal of %s is out of date: it is for version %d of the keyring, and you have version %d",
				a.l.e, p.Base.Version, v)
		}
	}
	items = make([]*item, len(p.Items))
	orgs := slices.Clone(u.id.User.Latest().Orgs) // the labels in use: an item takes the labels of the items before it
	pending, err := u.st.PendingOrgs()
	if err != nil {
		return nil, false, fmt.Sprintf("I could not read the organizations that wait: %v", err)
	}
	for i := range p.Items {
		items[i] = u.preview(isUser, org, &p.Items[i], orgs)
		if items[i].create != "" {
			switch {
			case !a.l.e.IsServer():
				items[i].invalid, items[i].create, items[i].diff = "only a server can claim a new organization", "", nil
			case waits(pending, a.l.e.ServerHost(), items[i].id):
				items[i].invalid, items[i].create, items[i].diff = "you accepted this item, and the server did not claim the organization yet", "", nil
			default:
				orgs = append(orgs, keyring.OrgRef{Name: items[i].create})
			}
		}
		for _, c := range items[i].user {
			if c.Add == "org" {
				orgs = append(orgs, keyring.OrgRef{Pin: c.Pin, Name: c.Name})
			}
		}
	}
	return items, isUser, ""
}

// preview computes the difference that the changes of an item make, with no signature.
func (u *UI) preview(isUser bool, org *keyring.OrgChain, p *protocol.ProposalItem, orgs []keyring.OrgRef) *item {
	it := &item{id: p.ID, reason: p.Reason}
	if p.ReasonTooLong() {
		it.invalid = "the reason is longer than 500 bytes"
		return it
	}
	if p.Create != nil {
		if !isUser {
			it.invalid = "only a proposal for the user keyring can create an organization"
			return it
		}
		return u.previewCreate(it, *p.Create, orgs)
	}
	if isUser {
		ch, err := keyring.ParseUserChanges(p.Changes)
		if err == nil {
			ch = keyring.LabelOrgs(ch, orgs) // the UI signs the label that it shows, also when it signs fewer items
			var st *keyring.UserState
			if st, err = u.id.User.Preview(ch...); err == nil {
				it.user, it.diff = ch, diffUser(u.id.User.Latest(), st, u.id.Device.SigKey())
				if len(it.diff) == 0 {
					err = errors.New("the item shows no change")
				}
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
		if st, err = org.Preview(ch...); err == nil {
			it.org, it.diff = ch, diffOrg(org.Latest(), st)
			if len(it.diff) == 0 {
				err = errors.New("the item shows no change")
			}
		}
	}
	if err != nil {
		it.invalid = err.Error()
	}
	return it
}

// previewCreate shows an item that asks to create an organization (ADR 0067). The label is the
// one that the user keyring gets, and the item shows it.
func (u *UI) previewCreate(it *item, name string, orgs []keyring.OrgRef) *item {
	switch err := keyring.CheckOrgName(name); {
	case err != nil:
		it.invalid = err.Error()
	case len(orgs) >= keyring.MaxOrgs:
		it.invalid = fmt.Sprintf("the user keyring lists %d organizations already", keyring.MaxOrgs)
	default:
		// The pin is not known before the signature: the label is computed with a stand-in.
		label := keyring.LabelOrgs([]keyring.UserChange{{Add: "org", Pin: protocol.Hash("sha256:" + strings.Repeat("0", 64)), Name: name}}, orgs)[0].Name
		it.create = label
		it.diff = []change{{text: fmt.Sprintf("new organization %s: you are the only admin", safe(label)), authority: true}}
	}
	return it
}

// signAccepted signs one version with the changes of the accepted items, in the order of the list,
// and sends it to the relays. It refuses when the items do not apply together.
func (u *UI) signAccepted(a proposalAnswer, isUser bool, accepted []*item) error {
	var err error
	if isUser {
		var ch []keyring.UserChange
		for _, it := range accepted {
			if it.create != "" {
				u.createOrg(a.l, it.id, it.create)
				continue
			}
			ch = append(ch, it.user...)
		}
		claimed, done := u.settleOrgs()
		ch = append(ch, claimed...)
		defer func() {
			if err == nil {
				for _, pin := range done {
					if e := u.st.DropPendingOrg(pin, false); e != nil {
						u.printf("I could not update the record of an organization: %v\n", e)
					}
				}
			}
		}()
		if len(ch) == 0 {
			return nil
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
		var org *keyring.OrgChain
		if org, err = u.chainOf(u.id, a.l); err == nil {
			have := org.Version()
			if err = u.id.ApplyOrg(org, ch); err == nil {
				err = u.publishOrg(u.id, org, u.broadcastOrg(org.Pin()), have)
			}
		}
	}
	if err != nil {
		u.printf("\nI did not sign the accepted items: %v\n", err)
		return err
	}
	u.printf("\nI signed version %d with %d accepted items and sent it to the relays.\n", u.versionOf(a, isUser), len(accepted))
	return nil
}

func (u *UI) versionOf(a proposalAnswer, isUser bool) int {
	if isUser {
		return u.id.User.Version()
	}
	if org, err := u.chainOf(u.id, a.l); err == nil {
		return org.Version()
	}
	return 0
}

// waits says whether an accepted item of this server waits for its claim.
func waits(pending map[protocol.Hash]store.PendingOrg, server, item string) bool {
	for _, p := range pending {
		if p.Server == server && p.Item == item {
			return true
		}
	}
	return false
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
	oo := map[protocol.Hash]string{}
	for _, o := range old.Orgs {
		oo[o.Pin] = o.Name
	}
	no := map[protocol.Hash]string{}
	for _, o := range now.Orgs {
		no[o.Pin] = o.Name
		if _, ok := oo[o.Pin]; !ok {
			out = append(out, change{text: fmt.Sprintf("trust organization %s (%s)", safe(o.Name), o.Pin), authority: true})
		}
	}
	for _, o := range old.Orgs {
		if _, ok := no[o.Pin]; !ok {
			out = append(out, change{text: fmt.Sprintf("stop trusting organization %s (%s)", safe(o.Name), o.Pin)})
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
		default:
			who := fmt.Sprintf("member %s (%s)", safe(m.Name), m.User)
			if !slices.Equal(o.Roles, m.Roles) {
				out = append(out, change{text: fmt.Sprintf("%s: roles %s -> %s", who, roles(o.Roles), roles(m.Roles)),
					authority: m.HasRole(keyring.RoleAdmin) && !o.HasRole(keyring.RoleAdmin)})
			}
			for _, k := range m.Excluded {
				if !slices.Contains(o.Excluded, k) {
					out = append(out, change{text: fmt.Sprintf("%s: the organization refuses the key %s", who, safe(string(k.ID())))})
				}
			}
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
		if name, ok := or[k]; !ok {
			out = append(out, change{text: "add runner " + titleWithID(string(k.ID()), nr[k]), authority: true})
		} else if name != nr[k] {
			out = append(out, change{text: fmt.Sprintf("runner %s: name %q -> %q", safe(string(k.ID())), safe(name), safe(nr[k]))})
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
