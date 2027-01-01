package approval

import (
	"fmt"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
)

// proposalPoll is how often the TUI asks the relays for proposals while it runs (ADR 0063,
// design 5.15).
const proposalPoll = 30 * time.Second

// proposalView is the proposal that the overlay shows, item by item.
type proposalView struct {
	a                  proposalAnswer
	isUser             bool
	items              []*item
	cur                int
	accepted, rejected []*item
}

// askProposals sends the questions to the relays. The answers come as frames.
func (m *tuiModel) askProposals() {
	m.u.syncLinks() // a new version of the user keyring can list other organizations
	m.proposalAsked = m.u.sendProposalQuestions()
	m.proposalAt = m.now()
}

// onProposalAnswer takes the answer to a question `proposal`. It returns false for any other frame.
// An answer replaces what the UI knew from this relay about this keyring. The header tells the user
// that a proposal waits.
func (m *tuiModel) onProposalAnswer(f *protocol.Frame) bool {
	q, ok := m.proposalAsked[*f.Ref]
	if !ok || (f.Proposal == nil && f.Error == nil) {
		return false
	}
	delete(m.proposalAsked, *f.Ref)
	var list []proposalAnswer
	for _, a := range m.proposalList {
		if a.l != q.l || a.pin != q.pin {
			list = append(list, a)
		}
	}
	if f.Proposal != nil && f.Proposal.Proposal != "" {
		list = append(list, proposalAnswer{q.l, q.pin, f.Proposal.Proposal})
	}
	m.proposalList = list
	return true
}

// proposalRelays gives the relays that have a proposal that has not ended, in the order of the list.
func (m *tuiModel) proposalRelays() []string {
	var names []string
	for _, l := range m.u.links {
		for _, a := range m.proposalList {
			if p, err := protocol.ParseProposal(a.text); a.l == l && err == nil && !p.Expired(m.now()) {
				name := l.e.String()
				if l.label != "" {
					name += " (" + safe(l.label) + ")"
				}
				names = append(names, name)
				break
			}
		}
	}
	return names
}

// openProposals starts the overlay with the proposals that the relays gave.
func (m *tuiModel) openProposals() {
	m.u.reload()
	m.proposalQueue = append([]proposalAnswer(nil), m.proposalList...)
	m.nextProposal()
	if m.overlay != overlayProposals && m.notice == "" {
		m.setNotice("No relay has a proposal for your keyrings.")
	}
}

// nextProposal shows the next proposal of the queue that can be shown, or closes the overlay.
func (m *tuiModel) nextProposal() {
	m.overlay, m.scroll, m.pv = overlayNone, 0, nil
	for len(m.proposalQueue) > 0 {
		a := m.proposalQueue[0]
		m.proposalQueue = m.proposalQueue[1:]
		items, isUser, why := m.u.loadProposal(a)
		if why != "" {
			m.setNotice(why)
			continue
		}
		m.pv = &proposalView{a: a, isUser: isUser, items: items}
		m.overlay = overlayProposals
		return
	}
}

// proposalKey takes a key of the overlay. a accepts, r rejects and s skips the item that is on the
// screen. esc ends the proposal: the items that were not decided are skipped.
func (m *tuiModel) proposalKey(key string) {
	pv := m.pv
	it := pv.items[pv.cur]
	switch key {
	case "a", "r":
		if it.invalid != "" {
			return
		}
		if key == "a" {
			pv.accepted = append(pv.accepted, it)
		} else {
			pv.rejected = append(pv.rejected, it)
		}
	case "s":
	case "esc", "q":
		pv.cur = len(pv.items)
	default:
		return
	}
	if key != "esc" && key != "q" {
		pv.cur++
	}
	if pv.cur < len(pv.items) {
		return
	}
	// The proposal is settled: sign the accepted items, then tell the relay about the rejected ones.
	signed := len(pv.accepted) == 0 || m.u.signAccepted(pv.a, pv.isUser, pv.accepted) == nil
	if signed && pv.isUser {
		m.u.syncLinks()
	}
	if signed && len(pv.rejected) > 0 {
		m.u.sendReject(pv.a, pv.rejected)
	}
	m.nextProposal()
}

func (m *tuiModel) proposalLines() []string {
	pv := m.pv
	what := "your personal organization keyring"
	version := m.u.id.Org.Version()
	switch {
	case pv.isUser:
		what, version = "your user keyring", m.u.id.User.Version()
	case pv.a.l.label != "":
		what, version = "the keyring of the organization "+safe(pv.a.l.label), m.u.versionOf(pv.a, false)
	}
	it := pv.items[pv.cur]
	l := []string{
		styleBold.Render(fmt.Sprintf("The relay %s proposes %d changes of %s (version %d)", pv.a.l.e, len(pv.items), what, version)),
		styleDim.Render("The reason is what the server wrote. The changes are what I computed."),
		"",
		styleBold.Render(fmt.Sprintf("Item %d of %d [%s]", pv.cur+1, len(pv.items), safe(it.id))),
		"  Reason (from the server): " + safe(it.reason),
	}
	if it.invalid != "" {
		return append(l, "", "  This item is not valid: "+safe(it.invalid), "  Press s to go on.")
	}
	l = append(l, "")
	for _, c := range it.diff {
		l = append(l, c.line())
	}
	return append(l, "", "  a accept   r reject   s skip   esc end the proposal (skip the rest)")
}

// proposalHeader is the text that the header adds when a relay has a proposal.
func (m *tuiModel) proposalHeader() string {
	names := m.proposalRelays()
	if len(names) == 0 {
		return ""
	}
	return " · proposals for your keyrings at " + strings.Join(names, ", ") + ": press c"
}
