package approval

import (
	"crypto/mldsa"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// proposalHarness is a TUI that has asked the relay for proposals, and a second device in its user keyring.
type proposalHarness struct {
	*tuiHarness
	phone *store.KeyPair
	refs  map[protocol.Hash]uint64 // the ref of the question for each keyring, in the last round
}

func newProposalHarness(t *testing.T) *proposalHarness {
	t.Helper()
	h := &proposalHarness{tuiHarness: newTUIHarness(t)}
	h.link.e = relaynet.MustParseList("127.0.0.1:7777")[0]
	var err error
	if h.phone, err = store.NewKeyPair(); err != nil {
		t.Fatal(err)
	}
	if err := h.id().ApplyUser([]keyring.UserChange{{Add: "device", Key: h.phone.SigKey(), Enc: h.phone.EncKey(), Name: "phone", Proof: h.proof(h.phone, "device", h.id().User.Pin())}}); err != nil {
		t.Fatal(err)
	}
	h.m.Init()
	h.round()
	return h
}

// round reads the questions that the UI sent in the last round.
func (h *proposalHarness) round() {
	h.t.Helper()
	h.refs = map[protocol.Hash]uint64{}
	for _, f := range h.frames() {
		if f.Proposal != nil && f.Ref != nil {
			h.refs[f.Proposal.Pin] = *f.Ref
		}
	}
	if len(h.refs) != 2 {
		h.t.Fatalf("the UI asked %d questions, want 2 (the user keyring and the organization)", len(h.refs))
	}
}

// answer gives the answer of the relay for a keyring: a proposal text, or "" for none.
func (h *proposalHarness) answer(pin protocol.Hash, text string) {
	ref := h.refs[pin]
	h.m.proposalAsked[ref] = proposalQuestion{h.link, pin} // a relay answers each question once: this is a new round
	h.update(h.frame(&protocol.Frame{Ref: &ref, Proposal: &protocol.ProposalFrame{Pin: pin, Proposal: text}}))
}

func (h *proposalHarness) proposal(base int, hash protocol.Hash, expires time.Time, items ...protocol.ProposalItem) string {
	p := protocol.Proposal{Base: protocol.ProposalBase{Version: base, Hash: hash}, Items: items, Expires: expires}
	b, err := json.Marshal(p)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func (h *proposalHarness) userProposal(expires time.Time, items ...protocol.ProposalItem) string {
	id := h.id()
	return h.proposal(id.User.Version(), id.User.Head(), expires, items...)
}

func (h *proposalHarness) userItem(id, reason string, changes ...keyring.UserChange) protocol.ProposalItem {
	return h.item(id, reason, changes)
}

func (h *proposalHarness) item(id, reason string, changes any) protocol.ProposalItem {
	b, err := json.Marshal(changes)
	if err != nil {
		h.t.Fatal(err)
	}
	return protocol.ProposalItem{ID: id, Changes: b, Reason: reason}
}

// id is the identity that the UI has now: the UI reads the keys again from the disk when it opens the proposals.
func (h *proposalHarness) id() *store.Identity { return h.m.u.id }

// proof is the proof of the key k for a role in the keyring with this pin (ADR 0065).
func (h *proposalHarness) proof(k *store.KeyPair, role string, pin protocol.Hash) string {
	h.t.Helper()
	p, err := keyring.Prove(k.Signer(), role, pin)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// keys presses each key in turn.
func (h *proposalHarness) keys(k ...string) {
	for _, x := range k {
		h.key(x)
	}
}

var proposalFar = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// The header names the relay that has a proposal. The signer accepts one item, rejects another and skips the
// third. The UI signs one version with the accepted item, and tells the relay about the rejected one (ADR 0063).
func TestProposalsAcceptRejectSkip(t *testing.T) {
	h := newProposalHarness(t)
	evil, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	h.mustNotContain("proposals for your keyrings")
	user := h.id().User
	v0 := user.Version()
	h.answer(user.Pin(), h.userProposal(proposalFar,
		h.userItem("1", "the phone is stolen \x1b[31m", keyring.UserChange{Remove: "device", Key: h.phone.SigKey()}),
		h.userItem("2", "a new requester", keyring.UserChange{Add: "requester", Key: evil.SigKey(), Enc: evil.EncKey(), Name: "evil", Proof: h.proof(evil, "requester", user.Pin())}),
		h.userItem("3", "nothing", keyring.UserChange{Remove: "device", Key: evil.SigKey()}),
		h.userItem("4", "the last one", keyring.UserChange{Add: "requester", Key: evil.SigKey(), Enc: evil.EncKey(), Name: "agent", Proof: h.proof(evil, "requester", user.Pin())})))
	h.mustContain("proposals for your keyrings at 127.0.0.1:7777: press c")
	h.key("c")
	h.mustContain("proposes 4 changes of your user keyring", "Item 1 of 4 [1]", "remove device phone", `\u{001B}[31m`)
	h.key("a")
	h.mustContain("Item 2 of 4 [2]", "add requester evil", "[gives authority]")
	h.key("r")
	h.mustContain("Item 3 of 4 [3]", "This item is not valid")
	h.key("a") // an item that is not valid cannot be accepted
	h.mustContain("Item 3 of 4 [3]")
	h.key("s")
	h.mustContain("Item 4 of 4 [4]", "add requester agent")
	h.key("s")
	h.mustNotContain("Item 4 of 4")
	if got := h.id().User.Version(); got != v0+1 {
		t.Fatalf("the user keyring has version %d, want %d", got, v0+1)
	}
	for _, d := range h.id().User.Latest().Devices {
		if d.Name == "phone" {
			t.Error("the phone is still a device")
		}
	}
	if len(h.id().User.Latest().Requesters) != 0 {
		t.Errorf("a requester was added: %+v", h.id().User.Latest().Requesters)
	}
	var sent, rejected bool
	for _, f := range h.frames() {
		switch {
		case f.Keyrings != nil && f.Keyrings.Pin == user.Pin() && f.Keyrings.From == v0+1:
			sent = true
		case f.Reject != nil:
			var m protocol.ProposalReject
			pub, _ := h.id().Device.SigKey().PublicKey()
			if _, err := f.Reject.Envelope.Open(&m, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == h.id().Device.KeyID() }); err != nil {
				t.Fatal(err)
			}
			rejected = len(m.IDs) == 1 && m.IDs[0] == "2" && m.Pin == user.Pin()
		}
	}
	if !sent || !rejected {
		t.Errorf("the UI sent the new version: %v, and the rejection of item 2: %v", sent, rejected)
	}
}

// The UI marks a change that removes the device that signs. esc ends the proposal: the items that were decided count, the
// others are skipped.
func TestProposalsOwnDeviceAndEsc(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	h.answer(user.Pin(), h.userProposal(proposalFar,
		h.userItem("1", "r", keyring.UserChange{Remove: "device", Key: h.phone.SigKey()}),
		h.userItem("2", "r", keyring.UserChange{Remove: "device", Key: h.id().Device.SigKey()}),
		h.userItem("3", "r", keyring.UserChange{Add: "requester", Key: h.phone.SigKey(), Enc: h.phone.EncKey(), Name: "x", Proof: h.proof(h.phone, "requester", user.Pin())})))
	h.key("c")
	h.key("a")
	h.mustContain("[removes THIS device]")
	h.key("esc")
	h.mustNotContain("Item")
	devices := h.id().User.Latest().Devices
	if len(devices) != 1 || devices[0].Name == "phone" || len(h.id().User.Latest().Requesters) != 0 {
		t.Errorf("devices: %d, requesters: %d", len(devices), len(h.id().User.Latest().Requesters))
	}
}

// A proposal that ended does not show in the header. A proposal for another head is out of date. The signer decides
// nothing, and the keyring does not change.
func TestProposalsEndedAndOutOfDate(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	rm := h.userItem("1", "r", keyring.UserChange{Remove: "device", Key: h.phone.SigKey()})
	h.answer(user.Pin(), h.userProposal(h.now.Add(-time.Second), rm))
	h.mustNotContain("proposals for your keyrings")
	h.key("c")
	h.mustContain("ended")
	h.answer(user.Pin(), h.proposal(user.Version()-1, user.Head(), proposalFar, rm))
	h.mustContain("proposals for your keyrings")
	h.key("c")
	h.mustContain("is out of date")
	if h.m.overlay != overlayNone {
		t.Error("the overlay is open")
	}
	if got := h.id().User.Latest().Devices; len(got) != 2 {
		t.Errorf("the keyring changed: %d devices", len(got))
	}
}

// Accepted items that do not apply together make no version, and the UI tells the relay nothing about the others.
func TestProposalsAcceptedItemsThatDoNotApplyTogether(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	v0 := user.Version()
	rm := keyring.UserChange{Remove: "device", Key: h.phone.SigKey()}
	h.answer(user.Pin(), h.userProposal(proposalFar,
		h.userItem("1", "a", rm), h.userItem("2", "b", rm), h.userItem("3", "c", keyring.UserChange{Remove: "device", Key: h.id().Device.SigKey()})))
	h.key("c")
	h.keys("a", "a", "r")
	if got := h.id().User.Version(); got != v0 {
		t.Errorf("the keyring changed: version %d", got)
	}
	for _, f := range h.frames() {
		if f.Reject != nil {
			t.Error("the UI sent a rejection after a failed signature")
		}
	}
}

// A proposal for the personal organization keyring: the signer accepts an advisor, and the version goes to the relay. The
// changes of the members are shown, and skipped.
func TestProposalsForTheOrganization(t *testing.T) {
	h := newProposalHarness(t)
	org := h.id().Org
	v0 := org.Version()
	adv, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bob := protocol.HashOf(protocol.TypeJob, []byte("bob"))
	h.answer(org.Pin(), h.proposal(org.Version(), org.Head(), proposalFar,
		h.item("x", "an advisor offers", []keyring.OrgChange{{Add: "advisor", Key: adv.SigKey(), Enc: adv.EncKey(), Name: "helper", Proof: h.proof(adv, "advisor", org.Pin())}}),
		h.item("1", "a", []keyring.OrgChange{{Add: "member", User: bob, Name: "bob", Roles: []string{"dev"}}}),
		h.item("3", "c", []keyring.OrgChange{{Set: "roles", User: h.id().User.Pin(), Roles: []string{"admin", "dev"}}}),
		h.item("4", "d", []keyring.OrgChange{{Set: "name", Name: "new name"}})))
	h.key("c")
	h.mustContain("your personal organization keyring", "add advisor helper", "[gives authority]")
	h.key("a")
	h.mustContain("add member bob", "with the roles [dev]")
	h.key("s")
	h.mustContain("roles [admin] -> [admin dev]")
	h.key("s")
	h.mustContain(`-> "new name"`)
	h.key("s")
	if got := h.id().Org.Version(); got != v0+1 {
		t.Fatalf("the organization keyring has version %d, want %d", got, v0+1)
	}
	if _, ok := h.id().Org.Latest().AdvisorKey(adv.SigKey().ID()); !ok {
		t.Error("the advisor is not in the keyring")
	}
}

// The UI asks again every 30 seconds. An answer replaces what the UI knew: the header goes away when the relay has no
// proposal any more.
func TestProposalsArePolled(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	rm := h.userItem("1", "r", keyring.UserChange{Remove: "device", Key: h.phone.SigKey()})
	h.answer(user.Pin(), h.userProposal(proposalFar, rm))
	h.mustContain("proposals for your keyrings")
	h.now = h.now.Add(proposalPoll - time.Second)
	h.update(tickMsg(h.now))
	for _, f := range h.frames() {
		if f.Proposal != nil {
			t.Fatal("the UI asked before the time")
		}
	}
	h.now = h.now.Add(2 * time.Second)
	h.update(tickMsg(h.now))
	h.round()
	h.answer(user.Pin(), "")
	h.mustNotContain("proposals for your keyrings")
}

// Every item shows a line for each change. A rename of a runner and an exclusion show a line, and an item that changes
// nothing is not valid.
func TestProposalsShowEveryChange(t *testing.T) {
	h := newProposalHarness(t)
	org := h.id().Org
	runner := org.Latest().Runners[0].Key
	self := h.id().User.Pin()
	h.answer(org.Pin(), h.proposal(org.Version(), org.Head(), proposalFar,
		h.item("1", "r", []keyring.OrgChange{{Set: "name", Key: runner, Name: "renamed"}}),
		h.item("2", "r", []keyring.OrgChange{{Add: "exclusion", User: self, Key: h.phone.SigKey()}}),
		h.item("3", "r", []keyring.OrgChange{{Set: "name", Name: org.Latest().Name}})))
	h.key("c")
	h.mustContain(`name "`, `-> "renamed"`)
	h.key("s")
	h.mustContain("the organization refuses the key")
	h.mustNotContain("roles [")
	h.key("s")
	h.mustContain("This item is not valid", "shows no change")
}

// A change of the organizations that the user trusts shows a line, and trusting one gives authority.
func TestProposalsShowTheOrganizationsOfAUser(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	other := protocol.HashOf(protocol.TypeJob, []byte("other"))
	h.answer(user.Pin(), h.userProposal(proposalFar,
		h.userItem("1", "r", keyring.UserChange{Add: "org", Pin: other, Name: "acme"}),
		h.userItem("2", "r", keyring.UserChange{Remove: "org", Pin: h.id().Org.Pin()})))
	h.key("c")
	h.mustContain("trust organization acme", "[gives authority]")
	h.key("a")
	h.mustContain("stop trusting organization")
	h.mustNotContain("not valid")
}

// A proposal adds an organization with the label that the UI shows: a clash gets a suffix, and an item takes
// the labels of the items before it. The UI signs the label that it showed, also when the user skips an item
// (design 4.11).
func TestProposalsLabelTheOrganizationsThatTheyAdd(t *testing.T) {
	h := newProposalHarness(t)
	user := h.id().User
	pin := func(s string) protocol.Hash { return protocol.HashOf(protocol.TypeJob, []byte(s)) }
	h.answer(user.Pin(), h.userProposal(proposalFar,
		h.userItem("1", "r", keyring.UserChange{Add: "org", Pin: pin("a"), Name: "personal"}),
		h.userItem("2", "r", keyring.UserChange{Add: "org", Pin: pin("b"), Name: "acme/prod"}),
		h.userItem("3", "r", keyring.UserChange{Add: "org", Pin: pin("c"), Name: "acme-prod"})))
	h.key("c")
	h.mustContain("trust organization personal-1")
	h.key("a")
	h.mustContain("trust organization acme-prod ")
	h.key("s")
	h.mustContain("trust organization acme-prod-1")
	h.key("a")
	var labels []string
	for _, o := range h.id().User.Latest().Orgs {
		labels = append(labels, o.Name)
	}
	slices.Sort(labels)
	if want := []string{"acme-prod-1", "personal", "personal-1"}; !slices.Equal(labels, want) {
		t.Errorf("labels %v, want %v", labels, want)
	}
}
