package approval

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

var proposalNow = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// proposalLab is a relay with a host that gives proposals, and the data directory of a user who has
// a second device.
type proposalLab struct {
	t       *testing.T
	relay   *relay.Relay
	addr    string
	dataDir string
	id      *store.Identity
	phone   *store.KeyPair

	mu      sync.Mutex
	rejects [][]string
}

func newProposalLab(t *testing.T) *proposalLab {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl := &proposalLab{t: t, addr: l.Addr().String(), dataDir: privateDir(t)}
	pl.relay, err = relay.New(relay.Config{Hosts: []string{pl.addr}, Logf: t.Logf, OnReject: func(pin protocol.Hash, ids []string) {
		pl.mu.Lock()
		defer pl.mu.Unlock()
		pl.rejects = append(pl.rejects, append([]string{string(pin)}, ids...))
	}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			pl.relay.Accept(nc)
		}
	}()
	t.Cleanup(func() { l.Close(); pl.relay.Close() })
	st, err := store.Open(pl.dataDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if pl.id, err = store.FirstStart(st, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	if pl.phone, err = store.NewKeyPair(); err != nil {
		t.Fatal(err)
	}
	if err := pl.id.ApplyUser([]keyring.UserChange{{Add: "device", Key: pl.phone.SigKey(), Enc: pl.phone.EncKey(), Name: "phone"}}); err != nil {
		t.Fatal(err)
	}
	// The first run makes the relay hold the chains. It has no proposal yet.
	if out := pl.run(""); !strings.Contains(out, "No relay has a proposal") {
		t.Fatalf("the first run printed %q", out)
	}
	return pl
}

// run runs `pasteless proposals` with this input, and returns what it printed.
func (pl *proposalLab) run(in string) string {
	pl.t.Helper()
	out := &syncBuf{}
	o := Options{DataDir: pl.dataDir, Relays: relaynet.MustParseList(pl.addr), In: strings.NewReader(in), Out: out,
		Now: func() time.Time { return proposalNow }}
	if err := RunProposals(context.Background(), o); err != nil {
		pl.t.Fatal(err)
	}
	return out.String()
}

// give makes a proposal for the user keyring from its head, and gives it to the relay.
func (pl *proposalLab) give(base int, hash protocol.Hash, expires time.Time, items ...protocol.ProposalItem) {
	pl.t.Helper()
	p := protocol.Proposal{Base: protocol.ProposalBase{Version: base, Hash: hash}, Items: items, Expires: expires}
	b, err := json.Marshal(p)
	if err != nil {
		pl.t.Fatal(err)
	}
	if err := pl.relay.SetProposal(pl.id.User.Pin(), string(b)); err != nil {
		pl.t.Fatal(err)
	}
}

func (pl *proposalLab) item(id, reason string, changes ...keyring.UserChange) protocol.ProposalItem {
	b, err := json.Marshal(changes)
	if err != nil {
		pl.t.Fatal(err)
	}
	return protocol.ProposalItem{ID: id, Changes: b, Reason: reason}
}

func (pl *proposalLab) reload() *store.Identity {
	st, err := store.Open(pl.dataDir, true)
	if err != nil {
		pl.t.Fatal(err)
	}
	id, err := store.LoadIdentity(st)
	if err != nil {
		pl.t.Fatal(err)
	}
	return id
}

// The signer accepts one item, rejects another and skips the third. The client signs one version with the
// accepted item, and the host gets the rejection (ADR 0063).
func TestProposalsAcceptRejectSkip(t *testing.T) {
	pl := newProposalLab(t)
	evil, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pl.give(pl.id.User.Version(), pl.id.User.Head(), proposalNow.Add(time.Hour),
		pl.item("1", "the phone is stolen \x1b[31m", keyring.UserChange{Remove: "device", Key: pl.phone.SigKey()}),
		pl.item("2", "a new requester", keyring.UserChange{Add: "requester", Key: evil.SigKey(), Enc: evil.EncKey(), Name: "evil"}),
		pl.item("3", "nothing", keyring.UserChange{Remove: "device", Key: evil.SigKey()}),
		pl.item("4", "the last one", keyring.UserChange{Add: "requester", Key: evil.SigKey(), Enc: evil.EncKey(), Name: "agent"}))
	out := pl.run("a\nr\n\ns\n")
	for _, want := range []string{
		"remove device phone", `\u{001B}[31m`, "add requester", "[gives authority]", "This item is not valid", "I signed version 4 with 1 accepted items", "I told the relay about 1 rejected items"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output has no %q:\n%s", want, out)
		}
	}
	id := pl.reload()
	if id.User.Version() != 4 {
		t.Fatalf("the user keyring has version %d, want 4", id.User.Version())
	}
	for _, d := range id.User.Latest().Devices {
		if d.Name == "phone" {
			t.Error("the phone is still a device")
		}
	}
	if len(id.User.Latest().Requesters) != 0 {
		t.Errorf("a requester was added: %+v", id.User.Latest().Requesters)
	}
	waitFor(t, "the rejection", func() bool { pl.mu.Lock(); defer pl.mu.Unlock(); return len(pl.rejects) == 1 })
	if r := pl.rejects[0]; len(r) != 2 || r[0] != string(pl.id.User.Pin()) || r[1] != "2" {
		t.Errorf("the host got %v", r)
	}
}

// The client marks a change that removes the device that signs. A proposal that ended, and a proposal for another
// head, change nothing.
func TestProposalsOwnDeviceExpiredAndOutOfDate(t *testing.T) {
	pl := newProposalLab(t)
	own := pl.item("1", "r", keyring.UserChange{Remove: "device", Key: pl.id.Device.SigKey()})
	pl.give(pl.id.User.Version(), pl.id.User.Head(), proposalNow.Add(time.Hour), own)
	if out := pl.run("s\n"); !strings.Contains(out, "[removes THIS device]") {
		t.Errorf("no mark on the own device:\n%s", out)
	}
	pl.give(pl.id.User.Version(), pl.id.User.Head(), proposalNow.Add(-time.Second), own)
	if out := pl.run("a\n"); out != "" {
		t.Errorf("an expired proposal:\n%s", out)
	}
	pl.give(pl.id.User.Version()-1, pl.id.User.Head(), proposalNow.Add(time.Hour), own)
	if out := pl.run("a\n"); !strings.Contains(out, "out of date") {
		t.Errorf("a proposal for another head:\n%s", out)
	}
	if v := pl.reload().User.Version(); v != 3 {
		t.Errorf("the keyring changed: version %d", v)
	}
}

// Accepted items that do not apply together make no version, and the client sends no rejection after a failed signature.
func TestProposalsAcceptedItemsThatDoNotApplyTogether(t *testing.T) {
	pl := newProposalLab(t)
	rm := keyring.UserChange{Remove: "device", Key: pl.phone.SigKey()}
	pl.give(pl.id.User.Version(), pl.id.User.Head(), proposalNow.Add(time.Hour),
		pl.item("1", "a", rm), pl.item("2", "b", rm), pl.item("3", "c", keyring.UserChange{Remove: "device", Key: pl.id.Device.SigKey()}))
	out := pl.run("a\na\nr\n")
	if !strings.Contains(out, "I did not sign the accepted items") {
		t.Errorf("the client signed:\n%s", out)
	}
	if v := pl.reload().User.Version(); v != 3 {
		t.Errorf("the keyring changed: version %d", v)
	}
	settle := time.After(300 * time.Millisecond)
	<-settle
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if len(pl.rejects) != 0 {
		t.Errorf("the host got %v after a failed signature", pl.rejects)
	}
}

// A proposal for the personal organization keyring: the signer accepts an advisor, and the version reaches the relay.
func TestProposalsForTheOrganization(t *testing.T) {
	pl := newProposalLab(t)
	adv, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal([]keyring.OrgChange{{Add: "advisor", Key: adv.SigKey(), Enc: adv.EncKey(), Name: "helper"}})
	if err != nil {
		t.Fatal(err)
	}
	p := protocol.Proposal{Base: protocol.ProposalBase{Version: pl.id.Org.Version(), Hash: pl.id.Org.Head()}, Expires: proposalNow.Add(time.Hour),
		Items: []protocol.ProposalItem{{ID: "x", Changes: b, Reason: "an advisor offers"}}}
	text, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := pl.relay.SetProposal(pl.id.Org.Pin(), string(text)); err != nil {
		t.Fatal(err)
	}
	out := pl.run("a\n")
	if !strings.Contains(out, "personal organization keyring") || !strings.Contains(out, "add advisor helper") || !strings.Contains(out, "[gives authority]") {
		t.Errorf("the output:\n%s", out)
	}
	id := pl.reload()
	if _, ok := id.Org.Latest().AdvisorKey(adv.SigKey().ID()); !ok {
		t.Error("the advisor is not in the keyring")
	}
}

// The client shows the changes of the members of an organization: a new member, new roles and a removal. The signer skips them all.
func TestProposalsShowTheChangesOfMembers(t *testing.T) {
	pl := newProposalLab(t)
	bob := protocol.HashOf(protocol.TypeJob, []byte("bob"))
	changes := func(c ...keyring.OrgChange) json.RawMessage {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	me := pl.id.User.Pin()
	p := protocol.Proposal{Base: protocol.ProposalBase{Version: pl.id.Org.Version(), Hash: pl.id.Org.Head()}, Expires: proposalNow.Add(time.Hour),
		Items: []protocol.ProposalItem{
			{ID: "1", Reason: "a", Changes: changes(keyring.OrgChange{Add: "member", User: bob, Name: "bob", Roles: []string{"dev"}})},
			{ID: "2", Reason: "b", Changes: changes(keyring.OrgChange{Add: "member", User: bob, Name: "bob", Roles: []string{"dev"}}, keyring.OrgChange{Remove: "member", User: bob})},
			{ID: "3", Reason: "c", Changes: changes(keyring.OrgChange{Set: "roles", User: me, Roles: []string{"admin", "dev"}})},
			{ID: "4", Reason: "d", Changes: changes(keyring.OrgChange{Set: "name", Name: "new name"})},
		}}
	text, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := pl.relay.SetProposal(pl.id.Org.Pin(), string(text)); err != nil {
		t.Fatal(err)
	}
	out := pl.run("s\ns\ns\ns\n")
	for _, want := range []string{"add member bob", "with the roles [dev]", "roles [admin] -> [admin dev]", `name: "`, `-> "new name"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the output has no %q:\n%s", want, out)
		}
	}
	if v := pl.reload().Org.Version(); v != pl.id.Org.Version() {
		t.Errorf("the organization keyring changed: version %d", v)
	}
}

// The TUI asks each relay for the proposals when it starts. A proposal that has not ended makes the header say so
// (ADR 0063). An answer with no proposal, an error and a proposal that ended do not.
func TestTUITellsThatAProposalWaits(t *testing.T) {
	h := newTUIHarness(t)
	h.link.e = relaynet.MustParseList("127.0.0.1:7777")[0]
	h.m.Init()
	var refs []uint64
	for _, f := range h.frames() {
		if f.Proposal != nil && f.Ref != nil {
			refs = append(refs, *f.Ref)
		}
	}
	if len(refs) != 2 {
		t.Fatalf("the UI asked %d questions, want 2 (the user keyring and the organization)", len(refs))
	}
	text := func(expires time.Time) string {
		p := protocol.Proposal{Base: protocol.ProposalBase{Version: 1, Hash: h.w.id.User.Head()}, Expires: expires,
			Items: []protocol.ProposalItem{{ID: "a", Changes: json.RawMessage(`[]`)}}}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	pin := h.w.id.User.Pin()
	answer := func(ref uint64, p *protocol.ProposalFrame, e *protocol.ErrorFrame) {
		h.update(h.frame(&protocol.Frame{Ref: &ref, Proposal: p, Error: e}))
	}
	answer(refs[0], &protocol.ProposalFrame{Pin: pin}, nil)
	h.mustNotContain("pasteless proposals")
	h.m.proposalAsked[refs[1]] = proposalQuestion{h.link, pin}
	answer(refs[1], nil, &protocol.ErrorFrame{Code: protocol.ErrForbidden, Text: "no"})
	h.mustNotContain("pasteless proposals", "The relay said")
	h.m.proposalAsked[7] = proposalQuestion{h.link, pin}
	answer(7, &protocol.ProposalFrame{Pin: pin, Proposal: text(h.now.Add(-time.Second))}, nil)
	h.mustNotContain("pasteless proposals")
	h.m.proposalAsked[8] = proposalQuestion{h.link, pin}
	answer(8, &protocol.ProposalFrame{Pin: pin, Proposal: text(h.now.Add(time.Hour))}, nil)
	h.mustContain("proposals for your keyrings at 127.0.0.1:7777: run `pasteless proposals`")
}
