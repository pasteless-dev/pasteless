package approval

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

// The user keyring lists an organization that the UI has no chain for. The UI opens a link to the server for
// it, gets the chain from the relay, verifies it from the pin, and keeps it (ADR 0053).
func TestTheUIGetsTheChainOfASharedOrganization(t *testing.T) {
	l := newLab(t)
	st, err := store.Open(l.dataDir, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	shared, err := keyring.NewOrgChain(v1, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	// The UI keeps version 1. Versions 2 and 3 are on the relay only: bob, a user that the UI does not know,
	// signs version 3. The UI needs his user keyring for it (ADR 0062).
	if err := st.SaveOrgChain(shared); err != nil {
		t.Fatal(err)
	}
	stBob, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := store.FirstStart(stBob, "bob", "bob-laptop")
	if err != nil {
		t.Fatal(err)
	}
	both := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		for _, c := range []*keyring.UserChain{id.User, bob.User} {
			if c.Pin() == pin && c.State(version) != nil {
				return c.State(version), nil
			}
		}
		return nil, keyring.ErrUnknownUser
	}
	v2, err := shared.Propose(id.Device.Signer(), id.UserRef(), keyring.OrgChange{Add: "member", User: bob.User.Pin(), Name: "bob", Roles: []string{keyring.RoleAdmin}})
	if err != nil || shared.Append(v2, both) != nil {
		t.Fatal(err)
	}
	v3, err := shared.Propose(bob.Device.Signer(), bob.UserRef(), keyring.OrgChange{Set: "name", Name: "acme corp"})
	if err != nil || shared.Append(v3, both) != nil {
		t.Fatal(err)
	}
	if err := id.ApplyUser([]keyring.UserChange{{Add: "org", Pin: shared.Pin(), Name: "acme"}}); err != nil {
		t.Fatal(err)
	}
	var rel *relay.Relay
	mux := http.NewServeMux()
	for _, pin := range []protocol.Hash{id.Org.Pin(), shared.Pin()} {
		mux.Handle("/v1/orgs/"+string(pin)+"/relay", websocket.Handler(func(ws *websocket.Conn) {
			cs := &closeSignal{Conn: ws, done: make(chan struct{})}
			rel.Accept(cs)
			<-cs.done
		}))
	}
	url, srv := tlsServer(t, mux)
	var err2 error
	if rel, err2 = relay.New(relay.Config{Hosts: []string{strings.TrimPrefix(srv.URL, "https://")}, Logf: t.Logf}); err2 != nil {
		t.Fatal(err2)
	}
	t.Cleanup(rel.Close)

	// The relay learns the organization from a device of the user.
	upload := append(protocol.ChainFrames(id.User.Pin(), 1, id.User.Envelopes()), protocol.ChainFrames(bob.User.Pin(), 1, bob.User.Envelopes())...)
	upload = append(upload, protocol.ChainFrames(shared.Pin(), 1, shared.Envelopes())...)
	nc, err := relaynet.ConnectEntry(relaynet.MustParseList(url)[0], shared.Pin(), protocol.RoleDevice, id.Device.Signer(), upload)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	l.relays = l.addr + "," + url
	l.start(l.options())
	waitFor(t, "the chain of the shared organization", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.d == nil {
			return false
		}
		l.d.m.u.mu.Lock()
		defer l.d.m.u.mu.Unlock()
		c := l.d.m.u.shared[shared.Pin()]
		return c != nil && c.Version() == 3
	})
	kept := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		c, err := st.LoadUserChain(pin)
		if err != nil || c.State(version) == nil {
			return nil, keyring.ErrUnknownUser
		}
		return c.State(version), nil
	}
	if c, err := st.LoadOrgChain(shared.Pin(), kept); err != nil || c.Version() != 3 {
		t.Errorf("the chain is not kept: %v", err)
	}
}

// syncLinks opens one link to each server for each organization that the user keyring lists, once, and
// closes it when the keyring does not list the organization any more. A local relay has no such link.
func TestSyncLinks(t *testing.T) {
	h := newTUIHarness(t)
	u := h.m.u
	ctx, cancel := context.WithCancel(context.Background())
	u.ctx, u.review = ctx, true
	t.Cleanup(func() { cancel(); u.wg.Wait() })
	u.o.Relays = relaynet.MustParseList("127.0.0.1:7777,https://127.0.0.1:1,https://127.0.0.2:1")
	count := func() (n int) {
		for _, l := range u.links {
			if l.org != u.id.Org.Pin() {
				n++
			}
		}
		return n
	}
	shared := protocol.HashOf(protocol.TypeJob, []byte("shared"))
	if err := u.id.ApplyUser([]keyring.UserChange{{Add: "org", Pin: shared, Name: "acme"}}); err != nil {
		t.Fatal(err)
	}
	u.syncLinks()
	u.syncLinks()
	if n := count(); n != 2 {
		t.Fatalf("%d shared links, want one for each server", n)
	}
	for _, l := range u.links {
		if l.org == shared && (l.label != "acme" || l.e.ServerHost() == "") {
			t.Errorf("link %s %q", l.e, l.label)
		}
	}
	if err := u.id.ApplyUser([]keyring.UserChange{{Remove: "org", Pin: shared}}); err != nil {
		t.Fatal(err)
	}
	u.syncLinks()
	if n := count(); n != 0 {
		t.Errorf("%d shared links after the organization left", n)
	}
	u.syncLinks()
	cancel()
	u.wg.Wait()
}

// The relay answers the question for a pin with the chain of another organization: the UI refuses it. The
// pin is the anchor, and the chain must be the chain of that pin (ADR 0010).
func TestSyncOrgRefusesAChainOfAnotherPin(t *testing.T) {
	h := newTUIHarness(t)
	id := h.w.id
	other, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "other", "alice")
	if err != nil {
		t.Fatal(err)
	}
	oc, err := keyring.NewOrgChain(other, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	wanted := protocol.HashOf(protocol.TypeJob, []byte("wanted"))
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	go func() {
		br := bufio.NewReader(server)
		line, err := protocol.ReadLine(br)
		if err != nil {
			return
		}
		q, err := protocol.ParseFrame(line)
		if err != nil || q.Keyring == nil {
			return
		}
		for _, f := range protocol.ChainFrames(wanted, 1, oc.Envelopes()) {
			f.Ref = q.Ref
			out, _ := f.Line()
			protocol.WriteLineDeadline(server, out)
		}
	}()
	send := func(f *protocol.Frame) error {
		line, err := f.Line()
		if err != nil {
			return err
		}
		return protocol.WriteLineDeadline(client, line)
	}
	_, _, err = syncOrg(send, client, bufio.NewReader(client), id, wanted)
	if err == nil || !strings.Contains(err.Error(), "does not match the pin") {
		t.Errorf("%v", err)
	}
}

// A frame that is not the answer comes during the sync: the sync holds it for the link, in order.
func TestSyncOrgHoldsTheOtherFrames(t *testing.T) {
	h := newTUIHarness(t)
	id := h.w.id
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	oc, err := keyring.NewOrgChain(v1, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	go func() {
		br := bufio.NewReader(server)
		line, err := protocol.ReadLine(br)
		if err != nil {
			return
		}
		q, err := protocol.ParseFrame(line)
		if err != nil || q.Keyring == nil {
			return
		}
		online, _ := (&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev"}}}).Line()
		protocol.WriteLineDeadline(server, online)
		for _, f := range protocol.ChainFrames(oc.Pin(), 1, oc.Envelopes()) {
			f.Ref = q.Ref
			out, _ := f.Line()
			protocol.WriteLineDeadline(server, out)
		}
	}()
	send := func(f *protocol.Frame) error {
		line, err := f.Line()
		if err != nil {
			return err
		}
		return protocol.WriteLineDeadline(client, line)
	}
	ch, held, err := syncOrg(send, client, bufio.NewReader(client), id, oc.Pin())
	if err != nil || ch.Pin() != oc.Pin() || len(held) != 1 || held[0].Online == nil {
		t.Fatalf("%v, %d held frames", err, len(held))
	}
}

// resync closes the connection once in five minutes: a review that is never valid must not make the link
// connect again and again.
func TestResyncIsLimited(t *testing.T) {
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	var closed atomic.Int32
	mk := func() *link {
		a, b := net.Pipe()
		go func() { b.Read(make([]byte, 1)); closed.Add(1) }()
		return &link{nc: a}
	}
	l := mk()
	l.resync(now)
	time.Sleep(50 * time.Millisecond)
	l.nc = mk().nc
	l.resync(now.Add(time.Minute))
	time.Sleep(50 * time.Millisecond)
	if closed.Load() != 1 {
		t.Fatalf("%d closes", closed.Load())
	}
	l.resync(now.Add(resyncAfter + time.Second))
	time.Sleep(50 * time.Millisecond)
	if closed.Load() != 2 {
		t.Errorf("%d closes after the wait", closed.Load())
	}
	(&link{}).resync(now) // a link that is down
}

// sharedProposalHarness is a proposal harness with a second link for a shared organization that alice
// made, and where bob is an admin. The keyring of the organization has three versions, and alice is a
// plain member in the third.
func sharedProposalHarness(t *testing.T, aliceRoles []string) (*proposalHarness, *link, chan *protocol.Frame, *keyring.OrgChain) {
	h := newProposalHarness(t)
	l2, got2 := h.secondLink()
	id := h.id()
	stBob, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := store.FirstStart(stBob, "bob", "bob-laptop")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	shared, err := keyring.NewOrgChain(v1, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := shared.Propose(id.Device.Signer(), id.UserRef(),
		keyring.OrgChange{Add: "member", User: bob.User.Pin(), Name: "bob", Roles: []string{keyring.RoleAdmin}})
	if err != nil || shared.Append(v2, id.Lookup) != nil {
		t.Fatal(err)
	}
	v3, err := shared.Propose(id.Device.Signer(), id.UserRef(), keyring.OrgChange{Set: "roles", User: id.User.Pin(), Roles: aliceRoles})
	if err != nil || shared.Append(v3, id.Lookup) != nil {
		t.Fatal(err)
	}
	if err := id.Store.SaveOrgChain(shared); err != nil {
		t.Fatal(err)
	}
	l2.org, l2.label = shared.Pin(), "acme"
	h.m.u.shared = map[protocol.Hash]*keyring.OrgChain{shared.Pin(): shared}
	return h, l2, got2, shared
}

// The UI asks the link of a shared organization about the keyring of the organization only when the user is an
// admin there. The personal link is asked about the user keyring and the personal organization (design 5.15).
func TestProposalPinsOfALink(t *testing.T) {
	h, l2, _, shared := sharedProposalHarness(t, []string{keyring.RoleAdmin})
	u := h.m.u
	if pins := u.proposalPins(l2); len(pins) != 1 || pins[0] != shared.Pin() {
		t.Errorf("an admin: %v", pins)
	}
	if pins := u.proposalPins(h.link); len(pins) != 2 {
		t.Errorf("the personal link: %v", pins)
	}
	u.shared = nil
	if pins := u.proposalPins(l2); len(pins) != 0 {
		t.Errorf("a link with no chain: %v", pins)
	}
	h2, l3, _, _ := sharedProposalHarness(t, []string{"sre"})
	if pins := h2.m.u.proposalPins(l3); len(pins) != 0 {
		t.Errorf("a member that is no admin: %v", pins)
	}
}

// A proposal for the keyring of a shared organization comes on the link of the organization. The UI shows it
// with the name of the organization, checks it on the chain of the link, signs a version of that chain, and sends
// it on the links of the organization (ADR 0053).
func TestProposalForASharedOrganization(t *testing.T) {
	h, l2, got2, shared := sharedProposalHarness(t, []string{keyring.RoleAdmin})
	ref := uint64(900)
	h.m.proposalAsked[ref] = proposalQuestion{l2, shared.Pin()}
	text := h.proposal(shared.Version(), shared.Head(), proposalFar,
		h.item("1", "rename", []keyring.OrgChange{{Set: "name", Name: "acme corp"}}))
	h.update(frameMsg{&protocol.Frame{Ref: &ref, Proposal: &protocol.ProposalFrame{Pin: shared.Pin(), Proposal: text}}, l2})
	h.mustContain("(acme)")
	h.key("c")
	h.mustContain("the keyring of the organization acme", "acme corp")
	personal := h.id().Org.Version()
	h.key("a")
	select {
	case f := <-got2:
		if f.Keyrings == nil || f.Keyrings.Pin != shared.Pin() || f.Keyrings.From != 4 {
			t.Errorf("%+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the version did not go on the link of the organization")
	}
	if shared.Version() != 4 || shared.Latest().Name != "acme corp" || h.id().Org.Version() != personal {
		t.Errorf("version %d, name %q, personal version %d", shared.Version(), shared.Latest().Name, h.id().Org.Version())
	}
	kept := func(pin protocol.Hash, version int) (*keyring.UserState, error) { return h.id().Lookup(pin, version) }
	if c, err := h.id().Store.LoadOrgChain(shared.Pin(), kept); err != nil || c.Version() != 4 {
		t.Errorf("the version is not kept: %v", err)
	}
}
