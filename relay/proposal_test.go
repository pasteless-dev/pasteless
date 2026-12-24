package relay

import (
	"sync"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

const proposalText = `{"base":{"version":1,"hash":"sha256:` +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	`"},"items":[{"id":"a","changes":[],"reason":"r"}],"expires":"2027-01-01T00:00:00Z"}`

// A device that may sign a keyring gets the proposal that the host gave. A device that has none gets an
// empty answer (ADR 0063).
func TestRelayAnswersAProposal(t *testing.T) {
	r, addr := start(t)
	w := newWorld(t, addr, "alice")
	d := w.device()
	for _, pin := range []protocol.Hash{w.id.User.Pin(), w.id.Org.Pin()} {
		d.send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: pin}})
		if f := d.recv(); f.Proposal == nil || f.Proposal.Pin != pin || f.Proposal.Proposal != "" {
			t.Fatalf("the relay has no proposal, and answered %+v", f)
		}
		if err := r.SetProposal(pin, proposalText); err != nil {
			t.Fatal(err)
		}
		d.send(&protocol.Frame{Ref: u(2), Proposal: &protocol.ProposalFrame{Pin: pin}})
		if f := d.recv(); f.Proposal == nil || f.Proposal.Proposal != proposalText {
			t.Fatalf("the relay answered %+v", f)
		}
		if err := r.SetProposal(pin, ""); err != nil {
			t.Fatal(err)
		}
	}
}

// Another pin, a requester, an advisor and a runner get no proposal. The host cannot set one for a
// pin that the relay does not hold, or one that does not fit in a frame.
func TestRelayRefusesAProposalQuestion(t *testing.T) {
	r, addr := start(t)
	w := newWorld(t, addr, "alice")
	other := newWorld(t, addr, "bob")
	for _, c := range []*client{w.requester(), w.advisor(), w.runner()} {
		c.send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: w.id.Org.Pin()}})
		c.expectError(protocol.ErrForbidden)
	}
	d := w.device()
	d.send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: other.id.User.Pin()}})
	d.expectError(protocol.ErrForbidden)
	if err := r.SetProposal(other.id.User.Pin(), proposalText); err == nil {
		t.Error("SetProposal for a pin that the relay does not hold")
	}
	big := make([]byte, protocol.MaxProposal+1)
	for i := range big {
		big[i] = 'a'
	}
	if err := r.SetProposal(w.id.Org.Pin(), string(big)); err == nil {
		t.Error("SetProposal of a text that is too large")
	}
}

// A device that is not an admin gets no proposal of the organization.
func TestRelayAnswersAProposalToAnAdminOnly(t *testing.T) {
	r, addr := start(t)
	w := newWorld(t, addr, "alice")
	bob := newWorld(t, addr, "bob")
	// bob is a member of the organization of alice, with a role that is not admin.
	v, err := w.id.Org.Propose(w.id.Device.Signer(), w.id.UserRef(),
		keyring.OrgChange{Add: "member", User: bob.id.User.Pin(), Name: "bob", Roles: []string{"dev"}})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		if pin == w.id.User.Pin() {
			return w.id.User.State(version), nil
		}
		return bob.id.User.State(version), nil
	}
	if err := w.id.Org.Append(v, lookup); err != nil {
		t.Fatal(err)
	}
	connect := func(k *store.KeyPair, chains ...*world) *client {
		c := dialRaw(t, addr)
		ch := c.challenge()
		for _, o := range chains {
			for _, f := range o.upload() {
				c.send(f)
			}
		}
		env, err := protocol.SignAuth(k.Signer(), addr, ch, protocol.RoleDevice)
		if err != nil {
			t.Fatal(err)
		}
		c.send(&protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
		c.send(&protocol.Frame{Hello: w.hello(protocol.RoleDevice, k)})
		return c
	}
	conns := map[string]*client{"alice": connect(w.id.Device, w), "bob": connect(bob.id.Device, w, bob)}
	settle()
	if err := r.SetProposal(w.id.Org.Pin(), proposalText); err != nil {
		t.Fatal(err)
	}
	for name, c := range conns {
		c.send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: w.id.Org.Pin()}})
		if name == "alice" {
			if f := c.recv(); f.Proposal == nil || f.Proposal.Proposal != proposalText {
				t.Errorf("the admin got %+v", f)
			}
			continue
		}
		c.expectError(protocol.ErrForbidden)
	}
}

// A rejection goes to the host when the signer may sign the keyring. A message that another key signed,
// that names another pin, or that comes from a key that may not sign, does not.
func TestRelayGivesARejectionToTheHost(t *testing.T) {
	var mu sync.Mutex
	var got [][]string
	_, addr := startConfig(t, Config{OnReject: func(pin protocol.Hash, ids []string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, append([]string{string(pin)}, ids...))
	}})
	w := newWorld(t, addr, "alice")
	d := w.device()
	sign := func(pin protocol.Hash, ids ...string) protocol.Envelope {
		e, err := protocol.SignMessage(&protocol.ProposalReject{Pin: pin, IDs: ids}, w.id.Device.Signer())
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	pin := w.id.Org.Pin()
	d.send(&protocol.Frame{Reject: &protocol.RejectFrame{Pin: pin, Envelope: sign(pin, "a", "b")}})
	settle()
	// the pin of the frame is not the pin of the message
	d.send(&protocol.Frame{Ref: u(1), Reject: &protocol.RejectFrame{Pin: w.id.User.Pin(), Envelope: sign(pin, "c")}})
	d.expectError(protocol.ErrBadSignature)
	// another key signed it
	other, err := protocol.SignMessage(&protocol.ProposalReject{Pin: pin, IDs: []string{"d"}}, newKeys(t).Signer())
	if err != nil {
		t.Fatal(err)
	}
	d.send(&protocol.Frame{Ref: u(2), Reject: &protocol.RejectFrame{Pin: pin, Envelope: other}})
	d.expectError(protocol.ErrBadSignature)
	// a pin that the relay does not know
	d.send(&protocol.Frame{Ref: u(3), Reject: &protocol.RejectFrame{Pin: hash("e"), Envelope: sign(hash("e"), "e")}})
	d.expectError(protocol.ErrForbidden)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || len(got[0]) != 3 || got[0][0] != string(pin) || got[0][1] != "a" || got[0][2] != "b" {
		t.Errorf("the host got %v", got)
	}
}

// Only a device may sign a keyring: a requester, a runner and an advisor of the same groups may not.
func TestMayWriteIsForDevicesOnly(t *testing.T) {
	r, addr := start(t)
	w := newWorld(t, addr, "alice")
	w.device().send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: w.id.User.Pin()}}) // the relay holds the chains
	settle()
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, k := range map[string]*store.KeyPair{"requester": w.req, "runner": w.run, "advisor": w.adv} {
		for _, pin := range []protocol.Hash{w.id.User.Pin(), w.id.Org.Pin()} {
			if r.keys.mayWrite(k.KeyID(), pin) {
				t.Errorf("a %s may sign %s", name, pin)
			}
		}
	}
	if !r.keys.mayWrite(w.id.Device.KeyID(), w.id.Org.Pin()) || !r.keys.mayWrite(w.id.Device.KeyID(), w.id.User.Pin()) {
		t.Error("the device may not sign")
	}
}
