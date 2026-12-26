package relay

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// A user cannot list the key of another user (ADR 0065). The relay refuses the version, so the key
// of the other user keeps its role, also when the pin of the attacker sorts first.
func TestRelayRefusesAKeyThatDoesNotProveItself(t *testing.T) {
	_, addr := start(t)
	alice := newWorld(t, addr, "alice")
	var bob *world
	for i := 0; ; i++ {
		bob = newWorld(t, addr, "bob")
		if bob.id.User.Pin() < alice.id.User.Pin() {
			break
		}
		if i > 40 {
			t.Fatal("no pin that sorts first")
		}
	}
	// bob signs a version of his keyring that lists the device key of alice as a requester. The
	// proof is the proof of a key that bob holds: he cannot make the proof of the key of alice.
	st := *bob.id.User.Latest()
	st.Requesters = append([]keyring.Requester(nil), st.Requesters...)
	st.Requesters = append(st.Requesters, keyring.Requester{Key: alice.id.Device.SigKey(), Enc: alice.id.Device.EncKey(), Name: "x"})
	if len(st.Requesters) != 2 {
		t.Fatal("the test needs the requester of bob and the key of alice")
	}
	slices.SortFunc(st.Requesters, func(a, b keyring.Requester) int { return strings.Compare(string(a.Key), string(b.Key)) })
	prev, first := bob.id.User.Head(), bob.id.User.Pin()
	v := keyring.UserVersion{Version: bob.id.User.Version() + 1, Previous: &prev, First: &first, State: st.Hash(),
		Changes: []keyring.UserChange{{Add: "requester", Key: alice.id.Device.SigKey(), Enc: alice.id.Device.EncKey(), Name: "x",
			Proof: bob.proof(bob.req, "requester")}}}
	raw, err := json.Marshal(&v)
	if err != nil {
		t.Fatal(err)
	}
	env, err := protocol.SignWith(keyring.TypeUserKeyring, raw, bob.id.Device.Signer())
	if err != nil {
		t.Fatal(err)
	}
	have := bob.id.User.Version()
	c := bob.device()
	for _, f := range protocol.ChainFrames(bob.id.User.Pin(), have+1, []protocol.Envelope{env}) {
		c.send(f)
	}
	settle()
	if n := keyringLen(t, bob, bob.id.User.Pin()); n != have {
		t.Fatalf("the relay holds %d versions of the keyring of bob, want %d", n, have)
	}
	// The device of alice still has the device role: it may ask for a proposal.
	d := alice.device()
	d.send(&protocol.Frame{Ref: u(1), Proposal: &protocol.ProposalFrame{Pin: alice.id.User.Pin()}})
	if f := d.recv(); f.Proposal == nil {
		t.Fatalf("the device of alice got %+v", f)
	}
}
