package relay

import (
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// The organization lists bob, and the keys of bob are in its group only when the user keyring of bob lists
// the organization too (ADR 0068). The keys of alice, who made the organization, are in it.
func TestAMemberJoinsWhenBothKeyringsAgree(t *testing.T) {
	w := newWorld(t, "", "alice")
	bob := newWorld(t, "", "bob")
	org := w.id.Org.Pin()
	lookup := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		for _, c := range []*keyring.UserChain{w.id.User, bob.id.User} {
			if c.Pin() == pin && c.State(version) != nil {
				return c.State(version), nil
			}
		}
		return nil, keyring.ErrUnknownUser
	}
	v, err := w.id.Org.Propose(w.id.Device.Signer(), w.id.UserRef(),
		keyring.OrgChange{Add: "member", User: bob.id.User.Pin(), Name: "bob", Roles: []string{"sre"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.id.Org.Append(v, lookup); err != nil {
		t.Fatal(err)
	}
	groups := func() (alice, bobs bool) {
		s := newKeyStore()
		s.users[w.id.User.Pin()], s.users[bob.id.User.Pin()], s.orgs[org] = w.id.User, bob.id.User, w.id.Org
		s.reindex()
		ai, bi := s.keys[w.id.Device.KeyID()], s.keys[bob.id.Device.KeyID()]
		return ai != nil && ai.groups[org], bi != nil && bi.groups[org]
	}
	if a, b := groups(); !a || b {
		t.Fatalf("bob did not join: alice %v, bob %v", a, b)
	}
	join, err := bob.id.User.Propose(bob.id.Device.Signer(), keyring.UserChange{Add: "org", Pin: org, Name: "acme"})
	if err != nil || bob.id.User.Append(join) != nil {
		t.Fatal(err)
	}
	if a, b := groups(); !a || !b {
		t.Fatalf("bob joined: alice %v, bob %v", a, b)
	}
	leave, err := bob.id.User.Propose(bob.id.Device.Signer(), keyring.UserChange{Remove: "org", Pin: org})
	if err != nil || bob.id.User.Append(leave) != nil {
		t.Fatal(err)
	}
	if a, b := groups(); !a || b {
		t.Fatalf("bob left: alice %v, bob %v", a, b)
	}
}
