package runner

import (
	"testing"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// A runner that waits for its key finds it when the approval UI writes the
// keyring and the policy to the data directory. This test found a deadlock
// between the lock of the policy and the lock of the chains.
func TestChainKeysReloadFindsTheRunnerAndThePolicy(t *testing.T) {
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	keys, err := NewChainKeys(st, id.Org.Pin(), string(k.KeyID()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys.InOrg(k.KeyID()) || keys.Rules() != nil || keys.PolicyVersion() != 0 {
		t.Fatal("a runner that nobody added has a place or a policy")
	}
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	if !keys.Reload() {
		t.Fatal("the organization keyring did not grow")
	}
	if !keys.InOrg(k.KeyID()) {
		t.Error("the runner is not in the keyring")
	}
	rules := keys.Rules()
	if rules == nil || !rules.AllowsRequest([]string{"admin"}, protocol.ModeRead, nil) || keys.PolicyVersion() != 1 {
		t.Errorf("the policy was not loaded: %+v version %d", rules, keys.PolicyVersion())
	}
	if keys.Reload() {
		t.Error("a second reload found a change")
	}
}

func TestChainKeysLocalPolicyNarrows(t *testing.T) {
	st, _ := store.Open(privateDir(t), true)
	id, _ := store.FirstStart(st, "alice", "laptop")
	k := newKey(t)
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	local, err := policy.ParseLocal([]byte(`{"request":[{"roles":["admin"],"modes":["read"],"expose":[]}],
		"approve":{"read":{"roles":["admin"],"count":1},"write":{"roles":["admin"],"count":1},"irreversible":{"roles":["admin"],"count":1}},
		"always_ask":[],"history":{"roles":["admin"],"runners":["*"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewChainKeys(st, id.Org.Pin(), string(k.KeyID()), local)
	if err != nil {
		t.Fatal(err)
	}
	r := keys.Rules()
	if r == nil || !r.AllowsRequest([]string{"admin"}, protocol.ModeRead, nil) ||
		r.AllowsRequest([]string{"admin"}, protocol.ModeWrite, nil) || r.AllowsRequest([]string{"admin"}, protocol.ModeRead, []string{"processes"}) {
		t.Fatalf("%+v", r)
	}
}

// A runner that has no policy looks in the store when a request comes: the approval UI
// can have written the chain and the policy after the last reload.
func TestRulesLooksForAPolicyThatCameLate(t *testing.T) {
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	keys, err := NewChainKeys(st, id.Org.Pin(), string(k.KeyID()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Rules() != nil {
		t.Fatal("rules before the runner is in the keyring")
	}
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	// No Reload: the request path finds the policy by itself.
	if keys.Rules() == nil || keys.PolicyVersion() == 0 {
		t.Error("the runner did not find the policy that was written after its last reload")
	}
}

// A runner that has no policy asks the relay when a request comes: the runner can be online
// before the policy has come to it, and "no policy" is then a wrong answer.
func TestRulesAsksTheRelayForAPolicyThatCameLate(t *testing.T) {
	ui, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(ui, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	env, version, err := ui.LoadPolicy(id.Org.Pin(), string(k.KeyID()))
	if err != nil {
		t.Fatal(err)
	}
	// The store of the runner has the chain, and no policy.
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	keys, err := NewChainKeys(st, id.Org.Pin(), string(k.KeyID()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Rules() != nil {
		t.Fatal("rules with no policy and no network")
	}
	keys.SetFetch(func(protocol.Hash, int) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
		return nil, []protocol.PolicyFrame{{Env: string(k.KeyID()), Org: id.Org.Pin(), Version: version, Envelope: env}}, nil
	})
	if keys.Rules() == nil || keys.PolicyVersion() == 0 {
		t.Error("the runner did not ask the relay for the policy")
	}
}

// The relay gives the runner a version of the organization keyring that a device signed after the user
// removed it, with the user keyring from before (ADR 0062). The runner keeps its chain. A version of the
// device that is in the keyring is kept.
func TestRefreshOrgRefusesAVersionOfARemovedDevice(t *testing.T) {
	ui, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(ui, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(privateDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	keys, err := NewChainKeys(st, id.Org.Pin(), string(k.KeyID()), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The user adds a phone, and removes the laptop with it. The runner learns the new user keyring.
	old := protocol.KeyringRef{Pin: id.User.Pin(), Version: id.User.Version()}
	phone := newKey(t)
	phonePub, phoneX := phone.PublicKeys()
	for _, c := range []struct {
		signer *store.KeyPair
		change keyring.UserChange
	}{
		{id.Device, keyring.UserChange{Add: "device", Key: protocol.NewSigKey(phonePub), Enc: protocol.NewEncKey(phoneX), Name: "phone", Proof: prove(t, phone, "device", id.User.Pin())}},
		{phone, keyring.UserChange{Remove: "device", Key: id.Device.SigKey()}},
	} {
		v, err := id.User.Propose(c.signer.Signer(), c.change)
		if err != nil {
			t.Fatal(err)
		}
		if err := id.User.Append(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	evil := newKey(t)
	evilPub, evilX := evil.PublicKeys()
	change := keyring.OrgChange{Add: "runner", Key: protocol.NewSigKey(evilPub), Enc: protocol.NewEncKey(evilX), Proof: prove(t, evil, "runner", id.Org.Pin())}
	forged, err := id.Org.Propose(id.Device.Signer(), old, change)
	if err != nil {
		t.Fatal(err)
	}
	good, err := id.Org.Propose(phone.Signer(), protocol.KeyringRef{Pin: id.User.Pin(), Version: id.User.Version()}, change)
	if err != nil {
		t.Fatal(err)
	}
	before := keys.Org().Version()
	for _, c := range []struct {
		name string
		env  protocol.Envelope
		want bool
	}{{"a removed device", forged, false}, {"a device of the keyring", good, true}} {
		keys.SetFetch(func(pin protocol.Hash, after int) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
			if pin == id.User.Pin() { // the relay has the user keyring with the removal
				return id.User.Envelopes()[after:], nil, nil
			}
			return []protocol.Envelope{c.env}, nil, nil
		})
		if grew := keys.RefreshOrg(); grew != c.want {
			t.Errorf("%s: the chain grew: %v, want %v", c.name, grew, c.want)
		}
	}
	if keys.Org().Version() != before+1 {
		t.Errorf("the chain is at version %d, want %d", keys.Org().Version(), before+1)
	}
}

// prove is the proof of the key k for a role in the keyring with this pin (ADR 0065).
func prove(t *testing.T, k *store.KeyPair, role string, pin protocol.Hash) string {
	t.Helper()
	p, err := keyring.Prove(k.Signer(), role, pin)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
