package keysync

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// identity gives a user chain with two versions and an organization chain with two versions.
func identity(t *testing.T) *store.Identity {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.AddLocalRunner("dev", k); err != nil {
		t.Fatal(err)
	}
	if id.User.Version() < 2 || id.Org.Version() < 2 {
		t.Fatalf("user version %d, organization version %d", id.User.Version(), id.Org.Version())
	}
	return id
}

// latest gives the latest state of the user chain of the identity.
func latest(id *store.Identity) keyring.UserLatest {
	return func(pin protocol.Hash) (*keyring.UserState, error) {
		if pin != id.User.Pin() {
			return nil, keyring.ErrUnknownUser
		}
		return id.User.Latest(), nil
	}
}

func answer(pin protocol.Hash, from int, more bool, envs ...protocol.Envelope) *protocol.Frame {
	return &protocol.Frame{Keyrings: &protocol.KeyringsFrame{Pin: pin, From: from, More: more, Versions: envs}}
}

func TestAnswerCollectsTheParts(t *testing.T) {
	id := identity(t)
	envs := id.Org.Envelopes()
	a := NewAnswer(id.Org.Pin(), 0)
	for i, f := range []*protocol.Frame{answer(id.Org.Pin(), 1, true, envs[0]), answer(id.Org.Pin(), 2, false, envs[1:]...)} {
		done, err := a.Add(f)
		if err != nil || done != (i == 1) {
			t.Fatalf("part %d: done %v, error %v", i, done, err)
		}
	}
	if len(a.Versions) != len(envs) {
		t.Errorf("%d versions, want %d", len(a.Versions), len(envs))
	}
}

func TestAnswerRefusesWhatDoesNotFit(t *testing.T) {
	id := identity(t)
	pin, env := id.Org.Pin(), id.Org.Envelopes()[0]
	for name, f := range map[string]*protocol.Frame{
		"no keyrings":   {},
		"another pin":   answer(id.User.Pin(), 1, false, env),
		"a wrong start": answer(pin, 2, false, env),
		"an error":      {Error: &protocol.ErrorFrame{Code: protocol.ErrBusy, Text: "x"}},
	} {
		if _, err := NewAnswer(pin, 0).Add(f); err == nil || errors.Is(err, ErrUnknownKeyring) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := &protocol.Frame{Error: &protocol.ErrorFrame{Code: protocol.ErrUnknownKeyring, Text: "x"}}
	if _, err := NewAnswer(pin, 0).Add(f); !errors.Is(err, ErrUnknownKeyring) {
		t.Errorf("an unknown keyring: %v", err)
	}
}

func TestExtendUser(t *testing.T) {
	id := identity(t)
	envs, pin := id.User.Envelopes(), id.User.Pin()
	ch, err := ExtendUser(nil, pin, envs[:1])
	if err != nil || ch.Version() != 1 {
		t.Fatalf("a new chain: %v", err)
	}
	if ch, err = ExtendUser(ch, pin, envs[1:]); err != nil || ch.Version() != len(envs) {
		t.Fatalf("a held chain: %v", err)
	}
	if ch, err = ExtendUser(ch, pin, nil); err != nil || ch.Version() != len(envs) {
		t.Fatalf("no new version: %v", err)
	}
	if _, err := ExtendUser(nil, pin, nil); !errors.Is(err, ErrUnknownKeyring) {
		t.Errorf("no chain and no version: %v", err)
	}
	if _, err := ExtendUser(nil, id.Org.Pin(), envs[:1]); err == nil {
		t.Error("a chain with another pin")
	}
	if _, err := ExtendUser(nil, pin, envs[1:]); err == nil {
		t.Error("a chain that does not start at the first version")
	}
	held, _ := ExtendUser(nil, pin, envs[:1])
	if _, err := ExtendUser(held, pin, []protocol.Envelope{envs[0]}); err == nil {
		t.Error("a version that does not extend the chain")
	}
}

func TestExtendOrg(t *testing.T) {
	id := identity(t)
	envs, pin := id.Org.Envelopes(), id.Org.Pin()
	ch, err := ExtendOrg(nil, pin, envs[:1], id.Lookup, latest(id))
	if err != nil || ch.Version() != 1 {
		t.Fatalf("a new chain: %v", err)
	}
	if ch, err = ExtendOrg(ch, pin, envs[1:], id.Lookup, latest(id)); err != nil || ch.Version() != len(envs) {
		t.Fatalf("a held chain: %v", err)
	}
	if _, err := ExtendOrg(nil, pin, nil, id.Lookup, latest(id)); !errors.Is(err, ErrUnknownKeyring) {
		t.Errorf("no chain and no version: %v", err)
	}
	if _, err := ExtendOrg(nil, id.User.Pin(), envs[:1], id.Lookup, latest(id)); err == nil {
		t.Error("a chain with another pin")
	}
	held, _ := ExtendOrg(nil, pin, envs[:1], id.Lookup, latest(id))
	if _, err := ExtendOrg(held, pin, []protocol.Envelope{envs[0]}, id.Lookup, latest(id)); err == nil {
		t.Error("a version that does not extend the chain")
	}
}

// A version that a removed device signed, with the user keyring from before the removal, does not
// extend a held chain (ADR 0062). A version that a device of the keyring signed does.
func TestExtendOrgRefusesAVersionOfARemovedDevice(t *testing.T) {
	id := identity(t)
	held, err := ExtendOrg(nil, id.Org.Pin(), id.Org.Envelopes(), id.Lookup, latest(id))
	if err != nil {
		t.Fatal(err)
	}
	old := id.UserRef()
	phone, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := keyring.Prove(phone.Signer(), "device", id.User.Pin())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		signer *store.KeyPair
		change keyring.UserChange
	}{
		{id.Device, keyring.UserChange{Add: "device", Key: phone.SigKey(), Enc: phone.EncKey(), Name: "phone", Proof: proof}},
		{phone, keyring.UserChange{Remove: "device", Key: id.Device.SigKey()}},
	} {
		v, err := id.User.Propose(c.signer.Signer(), c.change)
		if err == nil {
			err = id.User.Append(v)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	evil, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proof, err = keyring.Prove(evil.Signer(), "runner", id.Org.Pin())
	if err != nil {
		t.Fatal(err)
	}
	change := keyring.OrgChange{Add: "runner", Key: evil.SigKey(), Enc: evil.EncKey(), Proof: proof}
	forged, err := id.Org.Propose(id.Device.Signer(), old, change)
	if err != nil {
		t.Fatal(err)
	}
	good, err := id.Org.Propose(phone.Signer(), id.UserRef(), change)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExtendOrg(held.Clone(), id.Org.Pin(), []protocol.Envelope{forged}, id.Lookup, latest(id)); err == nil {
		t.Error("a version of a removed device extends a held chain")
	}
	if ch, err := ExtendOrg(held.Clone(), id.Org.Pin(), []protocol.Envelope{good}, id.Lookup, latest(id)); err != nil || ch.Version() != held.Version()+1 {
		t.Errorf("a version of a device of the keyring: %v", err)
	}
}
