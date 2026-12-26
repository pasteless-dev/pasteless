package couldyou

import (
	"bufio"
	"net"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// answerKeyrings answers the questions `keyring` on a pipe from the chains in `have`.
func answerKeyrings(t *testing.T, nc net.Conn, have map[protocol.Hash][]protocol.Envelope) {
	t.Helper()
	br := bufio.NewReader(nc)
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			return
		}
		f, err := protocol.ParseFrame(line)
		if err != nil || f.Keyring == nil {
			continue
		}
		q, envs := f.Keyring, have[f.Keyring.Pin]
		out := &protocol.Frame{Ref: f.Ref, Keyrings: &protocol.KeyringsFrame{Pin: q.Pin, From: q.After + 1,
			Versions: envs[q.After:], Policies: []protocol.PolicyFrame{}}}
		l, err := out.Line()
		if err != nil {
			t.Error(err)
			return
		}
		if err := protocol.WriteLine(nc, l); err != nil {
			return
		}
	}
}

// The relay gives couldyou a version of the organization keyring that a device signed after the user removed it,
// with the user keyring from before (ADR 0062). couldyou keeps the chain that it has. It accepts the version of the
// device that is in the keyring.
func TestRefreshOrgRefusesAVersionOfARemovedDevice(t *testing.T) {
	ui, err := store.Open(tempDir(t, "ui"), true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(ui, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	cache := store.ChainCache{Dir: tempDir(t, "cache")}
	if err := cache.SaveUserChain(id.User); err != nil {
		t.Fatal(err)
	}
	if err := cache.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	old := protocol.KeyringRef{Pin: id.User.Pin(), Version: id.User.Version()}
	phone, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		signer *store.KeyPair
		change keyring.UserChange
	}{
		{id.Device, keyring.UserChange{Add: "device", Key: phone.SigKey(), Enc: phone.EncKey(), Name: "phone", Proof: prove(t, phone, "device", id.User.Pin())}},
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
	evil, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	change := keyring.OrgChange{Add: "runner", Key: evil.SigKey(), Enc: evil.EncKey(), Proof: prove(t, evil, "runner", id.Org.Pin())}
	forged, err := id.Org.Propose(id.Device.Signer(), old, change)
	if err != nil {
		t.Fatal(err)
	}
	good, err := id.Org.Propose(phone.Signer(), protocol.KeyringRef{Pin: id.User.Pin(), Version: id.User.Version()}, change)
	if err != nil {
		t.Fatal(err)
	}
	before := id.Org.Version()
	for _, c := range []struct {
		name string
		env  protocol.Envelope
		want int
	}{{"a removed device", forged, before}, {"a device of the keyring", good, before + 1}} {
		a, b := net.Pipe()
		go answerKeyrings(t, b, map[protocol.Hash][]protocol.Envelope{
			id.User.Pin(): id.User.Envelopes(),
			id.Org.Pin():  append(id.Org.Envelopes(), c.env),
		})
		cl := &Client{Dir: cache.Dir}
		cl.init()
		cl.conn = &conn{nc: a, br: bufio.NewReader(a)}
		ch, err := cl.refreshOrg(id.Org.Pin())
		a.Close()
		b.Close()
		if c.want == before && err == nil || c.want != before && err != nil {
			t.Errorf("%s: error %v", c.name, err)
		}
		if err == nil && ch.Version() != c.want {
			t.Errorf("%s: version %d, want %d", c.name, ch.Version(), c.want)
		}
	}
	if loaded, err := cache.LoadOrgChain(id.Org.Pin(), func(pin protocol.Hash, v int) (*keyring.UserState, error) {
		return id.User.State(v), nil
	}); err != nil || loaded.Version() != before+1 {
		t.Errorf("the cache has version %v (%v), want %d", loaded, err, before+1)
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
