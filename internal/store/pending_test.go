package store

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/pasteless-dev/pasteless/keyring"
)

// An organization that waits for its claim has a record, and its version 1 is in the store (ADR 0067).
func TestPendingOrgs(t *testing.T) {
	s := newStore(t)
	id, err := FirstStart(s, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s.PendingOrgs(); err != nil || len(p) != 0 {
		t.Fatalf("a store with no record: %v %v", p, err)
	}
	v1, err := keyring.NewOrgKeyring(id.Device.Signer(), id.UserRef(), "acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	org, err := keyring.NewOrgChain(v1, id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveOrgChain(org); err != nil {
		t.Fatal(err)
	}
	want := PendingOrg{Server: "pasteless.example", Label: "acme"}
	if err := s.SavePendingOrg(org.Pin(), want); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PendingOrgs(); err != nil || len(p) != 1 || p[org.Pin()] != want {
		t.Fatalf("%v %v", p, err)
	}
	// The claim worked and the keyring lists the pin: the record goes, and the chain stays.
	if err := s.DropPendingOrg(org.Pin(), false); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.PendingOrgs(); len(p) != 0 {
		t.Error("the record stays")
	}
	if _, err := s.LoadOrgChain(org.Pin(), id.Lookup); err != nil {
		t.Errorf("the chain is gone: %v", err)
	}
	// The server refused the claim: the record and the chain go. A second drop is not an error.
	if err := s.SavePendingOrg(org.Pin(), want); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.DropPendingOrg(org.Pin(), true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.LoadOrgChain(org.Pin(), id.Lookup); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the chain stays: %v", err)
	}
	if err := s.SavePendingOrg("bad", want); err == nil {
		t.Error("a bad pin")
	}
}
