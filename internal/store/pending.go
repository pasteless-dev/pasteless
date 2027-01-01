package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pasteless-dev/pasteless/protocol"
)

// PendingOrg is an organization that the user created, and that the user keyring does not list
// yet (ADR 0067). Its version 1 is in the store as a chain of the organization. The record
// stays until the user keyring lists the pin.
type PendingOrg struct {
	Server string `json:"server"` // the host of the server that claims it, with the port if there is one
	Label  string `json:"label"`  // the label that the signer saw
	Item   string `json:"item"`   // the id of the item of the proposal that asked for it
}

func (s *Store) pendingPath(pin protocol.Hash) (string, error) {
	h, err := pinHex(pin)
	if err != nil {
		return "", err
	}
	return s.path("pending", "org-"+h+".json"), nil
}

// SavePendingOrg keeps the record of an organization that waits for its claim, or for its place
// in the user keyring.
func (s *Store) SavePendingOrg(pin protocol.Hash, p PendingOrg) error {
	path, err := s.pendingPath(pin)
	if err != nil {
		return err
	}
	b, err := protocolMarshal(&p)
	if err != nil {
		return err
	}
	if err := mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	return replaceFile(path, b, 0o600)
}

// PendingOrgs gives the records of the organizations that wait, by pin.
func (s *Store) PendingOrgs() (map[protocol.Hash]PendingOrg, error) {
	ents, err := os.ReadDir(s.path("pending"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[protocol.Hash]PendingOrg{}
	for _, e := range ents {
		h, ok := strings.CutPrefix(strings.TrimSuffix(e.Name(), ".json"), "org-")
		if !ok || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := readFile(s.path("pending", e.Name()), 1<<16)
		if err != nil {
			return nil, err
		}
		var p PendingOrg
		if err := protocol.Decode(b, &p); err != nil {
			return nil, err
		}
		out[protocol.Hash("sha256:"+h)] = p
	}
	return out, nil
}

// DropPendingOrg removes the record. With chain, it removes version 1 of the organization too:
// the server refused the claim, and no organization exists (ADR 0067).
func (s *Store) DropPendingOrg(pin protocol.Hash, chain bool) error {
	path, err := s.pendingPath(pin)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !chain {
		return nil
	}
	cp, err := chainPath(s, "org", pin)
	if err != nil {
		return err
	}
	if err := os.Remove(cp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
