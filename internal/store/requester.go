package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"unicode"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// The files of a requester directory (ADR 0012):
//
//	requester.key           the requester key
//	requester.json          the pin, the default environment and the name
//	chains/user-<pin>.json  cached chains: they are public
//	chains/org-<pin>.json

const requesterFormat = "couldyou-v1"

// RequesterKeyPath is the path of the key in a requester directory.
func RequesterKeyPath(dir string) string { return filepath.Join(dir, "requester.key") }

// RequesterFile is the content of requester.json. The pin is the root of
// trust of the requester.
type RequesterFile struct {
	Format  string        `json:"format"`
	Pin     protocol.Hash `json:"pin"`
	Connect protocol.Hash `json:"connect"` // the organization to connect to (ADR 0052)
	Env     string        `json:"env"`
}

func plainText(what, s string, maxRunes int) error {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return fmt.Errorf("%s: bad length or encoding", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s: control characters", what)
		}
	}
	return nil
}

// Validate checks the fields.
func (r *RequesterFile) Validate() error {
	if r.Format != requesterFormat {
		return fmt.Errorf("requester.json: unknown format %q", r.Format)
	}
	if !r.Pin.Valid() {
		return errors.New("requester.json: bad pin")
	}
	if !r.Connect.Valid() {
		return errors.New("requester.json: bad connect pin")
	}
	return plainText("requester.json: env", r.Env, protocol.MaxEnv)
}

// NewRequesterFile makes a valid file content.
func NewRequesterFile(pin, connect protocol.Hash, env string) (*RequesterFile, error) {
	r := &RequesterFile{Format: requesterFormat, Pin: pin, Connect: connect, Env: env}
	return r, r.Validate()
}

// ReadRequester reads requester.json. It returns an error that matches
// fs.ErrNotExist when the file does not exist (the requester has not joined).
func ReadRequester(dir string) (*RequesterFile, error) {
	if err := CheckDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "requester.json")
	b, err := readFile(path, 4096)
	if err != nil {
		return nil, err
	}
	var r RequesterFile
	if err := protocol.Decode(b, &r); err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	return &r, nil
}

// WriteRequester writes requester.json, and replaces the old file.
func WriteRequester(dir string, r *RequesterFile) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := mkdir(dir); err != nil {
		return err
	}
	b, err := protocolMarshal(r)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(dir, "requester.json"), b, 0o600)
}

// ChainCache keeps public chains in the directory Dir/chains. A requester
// uses it. The chains are verified from their pin each time they are
// loaded (ADR 0010).
type ChainCache struct{ Dir string }

func (c ChainCache) path(kind string, pin protocol.Hash) (string, error) {
	h, err := pinHex(pin)
	if err != nil {
		return "", err
	}
	return filepath.Join(c.Dir, "chains", kind+"-"+h+".json"), nil
}

// LoadUserChain reads a cached user keyring chain. The error matches
// fs.ErrNotExist when there is none.
func (c ChainCache) LoadUserChain(pin protocol.Hash) (*keyring.UserChain, error) {
	path, err := c.path("user", pin)
	if err != nil {
		return nil, err
	}
	envs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	ch, err := keyring.VerifyUserChain(envs)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if ch.Pin() != pin {
		return nil, fmt.Errorf("store: %s: the chain has another pin", path)
	}
	return ch, nil
}

// SaveUserChain writes a user keyring chain. A longer chain on disk is not an
// error: another process was faster.
func (c ChainCache) SaveUserChain(ch *keyring.UserChain) error {
	path, err := c.path("user", ch.Pin())
	if err != nil {
		return err
	}
	if err := writeChain(path, ch.Envelopes()); err != nil && !errors.Is(err, ErrChainShorter) {
		return err
	}
	return nil
}

// LoadOrgChain reads a cached organization keyring chain.
func (c ChainCache) LoadOrgChain(pin protocol.Hash, users keyring.UserLookup) (*keyring.OrgChain, error) {
	path, err := c.path("org", pin)
	if err != nil {
		return nil, err
	}
	envs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	ch, err := keyring.VerifyOrgChain(envs, users)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if ch.Pin() != pin {
		return nil, fmt.Errorf("store: %s: the chain has another pin", path)
	}
	return ch, nil
}

// SaveOrgChain writes an organization keyring chain.
func (c ChainCache) SaveOrgChain(ch *keyring.OrgChain) error {
	path, err := c.path("org", ch.Pin())
	if err != nil {
		return err
	}
	if err := writeChain(path, ch.Envelopes()); err != nil && !errors.Is(err, ErrChainShorter) {
		return err
	}
	return nil
}
