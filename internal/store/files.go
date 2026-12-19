package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

const maxFileSize = 64 << 20 // a chain of a large organization is a few megabytes

// ErrChainShorter is returned when a chain to write is shorter than the
// chain on disk, or does not start with it (ADR 0010: chains only grow).
var ErrChainShorter = errors.New("store: the chain on disk is longer, or different")

func pinHex(pin protocol.Hash) (string, error) {
	h, ok := strings.CutPrefix(string(pin), "sha256:")
	if !ok || !pin.Valid() {
		return "", fmt.Errorf("store: bad pin %q", string(pin))
	}
	return h, nil
}

func chainPath(s *Store, kind string, pin protocol.Hash) (string, error) {
	h, err := pinHex(pin)
	if err != nil {
		return "", err
	}
	return s.path("keyrings", kind+"-"+h+".json"), nil
}

func readChain(path string) ([]protocol.Envelope, error) {
	b, err := readFile(path, maxFileSize)
	if err != nil {
		return nil, err
	}
	var envs []protocol.Envelope
	if err := protocol.Decode(b, &envs); err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	return envs, nil
}

func envHash(e protocol.Envelope) (protocol.Hash, error) { return e.Hash() }

// writeChain writes a chain. The chain on disk must be a start of the new
// chain.
func writeChain(path string, envs []protocol.Envelope) error {
	if err := mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	old, err := readChain(path)
	switch {
	case err == nil:
		if len(old) > len(envs) {
			return ErrChainShorter
		}
		for i := range old {
			a, e1 := envHash(old[i])
			b, e2 := envHash(envs[i])
			if e1 != nil || e2 != nil || a != b {
				return ErrChainShorter
			}
		}
		if len(old) == len(envs) {
			return nil
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	b, err := protocolMarshal(envs)
	if err != nil {
		return err
	}
	return replaceFile(path, b, 0o600)
}

// SaveUserChain writes a user keyring chain.
func (s *Store) SaveUserChain(c *keyring.UserChain) error {
	path, err := chainPath(s, "user", c.Pin())
	if err != nil {
		return err
	}
	l, err := s.deviceLock()
	if err != nil {
		return err
	}
	defer l.Close()
	return writeChain(path, c.Envelopes())
}

// LoadUserChain reads a user keyring chain, and verifies it from its pin.
func (s *Store) LoadUserChain(pin protocol.Hash) (*keyring.UserChain, error) {
	path, err := chainPath(s, "user", pin)
	if err != nil {
		return nil, err
	}
	envs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	c, err := keyring.VerifyUserChain(envs)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if c.Pin() != pin {
		return nil, fmt.Errorf("store: %s: the chain has another pin", path)
	}
	return c, nil
}

// SaveOrgChain writes an organization keyring chain.
func (s *Store) SaveOrgChain(c *keyring.OrgChain) error {
	path, err := chainPath(s, "org", c.Pin())
	if err != nil {
		return err
	}
	l, err := s.deviceLock()
	if err != nil {
		return err
	}
	defer l.Close()
	return writeChain(path, c.Envelopes())
}

// LoadOrgChain reads an organization keyring chain, and verifies it from its
// pin. The lookup gives the user keyrings of the admins.
func (s *Store) LoadOrgChain(pin protocol.Hash, users keyring.UserLookup) (*keyring.OrgChain, error) {
	path, err := chainPath(s, "org", pin)
	if err != nil {
		return nil, err
	}
	envs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	c, err := keyring.VerifyOrgChain(envs, users)
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if c.Pin() != pin {
		return nil, fmt.Errorf("store: %s: the chain has another pin", path)
	}
	return c, nil
}

// ---- policies ----

type policyFile struct {
	Version  int               `json:"version"`
	Envelope protocol.Envelope `json:"envelope"`
}

func (s *Store) policyPath(org protocol.Hash, env string) (string, error) {
	h, err := pinHex(org)
	if err != nil {
		return "", err
	}
	if env == "" {
		return "", errors.New("store: empty environment")
	}
	return s.path("policies", h, EncodeName(env)+".json"), nil
}

// ErrNotNewer is returned when a policy is not newer than the one on disk.
var ErrNotNewer = errors.New("store: the policy on disk is as new or newer")

// SavePolicy writes the policy of an environment, if it is newer than the one
// on disk. The caller has verified it.
func (s *Store) SavePolicy(org protocol.Hash, env string, version int, e protocol.Envelope) error {
	path, err := s.policyPath(org, env)
	if err != nil {
		return err
	}
	l, err := s.deviceLock()
	if err != nil {
		return err
	}
	defer l.Close()
	if err := mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	if _, v, err := s.LoadPolicy(org, env); err == nil && v >= version {
		return ErrNotNewer
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b, err := protocolMarshal(&policyFile{Version: version, Envelope: e})
	if err != nil {
		return err
	}
	return replaceFile(path, b, 0o600)
}

// LoadPolicy reads the policy of an environment and its version. The caller
// must verify it (policy.Verify).
func (s *Store) LoadPolicy(org protocol.Hash, env string) (protocol.Envelope, int, error) {
	path, err := s.policyPath(org, env)
	if err != nil {
		return protocol.Envelope{}, 0, err
	}
	b, err := readFile(path, 1<<20)
	if err != nil {
		return protocol.Envelope{}, 0, err
	}
	var pf policyFile
	if err := protocol.Decode(b, &pf); err != nil {
		return protocol.Envelope{}, 0, fmt.Errorf("store: %s: %w", path, err)
	}
	return pf.Envelope, pf.Version, nil
}

// ---- self ----

// Self names the keyrings that belong to this user on this host.
type Self struct {
	User        protocol.Hash `json:"user"`
	PersonalOrg protocol.Hash `json:"personal_org"`
}

// ErrNoSelf is returned when the first start has not happened.
var ErrNoSelf = errors.New("store: no keyring yet: this is the first start")

// PersonalPins returns the pins of the user keyring and of the personal
// organization (design 2.4). It returns nil before the first start.
func (s *Store) PersonalPins() ([]protocol.Hash, error) {
	self, err := s.LoadSelf()
	if errors.Is(err, ErrNoSelf) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []protocol.Hash{self.User, self.PersonalOrg}, nil
}

// KeyringInfo is a keyring that the user of the store trusts: its pin, its kind ("user" or "org")
// and its name. The name is text for people, with no authority (ADR 0038).
type KeyringInfo struct {
	Pin  protocol.Hash
	Kind string
	Name string
}

// TrustedKeyrings returns the user keyring of the store and the organizations that this keyring
// lists, with their names. A relay for this user keeps these keyrings (ADR 0051). With no first
// start it returns nil.
func (s *Store) TrustedKeyrings() ([]KeyringInfo, error) {
	self, err := s.LoadSelf()
	if errors.Is(err, ErrNoSelf) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	user, err := s.LoadUserChain(self.User)
	if err != nil {
		return nil, err
	}
	latest := user.Latest()
	out := []KeyringInfo{{Pin: self.User, Kind: "user", Name: latest.Name}}
	for _, o := range latest.Orgs {
		out = append(out, KeyringInfo{Pin: o.Pin, Kind: "org", Name: o.Name})
	}
	return out, nil
}

// SaveSelf writes self.json. It never replaces an existing file.
func (s *Store) SaveSelf(self Self) error {
	if !self.User.Valid() || !self.PersonalOrg.Valid() {
		return errors.New("store: bad pins")
	}
	b, err := protocolMarshal(&self)
	if err != nil {
		return err
	}
	if err := mkdir(s.dir); err != nil {
		return err
	}
	return createFile(s.path("self.json"), b, 0o600)
}

// LoadSelf reads self.json.
func (s *Store) LoadSelf() (Self, error) {
	b, err := readFile(s.path("self.json"), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return Self{}, ErrNoSelf
	}
	if err != nil {
		return Self{}, err
	}
	var self Self
	if err := protocol.Decode(b, &self); err != nil {
		return Self{}, err
	}
	if !self.User.Valid() || !self.PersonalOrg.Valid() {
		return Self{}, errors.New("store: self.json has bad pins")
	}
	return self, nil
}
