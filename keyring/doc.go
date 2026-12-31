// Package keyring implements the user keyring and the organization keyring
// (design section 5): chains of signed versions, each with changes and the
// hash of the state after them. It verifies chains from their pin, and
// answers the questions that a runner asks about keys (design 5.6).
//
// Policies and `join` messages are not here yet.
package keyring

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Payload types of the keyring versions (design 4.5).
const (
	TypeUserKeyring = "application/vnd.pasteless.user-keyring.v1+json"
	TypeOrgKeyring  = "application/vnd.pasteless.org-keyring.v1+json"
)

// Limits. A version must fit in one line of protocol.MaxLine bytes.
const (
	MaxChanges    = 20
	MaxDevices    = 64
	MaxRequesters = 1024
	MaxOrgs       = 64
	MaxRoles      = 32
	MaxName       = 128 // bytes
	MaxRole       = 64  // bytes

	// RoleAdmin may change the organization keyring and the policies.
	RoleAdmin = "admin"
)

var (
	// ErrNotNewer is returned for a version that is not newer than the
	// latest one that the holder has (design 5.3).
	ErrNotNewer = errors.New("keyring: version is not newer than the latest")
	// ErrUnknownUser is returned by a UserLookup that does not have a user
	// keyring.
	ErrUnknownUser = errors.New("keyring: unknown user keyring")
)

// ---- canonical encoding of a state, for its hash ----
//
// The hash of a state must be the same in every implementation. JSON has
// no single spelling, so the state is encoded in binary:
//   name, then fields in the order of the code below, where
//   a string is uvarint(len) || bytes, a number is a uvarint, a time is
//   its Unix seconds as a uvarint, a list is uvarint(count) and its items,
//   sorted as the code says. The hash is "sha256:" and the hex of the
//   SHA-256 of these bytes.

type encoder struct{ b []byte }

func (e *encoder) str(s string) { e.num(uint64(len(s))); e.b = append(e.b, s...) }
func (e *encoder) num(n uint64) { e.b = binary.AppendUvarint(e.b, n) }

func (e *encoder) hash() protocol.Hash {
	return protocol.HashBytes(e.b)
}

// ---- checks shared by both keyrings ----

func checkName(what, s string, required bool) error {
	if s == "" {
		if required {
			return fmt.Errorf("keyring: %s: empty", what)
		}
		return nil
	}
	if len(s) > MaxName {
		return fmt.Errorf("keyring: %s: too long", what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return fmt.Errorf("keyring: %s: control characters", what)
		}
	}
	return nil
}

// CheckMemberName checks the name of a member: it is required (ADR 0066), it has at most MaxName
// bytes and it has no control character.
func CheckMemberName(s string) error { return checkName("name", s, true) }

// CheckOrgName checks the name of an organization that a proposal asks to create (ADR 0067): it is
// required, it has at most MaxName bytes and it has no control character.
func CheckOrgName(s string) error { return checkName("name", s, true) }

// CheckRunnerName checks the name of a runner (ADR 0038, ADR 0048). It can be empty. It is text for
// people, so it has no control character. A client resolves it to a key ID, so it must not contain a
// slash, which splits ORG/NAME, and it must not be a valid key ID.
func CheckRunnerName(s string) error {
	if err := checkName("name", s, false); err != nil {
		return err
	}
	if strings.Contains(s, "/") {
		return errors.New("keyring: name: has a slash")
	}
	if protocol.KeyID(s).Validate() == nil {
		return errors.New("keyring: name: is a key ID")
	}
	return nil
}

// CheckRoles requires 1 to MaxRoles roles, each of [a-z0-9_-], sorted and
// with no duplicate, so that one set of roles has one spelling.
func CheckRoles(roles []string) error {
	if len(roles) == 0 || len(roles) > MaxRoles {
		return errors.New("keyring: bad number of roles")
	}
	for i, r := range roles {
		if r == "" || len(r) > MaxRole {
			return errors.New("keyring: bad role")
		}
		for _, c := range r {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return fmt.Errorf("keyring: bad role %q", r)
			}
		}
		if i > 0 && roles[i-1] >= r {
			return errors.New("keyring: roles must be sorted, with no duplicate")
		}
	}
	return nil
}

func sortedKeys[V any](m map[protocol.SigKey]V) []protocol.SigKey {
	out := make([]protocol.SigKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedHashes[V any](m map[protocol.Hash]V) []protocol.Hash {
	out := make([]protocol.Hash, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
