package invite

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// Join is the `join` message (ADR 0011). The new key signs it.
type Join struct {
	Kind   string               `json:"kind"`
	Invite string               `json:"invite"` // the invite id
	Pin    protocol.Hash        `json:"pin"`
	Key    protocol.KeyID       `json:"key"`
	X25519 protocol.X25519ID    `json:"x25519"`
	Name   string               `json:"name"`
	Env    *string              `json:"env"`
	User   *protocol.KeyringRef `json:"user"` // a member: their user keyring
	MAC    string               `json:"mac"`  // base64url, 32 bytes
}

func (*Join) PayloadType() string { return TypeJoin }

func (j *Join) Validate() error {
	switch j.Kind {
	case KindRequester, KindDevice, KindRunner, KindMember:
	default:
		return errors.New("join: bad kind")
	}
	if len(j.Invite) != 32 || !isLowerHex(j.Invite) {
		return errors.New("join: bad invite id")
	}
	if !j.Pin.Valid() {
		return errors.New("join: bad pin")
	}
	if _, err := j.Key.PublicKey(); err != nil {
		return err
	}
	if _, err := j.X25519.PublicKey(); err != nil {
		return err
	}
	if err := checkText("name", j.Name, MaxName); err != nil {
		return err
	}
	if wantEnv := j.Kind == KindRequester || j.Kind == KindRunner; wantEnv == (j.Env == nil) {
		return errors.New("join: wrong env for this kind")
	}
	if j.Env != nil {
		if err := checkText("env", *j.Env, protocol.MaxEnv); err != nil {
			return err
		}
	}
	if (j.Kind == KindMember) == (j.User == nil) {
		return errors.New("join: only a member has a user keyring")
	}
	if j.User != nil {
		if err := j.User.Check(); err != nil {
			return err
		}
	}
	if _, err := unb64(j.MAC, sha256.Size); err != nil {
		return errors.New("join: bad mac")
	}
	return nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func lp(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

// Context is the bytes that the HMAC covers (ADR 0011). A field that is null
// is the empty text. The user version is its decimal text.
func (j *Join) Context() []byte {
	b := []byte("pasteless/join/v1")
	b = lp(b, j.Kind)
	b = lp(b, j.Invite)
	b = lp(b, string(j.Pin))
	b = lp(b, string(j.Key))
	b = lp(b, string(j.X25519))
	b = lp(b, j.Name)
	env, userPin, userVersion := "", "", ""
	if j.Env != nil {
		env = *j.Env
	}
	if j.User != nil {
		userPin, userVersion = string(j.User.Pin), strconv.Itoa(j.User.Version)
	}
	b = lp(b, env)
	b = lp(b, userPin)
	b = lp(b, userVersion)
	return b
}

// mac computes the HMAC with the secret of the invite.
func (j *Join) mac(iv *Invite) ([]byte, error) {
	secret, err := unb64(iv.Secret, SecretBytes)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, secret)
	m.Write(j.Context())
	return m.Sum(nil), nil
}

// Joiner is the new key that joins.
type Joiner struct {
	Signer crypto.Signer        // the new signing key
	X25519 *ecdh.PublicKey      // the new key to receive
	Name   string               // the name that the review shows
	User   *protocol.KeyringRef // a member: their user keyring
}

// NewJoin makes the signed `join` frame for an invite. It does not check the
// time of the invite: do iv.Check first.
func NewJoin(iv *Invite, who Joiner) (*protocol.JoinFrame, error) {
	if err := iv.Validate(); err != nil {
		return nil, err
	}
	pub, ok := who.Signer.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("join: the signer does not hold an Ed25519 key")
	}
	j := &Join{Kind: iv.Kind, Invite: iv.ID(), Pin: iv.Pin, Key: protocol.NewKeyID(pub),
		X25519: protocol.NewX25519ID(who.X25519), Name: who.Name, Env: iv.Env, User: who.User}
	m, err := j.mac(iv)
	if err != nil {
		return nil, err
	}
	j.MAC = b64(m)
	env, err := protocol.SignMessage(j, who.Signer)
	if err != nil {
		return nil, err
	}
	f := &protocol.JoinFrame{Pin: iv.Pin, Envelope: env}
	frame := protocol.Frame{Join: f}
	if _, err := frame.Line(); err != nil {
		return nil, err
	}
	return f, nil
}
