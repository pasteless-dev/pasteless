package invite

import (
	"crypto"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Join is the `join` message (ADR 0011). The new key signs it.
type Join struct {
	Kind   string               `json:"kind"`
	Invite string               `json:"invite"` // the invite id
	Pin    protocol.Hash        `json:"pin"`
	Key    protocol.SigKey      `json:"key"`
	Enc    protocol.EncKey      `json:"enc"`
	Name   string               `json:"name"`
	Env    *string              `json:"env"`
	User   *protocol.KeyringRef `json:"user"`            // a member: their user keyring
	Proof  string               `json:"proof,omitempty"` // not a member: the proof of the key (ADR 0065)
	MAC    string               `json:"mac"`             // base64url, 32 bytes
}

func (*Join) PayloadType() string { return TypeJoin }

func (j *Join) Validate() error {
	switch j.Kind {
	case KindRequester, KindDevice, KindRunner, KindMember, KindAdvisor:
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
	if _, err := j.Enc.PublicKey(); err != nil {
		return err
	}
	if j.Kind == KindMember {
		if j.Name != "" {
			return errors.New("join: a member has no name: the invite has it")
		}
	} else if err := checkText("name", j.Name, MaxName); err != nil {
		return err
	}
	if wantEnv := j.Kind == KindRequester; wantEnv == (j.Env == nil) {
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
	if (j.Kind != KindMember) == (j.Proof == "") {
		return errors.New("join: only a member has no proof")
	}
	if j.Proof != "" {
		if _, err := unb64(j.Proof, keyring.ProofSize); err != nil {
			return errors.New("join: bad proof")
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
	b = lp(b, string(j.Enc))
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
	b = lp(b, j.Proof)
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
	Enc    hpke.PublicKey       // the new key to receive
	Name   string               // the name that the review shows. A runner: the name that it proposes (ADR 0048)
	User   *protocol.KeyringRef // a member: their user keyring
}

// NewJoin makes the signed `join` frame for an invite. It does not check the
// time of the invite: do iv.Check first.
func NewJoin(iv *Invite, who Joiner) (*protocol.JoinFrame, error) {
	if err := iv.Validate(); err != nil {
		return nil, err
	}
	pub, ok := who.Signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("join: the signer does not hold an ML-DSA key")
	}
	j := &Join{Kind: iv.Kind, Invite: iv.ID(), Pin: iv.Pin, Key: protocol.NewSigKey(pub),
		Enc: protocol.NewEncKey(who.Enc), Name: who.Name, Env: iv.Env, User: who.User}
	if iv.Kind != KindMember {
		var err error // the key proves that it joins the keyring that the invite names (ADR 0065)
		if j.Proof, err = keyring.Prove(who.Signer, iv.Kind, iv.Pin); err != nil {
			return nil, err
		}
	}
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
