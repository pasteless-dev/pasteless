package protocol

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Envelope is a DSSE envelope (design 4.2, ADR 0003).
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"` // standard base64, with padding
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature of an envelope.
type Signature struct {
	KeyID KeyID  `json:"keyid"`
	Sig   string `json:"sig"` // standard base64, with padding
}

// KeyID names an Ed25519 public key as "ed25519:<64 hex digits>".
type KeyID string

const keyIDPrefix = "ed25519:"

// NewKeyID returns the key id of a public key.
func NewKeyID(pub ed25519.PublicKey) KeyID {
	return KeyID(keyIDPrefix + hex.EncodeToString(pub))
}

// PublicKey returns the public key that the id names.
func (k KeyID) PublicKey() (ed25519.PublicKey, error) {
	h, ok := strings.CutPrefix(string(k), keyIDPrefix)
	if !ok || len(h) != 2*ed25519.PublicKeySize || h != strings.ToLower(h) {
		return nil, fmt.Errorf("protocol: bad key id %q", string(k))
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("protocol: bad key id %q", string(k))
	}
	return ed25519.PublicKey(b), nil
}

// PAE is the pre-authentication encoding of DSSE:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
// Lengths are decimal, with no leading zeros.
func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, 32+len(payloadType)+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

// Hash is the hash of a message: SHA-256 of PAE(type, payload), written
// "sha256:<64 hex digits>". Using the PAE makes the hash cover the type and
// the payload with no ambiguity about where one ends (design 4.2).
type Hash string

// HashOf returns the hash of a message.
func HashOf(payloadType string, payload []byte) Hash {
	sum := sha256.Sum256(PAE(payloadType, payload))
	return Hash("sha256:" + hex.EncodeToString(sum[:]))
}

// Sign makes an envelope that carries payload, signed by priv.
func Sign(payloadType string, payload []byte, priv ed25519.PrivateKey) Envelope {
	env, err := SignWith(payloadType, payload, priv)
	if err != nil {
		panic(err) // an in-memory Ed25519 key cannot fail
	}
	return env
}

// SignWith makes an envelope that carries payload, signed by signer. The
// signer holds an Ed25519 key: a key in memory, or a key in an OS keyring or
// a hardware key (ADR 0010).
func SignWith(payloadType string, payload []byte, signer crypto.Signer) (Envelope, error) {
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		return Envelope{}, errors.New("protocol: the signer does not hold an Ed25519 key")
	}
	sig, err := signer.Sign(nil, PAE(payloadType, payload), crypto.Hash(0))
	if err != nil {
		return Envelope{}, fmt.Errorf("protocol: sign: %w", err)
	}
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{{
			KeyID: NewKeyID(pub),
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}, nil
}

// Bytes returns the decoded payload. It refuses base64 that is not in the
// canonical standard form.
func (e *Envelope) Bytes() ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("protocol: bad payload encoding: %w", err)
	}
	return b, nil
}

// Hash returns the hash of the message in the envelope.
func (e *Envelope) Hash() (Hash, error) {
	p, err := e.Bytes()
	if err != nil {
		return "", err
	}
	return HashOf(e.PayloadType, p), nil
}

// KeyLookup finds the public key for a key id. It returns false when the
// key is not allowed. The caller decides this, from the keyrings.
type KeyLookup func(KeyID) (ed25519.PublicKey, bool)

// Verify checks the envelope. The payload type must be wantType. It
// returns the payload and the ids of the signers with a valid signature,
// each counted once. There must be at least one. A signature by a key that
// lookup does not know is ignored: it is not an error, because an envelope
// can carry several signatures. A signature by a known key that does not
// verify is an error.
func (e *Envelope) Verify(wantType string, lookup KeyLookup) (payload []byte, signers []KeyID, err error) {
	if e.PayloadType != wantType {
		return nil, nil, fmt.Errorf("protocol: payload type %q, want %q", e.PayloadType, wantType)
	}
	payload, err = e.Bytes()
	if err != nil {
		return nil, nil, err
	}
	pae := PAE(e.PayloadType, payload)
	seen := map[KeyID]bool{}
	for _, s := range e.Signatures {
		pub, ok := lookup(s.KeyID)
		if !ok {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil {
			return nil, nil, fmt.Errorf("protocol: bad signature encoding: %w", err)
		}
		if !ed25519.Verify(pub, pae, sig) {
			return nil, nil, fmt.Errorf("protocol: bad signature by %s", s.KeyID)
		}
		if !seen[s.KeyID] {
			seen[s.KeyID] = true
			signers = append(signers, s.KeyID)
		}
	}
	if len(signers) == 0 {
		return nil, nil, errors.New("protocol: no valid signature by a known key")
	}
	return payload, signers, nil
}

// HashBytes returns "sha256:<hex>" of data. It is used for hashes that are
// not hashes of a message, for example the hash of a keyring state.
func HashBytes(data []byte) Hash {
	sum := sha256.Sum256(data)
	return Hash("sha256:" + hex.EncodeToString(sum[:]))
}
