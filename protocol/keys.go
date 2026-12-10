package protocol

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Keys (ADR 0042). A signing key is ML-DSA-44. An encryption key is the
// HPKE KEM MLKEM768-X25519. Each has two texts:
//
//   - the full key: the name of the algorithm, a colon and the key in
//     lowercase hex (SigKey and EncKey). Keyrings, `join` and the files of a
//     runner hold it.
//   - the id: the name of the algorithm, a colon and 64 lowercase hex digits
//     of the SHA-256 hash of the key (KeyID and EncID). Every message names
//     a key by its id.
const (
	sigName = "mldsa44"
	encName = "mlkem768x25519"

	sigKeyLen = 1312 // bytes of an ML-DSA-44 public key
	encKeyLen = 1216 // bytes of an MLKEM768-X25519 public key
)

func sigParams() mldsa.Parameters { return mldsa.MLDSA44() }

func encKEM() hpke.KEM { return hpke.MLKEM768X25519() }

// SigKey is a signing public key as "mldsa44:<2624 hex digits>".
type SigKey string

// KeyID names a signing key as "mldsa44:<64 hex digits>".
type KeyID string

// EncKey is an encryption public key as "mlkem768x25519:<2432 hex digits>".
type EncKey string

// EncID names an encryption key as "mlkem768x25519:<64 hex digits>".
type EncID string

func idOf(name string, key []byte) string {
	sum := sha256.Sum256(key)
	return name + ":" + hex.EncodeToString(sum[:])
}

// decodeKey reads "<name>:<hex>" with a key of size bytes.
func decodeKey(name, text string, size int) ([]byte, error) {
	h, ok := strings.CutPrefix(text, name+":")
	if !ok || !isHex(h, 2*size) {
		return nil, fmt.Errorf("protocol: bad %s key", name)
	}
	b, _ := hex.DecodeString(h)
	return b, nil
}

func checkKeyID(name, text string) error {
	h, ok := strings.CutPrefix(text, name+":")
	if !ok || !isHex(h, 64) {
		return fmt.Errorf("protocol: bad %s key id %q", name, text)
	}
	return nil
}

// NewSigKey returns the text of a signing public key.
func NewSigKey(pub *mldsa.PublicKey) SigKey {
	return SigKey(sigName + ":" + hex.EncodeToString(pub.Bytes()))
}

// PublicKey returns the public key that the text holds.
func (k SigKey) PublicKey() (*mldsa.PublicKey, error) {
	b, err := decodeKey(sigName, string(k), sigKeyLen)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(sigParams(), b)
}

// ID returns the id of the key. The key must be valid.
func (k SigKey) ID() KeyID {
	b, _ := hex.DecodeString(strings.TrimPrefix(string(k), sigName+":"))
	return KeyID(idOf(sigName, b))
}

// NewKeyID returns the id of a signing public key.
func NewKeyID(pub *mldsa.PublicKey) KeyID { return KeyID(idOf(sigName, pub.Bytes())) }

// Validate checks the form of the id.
func (k KeyID) Validate() error { return checkKeyID(sigName, string(k)) }

// NewEncKey returns the text of an encryption public key.
func NewEncKey(pub hpke.PublicKey) EncKey {
	return EncKey(encName + ":" + hex.EncodeToString(pub.Bytes()))
}

// PublicKey returns the public key that the text holds.
func (k EncKey) PublicKey() (hpke.PublicKey, error) {
	b, err := decodeKey(encName, string(k), encKeyLen)
	if err != nil {
		return nil, err
	}
	return encKEM().NewPublicKey(b)
}

// ID returns the id of the key. The key must be valid.
func (k EncKey) ID() EncID {
	b, _ := hex.DecodeString(strings.TrimPrefix(string(k), encName+":"))
	return EncID(idOf(encName, b))
}

// NewEncID returns the id of an encryption public key.
func NewEncID(pub hpke.PublicKey) EncID { return EncID(idOf(encName, pub.Bytes())) }

// Validate checks the form of the id.
func (k EncID) Validate() error { return checkKeyID(encName, string(k)) }
