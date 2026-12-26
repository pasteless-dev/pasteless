package keyring

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"errors"

	"github.com/pasteless-dev/pasteless/protocol"
)

// ProofSize is the size of a proof in bytes: a signature of ML-DSA-44.
const ProofSize = 2420

const proofLabel = "pasteless/key-proof/v1"

// proofBytes is what a key signs to join a keyring (ADR 0065): the role that it gets, the
// pin of the keyring, and the key. The pin and the role make a proof valid for one role in one
// keyring only.
func proofBytes(role string, pin protocol.Hash, key protocol.SigKey) []byte {
	e := &encoder{}
	e.str(proofLabel)
	e.str(role)
	e.str(string(pin))
	e.str(string(key))
	return e.b
}

// Prove makes the proof that the key of signer joins the keyring with this pin with this role:
// "device", "requester", "runner" or "advisor" (ADR 0065). It is the field `proof` of an add.
func Prove(signer crypto.Signer, role string, pin protocol.Hash) (string, error) {
	pub, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return "", errors.New("keyring: the key is not an ML-DSA key")
	}
	sig, err := signer.Sign(nil, proofBytes(role, pin, protocol.NewSigKey(pub)), nil)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// checkProof verifies the proof of an add. A version 1 has no pin and no proofs: its signature
// is the proof (ADR 0065).
func checkProof(role string, pin protocol.Hash, key protocol.SigKey, proof string) error {
	if pin == "" {
		if proof != "" {
			return errors.New("keyring: version 1 has no proofs")
		}
		return nil
	}
	return CheckProof(role, pin, key, proof)
}

// CheckProof verifies that the key proves that it joins the keyring with this pin with this role
// (ADR 0065). An approval UI checks the proof of a join with it, before it signs the version.
func CheckProof(role string, pin protocol.Hash, key protocol.SigKey, proof string) error {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(proof)
	if err != nil || len(sig) != ProofSize {
		return errors.New("keyring: bad proof")
	}
	pub, err := key.PublicKey()
	if err != nil {
		return err
	}
	if mldsa.Verify(pub, proofBytes(role, pin, key), sig, nil) != nil {
		return errors.New("keyring: the key does not prove that it joins this keyring")
	}
	return nil
}
