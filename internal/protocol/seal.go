package protocol

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Sealed envelopes (design 4.3, ADR 0002).
//
// A sealed envelope carries one message, encrypted for several recipients.
// The message is encrypted one time, with a random content key. The content
// key is encrypted for each recipient with HPKE (RFC 9180, base mode).
//
//	suite:    DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001,
//	          ChaCha20-Poly1305 0x0003
//	context:  "pasteless/sealed/v1" || lp(type) || lp(env) ||
//	          uvarint(n) || lp(to[0]) || ... || lp(to[n-1])
//	          where lp(x) = uvarint(len(x)) || x, and to[i] is the text of
//	          the recipient key, "x25519:<hex>", in the order of `to`.
//	sealed:   version 0x01 || uint16 n (big endian) ||
//	          n entries, in the order of `to`, each 80 bytes:
//	             enc (32) || HPKE-Seal(info = context, plaintext = content
//	             key (32)) (32 + 16 bytes of tag)
//	          || content: ChaCha20-Poly1305(key = content key,
//	             nonce = 12 zero bytes, aad = context, plaintext = message)
//	          The whole is written in standard base64 with padding.
//
// The nonce is fixed because each content key is used one time. The
// context binds type, env and the list of recipients: a sealed message
// cannot be moved to another type, environment or list of recipients.
const (
	sealedLabel   = "pasteless/sealed/v1"
	sealedVersion = 0x01
	entrySize     = 32 + 32 + 16
	contentKeyLen = chacha20poly1305.KeySize

	// MaxRecipients is the most recipients of one sealed envelope. Each
	// costs 80 bytes, and a line has at most MaxLine bytes.
	MaxRecipients = 256
)

// Kinds of sealed messages (design 4.5). They are in clear, for routing.
const (
	SealedRequest = "request"
	SealedReview  = "review"
	SealedStatus  = "status"
	SealedBlob    = "blob"
	SealedRecord  = "record"
)

// X25519ID names an X25519 public key as "x25519:<64 hex digits>".
type X25519ID string

const x25519Prefix = "x25519:"

// NewX25519ID returns the id of a public key.
func NewX25519ID(pub *ecdh.PublicKey) X25519ID {
	return X25519ID(x25519Prefix + hex.EncodeToString(pub.Bytes()))
}

// PublicKey returns the public key that the id names.
func (k X25519ID) PublicKey() (*ecdh.PublicKey, error) {
	h, ok := strings.CutPrefix(string(k), x25519Prefix)
	if !ok || !isHex(h, 64) {
		return nil, fmt.Errorf("protocol: bad key id %q", string(k))
	}
	b, _ := hex.DecodeString(h)
	return ecdh.X25519().NewPublicKey(b)
}

// Sealed is the sealed envelope as it goes on the wire. Type, Env, To and
// Bytes are in clear for routing, and are bound to the encrypted content.
type Sealed struct {
	Sealed string     `json:"sealed"`
	To     []X25519ID `json:"to"`
	Type   string     `json:"type"`
	Env    string     `json:"env"`
	Bytes  int        `json:"bytes"` // the length of `sealed`, decoded
}

// Validate checks the structure, not the encryption.
func (s *Sealed) Validate() error {
	if !oneOf(s.Type, SealedRequest, SealedReview, SealedStatus, SealedBlob, SealedRecord) {
		return fmt.Errorf("sealed: bad type %q", s.Type)
	}
	if err := checkName("sealed: env", s.Env, MaxEnv); err != nil {
		return err
	}
	if len(s.To) == 0 || len(s.To) > MaxRecipients {
		return errors.New("sealed: bad number of recipients")
	}
	seen := map[X25519ID]bool{}
	for _, k := range s.To {
		if _, err := k.PublicKey(); err != nil {
			return fmt.Errorf("sealed: to: %w", err)
		}
		if seen[k] {
			return errors.New("sealed: a recipient is listed twice")
		}
		seen[k] = true
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s.Sealed)
	if err != nil {
		return fmt.Errorf("sealed: bad encoding: %w", err)
	}
	if s.Bytes != len(raw) {
		return errors.New("sealed: bytes does not match the content")
	}
	if len(raw) < 3+len(s.To)*entrySize+chacha20poly1305.Overhead {
		return errors.New("sealed: too short")
	}
	return nil
}

// ReadSealed reads a sealed envelope strictly.
func ReadSealed(line []byte) (*Sealed, error) {
	var s Sealed
	if err := Decode(line, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Line returns the envelope as one line of JSON.
func (s *Sealed) Line() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxLine {
		return nil, ErrLineTooLong
	}
	return b, nil
}

func lp(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

// sealContext is the context of a sealed envelope: the info of each HPKE
// encryption and the associated data of the content.
func sealContext(typ, env string, to []X25519ID) []byte {
	b := []byte(sealedLabel)
	b = lp(b, typ)
	b = lp(b, env)
	b = binary.AppendUvarint(b, uint64(len(to)))
	for _, k := range to {
		b = lp(b, string(k))
	}
	return b
}

func suite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
}

// Seal encrypts message for the recipients. kind is one of the Sealed*
// constants. The message is usually a signed envelope (as JSON), or a blob.
func Seal(kind, env string, to []*ecdh.PublicKey, message []byte) (*Sealed, error) {
	ids := make([]X25519ID, len(to))
	for i, k := range to {
		if k == nil || k.Curve() != ecdh.X25519() {
			return nil, errors.New("protocol: recipient is not an X25519 key")
		}
		ids[i] = NewX25519ID(k)
	}
	probe := Sealed{Type: kind, Env: env, To: ids}
	if err := checkSealHeader(&probe); err != nil {
		return nil, err
	}
	ctx := sealContext(kind, env, ids)
	_, kdf, aead := suite()

	ck := make([]byte, contentKeyLen)
	if _, err := rand.Read(ck); err != nil {
		return nil, err
	}
	out := []byte{sealedVersion, byte(len(to) >> 8), byte(len(to))}
	for _, k := range to {
		pk, err := hpke.NewDHKEMPublicKey(k)
		if err != nil {
			return nil, err
		}
		entry, err := hpke.Seal(pk, kdf, aead, ctx, ck)
		if err != nil {
			return nil, err
		}
		if len(entry) != entrySize {
			return nil, fmt.Errorf("protocol: unexpected entry size %d", len(entry))
		}
		out = append(out, entry...)
	}
	c, err := chacha20poly1305.New(ck)
	if err != nil {
		return nil, err
	}
	out = c.Seal(out, make([]byte, c.NonceSize()), message, ctx)

	s := &Sealed{Sealed: base64.StdEncoding.EncodeToString(out), To: ids, Type: kind, Env: env, Bytes: len(out)}
	if _, err := s.Line(); err != nil {
		return nil, err
	}
	return s, nil
}

func checkSealHeader(s *Sealed) error {
	if !oneOf(s.Type, SealedRequest, SealedReview, SealedStatus, SealedBlob, SealedRecord) {
		return fmt.Errorf("protocol: bad sealed type %q", s.Type)
	}
	if err := checkName("protocol: env", s.Env, MaxEnv); err != nil {
		return err
	}
	if len(s.To) == 0 || len(s.To) > MaxRecipients {
		return errors.New("protocol: bad number of recipients")
	}
	seen := map[X25519ID]bool{}
	for _, k := range s.To {
		if seen[k] {
			return errors.New("protocol: a recipient is listed twice")
		}
		seen[k] = true
	}
	return nil
}

// ErrNotForYou is returned by Open when the key is not in `to`.
var ErrNotForYou = errors.New("protocol: not a recipient of this envelope")

// Open decrypts the message with the key of one recipient. It returns the
// message: it does not verify any signature inside.
func (s *Sealed) Open(priv ecdh.KeyExchanger) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	me := NewX25519ID(priv.PublicKey())
	idx := -1
	for i, k := range s.To {
		if k == me {
			idx = i
		}
	}
	if idx < 0 {
		return nil, ErrNotForYou
	}
	raw, _ := base64.StdEncoding.Strict().DecodeString(s.Sealed) // checked by Validate
	if raw[0] != sealedVersion {
		return nil, fmt.Errorf("protocol: sealed version %d", raw[0])
	}
	if n := int(binary.BigEndian.Uint16(raw[1:3])); n != len(s.To) {
		return nil, errors.New("protocol: recipient count does not match")
	}
	entries := raw[3:]
	entry := entries[idx*entrySize : (idx+1)*entrySize]
	content := entries[len(s.To)*entrySize:]

	ctx := sealContext(s.Type, s.Env, s.To)
	_, kdf, aead := suite()
	sk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	ck, err := hpke.Open(sk, kdf, aead, ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("protocol: cannot open the content key: %w", err)
	}
	c, err := chacha20poly1305.New(ck)
	if err != nil {
		return nil, err
	}
	msg, err := c.Open(nil, make([]byte, c.NonceSize()), content, ctx)
	if err != nil {
		return nil, errors.New("protocol: cannot decrypt the content")
	}
	return msg, nil
}

// SealEnvelope seals a signed envelope, written as JSON (ADR 0002). The
// result is what request, review and status messages are.
func SealEnvelope(kind, env string, to []*ecdh.PublicKey, e Envelope) (*Sealed, error) {
	b, err := marshalNoEscape(e)
	if err != nil {
		return nil, err
	}
	return Seal(kind, env, to, b)
}

// OpenEnvelope opens a sealed envelope that holds a signed envelope, and
// reads it strictly. It does not verify the signature.
func (s *Sealed) OpenEnvelope(priv ecdh.KeyExchanger) (Envelope, error) {
	b, err := s.Open(priv)
	if err != nil {
		return Envelope{}, err
	}
	var e Envelope
	if err := Decode(b, &e); err != nil {
		return Envelope{}, err
	}
	if err := checkEnvelope(&e); err != nil {
		return Envelope{}, err
	}
	return e, nil
}
