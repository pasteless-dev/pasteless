package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the test vectors in testdata/vectors")

func xkey(name string) hpke.PrivateKey {
	s := sha256.Sum256([]byte("mlkem test key: " + name))
	k, err := encKEM().NewPrivateKey(s[:])
	if err != nil {
		panic(err)
	}
	return k
}

func pubs(ks ...hpke.PrivateKey) []hpke.PublicKey {
	var out []hpke.PublicKey
	for _, k := range ks {
		out = append(out, k.PublicKey())
	}
	return out
}

func TestSealOpen(t *testing.T) {
	a, b, c := xkey("a"), xkey("b"), xkey("c")
	msg := []byte(`{"payloadType":"x","payload":"","signatures":[]}`)
	s, err := Seal(SealedReview, "prod", pubs(a, b), msg)
	if err != nil {
		t.Fatal(err)
	}
	line, err := s.Line()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ReadSealed(line) // through the wire
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []hpke.PrivateKey{a, b} {
		got, err := s2.Open(k)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("open: %q %v", got, err)
		}
	}
	if _, err := s2.Open(c); err != ErrNotForYou {
		t.Fatalf("a non recipient: %v", err)
	}
}

func TestSealTwiceDiffers(t *testing.T) {
	a := xkey("a")
	s1, _ := Seal(SealedBlob, "e", pubs(a), []byte("m"))
	s2, _ := Seal(SealedBlob, "e", pubs(a), []byte("m"))
	if s1.Sealed == s2.Sealed {
		t.Fatal("two seals of one message are equal")
	}
}

func TestSealRefusals(t *testing.T) {
	a := xkey("a")
	if _, err := Seal("nope", "e", pubs(a), nil); err == nil {
		t.Error("bad type")
	}
	if _, err := Seal(SealedBlob, "", pubs(a), nil); err == nil {
		t.Error("empty env")
	}
	if _, err := Seal(SealedBlob, "e", nil, nil); err == nil {
		t.Error("no recipient")
	}
	if _, err := Seal(SealedBlob, "e", pubs(a, a), nil); err == nil {
		t.Error("recipient twice")
	}
	var many []hpke.PrivateKey
	for i := 0; i <= MaxRecipients; i++ {
		many = append(many, xkey(string(rune('A'+i%26))+strings.Repeat("x", i)))
	}
	if _, err := Seal(SealedBlob, "e", pubs(many...), nil); err == nil {
		t.Error("too many recipients")
	}
	if _, err := Seal(SealedBlob, "e", pubs(a), make([]byte, MaxLine)); err != ErrLineTooLong {
		t.Errorf("too large: %v", err)
	}
	p256, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(SealedBlob, "e", []hpke.PublicKey{p256.PublicKey()}, nil); err == nil {
		t.Error("a P-256 recipient")
	}
}

// mutations of a valid sealed envelope, which Open must refuse.
func mutations(s Sealed, otherKey EncID) map[string]Sealed {
	clone := func() Sealed { c := s; c.To = append([]EncID(nil), s.To...); return c }
	out := map[string]Sealed{}
	m := clone()
	m.Type = SealedStatus
	out["other type"] = m
	m = clone()
	m.Env = "staging"
	out["other env"] = m
	m = clone()
	m.To[0], m.To[1] = m.To[1], m.To[0]
	out["recipients in another order"] = m
	m = clone()
	m.To = m.To[:1]
	out["a recipient removed"] = m
	m = clone()
	m.To[1] = otherKey
	out["a recipient replaced"] = m
	raw, _ := base64.StdEncoding.DecodeString(s.Sealed)
	flip := func(i int) Sealed {
		r := append([]byte(nil), raw...)
		r[i] ^= 1
		c := clone()
		c.Sealed = base64.StdEncoding.EncodeToString(r)
		return c
	}
	out["version changed"] = flip(0)
	out["first encapsulation changed"] = flip(3)
	out["content changed"] = flip(len(raw) - 1)
	out["content start changed"] = flip(3 + len(s.To)*entrySize)
	m = clone()
	r := raw[:len(raw)-1]
	m.Sealed, m.Bytes = base64.StdEncoding.EncodeToString(r), len(r)
	out["content truncated"] = m
	m = clone()
	m.Bytes++
	out["wrong bytes"] = m
	return out
}

func TestMutationsRefused(t *testing.T) {
	a, b := xkey("a"), xkey("b")
	s, _ := Seal(SealedReview, "prod", pubs(a, b), []byte("secret"))
	for name, m := range mutations(*s, NewEncID(xkey("z").PublicKey())) {
		if got, err := m.Open(a); err == nil {
			t.Errorf("%s: opened to %q", name, got)
		}
	}
}

func TestReadSealedStrict(t *testing.T) {
	a := xkey("a")
	s, _ := Seal(SealedBlob, "e", pubs(a), []byte("m"))
	line, _ := s.Line()
	if _, err := ReadSealed(line); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(line), `"bytes"`, `"extra":1,"bytes"`, 1)
	if _, err := ReadSealed([]byte(bad)); err == nil {
		t.Error("unknown field")
	}
	bad = strings.Replace(string(line), `"type":"blob"`, `"type":"blob","type":"review"`, 1)
	if _, err := ReadSealed([]byte(bad)); err == nil {
		t.Error("duplicate key")
	}
}

func FuzzReadSealedOpen(f *testing.F) {
	a := xkey("a")
	s, _ := Seal(SealedBlob, "e", pubs(a), []byte("m"))
	line, _ := s.Line()
	f.Add(line)
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := ReadSealed(b); err == nil {
			_, _ = s.Open(a) // must not panic
		}
	})
}

// ---- test vectors ----

const vectorFile = "../../testdata/vectors/sealed.json"

type vectorSuite struct {
	KEM  string `json:"kem"`
	KDF  string `json:"kdf"`
	AEAD string `json:"aead"`
}

type vectorCase struct {
	Name         string `json:"name"`
	OpenWith     string `json:"open_with"` // a name in `keys`
	Sealed       Sealed `json:"sealed"`
	PlaintextHex string `json:"plaintext_hex,omitempty"` // valid cases
}

type vectors struct {
	Comment string            `json:"comment"`
	Suite   vectorSuite       `json:"suite"`
	Keys    map[string]string `json:"private_keys_hex"`
	Valid   []vectorCase      `json:"valid"`
	Invalid []vectorCase      `json:"invalid"` // Open must fail
}

func makeVectors(t *testing.T) vectors {
	keys := map[string]hpke.PrivateKey{"alice": xkey("alice"), "bob": xkey("bob"), "carol": xkey("carol")}
	v := vectors{
		Comment: "Sealed envelopes of Pasteless (ADR 0002). `open_with` must open each valid case to " +
			"plaintext_hex, and must fail on each invalid case. The layout is in internal/protocol/seal.go " +
			"and docs/decisions/0002-encryption-format.md.",
		Suite: vectorSuite{"MLKEM768-X25519 0x647a", "HKDF-SHA256 0x0001", "ChaCha20-Poly1305 0x0003"},
		Keys:  map[string]string{},
	}
	for n, k := range keys {
		b, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		v.Keys[n] = hex.EncodeToString(b)
	}
	plain := []byte(`{"payloadType":"application/vnd.pasteless.review.v1+json","payload":"e30=","signatures":[]}`)
	one, _ := Seal(SealedReview, "prod", pubs(keys["alice"]), plain)
	two, _ := Seal(SealedReview, "chmd@laptop:code/b", pubs(keys["alice"], keys["bob"]), plain)
	empty, _ := Seal(SealedBlob, "prod", pubs(keys["carol"]), nil)
	v.Valid = []vectorCase{
		{Name: "one recipient", OpenWith: "alice", Sealed: *one, PlaintextHex: hex.EncodeToString(plain)},
		{Name: "two recipients, first", OpenWith: "alice", Sealed: *two, PlaintextHex: hex.EncodeToString(plain)},
		{Name: "two recipients, second", OpenWith: "bob", Sealed: *two, PlaintextHex: hex.EncodeToString(plain)},
		{Name: "empty message", OpenWith: "carol", Sealed: *empty, PlaintextHex: ""},
	}
	for name, m := range mutations(*two, NewEncID(keys["carol"].PublicKey())) {
		v.Invalid = append(v.Invalid, vectorCase{Name: name, OpenWith: "alice", Sealed: m})
	}
	v.Invalid = append(v.Invalid, vectorCase{Name: "not a recipient", OpenWith: "carol", Sealed: *two})
	sortCases(v.Invalid)
	return v
}

func sortCases(c []vectorCase) {
	for i := range c {
		for j := i + 1; j < len(c); j++ {
			if c[j].Name < c[i].Name {
				c[i], c[j] = c[j], c[i]
			}
		}
	}
}

func TestSealedVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(makeVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("../../testdata/vectors", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	priv := func(name string) hpke.PrivateKey {
		b, err := hex.DecodeString(v.Keys[name])
		if err != nil {
			t.Fatal(err)
		}
		k, err := encKEM().NewPrivateKey(b)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Valid {
		got, err := c.Sealed.Open(priv(c.OpenWith))
		if err != nil || hex.EncodeToString(got) != c.PlaintextHex {
			t.Errorf("valid %q: %x %v", c.Name, got, err)
		}
	}
	for _, c := range v.Invalid {
		if got, err := c.Sealed.Open(priv(c.OpenWith)); err == nil {
			t.Errorf("invalid %q: opened to %x", c.Name, got)
		}
	}
}
