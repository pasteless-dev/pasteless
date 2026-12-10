package protocol

import (
	"crypto/mldsa"
	"crypto/sha256"
	"strings"
	"testing"
)

func testKey(seed string) *mldsa.PrivateKey {
	s := sha256.Sum256([]byte(seed))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), s[:])
	if err != nil {
		panic(err)
	}
	return k
}

func lookupFor(keys ...*mldsa.PrivateKey) KeyLookup {
	m := map[KeyID]*mldsa.PublicKey{}
	for _, k := range keys {
		pub := k.PublicKey()
		m[NewKeyID(pub)] = pub
	}
	return func(id KeyID) (*mldsa.PublicKey, bool) { p, ok := m[id]; return p, ok }
}

// The example of the DSSE specification (protocol.md, "Protocol").
func TestPAESpecVector(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

func TestPAEEmpty(t *testing.T) {
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Fatalf("PAE = %q", got)
	}
}

func TestSignVerify(t *testing.T) {
	k := testKey("a")
	env := Sign("application/vnd.pasteless.request.v1+json", []byte(`{"x":1}`), k)
	p, signers, err := env.Verify("application/vnd.pasteless.request.v1+json", lookupFor(k))
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != `{"x":1}` || len(signers) != 1 || signers[0] != NewKeyID(k.PublicKey()) {
		t.Fatalf("got %q %v", p, signers)
	}
}

func TestVerifyRefusals(t *testing.T) {
	k, other := testKey("a"), testKey("b")
	const typ = "application/vnd.pasteless.decision.v1+json"
	good := Sign(typ, []byte("hello"), k)

	t.Run("wrong type", func(t *testing.T) {
		if _, _, err := good.Verify("application/vnd.pasteless.review.v1+json", lookupFor(k)); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("type changed in the envelope", func(t *testing.T) {
		e := good
		e.PayloadType = "application/vnd.pasteless.review.v1+json"
		if _, _, err := e.Verify(e.PayloadType, lookupFor(k)); err == nil {
			t.Fatal("a signature for one type was valid for another")
		}
	})
	t.Run("payload changed", func(t *testing.T) {
		e := Sign(typ, []byte("hellO"), k)
		e.Signatures = good.Signatures
		if _, _, err := e.Verify(typ, lookupFor(k)); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		if _, _, err := good.Verify(typ, lookupFor(other)); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("non canonical base64", func(t *testing.T) {
		e := good
		e.Payload = strings.TrimRight(e.Payload, "=")
		if _, _, err := e.Verify(typ, lookupFor(k)); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("no signature", func(t *testing.T) {
		e := good
		e.Signatures = nil
		if _, _, err := e.Verify(typ, lookupFor(k)); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestTwoSignersOneUnknown(t *testing.T) {
	a, b, c := testKey("a"), testKey("b"), testKey("c")
	const typ = "t"
	e := Sign(typ, []byte("m"), a)
	e.Signatures = append(e.Signatures, Sign(typ, []byte("m"), b).Signatures...)
	e.Signatures = append(e.Signatures, e.Signatures[0]) // a twice
	_, signers, err := e.Verify(typ, lookupFor(a, c))
	if err != nil || len(signers) != 1 {
		t.Fatalf("signers=%v err=%v", signers, err)
	}
}

func TestHashCoversType(t *testing.T) {
	if HashOf("a", []byte("bc")) == HashOf("ab", []byte("c")) {
		t.Fatal("hash does not separate type and payload")
	}
}

func TestKeyText(t *testing.T) {
	pub := testKey("a").PublicKey()
	full := NewSigKey(pub)
	got, err := full.PublicKey()
	if err != nil || !pub.Equal(got) {
		t.Fatal("round trip failed")
	}
	if full.ID() != NewKeyID(pub) {
		t.Fatal("the id of the text is not the id of the key")
	}
	if err := NewKeyID(pub).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "mldsa44:", "mldsa44:zz", "mlkem768x25519:" + strings.Repeat("a", 64),
		"mldsa44:" + strings.Repeat("A", 64), "mldsa44:" + strings.Repeat("a", 62),
		"ed25519:" + strings.Repeat("a", 64), string(full)} {
		if err := KeyID(bad).Validate(); err == nil {
			t.Errorf("accepted the id %q", bad[:min(len(bad), 40)])
		}
	}
	for _, bad := range []string{"", "mldsa44:", string(NewKeyID(pub)), "mldsa44:" + strings.Repeat("a", 2622),
		strings.ToUpper(string(full))} {
		if _, err := SigKey(bad).PublicKey(); err == nil {
			t.Errorf("accepted the key %q", bad[:min(len(bad), 40)])
		}
	}
}

type msg struct {
	A string   `json:"a"`
	N int      `json:"n"`
	L []string `json:"l"`
	O *msg     `json:"o"`
}

func TestDecodeStrict(t *testing.T) {
	ok := []string{`{"a":"x","n":1,"l":["p"],"o":{"a":"y"}}`, ` {"a":"x"} `, `{}`}
	for _, s := range ok {
		var m msg
		if err := Decode([]byte(s), &m); err != nil {
			t.Errorf("refused %s: %v", s, err)
		}
	}
	bad := map[string]string{
		"duplicate":          `{"a":"x","a":"y"}`,
		"duplicate nested":   `{"o":{"a":"x","a":"y"}}`,
		"duplicate in array": `{"l":[],"o":{"o":{"n":1,"n":2}}}`,
		"duplicate by case":  `{"a":"x","A":"y"}`,
		"unknown field":      `{"zzz":1}`,
		"unknown nested":     `{"o":{"zzz":1}}`,
		"wrong type":         `{"n":"1"}`,
		"float for int":      `{"n":1.5}`,
		"trailing data":      `{"a":"x"} {}`,
		"trailing junk":      `{"a":"x"}x`,
		"empty":              ``,
		"not an object":      `[1]`,
		"invalid utf8":       "{\"a\":\"\xff\"}",
		"too deep":           strings.Repeat(`{"o":`, 40) + `{}` + strings.Repeat(`}`, 40),
	}
	for name, s := range bad {
		var m msg
		if err := Decode([]byte(s), &m); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"a":"x","n":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var m msg
		_ = Decode(b, &m) // must not panic
	})
}

func FuzzEnvelopeVerify(f *testing.F) {
	k := testKey("a")
	f.Add([]byte(`{"payloadType":"t","payload":"bQ==","signatures":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var e Envelope
		if Decode(b, &e) == nil {
			_, _, _ = e.Verify("t", lookupFor(k))
		}
	})
}
