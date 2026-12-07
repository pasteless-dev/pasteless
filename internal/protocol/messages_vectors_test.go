package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const messagesVectorFile = "../../testdata/vectors/messages.json"

type messageCase struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`       // the payload type that a reader expects
	PublicKey SigKey   `json:"public_key"` // the key that must have signed
	Envelope  Envelope `json:"envelope"`
	Expect    string   `json:"expect"` // ok | refused
	JobHash   Hash     `json:"job_hash,omitempty"`
}

type messageVectors struct {
	Comment string            `json:"comment"`
	Seeds   map[string]string `json:"signing_seeds_hex"`
	Cases   []messageCase     `json:"cases"`
}

func seedHex(name string) string {
	s := sha256.Sum256([]byte(name))
	return hex.EncodeToString(s[:])
}

func makeMessageVectors(t *testing.T) messageVectors {
	v := messageVectors{
		Comment: "Signed messages of the advisor pool (ADR 0017, ADR 0044) and of the login (ADR 0046). `job` is signed by a runner, `advice` by an advisor, `auth` and `login` by a device. " +
			"A reader opens `envelope` with `public_key` and the payload type `type`. It must accept the cases `ok` " +
			"and refuse the cases `refused`: a bad signature, a bad payload type, or a payload that is not valid. " +
			"For `advice`, the reader also checks that `advice.job` is `job_hash`. For `auth`, the reader also checks that `key` is the id of the signer. For `login`, the reader also checks that the id of the key in `sign` is the id of the signer. Keys come from the seeds (ML-DSA-44); signatures are deterministic.",
		Seeds: map[string]string{"runner": seedHex("vector runner"), "advisor": seedHex("vector advisor"), "device": seedHex("vector device"), "requester": seedHex("vector requester")},
	}
	runner, advisor := testKey("vector runner"), testKey("vector advisor")
	add := func(name, typ string, signer *mldsa.PrivateKey, pub SigKey, payload string, expect string, job Hash) {
		env, err := SignWith(typ, []byte(payload), signer)
		if err != nil {
			t.Fatal(err)
		}
		v.Cases = append(v.Cases, messageCase{Name: name, Type: typ, PublicKey: pub, Envelope: env, Expect: expect, JobHash: job})
	}
	rpub, apub := NewSigKey(runner.PublicKey()), NewSigKey(advisor.PublicKey())

	job := goodJob()
	jb, err := Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	good := string(jb)
	add("a job", TypeJob, runner, rpub, good, "ok", "")
	add("a job signed by another key", TypeJob, advisor, rpub, good, "refused", "")
	add("a job, read as advice", TypeAdvice, runner, rpub, good, "refused", "")
	for name, mutate := range map[string]func(string) string{
		"a job with an id of another environment": func(s string) string { return strings.Replace(s, `"id":"prod:42"`, `"id":"dev:42"`, 1) },
		"a job with a bad nonce":                  func(s string) string { return strings.Replace(s, job.Nonce, "xyz", 1) },
		"a job with an unknown field":             func(s string) string { return strings.Replace(s, `{"id"`, `{"extra":1,"id"`, 1) },
		"a job with a bad mode":                   func(s string) string { return strings.Replace(s, `"mode":"read"`, `"mode":"none"`, 1) },
	} {
		add(name, TypeJob, runner, rpub, mutate(good), "refused", "")
	}

	jobEnv, err := SignMessage(job, runner)
	if err != nil {
		t.Fatal(err)
	}
	jh, err := jobEnv.Hash()
	if err != nil {
		t.Fatal(err)
	}
	ans := &AdviceAnswer{Job: jh, Advice: Advice{Name: "qwen3-8b", Recommendation: "accept", Strength: "strong",
		ModeCorrect: true, ModeStrength: "strong", Explanation: "reads only"}}
	ab, err := Marshal(ans)
	if err != nil {
		t.Fatal(err)
	}
	goodAdvice := string(ab)
	add("advice for a job", TypeAdvice, advisor, apub, goodAdvice, "ok", jh)
	add("advice signed by another key", TypeAdvice, runner, apub, goodAdvice, "refused", jh)
	add("advice with a bad recommendation", TypeAdvice, advisor, apub, strings.Replace(goodAdvice, `"accept"`, `"maybe"`, 1), "refused", jh)
	add("advice with a bad job hash", TypeAdvice, advisor, apub, strings.Replace(goodAdvice, string(jh), "sha256:zz", 1), "refused", jh)
	add("advice with an unknown field", TypeAdvice, advisor, apub, strings.Replace(goodAdvice, `{"job"`, `{"extra":1,"job"`, 1), "refused", jh)

	// The challenge and the login (ADR 0046).
	device, other := testKey("vector device"), testKey("vector other device")
	dpub := NewSigKey(device.PublicKey())
	challenge := hex.EncodeToString(bytes.Repeat([]byte{7}, ChallengeBytes))
	ab2, err := Marshal(&Auth{Host: "pasteless.example", Challenge: challenge, Role: RoleDevice, Key: NewKeyID(device.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	goodAuth := string(ab2)
	add("an auth of a device", TypeAuth, device, dpub, goodAuth, "ok", "")
	add("an auth signed by another key", TypeAuth, other, dpub, goodAuth, "refused", "")
	add("an auth, read as a login", TypeLogin, device, dpub, goodAuth, "refused", "")
	// Each role of `hello` has an auth, signed by its own key.
	requester := testKey("vector requester")
	for _, r := range []struct {
		role Role
		key  *mldsa.PrivateKey
	}{{RoleRunner, runner}, {RoleAdvisor, advisor}, {RoleRequester, requester}} {
		b, err := Marshal(&Auth{Host: "pasteless.example", Challenge: challenge, Role: r.role, Key: NewKeyID(r.key.PublicKey())})
		if err != nil {
			t.Fatal(err)
		}
		add("an auth with the role "+string(r.role), TypeAuth, r.key, NewSigKey(r.key.PublicKey()), string(b), "ok", "")
	}
	// The signer is the key in `key`.
	other2, err := Marshal(&Auth{Host: "pasteless.example", Challenge: challenge, Role: RoleDevice, Key: NewKeyID(other.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	add("an auth that names the key of another device", TypeAuth, device, dpub, string(other2), "refused", "")
	for name, mutate := range map[string]func(string) string{
		"an auth with a host in capitals":      func(s string) string { return strings.Replace(s, "pasteless.example", "Pasteless.example", 1) },
		"an auth with a short challenge":       func(s string) string { return strings.Replace(s, challenge, "0707", 1) },
		"an auth with a challenge in capitals": func(s string) string { return strings.Replace(s, challenge, strings.Repeat("0A", ChallengeBytes), 1) },
		"an auth with a base64 challenge": func(s string) string {
			return strings.Replace(s, challenge, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=", 1)
		},
		"an auth with a challenge of 66 digits": func(s string) string { return strings.Replace(s, challenge, challenge+"07", 1) },
		"an auth with an unknown role":          func(s string) string { return strings.Replace(s, `"device"`, `"admin"`, 1) },
		"an auth with an unknown field":         func(s string) string { return strings.Replace(s, `{"host"`, `{"extra":1,"host"`, 1) },
		"an auth with the full key as its id":   func(s string) string { return strings.Replace(s, `"key":"mldsa44:`, `"key":"mldsa44:00`, 1) },
	} {
		add(name, TypeAuth, device, dpub, mutate(goodAuth), "refused", "")
	}
	lb, err := Marshal(NewLogin("pasteless.example", challenge, device.PublicKey(), "laptop"))
	if err != nil {
		t.Fatal(err)
	}
	goodLogin := string(lb)
	add("a login of a device", TypeLogin, device, dpub, goodLogin, "ok", "")
	lo, err := Marshal(NewLogin("pasteless.example", challenge, other.PublicKey(), "laptop"))
	if err != nil {
		t.Fatal(err)
	}
	add("a login that names the key of another device", TypeLogin, device, dpub, string(lo), "refused", "")
	for name, mutate := range map[string]func(string) string{
		"a login with a host in capitals":       func(s string) string { return strings.Replace(s, "pasteless.example", "Pasteless.example", 1) },
		"a login with a short challenge":        func(s string) string { return strings.Replace(s, challenge, "0707", 1) },
		"a login with a challenge in capitals":  func(s string) string { return strings.Replace(s, challenge, strings.Repeat("0A", ChallengeBytes), 1) },
		"a login with a challenge of 66 digits": func(s string) string { return strings.Replace(s, challenge, challenge+"07", 1) },
		"a login with an unknown field":         func(s string) string { return strings.Replace(s, `{"host"`, `{"extra":1,"host"`, 1) },
	} {
		add(name, TypeLogin, device, dpub, mutate(goodLogin), "refused", "")
	}
	add("a login with a bad key", TypeLogin, device, dpub, strings.Replace(goodLogin, `"sign":"mldsa44:`, `"sign":"mldsa44:00`, 1), "refused", "")
	add("a login with a control character in the name", TypeLogin, device, dpub, strings.Replace(goodLogin, "laptop", `lap\ntop`, 1), "refused", "")
	return v
}

func TestMessageVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(makeMessageVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(messagesVectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(messagesVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v messageVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Cases) == 0 {
		t.Fatalf("%v", err)
	}
	for _, c := range v.Cases {
		pub, err := c.PublicKey.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		lookup := func(k KeyID) (*mldsa.PublicKey, bool) { return pub, k == c.PublicKey.ID() }
		var m Message
		switch c.Type {
		case TypeJob:
			m = &Job{}
		case TypeAdvice:
			m = &AdviceAnswer{}
		case TypeAuth:
			m = &Auth{}
		case TypeLogin:
			m = &Login{}
		default:
			t.Fatalf("%s: type %q", c.Name, c.Type)
		}
		_, err = c.Envelope.Open(m, lookup)
		if err == nil && c.Type == TypeAdvice && m.(*AdviceAnswer).Job != c.JobHash {
			err = errors.New("the advice is for another job")
		}
		if a, ok := m.(*Auth); ok && err == nil && a.Key != c.Envelope.Signatures[0].KeyID {
			err = errors.New("the key in key is not the signer")
		}
		if l, ok := m.(*Login); ok && err == nil && l.KeyID() != c.Envelope.Signatures[0].KeyID {
			err = errors.New("the key in sign is not the signer")
		}
		if (err == nil) != (c.Expect == "ok") {
			t.Errorf("%s: expect %s, got %v", c.Name, c.Expect, err)
		}
	}
}
