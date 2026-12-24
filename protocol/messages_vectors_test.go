package protocol

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

const messagesVectorFile = "../testdata/vectors/messages.json"

type messageCase struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`       // the payload type that a reader expects
	PublicKey SigKey   `json:"public_key"` // the key that must have signed
	Envelope  Envelope `json:"envelope"`
	Expect    string   `json:"expect"`          // ok | refused
	Stage     string   `json:"stage,omitempty"` // refused only: the step that refuses (see the comment of the file)
	Why       string   `json:"why,omitempty"`   // refused only: the reason in one sentence. A reader does not check it
	JobHash   Hash     `json:"job_hash,omitempty"`
}

// The steps of a reader, in order. A refused case names the first step that fails.
const (
	stageSignature = "signature" // the envelope: the payload type, the encoding, the signature, the signer
	stagePayload   = "payload"   // the message: it is not valid
	stageBinding   = "binding"   // the message is valid, but does not match the signer or the job
)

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
		Comment: "Signed messages of the advisor pool (ADR 0017, ADR 0044), of the login (ADR 0046) of the claim of an organization (ADR 0060) and of the rejection of proposal items (ADR 0063). `job` is signed by a runner, `advice` by an advisor, `auth`, `login`, `claim` and `proposal-reject` by a device. " +
			"A reader opens `envelope` with `public_key` and the payload type `type`. It must accept the cases `ok` " +
			"and refuse the cases `refused`: a bad signature, a bad payload type, or a payload that is not valid. " +
			"A reader works in three steps: `signature` (the envelope: payload type, encoding, signature by a known key), `payload` (the message is valid) and `binding` (the message matches the signer or the job, as the next sentences say). " +
			"A refused case has the `stage` that must refuse it, and a `why`. A reader must refuse at this stage. It does not check `why`. " +
			"For `advice`, the reader also checks that `advice.job` is `job_hash`. For `auth`, the reader also checks that `key` is the id of the signer. For `login`, the reader also checks that the id of the key in `sign` is the id of the signer. A `claim` has no binding step: the server finds the key of the signer through the link of the device. A `proposal-reject` has no binding step in this file: a relay also checks that the pin in the message is the pin in the frame, and that the signer may sign that keyring. Keys come from the seeds (ML-DSA-44). The signatures are deterministic, so that this file does not change when a test makes it again. A signer in production adds fresh random bytes (ADR 0042), and a reader only verifies a signature.",
		Seeds: map[string]string{"runner": seedHex("vector runner"), "advisor": seedHex("vector advisor"), "device": seedHex("vector device"), "requester": seedHex("vector requester")},
	}
	runner, advisor := testKey("vector runner"), testKey("vector advisor")
	add := func(name, typ string, signer *mldsa.PrivateKey, pub SigKey, payload string, job Hash) {
		env, err := SignWith(typ, []byte(payload), deterministic{signer})
		if err != nil {
			t.Fatal(err)
		}
		v.Cases = append(v.Cases, messageCase{Name: name, Type: typ, PublicKey: pub, Envelope: env, Expect: "ok", JobHash: job})
	}
	// refuse adds a case that the reader must refuse. The envelope has the type signedAs, and the
	// reader expects the type typ.
	refuseAs := func(name, typ, signedAs string, signer *mldsa.PrivateKey, pub SigKey, payload, stage, why string, job Hash) {
		env, err := SignWith(signedAs, []byte(payload), deterministic{signer})
		if err != nil {
			t.Fatal(err)
		}
		v.Cases = append(v.Cases, messageCase{Name: name, Type: typ, PublicKey: pub, Envelope: env,
			Expect: "refused", Stage: stage, Why: why, JobHash: job})
	}
	refuse := func(name, typ string, signer *mldsa.PrivateKey, pub SigKey, payload, stage, why string, job Hash) {
		refuseAs(name, typ, typ, signer, pub, payload, stage, why, job)
	}
	// A change of a good payload that a reader must refuse at the stage `payload`.
	type change struct {
		name, why string
		edit      func(string) string
	}
	refuseAll := func(typ string, signer *mldsa.PrivateKey, pub SigKey, good string, job Hash, changes []change) {
		for _, c := range changes {
			bad := c.edit(good)
			if bad == good {
				t.Fatalf("%s: the change did nothing", c.name)
			}
			refuse(c.name, typ, signer, pub, bad, stagePayload, c.why, job)
		}
	}
	replace := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	rpub, apub := NewSigKey(runner.PublicKey()), NewSigKey(advisor.PublicKey())

	job := goodJob()
	jb, err := Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	good := string(jb)
	add("a job", TypeJob, runner, rpub, good, "")
	refuse("a job signed by another key", TypeJob, advisor, rpub, good, stageSignature, "the signer is not the key that the reader expects", "")
	refuseAs("a job, read as advice", TypeAdvice, TypeJob, runner, rpub, good, stageSignature, "the payload type is not the type that the reader expects", "")
	refuseAll(TypeJob, runner, rpub, good, "", []change{
		{"a job with an id of another environment", "the id does not start with the environment", replace(`"id":"prod:42"`, `"id":"dev:42"`)},
		{"a job with a bad nonce", "the nonce is not 32 lowercase hex digits", replace(job.Nonce, "xyz")},
		{"a job with an unknown field", "a field that the format does not have", replace(`{"id"`, `{"extra":1,"id"`)},
		{"a job with a bad mode", "the mode is not one of the modes", replace(`"mode":"read"`, `"mode":"none"`)},
	})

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
	add("advice for a job", TypeAdvice, advisor, apub, goodAdvice, jh)
	refuse("advice signed by another key", TypeAdvice, runner, apub, goodAdvice, stageSignature, "the signer is not the key that the reader expects", jh)
	refuse("advice for another job", TypeAdvice, advisor, apub, goodAdvice, stageBinding, "the job in the advice is not the job that the reader sent", HashOf(TypeJob, []byte("another job")))
	refuseAll(TypeAdvice, advisor, apub, goodAdvice, jh, []change{
		{"advice with a bad recommendation", "the recommendation is not `accept` or `decline`", replace(`"accept"`, `"maybe"`)},
		{"advice with a bad job hash", "the job is not a hash", replace(string(jh), "sha256:zz")},
		{"advice with an unknown field", "a field that the format does not have", replace(`{"job"`, `{"extra":1,"job"`)},
	})

	// The challenge and the login (ADR 0046).
	device, other := testKey("vector device"), testKey("vector other device")
	dpub := NewSigKey(device.PublicKey())
	challenge := hex.EncodeToString(bytes.Repeat([]byte{7}, ChallengeBytes))
	ab2, err := Marshal(&Auth{Host: "pasteless.example", Challenge: challenge, Role: RoleDevice, Key: NewKeyID(device.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	goodAuth := string(ab2)
	add("an auth of a device", TypeAuth, device, dpub, goodAuth, "")
	refuse("an auth signed by another key", TypeAuth, other, dpub, goodAuth, stageSignature, "the signer is not the key that the reader expects", "")
	refuseAs("an auth, read as a login", TypeLogin, TypeAuth, device, dpub, goodAuth, stageSignature, "the payload type is not the type that the reader expects", "")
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
		add("an auth with the role "+string(r.role), TypeAuth, r.key, NewSigKey(r.key.PublicKey()), string(b), "")
	}
	// The signer is the key in `key`.
	other2, err := Marshal(&Auth{Host: "pasteless.example", Challenge: challenge, Role: RoleDevice, Key: NewKeyID(other.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	refuse("an auth that names the key of another device", TypeAuth, device, dpub, string(other2), stageBinding, "key is not the id of the signer", "")
	// The same faults for auth and login: the host and the challenge.
	common := func(kind string) []change {
		return []change{
			{kind + " with a host in capitals", "the host has a capital letter", replace("pasteless.example", "Pasteless.example")},
			{kind + " with a short challenge", "the challenge has 4 digits, not 64", replace(challenge, "0707")},
			{kind + " with a challenge in capitals", "the challenge has capital letters", replace(challenge, strings.Repeat("0A", ChallengeBytes))},
			{kind + " with a challenge of 66 digits", "the challenge has 66 digits, not 64", replace(challenge, challenge+"07")},
			{kind + " with an unknown field", "a field that the format does not have", replace(`{"host"`, `{"extra":1,"host"`)},
		}
	}
	refuseAll(TypeAuth, device, dpub, goodAuth, "", append(common("an auth"), []change{
		{"an auth with a base64 challenge", "the challenge is base64, not hex", replace(challenge, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=")},
		{"an auth with an unknown role", "the role is not one of the roles of `hello`", replace(`"device"`, `"admin"`)},
		{"an auth with the full key as its id", "the key id has more than 64 digits", replace(`"key":"mldsa44:`, `"key":"mldsa44:00`)},
	}...))
	lb, err := Marshal(NewLogin("pasteless.example", challenge, device.PublicKey(), "laptop"))
	if err != nil {
		t.Fatal(err)
	}
	goodLogin := string(lb)
	add("a login of a device", TypeLogin, device, dpub, goodLogin, "")
	lo, err := Marshal(NewLogin("pasteless.example", challenge, other.PublicKey(), "laptop"))
	if err != nil {
		t.Fatal(err)
	}
	refuse("a login that names the key of another device", TypeLogin, device, dpub, string(lo), stageBinding, "the key in sign is not the signer", "")
	refuseAll(TypeLogin, device, dpub, goodLogin, "", append(common("a login"), []change{
		{"a login with a bad key", "the key in sign has more than 2624 digits", replace(`"sign":"mldsa44:`, `"sign":"mldsa44:00`)},
		{"a login with a control character in the name", "the name has a newline", replace("laptop", `lap\ntop`)},
	}...))
	// The claim of an organization (ADR 0060).
	cb, err := Marshal(NewClaim("pasteless.example", challenge, HashOf(TypeJob, []byte("an organization"))))
	if err != nil {
		t.Fatal(err)
	}
	goodClaim := string(cb)
	add("a claim of an organization", TypeClaim, device, dpub, goodClaim, "")
	refuse("a claim signed by another key", TypeClaim, other, dpub, goodClaim, stageSignature, "the signer is not the key that the reader expects", "")
	refuseAs("a login, read as a claim", TypeClaim, TypeLogin, device, dpub, goodLogin, stageSignature, "the payload type is not the type that the reader expects", "")
	refuseAll(TypeClaim, device, dpub, goodClaim, "", append(common("a claim"), []change{
		{"a claim with a pin that is not a hash", "the pin is not a hash", replace(`"pin":"sha256:`, `"pin":"sha256:zz`)},
	}...))
	// The rejection of items of a proposal (ADR 0063).
	rb, err := Marshal(&ProposalReject{Pin: HashOf(TypeJob, []byte("a keyring")), IDs: []string{"item-1", "item-2"}})
	if err != nil {
		t.Fatal(err)
	}
	goodReject := string(rb)
	add("a rejection of proposal items", TypeProposalReject, device, dpub, goodReject, "")
	refuse("a rejection signed by another key", TypeProposalReject, other, dpub, goodReject, stageSignature, "the signer is not the key that the reader expects", "")
	refuseAs("a claim, read as a rejection", TypeProposalReject, TypeClaim, device, dpub, goodClaim, stageSignature, "the payload type is not the type that the reader expects", "")
	refuseAll(TypeProposalReject, device, dpub, goodReject, "", []change{
		{"a rejection with an unknown field", "a field that the format does not have", replace(`{"pin"`, `{"extra":1,"pin"`)},
		{"a rejection with a pin that is not a hash", "the pin is not a hash", replace(`"pin":"sha256:`, `"pin":"sha256:zz`)},
		{"a rejection with no id", "the list of ids is empty", replace(`["item-1","item-2"]`, `[]`)},
		{"a rejection with an empty id", "an id is empty", replace(`"item-1"`, `""`)},
	})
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
		case TypeClaim:
			m = &Claim{}
		case TypeProposalReject:
			m = &ProposalReject{}
		default:
			t.Fatalf("%s: type %q", c.Name, c.Type)
		}
		stage, err := openStage(c, m, lookup)
		if (err == nil) != (c.Expect == "ok") {
			t.Errorf("%s: expect %s, got %v", c.Name, c.Expect, err)
		}
		if c.Expect == "refused" && (c.Stage == "" || c.Why == "") {
			t.Errorf("%s: a refused case needs a stage and a why", c.Name)
		}
		if err != nil && stage != c.Stage {
			t.Errorf("%s: refused at the stage %s (%v), want %s", c.Name, stage, err, c.Stage)
		}
	}
}

// openStage does the steps of a reader, and says which step refuses.
func openStage(c messageCase, m Message, lookup KeyLookup) (string, error) {
	payload, signers, err := c.Envelope.Verify(c.Type, lookup)
	if err != nil {
		return stageSignature, err
	}
	if err := Unmarshal(payload, m); err != nil {
		return stagePayload, err
	}
	signer := signers[0]
	switch m := m.(type) {
	case *AdviceAnswer:
		if m.Job != c.JobHash {
			return stageBinding, errors.New("the advice is for another job")
		}
	case *Auth:
		if m.Key != signer {
			return stageBinding, errors.New("the key in key is not the signer")
		}
	case *Login:
		if m.KeyID() != signer {
			return stageBinding, errors.New("the key in sign is not the signer")
		}
	}
	return "", nil
}

// deterministic signs with the deterministic mode of ML-DSA. Sign adds fresh random bytes
// (ADR 0042), so the signatures of the vectors would change each time that a test makes them.
type deterministic struct{ *mldsa.PrivateKey }

func (d deterministic) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.SignDeterministic(msg, opts)
}
