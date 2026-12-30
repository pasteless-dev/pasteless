package invite

import (
	"crypto"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors/invite.json")

const vectorFile = "../../testdata/vectors/invite.json"

type inviteVector struct {
	Name   string `json:"name"`
	String string `json:"string"`
	Expect string `json:"expect"` // ok | refused
	ID     string `json:"id,omitempty"`
}

type joinVector struct {
	Name          string               `json:"name"`
	Invite        string               `json:"invite"`
	SigningSeed   string               `json:"signing_seed_hex"`
	EncryptionKey string               `json:"encryption_private_key_hex"`
	JoinerName    string               `json:"joiner_name"`
	User          *protocol.KeyringRef `json:"user"`
	ContextHex    string               `json:"context_hex"`
	MAC           string               `json:"mac"`
	Frame         protocol.JoinFrame   `json:"frame"`
}

type step struct {
	Frame     protocol.JoinFrame `json:"frame"`
	KeyExists bool               `json:"key_exists"`
	Expect    string             `json:"expect"` // accepted | ignored
}

type sequence struct {
	Name   string `json:"name"`
	Now    string `json:"now"`
	Invite string `json:"invite"`
	Steps  []step `json:"steps"`
}

type inviteVectors struct {
	Comment   string         `json:"comment"`
	Invites   []inviteVector `json:"invites"`
	Joins     []joinVector   `json:"joins"`
	Sequences []sequence     `json:"sequences"`
}

func makeVectors(t *testing.T) inviteVectors {
	v := inviteVectors{Comment: "Invites and join messages (ADR 0011). `invites`: strings to parse. `joins`: " +
		"the HMAC context and the HMAC for the fields of a join, and a signed frame that a reader must accept. " +
		"An implementation that makes a join must produce the same context and MAC. `sequences`: join frames " +
		"given in order to an approval UI that has the invite, each accepted or ignored. Keys come from " +
		"SHA-256 of fixed names (see invite_test.go). The signatures are deterministic, so that this file does not change when a test makes it again. A signer in production adds fresh random bytes (ADR 0042), and a reader only verifies a signature."}
	for _, k := range []string{KindRequester, KindDevice, KindRunner, KindMember, KindAdvisor} {
		iv := fixed(k)
		v.Invites = append(v.Invites, inviteVector{Name: "a " + k + " invite", String: iv.String(), Expect: "ok", ID: iv.ID()})
	}
	good := fixed(KindDevice).String()
	noConnect, withConnect := fixed(KindDevice), fixed(KindRunner)
	noConnect.Connect, withConnect.Connect = nil, hashp("b")
	noName, namedRequester := fixed(KindMember), fixed(KindRequester)
	noName.Name, namedRequester.Name = nil, ptr("alice")
	for _, c := range []struct{ name, s string }{
		{"a device invite with no connect", noConnect.String()},
		{"a runner invite with connect", withConnect.String()},
		{"a member invite with no name", noName.String()},
		{"a requester invite with a name", namedRequester.String()},
		{"no prefix", good[len(Prefix):]},
		{"white space inside", good[:40] + " " + good[40:]},
		{"not base64", Prefix + "!!!"},
		{"too long", good + string(make([]byte, 0)) + padding(MaxString)},
	} {
		v.Invites = append(v.Invites, inviteVector{Name: c.name, String: c.s, Expect: "refused"})
	}
	for _, k := range []string{KindRequester, KindDevice, KindRunner, KindMember, KindAdvisor} {
		iv := fixed(k)
		who := vectorJoiner(iv)
		f, err := NewJoin(iv, who)
		if err != nil {
			t.Fatal(err)
		}
		var j Join
		p, _ := f.Envelope.Bytes()
		must0(protocol.Unmarshal(p, &j))
		xs, _ := hexOf(seed("x vector joiner"))
		v.Joins = append(v.Joins, joinVector{Name: "a " + k + " joins", Invite: iv.String(),
			SigningSeed: hex.EncodeToString(seed("vector joiner")), EncryptionKey: xs,
			JoinerName: who.Name, User: who.User, ContextHex: hex.EncodeToString(j.Context()), MAC: j.MAC, Frame: *f})
	}

	iv := fixed(KindRequester)
	mkIn := func(iv *Invite, mutate func(*Join), fixMAC bool) protocol.JoinFrame {
		who := vectorJoiner(iv)
		f, _ := NewJoin(iv, who)
		var j Join
		p, _ := f.Envelope.Bytes()
		must0(protocol.Unmarshal(p, &j))
		mutate(&j)
		if fixMAC {
			m, _ := j.mac(iv)
			j.MAC = b64(m)
		}
		// Not SignMessage: it refuses a message that is not valid, and a case must be able to be.
		raw, err := json.Marshal(&j)
		must0(err)
		env, err := protocol.SignWith(TypeJoin, raw, who.Signer)
		must0(err)
		return protocol.JoinFrame{Pin: j.Pin, Envelope: env}
	}
	mk := func(mutate func(*Join), fixMAC bool) protocol.JoinFrame { return mkIn(iv, mutate, fixMAC) }
	goodF := mk(func(*Join) {}, false)
	wrongMAC := mk(func(j *Join) { j.Name = "evil" }, false)
	add := func(name, now string, steps ...step) {
		v.Sequences = append(v.Sequences, sequence{Name: name, Now: now, Invite: iv.String(), Steps: steps})
	}
	at := now.Format(time.RFC3339)
	add("a good join", at, step{Frame: goodF, Expect: "accepted"})
	add("the same join twice", at, step{Frame: goodF, Expect: "accepted"}, step{Frame: goodF, Expect: "ignored"})
	add("a wrong MAC does not use the invite", at, step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: goodF, Expect: "accepted"})
	add("five wrong MACs burn the invite", at,
		step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: wrongMAC, Expect: "ignored"},
		step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: goodF, Expect: "ignored"})
	add("four wrong MACs do not", at,
		step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: wrongMAC, Expect: "ignored"},
		step{Frame: wrongMAC, Expect: "ignored"}, step{Frame: goodF, Expect: "accepted"})
	add("an expired invite", now.Add(11*time.Minute).Format(time.RFC3339), step{Frame: goodF, Expect: "ignored"})
	add("a key that is in the keyring", at, step{Frame: goodF, KeyExists: true, Expect: "ignored"})
	add("another kind, with the right MAC", at, step{Frame: mk(func(j *Join) { j.Kind = KindDevice; j.Env = nil }, true), Expect: "ignored"})
	add("another environment, with the right MAC", at, step{Frame: mk(func(j *Join) { j.Env = ptr("prod") }, true), Expect: "ignored"})
	add("a proof for another keyring, with the right MAC", at, step{Frame: mk(func(j *Join) { j.Proof = otherProof(j) }, true), Expect: "ignored"})
	add("no proof, with the right MAC", at, step{Frame: mk(func(j *Join) { j.Proof = "" }, true), Expect: "ignored"})
	member := fixed(KindMember)
	v.Sequences = append(v.Sequences,
		sequence{Name: "a member that names itself, with the right MAC", Now: at, Invite: member.String(),
			Steps: []step{{Frame: mkIn(member, func(j *Join) { j.Name = "alice" }, true), Expect: "ignored"}}},
		sequence{Name: "a member with the name of the invite", Now: at, Invite: member.String(),
			Steps: []step{{Frame: mkIn(member, func(*Join) {}, false), Expect: "accepted"}}})
	badPin := goodF
	badPin.Pin = hash("c")
	add("the pin of the frame is not the pin of the message", at, step{Frame: badPin, Expect: "ignored"})
	return v
}

func padding(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'A'
	}
	return string(b)
}

func hexOf(b []byte) (string, error) { return hex.EncodeToString(b), nil }

func TestInviteVectors(t *testing.T) {
	if *update {
		b, err := json.MarshalIndent(makeVectors(t), "", "  ")
		if err != nil {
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
	var v inviteVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Invites) < 8 || len(v.Joins) != 5 || len(v.Sequences) < 8 {
		t.Fatal("too few vectors")
	}
	for _, c := range v.Invites {
		iv, err := Parse(c.String)
		switch c.Expect {
		case "ok":
			if err != nil || iv.ID() != c.ID || iv.String() != c.String {
				t.Errorf("%s: %v", c.Name, err)
			}
		default:
			if err == nil {
				t.Errorf("%s: accepted", c.Name)
			}
		}
	}
	for _, c := range v.Joins {
		iv, err := Parse(c.Invite)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		// 1. The context and the MAC from the fields.
		var j Join
		p, _ := c.Frame.Envelope.Bytes()
		if err := protocol.Unmarshal(p, &j); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if hex.EncodeToString(j.Context()) != c.ContextHex {
			t.Errorf("%s: context", c.Name)
		}
		m, _ := j.mac(iv)
		if b64(m) != c.MAC || j.MAC != c.MAC {
			t.Errorf("%s: mac", c.Name)
		}
		// 2. The approval UI accepts the frame.
		i := newInviter()
		must0(i.Add(iv))
		f := c.Frame
		if _, err := i.Handle(&f, nil); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range v.Sequences {
		t.Run(c.Name, func(t *testing.T) {
			at, err := time.Parse(time.RFC3339, c.Now)
			if err != nil {
				t.Fatal(err)
			}
			i := NewInviter(func() time.Time { return at })
			iv, err := Parse(c.Invite)
			if err != nil {
				t.Fatal(err)
			}
			if at.Before(iv.Expires) {
				must0(i.Add(iv))
			} else {
				// The invite was made when it was valid: the UI has it, and it expired.
				early := NewInviter(func() time.Time { return iv.Expires.Add(-time.Minute) })
				must0(early.Add(iv))
				i = early
				i.now = func() time.Time { return at }
			}
			for n, s := range c.Steps {
				f := s.Frame
				_, err := i.Handle(&f, func(protocol.SigKey) bool { return s.KeyExists })
				if (err == nil) != (s.Expect == "accepted") {
					t.Errorf("step %d: %v, want %s", n+1, err, s.Expect)
				}
			}
		})
	}
}

// deterministic signs with the deterministic mode of ML-DSA. Sign adds fresh random bytes
// (ADR 0042), so the signatures of the vectors would change each time that a test makes them.
type deterministic struct{ *mldsa.PrivateKey }

func (d deterministic) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.SignDeterministic(msg, opts)
}

// vectorJoiner is the joiner of the vectors, with a key in the deterministic mode.
func vectorJoiner(iv *Invite) Joiner {
	who := joiner("vector joiner", iv)
	who.Signer = deterministic{edKey("vector joiner")}
	return who
}

// otherProof is the proof of the key of the join for the same role in another keyring (ADR 0065).
func otherProof(j *Join) string {
	p, err := keyring.Prove(vectorJoiner(fixed(j.Kind)).Signer, j.Kind, hash("d"))
	must0(err)
	return p
}
