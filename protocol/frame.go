package protocol

import (
	"errors"
	"fmt"
)

// A line on the wire is a Frame (ADR 0007): a JSON object with exactly one
// body, and the optional numbers Ref and Conn.
type Frame struct {
	Ref  *uint64 `json:"ref,omitempty"`  // chosen by the asker
	Conn *uint64 `json:"conn,omitempty"` // set by the relay or the server

	Challenge    *ChallengeFrame  `json:"challenge,omitempty"`
	Auth         *AuthFrame       `json:"auth,omitempty"`
	Hello        *Hello           `json:"hello,omitempty"`
	Sealed       *Sealed          `json:"sealed,omitempty"`
	Decision     *DecisionFrame   `json:"decision,omitempty"`
	Join         *JoinFrame       `json:"join,omitempty"`
	Policy       *PolicyFrame     `json:"policy,omitempty"`
	Keyrings     *KeyringsFrame   `json:"keyrings,omitempty"`
	Wait         *WaitFrame       `json:"wait,omitempty"`
	Get          *GetFrame        `json:"get,omitempty"`
	Keyring      *KeyringQuestion `json:"keyring,omitempty"`
	Watch        *WatchFrame      `json:"watch,omitempty"`
	Proposal     *ProposalFrame   `json:"proposal,omitempty"`
	Reject       *RejectFrame     `json:"reject,omitempty"`
	Environments *Empty           `json:"environments,omitempty"`
	Online       *OnlineFrame     `json:"online,omitempty"`
	Ready        *Empty           `json:"ready,omitempty"`
	Error        *ErrorFrame      `json:"error,omitempty"`
}

// Empty is the body of a question with no field.
type Empty struct{}

// ChallengeFrame is the first frame that a relay sends on a connection
// (ADR 0049). The client signs it in `auth`, or ignores it.
type ChallengeFrame struct {
	Challenge string `json:"challenge"`
}

// AuthFrame carries a signed `auth` message. It is the first frame of a client
// on a connection to a server (ADR 0046).
type AuthFrame struct {
	Envelope Envelope `json:"envelope"`
}

// DecisionFrame carries a signed decision, with the environment in clear
// so that it reaches the runner.
type DecisionFrame struct {
	Env      string   `json:"env"`
	Envelope Envelope `json:"envelope"`
}

// JoinFrame carries a signed `join` message. Pin is a copy of the pin in the
// message, in clear, so that a server can route the frame without opening
// the message (ADR 0011).
type JoinFrame struct {
	Pin      Hash     `json:"pin"`
	Envelope Envelope `json:"envelope"`
}

// PolicyFrame carries a signed policy, with what a relay needs to keep the
// newest one for each environment.
type PolicyFrame struct {
	Env      string   `json:"env"`
	Org      Hash     `json:"org"`
	Version  int      `json:"version"`
	Envelope Envelope `json:"envelope"`
}

// KeyringsFrame carries versions of a keyring, in order, from version
// From. It is an upload, or the answer to a `keyring` question. More is
// true when other frames of the same answer follow.
type KeyringsFrame struct {
	Pin      Hash          `json:"pin"`
	From     int           `json:"from"`
	Versions []Envelope    `json:"versions"`
	Policies []PolicyFrame `json:"policies"`
	More     bool          `json:"more"`
}

// WaitFrame: "send me the status of request ID when there is one, or after
// Seconds seconds".
type WaitFrame struct {
	Env     string `json:"env"`
	ID      string `json:"id"`
	Seconds int    `json:"seconds"`
}

// GetFrame: "send me the blob with this hash".
type GetFrame struct {
	Env  string `json:"env"`
	Blob Hash   `json:"blob"`
}

// KeyringQuestion: "send me the versions of the keyring with this pin,
// after version After".
type KeyringQuestion struct {
	Pin   Hash `json:"pin"`
	After int  `json:"after"`
}

// WatchFrame: "send me the reviews of this runner".
type WatchFrame struct {
	Env string `json:"env"`
}

// OnlineFrame answers `environments`.
type OnlineFrame struct {
	Envs []string `json:"envs"`
}

// Error codes (ADR 0007).
const (
	ErrBadFrame           = "bad-frame"
	ErrForbidden          = "forbidden"
	ErrTooLarge           = "too-large"
	ErrUnsupportedVersion = "unsupported-version"
	ErrOffline            = "offline"
	ErrPending            = "pending"
	ErrUnknownBlob        = "unknown-blob"
	ErrUnknownKeyring     = "unknown-keyring"
	ErrNameTaken          = "name-taken"
	ErrNoAdvisor          = "no-advisor" // no connected advisor has a key in `to` (ADR 0021)
	ErrBusy               = "busy"       // such advisors are connected, and all are busy

	// Added by ADR 0012: a runner sends these when a request has no ID.
	ErrBadRequest   = "bad-request"
	ErrBadSignature = "bad-signature"
	ErrUnknownKey   = "unknown-key"
	ErrNotMember    = "not-member"
	ErrUnknownID    = "unknown-id"

	// Added by ADR 0046: a server sends these.
	ErrLoginExpired = "login-expired" // the link of the key to an account ended
	ErrBlocked      = "blocked"       // the server blocks the key (design 5.12)
)

// TextRequestsBlocked is the text of the `forbidden` error that a blocked relay
// sends for a request (ADR 0061). A client compares the text of a `forbidden`
// error with it, to tell a block from another refusal.
const TextRequestsBlocked = "requests are blocked on this relay"

// ErrorFrame: "I refused your message for this reason".
type ErrorFrame struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// Kinds of frames, as the names of their body keys.
const (
	KindChallenge    = "challenge"
	KindAuth         = "auth"
	KindHello        = "hello"
	KindSealed       = "sealed"
	KindDecision     = "decision"
	KindJoin         = "join"
	KindPolicy       = "policy"
	KindKeyrings     = "keyrings"
	KindWait         = "wait"
	KindGet          = "get"
	KindKeyring      = "keyring"
	KindWatch        = "watch"
	KindProposal     = "proposal"
	KindReject       = "reject"
	KindEnvironments = "environments"
	KindOnline       = "online"
	KindReady        = "ready"
	KindError        = "error"
)

// Kind returns the kind of the body, or "" if there is not exactly one.
func (f *Frame) Kind() string {
	kind, n := "", 0
	for _, b := range []struct {
		kind string
		set  bool
	}{
		{KindChallenge, f.Challenge != nil}, {KindAuth, f.Auth != nil}, {KindHello, f.Hello != nil}, {KindSealed, f.Sealed != nil}, {KindDecision, f.Decision != nil},
		{KindJoin, f.Join != nil}, {KindPolicy, f.Policy != nil}, {KindKeyrings, f.Keyrings != nil},
		{KindWait, f.Wait != nil}, {KindGet, f.Get != nil}, {KindKeyring, f.Keyring != nil},
		{KindWatch, f.Watch != nil}, {KindProposal, f.Proposal != nil}, {KindReject, f.Reject != nil},
		{KindEnvironments, f.Environments != nil},
		{KindOnline, f.Online != nil}, {KindReady, f.Ready != nil}, {KindError, f.Error != nil},
	} {
		if b.set {
			kind, n = b.kind, n+1
		}
	}
	if n != 1 {
		return ""
	}
	return kind
}

// Validate checks the structure of the frame and of its body. It does not
// check signatures or encryption.
func (f *Frame) Validate() error {
	kind := f.Kind()
	if kind == "" {
		return errors.New("frame: exactly one body is needed")
	}
	switch kind {
	case KindChallenge:
		return checkChallenge(f.Challenge.Challenge)
	case KindAuth:
		return checkEnvelope(&f.Auth.Envelope)
	case KindHello:
		return f.Hello.Validate()
	case KindSealed:
		return f.Sealed.Validate()
	case KindDecision:
		if err := checkName("decision frame: env", f.Decision.Env, MaxEnv); err != nil {
			return err
		}
		return checkEnvelope(&f.Decision.Envelope)
	case KindJoin:
		if !f.Join.Pin.valid() {
			return errors.New("join: bad pin")
		}
		return checkEnvelope(&f.Join.Envelope)
	case KindPolicy:
		return f.Policy.validate()
	case KindKeyrings:
		return f.Keyrings.validate()
	case KindWait:
		w := f.Wait
		if err := checkID("wait", w.ID); err != nil {
			return err
		}
		if len(w.ID) <= len(w.Env) || w.ID[:len(w.Env)+1] != w.Env+":" {
			return errors.New("wait: id does not belong to env")
		}
		if w.Seconds < 1 || w.Seconds > 3600 {
			return errors.New("wait: seconds must be 1 to 3600")
		}
	case KindGet:
		if err := checkName("get: env", f.Get.Env, MaxEnv); err != nil {
			return err
		}
		if !f.Get.Blob.valid() {
			return errors.New("get: bad hash")
		}
	case KindKeyring:
		if !f.Keyring.Pin.valid() || f.Keyring.After < 0 {
			return errors.New("keyring: bad question")
		}
	case KindWatch:
		return checkName("watch: env", f.Watch.Env, MaxEnv)
	case KindProposal:
		if !f.Proposal.Pin.valid() || len(f.Proposal.Proposal) > MaxProposal {
			return errors.New("proposal: bad pin or too large")
		}
	case KindReject:
		if !f.Reject.Pin.valid() {
			return errors.New("reject: bad pin")
		}
		return checkEnvelope(&f.Reject.Envelope)
	case KindOnline:
		if len(f.Online.Envs) > 4096 {
			return errors.New("online: too many")
		}
		for _, e := range f.Online.Envs {
			if err := checkName("online: env", e, MaxEnv); err != nil {
				return err
			}
		}
	case KindError:
		if !oneOf(f.Error.Code, ErrBadFrame, ErrForbidden, ErrTooLarge, ErrUnsupportedVersion,
			ErrOffline, ErrPending, ErrUnknownBlob, ErrUnknownKeyring, ErrNameTaken,
			ErrNoAdvisor, ErrBusy, ErrBadRequest, ErrBadSignature, ErrUnknownKey, ErrNotMember, ErrUnknownID, ErrLoginExpired, ErrBlocked) {
			return fmt.Errorf("error: unknown code %q", f.Error.Code)
		}
		return checkText("error: text", f.Error.Text, MaxText, false)
	}
	return nil
}

func checkEnvelope(e *Envelope) error {
	if err := checkText("envelope: payload type", e.PayloadType, 128, false); err != nil || e.PayloadType == "" {
		return errors.New("envelope: bad payload type")
	}
	if _, err := e.Bytes(); err != nil {
		return err
	}
	if len(e.Signatures) == 0 || len(e.Signatures) > 8 {
		return errors.New("envelope: bad number of signatures")
	}
	for _, s := range e.Signatures {
		if err := s.KeyID.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func (p *PolicyFrame) validate() error {
	if err := checkName("policy: env", p.Env, MaxEnv); err != nil {
		return err
	}
	if !p.Org.valid() || p.Version < 1 {
		return errors.New("policy: bad org or version")
	}
	return checkEnvelope(&p.Envelope)
}

func (k *KeyringsFrame) validate() error {
	if !k.Pin.valid() || k.From < 1 {
		return errors.New("keyrings: bad pin or from")
	}
	if len(k.Versions) > 4096 || len(k.Policies) > 4096 {
		return errors.New("keyrings: too many entries")
	}
	for i := range k.Versions {
		if err := checkEnvelope(&k.Versions[i]); err != nil {
			return err
		}
	}
	for i := range k.Policies {
		if err := k.Policies[i].validate(); err != nil {
			return err
		}
	}
	return nil
}

// ParseFrame reads one line strictly.
func ParseFrame(line []byte) (*Frame, error) {
	var f Frame
	if err := Decode(line, &f); err != nil {
		return nil, err
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Line writes the frame as one line of JSON, after validating it.
func (f *Frame) Line() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	b, err := marshalNoEscape(f)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxLine {
		return nil, ErrLineTooLong
	}
	return b, nil
}

// MaySend reports whether a connection with this role may send this frame
// to a relay or a server (ADR 0007). It does not look at signatures.
func (f *Frame) MaySend(role Role) bool {
	kind := f.Kind()
	if kind == KindAuth || kind == KindChallenge {
		return false // a relay reads `auth` only before `hello` (ADR 0049), and only a relay sends `challenge`
	}
	if kind == KindHello {
		return f.Hello.Role == role
	}
	if kind == KindSealed {
		switch role {
		case RoleRequester:
			return f.Sealed.Type == SealedRequest
		case RoleRunner:
			return f.Sealed.Type != SealedRequest && f.Sealed.Type != SealedAdvice
		case RoleAdvisor:
			return f.Sealed.Type == SealedAdvice
		}
		return false
	}
	allowed := map[Role][]string{
		RoleRequester: {KindJoin, KindWait, KindGet, KindKeyring, KindEnvironments},
		RoleRunner:    {KindKeyrings, KindPolicy, KindKeyring, KindError},
		RoleAdvisor:   {KindReady, KindKeyring, KindError},
		RoleDevice: {KindDecision, KindJoin, KindKeyrings, KindPolicy, KindWait, KindGet,
			KindKeyring, KindWatch, KindEnvironments, KindProposal, KindReject},
	}
	return oneOf(kind, allowed[role]...)
}

// ChainFrames splits versions of a keyring into `keyrings` frames that each
// fit in a line (ADR 0007). envs starts at version `from`. A client sends
// these frames to a relay when it connects, and when it signs a new version.
// If one version does not fit in a frame, the frames end before it.
func ChainFrames(pin Hash, from int, envs []Envelope) []*Frame {
	var out []*Frame
	for len(envs) > 0 {
		n := 0
		f := &Frame{Keyrings: &KeyringsFrame{Pin: pin, From: from, Versions: []Envelope{}, Policies: []PolicyFrame{}}}
		for n < len(envs) {
			f.Keyrings.Versions = envs[:n+1]
			if _, err := f.Line(); err != nil {
				break
			}
			n++
		}
		if n == 0 {
			return out
		}
		f.Keyrings.Versions = envs[:n]
		envs = envs[n:]
		from += n
		out = append(out, f)
	}
	return out
}
