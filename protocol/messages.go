package protocol

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Payload types of the messages with authority (design 4.5).
const (
	TypeRequest  = "application/vnd.pasteless.request.v1+json"
	TypeReview   = "application/vnd.pasteless.review.v1+json"
	TypeDecision = "application/vnd.pasteless.decision.v1+json"
	TypeStatus   = "application/vnd.pasteless.status.v1+json"
	TypeRecord   = "application/vnd.pasteless.record.v1+json"
	TypeProgress = "application/vnd.pasteless.progress.v1+json"
	TypeJob      = "application/vnd.pasteless.job.v1+json"
	TypeAdvice   = "application/vnd.pasteless.advice.v1+json"
)

// Limits (design 4.7). Each reader enforces them.
const (
	MaxCommand    = 2000 // characters
	MaxWhy        = 128  // characters: what the agent says about why it needs the command
	MaxEnv        = 128  // bytes
	MaxName       = 128  // bytes
	MaxUnhide     = 32
	MaxExpose     = 8   // exposures in one request (ADR 0013)
	MaxDevice     = 256 // bytes in the path of a device
	MaxUnhideName = 256 // bytes
	MaxFacts      = 256
	MaxText       = 4096          // bytes, for one fact value or one explanation
	MaxApprover   = MaxRecipients // devices in the `to` of a review
)

// Mode is what a request declares that the command does (design 6.3).
type Mode string

const (
	ModeRead         Mode = "read"
	ModeWrite        Mode = "write"
	ModeIrreversible Mode = "irreversible"
)

// Valid reports whether m is a mode of design 6.3.
func (m Mode) Valid() bool { return m.valid() }

func (m Mode) valid() bool { return m == ModeRead || m == ModeWrite || m == ModeIrreversible }

// KeyringRef names a keyring by its pin and the latest version that the
// signer knows (design 4.1, rule 7).
type KeyringRef struct {
	Pin     Hash `json:"pin"`
	Version int  `json:"version"`
}

func (r KeyringRef) validate(what string) error {
	if !r.Pin.valid() {
		return fmt.Errorf("%s: bad pin", what)
	}
	if r.Version < 1 {
		return fmt.Errorf("%s: bad version", what)
	}
	return nil
}

// BlobRef names a blob by hash (design 4.5, `blob`).
type BlobRef struct {
	Blob  Hash `json:"blob"`
	Bytes int  `json:"bytes"`
}

// Message is a message with authority. It is signed with Sign, and is
// always read with Unmarshal, which is strict and validates.
type Message interface {
	PayloadType() string
	Validate() error
}

// Marshal validates m, then writes it as JSON, with no HTML escaping.
func Marshal(m Message) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return marshalNoEscape(m)
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Unmarshal reads data strictly into m, then validates it.
func Unmarshal(data []byte, m Message) error {
	if err := Decode(data, m); err != nil {
		return err
	}
	return m.Validate()
}

// SignMessage validates and signs m.
func SignMessage(m Message, signer crypto.Signer) (Envelope, error) {
	b, err := Marshal(m)
	if err != nil {
		return Envelope{}, err
	}
	return SignWith(m.PayloadType(), b, signer)
}

// Open verifies the envelope and reads its message into m. It returns the
// signers. It does not decide whether the signers have authority.
func (e *Envelope) Open(m Message, lookup KeyLookup) ([]KeyID, error) {
	payload, signers, err := e.Verify(m.PayloadType(), lookup)
	if err != nil {
		return nil, err
	}
	if err := Unmarshal(payload, m); err != nil {
		return nil, err
	}
	return signers, nil
}

// ---- Request ----

// Request: "run this command, in this environment, with this mode".
type Request struct {
	To      KeyID      `json:"to"`
	Env     string     `json:"env"`
	Command string     `json:"command"`
	Mode    Mode       `json:"mode"`
	Unhide  []string   `json:"unhide"`
	Expose  []string   `json:"expose"`
	Why     string     `json:"why"`
	Nonce   string     `json:"nonce"` // 32 lowercase hex digits
	User    KeyringRef `json:"user"`
}

func (*Request) PayloadType() string { return TypeRequest }

func (r *Request) Validate() error {
	if err := r.To.Validate(); err != nil {
		return fmt.Errorf("request: to: %w", err)
	}
	if err := checkName("request: env", r.Env, MaxEnv); err != nil {
		return err
	}
	if r.Command == "" {
		return errors.New("request: empty command")
	}
	if err := checkCommand("request: command", r.Command, MaxCommand); err != nil {
		return err
	}
	if !r.Mode.valid() {
		return fmt.Errorf("request: bad mode %q", string(r.Mode))
	}
	if len(r.Unhide) > MaxUnhide {
		return errors.New("request: too many unhide names")
	}
	for _, s := range r.Unhide {
		if s == "" {
			return errors.New("request: empty unhide name")
		}
		if err := checkText("request: unhide name", s, MaxUnhideName, false); err != nil {
			return err
		}
	}
	if err := CheckExpose("request", r.Expose); err != nil {
		return err
	}
	if err := checkText("request: why", r.Why, MaxWhy, true); err != nil { // it can be empty
		return err
	}
	if !isHex(r.Nonce, 32) {
		return errors.New("request: nonce must be 32 lowercase hex digits")
	}
	return r.User.validate("request: user")
}

// ---- Review ----

// Fact is a statement about a request that the runner computed with code
// (design 6.6). The group and the names are defined by the runner; a
// device shows them as they are.
type Fact struct {
	Group string `json:"group"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ReviewRequester is the requester as the review shows it.
type ReviewRequester struct {
	Key      KeyID    `json:"key"`
	Name     string   `json:"name"`
	User     Hash     `json:"user"`
	UserName string   `json:"user_name"`
	Roles    []string `json:"roles"`
}

// Diff describes the diff since the last approved snapshot (design 6.5).
type Diff struct {
	Snapshot string `json:"snapshot"`
	Base     string `json:"base"`
	Blob     Hash   `json:"blob"`
	Bytes    int    `json:"bytes"`
}

// Advice is what the advice command gives about a request, as it gave it
// (design 6.7, ADR 0020).
type Advice struct {
	Name           string `json:"name"`
	Recommendation string `json:"recommendation"` // accept | reject
	Strength       string `json:"strength"`       // strong | weak
	ModeCorrect    bool   `json:"mode_correct"`   //
	ModeStrength   string `json:"mode_strength"`  // strong | weak
	Explanation    string `json:"explanation"`
}

// OriginAdvisor says that an advisor of the organization signed the advice, and that the runner
// verified the signature and the key in the keyring (ADR 0017, ADR 0044).
const OriginAdvisor = "advisor"

// The reasons why a record has no advice (ADR 0020).
const (
	NoAdviceNoAdvisor = "no_advisor" // the advice command asked the advisors, and none is connected or in the keyring
	NoAdviceFailed    = "failed"     // the command did not start, or ended with an error
	NoAdviceTimeout   = "timeout"    // the command did not end in time
	NoAdviceBadOutput = "bad_output" // the output is not valid advice
	NoAdviceNoReview  = "no_review"  // the request ended with no review
)

// Validate checks the values of the advice. The runner applies it to the output
// of the advice command, and a reader applies it to a review (ADR 0016).
func (a *Advice) Validate() error {
	if !oneOf(a.Recommendation, "accept", "reject") || !oneOf(a.Strength, "strong", "weak") ||
		!oneOf(a.ModeStrength, "strong", "weak") {
		return errors.New("advice: bad recommendation or strength")
	}
	if err := checkText("advice: name", a.Name, MaxName, true); err != nil {
		return err
	}
	return checkText("advice: explanation", a.Explanation, MaxText, false)
}

// RecordAdvice is the advice as a history record keeps it: the review that the
// decision used has the explanation (ADR 0020).
type RecordAdvice struct {
	Name           string `json:"name"`
	Recommendation string `json:"recommendation"`
	Strength       string `json:"strength"`
	ModeCorrect    bool   `json:"mode_correct"`
	ModeStrength   string `json:"mode_strength"`
	Origin         string `json:"origin"`
	Advisor        KeyID  `json:"advisor"` // the key of the advisor that signed the advice
}

// HistoryRef names the blob with the history that the advice command got.
type HistoryRef struct {
	Blob Hash `json:"blob"`
}

// Review: "this is request ID, with these facts, this diff and this advice".
type Review struct {
	ID             string          `json:"id"`
	Request        Hash            `json:"request"`
	To             []KeyID         `json:"to"`
	Requester      ReviewRequester `json:"requester"`
	Env            string          `json:"env"`
	Command        string          `json:"command"`
	Mode           Mode            `json:"mode"`
	Expose         []string        `json:"expose"`
	Why            string          `json:"why"` // text of the agent: the review shows it as such
	Facts          []Fact          `json:"facts"`
	AutoAcceptable bool            `json:"auto_acceptable"`
	Blockers       []string        `json:"blockers"`
	Diff           *Diff           `json:"diff"`              // null: no git repository
	Advice         *Advice         `json:"advice"`            // null: no advice
	Origin         string          `json:"origin,omitempty"`  // with Advice only: where the advice comes from
	Advisor        KeyID           `json:"advisor,omitempty"` // with Advice only: the key of the advisor that signed it
	History        *HistoryRef     `json:"history"`
	Policy         int             `json:"policy"`
	Org            KeyringRef      `json:"org"`
	AfterRecord    int64           `json:"after_record"`
	Expires        time.Time       `json:"expires"`
}

func (*Review) PayloadType() string { return TypeReview }

func (r *Review) Validate() error {
	if err := checkID("review", r.ID); err != nil {
		return err
	}
	if !strings.HasPrefix(r.ID, r.Env+":") {
		return errors.New("review: id does not belong to env")
	}
	if !r.Request.valid() {
		return errors.New("review: bad request hash")
	}
	if len(r.To) == 0 || len(r.To) > MaxApprover {
		return errors.New("review: bad number of recipients")
	}
	for _, k := range r.To {
		if err := k.Validate(); err != nil {
			return fmt.Errorf("review: to: %w", err)
		}
	}
	if err := r.Requester.Key.Validate(); err != nil {
		return fmt.Errorf("review: requester: %w", err)
	}
	if !r.Requester.User.valid() {
		return errors.New("review: requester: bad user pin")
	}
	for _, s := range []string{r.Requester.Name, r.Requester.UserName} {
		if err := checkName("review: requester name", s, MaxName); err != nil {
			return err
		}
	}
	if err := checkNames("review: role", r.Requester.Roles, MaxName); err != nil {
		return err
	}
	if err := checkName("review: env", r.Env, MaxEnv); err != nil {
		return err
	}
	if r.Command == "" {
		return errors.New("review: empty command")
	}
	if err := checkCommand("review: command", r.Command, MaxCommand); err != nil {
		return err
	}
	if err := checkText("review: why", r.Why, MaxWhy, true); err != nil {
		return err
	}
	if !r.Mode.valid() {
		return fmt.Errorf("review: bad mode %q", string(r.Mode))
	}
	if err := CheckExpose("review", r.Expose); err != nil {
		return err
	}
	if len(r.Facts) > MaxFacts {
		return errors.New("review: too many facts")
	}
	for _, f := range r.Facts {
		for _, s := range []string{f.Group, f.Name} {
			if err := checkName("review: fact", s, MaxName); err != nil {
				return err
			}
		}
		if err := checkText("review: fact value", f.Value, MaxText, false); err != nil {
			return err
		}
	}
	if len(r.Blockers) > MaxFacts {
		return errors.New("review: too many blockers")
	}
	for _, s := range r.Blockers {
		if err := checkText("review: reason", s, MaxText, false); err != nil {
			return err
		}
	}
	if r.AutoAcceptable && len(r.Blockers) > 0 {
		return errors.New("review: auto_acceptable, but blockers are given")
	}
	if !r.AutoAcceptable && len(r.Blockers) == 0 {
		return errors.New("review: not auto_acceptable, but no blocker is given")
	}
	if d := r.Diff; d != nil {
		if !d.Blob.valid() || d.Bytes < 0 || d.Snapshot == "" || d.Base == "" {
			return errors.New("review: bad diff")
		}
	}
	if a := r.Advice; a != nil {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("review: %w", err)
		}
		if r.Origin != OriginAdvisor {
			return errors.New("review: advice needs origin \"advisor\"")
		}
		if err := r.Advisor.Validate(); err != nil {
			return fmt.Errorf("review: advisor: %w", err)
		}
	} else if r.Origin != "" || r.Advisor != "" {
		return errors.New("review: origin or advisor without advice")
	}
	if h := r.History; h != nil && !h.Blob.valid() {
		return errors.New("review: bad history blob")
	}
	if r.Policy < 0 || r.AfterRecord < 0 {
		return errors.New("review: negative number")
	}
	if err := r.Org.validate("review: org"); err != nil {
		return err
	}
	return checkUTC("review: expires", r.Expires)
}

// ---- Decision ----

// Decision: "approve this review", or "decline this request". It has no
// content, and is not encrypted. Exactly one of Approve and Decline is set.
type Decision struct {
	Approve *Hash      `json:"approve,omitempty"` // hash of a review
	Decline *Hash      `json:"decline,omitempty"` // hash of a request
	User    KeyringRef `json:"user"`
	Org     KeyringRef `json:"org"`
	At      time.Time  `json:"at"`
}

func (*Decision) PayloadType() string { return TypeDecision }

func (d *Decision) Validate() error {
	if (d.Approve == nil) == (d.Decline == nil) {
		return errors.New("decision: exactly one of approve and decline")
	}
	if d.Approve != nil && !d.Approve.valid() || d.Decline != nil && !d.Decline.valid() {
		return errors.New("decision: bad hash")
	}
	if err := d.User.validate("decision: user"); err != nil {
		return err
	}
	if err := d.Org.validate("decision: org"); err != nil {
		return err
	}
	return checkUTC("decision: at", d.At)
}

// ---- Status ----

// Status values (design 4.8, ADR 0012). `pending` is not here: it is made by
// the client when it stops waiting, and nobody signs it. `queued` is an
// interim answer that carries the ID. A runner never stores it, `wait` never
// returns it, and a record never has it.
const (
	StatusQueued   = "queued"
	StatusDone     = "done"
	StatusWithheld = "withheld"
	StatusDeclined = "declined"
	StatusRejected = "rejected"
	StatusIgnored  = "ignored"
)

// Status: "this is what happened to request ID".
type Status struct {
	ID      string     `json:"id"`
	Request Hash       `json:"request"`
	To      KeyID      `json:"to"`
	Status  string     `json:"status"`
	Exit    *int       `json:"exit"`   // null when nothing ran
	Reason  string     `json:"reason"` // "" when there is none
	Flags   []string   `json:"flags"`
	Stdout  *BlobRef   `json:"stdout"` // null when the stream is empty or not sent
	Stderr  *BlobRef   `json:"stderr"`
	Org     KeyringRef `json:"org"`
}

func (*Status) PayloadType() string { return TypeStatus }

func (s *Status) Validate() error {
	if err := checkID("status", s.ID); err != nil {
		return err
	}
	if !s.Request.valid() {
		return errors.New("status: bad request hash")
	}
	if err := s.To.Validate(); err != nil {
		return fmt.Errorf("status: to: %w", err)
	}
	if !oneOf(s.Status, StatusQueued, StatusDone, StatusWithheld, StatusDeclined, StatusRejected, StatusIgnored) {
		return fmt.Errorf("status: bad status %q", s.Status)
	}
	ran := s.Status == StatusDone || s.Status == StatusWithheld
	if ran != (s.Exit != nil) {
		return errors.New("status: exit is set exactly when the command ran")
	}
	if err := checkText("status: reason", s.Reason, MaxText, false); err != nil {
		return err
	}
	if err := checkNames("status: flag", s.Flags, MaxName); err != nil {
		return err
	}
	for _, o := range []*BlobRef{s.Stdout, s.Stderr} {
		if o != nil && (!o.Blob.valid() || o.Bytes < 0) {
			return errors.New("status: bad output")
		}
	}
	if (s.Stdout != nil || s.Stderr != nil) && s.Status != StatusDone {
		return errors.New("status: only a done request has output")
	}
	if s.Status == StatusQueued && (s.Reason != "" || len(s.Flags) > 0) {
		return errors.New("status: queued has no reason and no flags")
	}
	return s.Org.validate("status: org")
}

// ---- Record ----

// Record is the history record of a settled request (design 4.7).
type Record struct {
	Env         string        `json:"env"`
	Seq         int64         `json:"seq"`
	ID          string        `json:"id"`
	Request     Hash          `json:"request"`
	Review      *Hash         `json:"review"` // null when there was no review
	Command     string        `json:"command"`
	Mode        Mode          `json:"mode"`
	Why         string        `json:"why"` // what the agent said about why it needed the command, or ""
	Unhide      []string      `json:"unhide"`
	Expose      []string      `json:"expose"`
	Requester   KeyID         `json:"requester"`
	User        Hash          `json:"user"`
	DecidedBy   []KeyID       `json:"decided_by"`
	Advice      *RecordAdvice `json:"advice"`    // the advice of the review that the decision used, or null
	NoAdvice    string        `json:"no_advice"` // when Advice is null: why (NoAdvice...). Else ""
	Status      string        `json:"status"`
	Exit        *int          `json:"exit"`
	OutputBytes int           `json:"output_bytes"`
	Stdout      *BlobRef      `json:"stdout"` // the output that the requester got, or null (ADR 0057)
	Stderr      *BlobRef      `json:"stderr"`
	Org         KeyringRef    `json:"org"`
}

func (*Record) PayloadType() string { return TypeRecord }

func (r *Record) Validate() error {
	if err := checkName("record: env", r.Env, MaxEnv); err != nil {
		return err
	}
	if r.Seq < 1 {
		return errors.New("record: seq starts at 1")
	}
	if err := checkID("record", r.ID); err != nil {
		return err
	}
	if !r.Request.valid() || r.Review != nil && !r.Review.valid() || !r.User.valid() {
		return errors.New("record: bad hash")
	}
	if r.Command == "" {
		return errors.New("record: empty command")
	}
	if err := checkCommand("record: command", r.Command, MaxCommand); err != nil {
		return err
	}
	if err := checkText("record: why", r.Why, MaxWhy, true); err != nil {
		return err
	}
	if !r.Mode.valid() {
		return fmt.Errorf("record: bad mode %q", string(r.Mode))
	}
	if len(r.Unhide) > MaxUnhide {
		return errors.New("record: too many unhide names")
	}
	if err := CheckExpose("record", r.Expose); err != nil {
		return err
	}
	if err := r.Requester.Validate(); err != nil {
		return fmt.Errorf("record: requester: %w", err)
	}
	if len(r.DecidedBy) > MaxApprover {
		return errors.New("record: too many deciders")
	}
	for _, k := range r.DecidedBy {
		if err := k.Validate(); err != nil {
			return fmt.Errorf("record: decided_by: %w", err)
		}
	}
	if a := r.Advice; a != nil {
		if r.NoAdvice != "" {
			return errors.New("record: advice and no_advice")
		}
		if !oneOf(a.Recommendation, "accept", "reject") || !oneOf(a.Strength, "strong", "weak") ||
			!oneOf(a.ModeStrength, "strong", "weak") || a.Origin != OriginAdvisor || a.Advisor.Validate() != nil {
			return errors.New("record: bad advice")
		}
		if err := checkText("record: advice name", a.Name, MaxName, true); err != nil {
			return err
		}
	} else if !oneOf(r.NoAdvice, NoAdviceNoAdvisor, NoAdviceFailed, NoAdviceTimeout, NoAdviceBadOutput, NoAdviceNoReview) {
		return fmt.Errorf("record: bad no_advice %q", r.NoAdvice)
	}
	if !oneOf(r.Status, StatusDone, StatusWithheld, StatusDeclined, StatusRejected, StatusIgnored) {
		return fmt.Errorf("record: bad status %q", r.Status)
	}
	if r.OutputBytes < 0 {
		return errors.New("record: negative output size")
	}
	for _, o := range []*BlobRef{r.Stdout, r.Stderr} {
		if o != nil && (!o.Blob.valid() || o.Bytes < 0) {
			return errors.New("record: bad output")
		}
	}
	if (r.Stdout != nil || r.Stderr != nil) && r.Status != StatusDone {
		return errors.New("record: only a done request has output")
	}
	return r.Org.validate("record: org")
}

// ---- Progress ----

// MaxProgressText is the most bytes of one stream in a Progress. A stream of the sandbox has at
// most 16 KiB and a marker. The check of the runner can make it longer.
const MaxProgressText = 32 << 10

// Progress is the output of a running command so far (ADR 0058). The runner has already replaced
// the secrets in it. Each message is a whole view, and a message with a larger Seq replaces the
// older ones.
type Progress struct {
	Env    string     `json:"env"`
	ID     string     `json:"id"`
	Seq    int64      `json:"seq"`
	Stdout string     `json:"stdout"`
	Stderr string     `json:"stderr"`
	Org    KeyringRef `json:"org"`
}

func (*Progress) PayloadType() string { return TypeProgress }

func (p *Progress) Validate() error {
	if err := checkName("progress: env", p.Env, MaxEnv); err != nil {
		return err
	}
	if err := checkID("progress", p.ID); err != nil {
		return err
	}
	if p.Seq < 1 {
		return errors.New("progress: seq starts at 1")
	}
	if len(p.Stdout) > MaxProgressText || len(p.Stderr) > MaxProgressText {
		return errors.New("progress: too much text")
	}
	return p.Org.validate("progress: org")
}

// ---- helpers ----

func (h Hash) valid() bool {
	s, ok := strings.CutPrefix(string(h), "sha256:")
	return ok && isHex(s, 64)
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func oneOf(s string, options ...string) bool {
	for _, o := range options {
		if s == o {
			return true
		}
	}
	return false
}

// checkText refuses control characters, and text that is too long (in
// characters when chars is true, else in bytes).
func checkText(what, s string, max int, chars bool) error {
	n := len(s)
	if chars {
		n = utf8.RuneCountInString(s)
	}
	if n > max {
		return fmt.Errorf("%s: too long", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s: control characters", what)
		}
	}
	return nil
}

// checkCommand is checkText for a command line. It allows a newline and a tab,
// for a here-document. The review shows both as they are (design 4.7).
func checkCommand(what, s string, max int) error {
	if n := utf8.RuneCountInString(s); n > max {
		return fmt.Errorf("%s: too long", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return fmt.Errorf("%s: control characters", what)
		}
	}
	return nil
}

func checkName(what, s string, max int) error {
	if s == "" {
		return fmt.Errorf("%s: empty", what)
	}
	return checkText(what, s, max, false)
}

func checkNames(what string, l []string, max int) error {
	if len(l) > MaxFacts {
		return fmt.Errorf("%s: too many", what)
	}
	for _, s := range l {
		if err := checkName(what, s, max); err != nil {
			return err
		}
	}
	return nil
}

// checkID checks an id "ENV:N": the environment, a colon, a decimal number
// with no leading zero (design 4.7).
func checkID(what, id string) error {
	i := strings.LastIndexByte(id, ':')
	if i < 1 || i == len(id)-1 {
		return fmt.Errorf("%s: bad id %q", what, id)
	}
	if err := checkName(what+": id", id[:i], MaxEnv); err != nil {
		return err
	}
	n := id[i+1:]
	v, err := strconv.ParseUint(n, 10, 63)
	if err != nil || v == 0 || n[0] == '0' || n[0] == '+' {
		return fmt.Errorf("%s: bad id %q", what, id)
	}
	return nil
}

// checkUTC requires a time that was read as UTC ("Z"), so that one instant
// has one spelling.
func checkUTC(what string, t time.Time) error {
	if t.IsZero() || t.Location() != time.UTC {
		return fmt.Errorf("%s: must be a UTC time, written with Z", what)
	}
	return nil
}

// Valid reports whether h is "sha256:" and 64 lowercase hex digits.
func (h Hash) Valid() bool { return h.valid() }

// Check refuses a reference with a bad pin or a version below 1.
func (r KeyringRef) Check() error { return r.validate("keyring ref") }

// ---- exposures (ADR 0013) ----

// The exposures that a request can name. A device is "device:" and the path.
const (
	ExposeNetwork    = "network"
	ExposeProcesses  = "processes"
	ExposeDevicePref = "device:"
)

// ExposeKind returns the kind of an exposure, as the policy names it:
// "network", "processes" or "devices". It returns "" for a text that is not an exposure.
func ExposeKind(e string) string {
	switch {
	case e == ExposeNetwork:
		return "network"
	case e == ExposeProcesses:
		return "processes"
	case strings.HasPrefix(e, ExposeDevicePref):
		return "devices"
	}
	return ""
}

// ExposeDevice returns the path of a device exposure, or "" and false.
func ExposeDevice(e string) (string, bool) {
	p, ok := strings.CutPrefix(e, ExposeDevicePref)
	return p, ok
}

// CheckExpose checks a list of exposures: at most MaxExpose entries, sorted,
// with no duplicate, each one `network`, `processes` or `device:/dev/...`.
func CheckExpose(what string, l []string) error {
	if len(l) > MaxExpose {
		return fmt.Errorf("%s: too many exposures", what)
	}
	for i, e := range l {
		switch {
		case e == ExposeNetwork, e == ExposeProcesses:
		case strings.HasPrefix(e, ExposeDevicePref):
			if err := checkDevicePath(strings.TrimPrefix(e, ExposeDevicePref)); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
		default:
			return fmt.Errorf("%s: unknown exposure %q", what, e)
		}
		if i > 0 && l[i-1] >= e {
			return fmt.Errorf("%s: exposures must be sorted, with no duplicate", what)
		}
	}
	return nil
}

func checkDevicePath(p string) error {
	if !strings.HasPrefix(p, "/dev/") || len(p) > MaxDevice {
		return errors.New("a device path must start with /dev/ and have at most 256 bytes")
	}
	if err := checkText("device path", p, MaxDevice, false); err != nil {
		return err
	}
	if path.Clean(p) != p || p == "/dev/" {
		return errors.New("a device path must be clean: no .., no //, no final /")
	}
	return nil
}

// ---- Job and AdviceAnswer (ADR 0017, ADR 0044) ----

// Job: "give advice on this request". The runner signs it, so that an advisor
// serves only the runners of its organization. It has the input of ADR 0016.
type Job struct {
	ID      string     `json:"id"`      // the ID of the request
	Request Hash       `json:"request"` // the hash of the request
	Env     string     `json:"env"`
	Org     KeyringRef `json:"org"`
	Nonce   string     `json:"nonce"` // 32 lowercase hex digits, chosen by the runner
	Command string     `json:"command"`
	Mode    Mode       `json:"mode"`
	Unhide  []string   `json:"unhide"`
	Expose  []string   `json:"expose"`
	Why     string     `json:"why"`
	Facts   []Fact     `json:"facts"`
}

func (*Job) PayloadType() string { return TypeJob }

func (j *Job) Validate() error {
	if err := checkID("job", j.ID); err != nil {
		return err
	}
	if !strings.HasPrefix(j.ID, j.Env+":") {
		return errors.New("job: id does not belong to env")
	}
	if !j.Request.valid() {
		return errors.New("job: bad request hash")
	}
	if err := checkName("job: env", j.Env, MaxEnv); err != nil {
		return err
	}
	if !isHex(j.Nonce, 32) {
		return errors.New("job: nonce must be 32 lowercase hex digits")
	}
	if err := j.Org.validate("job: org"); err != nil {
		return err
	}
	if j.Command == "" {
		return errors.New("job: empty command")
	}
	if err := checkCommand("job: command", j.Command, MaxCommand); err != nil {
		return err
	}
	if !j.Mode.valid() {
		return fmt.Errorf("job: bad mode %q", string(j.Mode))
	}
	if len(j.Unhide) > MaxUnhide {
		return errors.New("job: too many unhide names")
	}
	for _, u := range j.Unhide {
		if err := checkName("job: unhide name", u, MaxUnhideName); err != nil {
			return err
		}
	}
	if err := CheckExpose("job", j.Expose); err != nil {
		return err
	}
	if err := checkText("job: why", j.Why, MaxWhy, true); err != nil {
		return err
	}
	if len(j.Facts) > MaxFacts {
		return errors.New("job: too many facts")
	}
	for _, f := range j.Facts {
		if err := checkName("job: fact group", f.Group, MaxName); err != nil {
			return err
		}
		if err := checkName("job: fact name", f.Name, MaxName); err != nil {
			return err
		}
		if err := checkText("job: fact value", f.Value, MaxText, false); err != nil {
			return err
		}
	}
	return nil
}

// AdviceAnswer: "this is my advice on the job with this hash". The advisor
// signs it. The hash is the hash of the envelope of the job, so that advice
// cannot serve another job.
type AdviceAnswer struct {
	Job    Hash   `json:"job"`
	Advice Advice `json:"advice"`
}

func (*AdviceAnswer) PayloadType() string { return TypeAdvice }

func (a *AdviceAnswer) Validate() error {
	if !a.Job.valid() {
		return errors.New("advice: bad job hash")
	}
	return a.Advice.Validate()
}
