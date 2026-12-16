package protocol

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func h(c string) Hash { return Hash("sha256:" + strings.Repeat(c, 64)) }

func kid(seed string) KeyID { return NewKeyID(testKey(seed).PublicKey()) }

func ref() KeyringRef { return KeyringRef{Pin: h("a"), Version: 9} }

func goodRequest() *Request {
	return &Request{To: kid("runner"), Env: "prod", Command: "kubectl get pods -n web",
		Mode: ModeRead, Unhide: []string{}, Why: "fix login",
		Nonce: strings.Repeat("b1", 16), User: ref()}
}

func goodReview() *Review {
	return &Review{ID: "prod:42", Request: h("5"), To: []KeyID{kid("dev")},
		Requester: ReviewRequester{Key: kid("req"), Name: "laptop sandbox", User: h("a"),
			UserName: "alice", Roles: []string{"sre"}},
		Env: "prod", Command: "kubectl get pods -n web", Mode: ModeRead, Why: "fix login",
		Facts: []Fact{{"location", "host", "laptop"}}, AutoAcceptable: true, Blockers: []string{},
		Policy: 7, Org: ref(), AfterRecord: 1042,
		Expires: time.Date(2026, 11, 26, 11, 0, 0, 0, time.UTC)}
}

func TestRoundTrips(t *testing.T) {
	k := testKey("signer")
	exit := 0
	approve := h("c")
	for _, m := range []Message{
		goodRequest(),
		goodReview(),
		&Decision{Approve: &approve, User: ref(), Org: ref(),
			At: time.Date(2026, 11, 26, 10, 2, 13, 0, time.UTC)},
		&Status{ID: "prod:42", Request: h("5"), To: kid("req"), Status: StatusDone, Exit: &exit,
			Flags: []string{"redacted"}, Stdout: &BlobRef{Blob: h("d"), Bytes: 12}, Org: ref()},
		&Record{Env: "prod", Seq: 1042, ID: "prod:42", Request: h("5"), Review: &approve, Why: "check the pods",
			Command: "ls", Mode: ModeRead, Unhide: []string{}, Requester: kid("req"), User: h("a"),
			DecidedBy: []KeyID{kid("dev")}, Status: StatusDone, Exit: &exit,
			Advice:      &RecordAdvice{Name: "m", Recommendation: "accept", Strength: "strong", ModeCorrect: true, ModeStrength: "strong", Origin: OriginAdvisor, Advisor: kid("adv")},
			OutputBytes: 12, Stdout: &BlobRef{Blob: h("d"), Bytes: 12}, Org: ref()},
	} {
		env, err := SignMessage(m, k)
		if err != nil {
			t.Fatalf("%T: %v", m, err)
		}
		got := newLike(m)
		if _, err := env.Open(got, lookupFor(k)); err != nil {
			t.Fatalf("%T: %v", m, err)
		}
		a, _ := Marshal(m)
		b, _ := Marshal(got)
		if !bytes.Equal(a, b) {
			t.Errorf("%T: round trip differs:\n%s\n%s", m, a, b)
		}
	}
}

func newLike(m Message) Message {
	switch m.(type) {
	case *Request:
		return &Request{}
	case *Review:
		return &Review{}
	case *Decision:
		return &Decision{}
	case *Status:
		return &Status{}
	}
	return &Record{}
}

func TestRequestRefusals(t *testing.T) {
	cases := map[string]func(*Request){
		"empty command":    func(r *Request) { r.Command = "" },
		"carriage return":  func(r *Request) { r.Command = "ls\rrm -rf /" },
		"escape":           func(r *Request) { r.Command = "ls \x1b[2J" },
		"too long":         func(r *Request) { r.Command = strings.Repeat("a", MaxCommand+1) },
		"bad mode":         func(r *Request) { r.Mode = "Read" },
		"empty mode":       func(r *Request) { r.Mode = "" },
		"why too long":     func(r *Request) { r.Why = strings.Repeat("a", MaxWhy+1) },
		"why control":      func(r *Request) { r.Why = "a\tb" },
		"short nonce":      func(r *Request) { r.Nonce = "ab" },
		"upper nonce":      func(r *Request) { r.Nonce = strings.Repeat("B1", 16) },
		"bad runner key":   func(r *Request) { r.To = "mldsa44:00" },
		"empty env":        func(r *Request) { r.Env = "" },
		"bad pin":          func(r *Request) { r.User.Pin = "sha256:zz" },
		"version zero":     func(r *Request) { r.User.Version = 0 },
		"empty secret":     func(r *Request) { r.Unhide = []string{""} },
		"too many secrets": func(r *Request) { r.Unhide = make([]string, MaxUnhide+1) },
	}
	for name, mutate := range cases {
		r := goodRequest()
		mutate(r)
		if _, err := Marshal(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A here-document needs a newline, and a tab is allowed too.
	r := goodRequest()
	r.Command = "cat <<'EOF'\n\ta\nEOF"
	if _, err := Marshal(r); err != nil {
		t.Errorf("a here-document refused: %v", err)
	}
	// The limit is in characters, not bytes.
	r.Command = strings.Repeat("é", MaxCommand)
	if _, err := Marshal(r); err != nil {
		t.Errorf("2000 characters refused: %v", err)
	}
}

func TestRequestUnmarshalStrict(t *testing.T) {
	good, _ := Marshal(goodRequest())
	if err := Unmarshal(good, &Request{}); err != nil {
		t.Fatal(err)
	}
	extra := strings.Replace(string(good), `"mode"`, `"admin":true,"mode"`, 1)
	if Unmarshal([]byte(extra), &Request{}) == nil {
		t.Error("unknown field accepted")
	}
	dup := strings.Replace(string(good), `"mode":"read"`, `"mode":"read","mode":"write"`, 1)
	if Unmarshal([]byte(dup), &Request{}) == nil {
		t.Error("duplicate key accepted")
	}
	missing := strings.Replace(string(good), `"mode":"read",`, ``, 1)
	if Unmarshal([]byte(missing), &Request{}) == nil {
		t.Error("missing mode accepted")
	}
}

func TestReviewRefusals(t *testing.T) {
	cases := map[string]func(*Review){
		"id for another env":            func(r *Review) { r.ID = "staging:42" },
		"id zero":                       func(r *Review) { r.ID = "prod:0" },
		"id leading zero":               func(r *Review) { r.ID = "prod:042" },
		"id no number":                  func(r *Review) { r.ID = "prod:" },
		"no recipient":                  func(r *Review) { r.To = nil },
		"auto_acceptable with blockers": func(r *Review) { r.Blockers = []string{"sudo"} },
		"blocked with no blocker":       func(r *Review) { r.AutoAcceptable = false },
		"local time":                    func(r *Review) { r.Expires = r.Expires.In(time.FixedZone("x", 3600)) },
		"zero time":                     func(r *Review) { r.Expires = time.Time{} },
		"bad recommendation": func(r *Review) {
			r.Advice = &Advice{Name: "m", Recommendation: "yes", Strength: "strong", ModeStrength: "weak"}
		},
		"bad diff": func(r *Review) { r.Diff = &Diff{Blob: "x"} },
		"advice without origin": func(r *Review) {
			r.Advice = &Advice{Name: "m", Recommendation: "accept", Strength: "strong", ModeStrength: "weak"}
		},
		"advice with another origin": func(r *Review) {
			r.Advice = &Advice{Name: "m", Recommendation: "accept", Strength: "strong", ModeStrength: "weak"}
			r.Origin = "worker"
		},
		"origin without advice": func(r *Review) { r.Advice, r.Origin = nil, OriginAdvisor },
	}
	for name, mutate := range cases {
		r := goodReview()
		mutate(r)
		if _, err := Marshal(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := goodReview()
	r.Diff, r.Advice = nil, nil
	b, err := Marshal(r)
	if err != nil || !strings.Contains(string(b), `"diff":null`) || !strings.Contains(string(b), `"advice":null`) {
		t.Errorf("null diff and advice: %v %s", err, b)
	}
}

func TestReviewWithAdvice(t *testing.T) {
	r := goodReview()
	r.Advice = &Advice{Name: "qwen3-8b", Recommendation: "accept", Strength: "strong", ModeCorrect: true, ModeStrength: "strong", Explanation: "reads"}
	r.Origin, r.Advisor = OriginAdvisor, kid("adv")
	b, err := Marshal(r)
	if err != nil || !strings.Contains(string(b), `"origin":"advisor"`) {
		t.Fatalf("%v %s", err, b)
	}
	var back Review
	if err := Unmarshal(b, &back); err != nil || back.Origin != OriginAdvisor || back.Advice == nil {
		t.Errorf("%v %+v", err, back)
	}
	r2 := goodReview()
	r2.Diff, r2.Advice = nil, nil
	if b, _ := Marshal(r2); strings.Contains(string(b), `"origin"`) {
		t.Errorf("origin without advice: %s", b)
	}
}

func TestDecisionExactlyOne(t *testing.T) {
	x := h("c")
	d := Decision{User: ref(), Org: ref(), At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	if d.Validate() == nil {
		t.Error("neither approve nor decline accepted")
	}
	d.Approve, d.Decline = &x, &x
	if d.Validate() == nil {
		t.Error("both accepted")
	}
	d.Decline = nil
	if d.Validate() != nil {
		t.Error("approve refused")
	}
	b, _ := Marshal(&d)
	if strings.Contains(string(b), "decline") {
		t.Errorf("decline written: %s", b)
	}
	// A time with an offset is refused when read.
	bad := strings.Replace(string(b), "2026-01-01T00:00:00Z", "2026-01-01T01:00:00+01:00", 1)
	if Unmarshal([]byte(bad), &Decision{}) == nil {
		t.Error("non UTC time accepted")
	}
}

func TestStatusExit(t *testing.T) {
	zero := 0
	s := Status{ID: "prod:1", Request: h("5"), To: kid("req"), Status: StatusDeclined, Org: ref()}
	if s.Validate() != nil {
		t.Error("declined without exit refused")
	}
	s.Exit = &zero
	if s.Validate() == nil {
		t.Error("declined with exit accepted")
	}
	s.Status = StatusDone
	if s.Validate() != nil {
		t.Error("done with exit refused")
	}
	s.Exit = nil
	if s.Validate() == nil {
		t.Error("done without exit accepted")
	}
}

func TestReadLine(t *testing.T) {
	in := "one\ntwo\n\n" + strings.Repeat("a", MaxLine) + "\n" + strings.Repeat("b", MaxLine+1) + "\n"
	r := bufio.NewReaderSize(strings.NewReader(in), 16) // small buffer: lines span reads
	for _, want := range []string{"one", "two", "", strings.Repeat("a", MaxLine)} {
		got, err := ReadLine(r)
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q", got[:min(len(got), 20)], err, want[:min(len(want), 20)])
		}
	}
	if _, err := ReadLine(r); err != ErrLineTooLong {
		t.Fatalf("err = %v", err)
	}
	r = bufio.NewReader(strings.NewReader("a\nb"))
	if _, err := ReadLine(r); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLine(r); err != io.ErrUnexpectedEOF {
		t.Fatalf("cut line: %v", err)
	}
	if _, err := ReadLine(r); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
}

func TestWriteLine(t *testing.T) {
	var b bytes.Buffer
	if err := WriteLine(&b, []byte("x")); err != nil || b.String() != "x\n" {
		t.Fatal(b.String(), err)
	}
	if WriteLine(&b, []byte("a\nb")) == nil {
		t.Error("newline accepted")
	}
	if WriteLine(&b, make([]byte, MaxLine+1)) == nil {
		t.Error("long line accepted")
	}
}

func TestHello(t *testing.T) {
	ok := []Hello{
		{Protocol: []int{1}, Role: RoleRunner, Env: "prod"},
		{Protocol: []int{1, 2}, Role: RoleDevice, Keys: []EncID{NewEncID(xkey("d").PublicKey())}, Keyrings: []KeyringRef{ref()}},
		{Protocol: []int{1}, Role: RoleRequester},
	}
	for _, x := range ok {
		if err := x.Validate(); err != nil {
			t.Errorf("%+v: %v", x, err)
		}
	}
	bad := []Hello{
		{Role: RoleRunner, Env: "prod"},
		{Protocol: []int{1}, Role: RoleRunner},
		{Protocol: []int{1}, Role: RoleDevice, Env: "prod"},
		{Protocol: []int{1}, Role: RoleRequester, Keys: []EncID{NewEncID(xkey("d").PublicKey())}},
		{Protocol: []int{1}, Role: "admin"},
		{Protocol: []int{0}, Role: RoleRequester},
	}
	for _, x := range bad {
		if x.Validate() == nil {
			t.Errorf("accepted %+v", x)
		}
	}
	if v, ok := Negotiate([]int{1, 2, 3}, []int{2, 3, 4}); !ok || v != 3 {
		t.Error(v, ok)
	}
	if _, ok := Negotiate([]int{1}, []int{2}); ok {
		t.Error("no common version, yet one was found")
	}
}

func FuzzUnmarshalRequest(f *testing.F) {
	b, _ := Marshal(goodRequest())
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		var r Request
		if Unmarshal(data, &r) == nil {
			// What we read, we can write, and read again the same.
			out, err := Marshal(&r)
			if err != nil {
				t.Fatalf("read but cannot write: %v", err)
			}
			var r2 Request
			if err := Unmarshal(out, &r2); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestStatusQueuedAndOutput(t *testing.T) {
	exit := 0
	blob := &BlobRef{Blob: h("d"), Bytes: 3}
	base := func() *Status {
		return &Status{ID: "prod:1", Request: h("5"), To: kid("req"), Status: StatusQueued,
			Flags: []string{}, Org: ref()}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("queued: %v", err)
	}
	bad := map[string]func(*Status){
		"queued with exit":   func(s *Status) { s.Exit = &exit },
		"queued with reason": func(s *Status) { s.Reason = "x" },
		"queued with flag":   func(s *Status) { s.Flags = []string{"truncated"} },
		"queued with stdout": func(s *Status) { s.Stdout = blob },
		"withheld stdout": func(s *Status) {
			s.Status, s.Exit, s.Stdout = StatusWithheld, &exit, blob
		},
		"rejected stderr": func(s *Status) { s.Status, s.Stderr = StatusRejected, blob },
		"bad stderr":      func(s *Status) { s.Status, s.Exit, s.Stderr = StatusDone, &exit, &BlobRef{Bytes: -1} },
	}
	for name, mutate := range bad {
		s := base()
		mutate(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	done := base()
	done.Status, done.Exit, done.Stdout, done.Stderr = StatusDone, &exit, blob, blob
	if err := done.Validate(); err != nil {
		t.Errorf("done with both streams: %v", err)
	}
	// A record never has the interim status.
	r := &Record{Env: "prod", Seq: 1, ID: "prod:1", Request: h("5"), Command: "ls", Mode: ModeRead,
		Unhide: []string{}, Requester: kid("req"), User: h("a"), DecidedBy: []KeyID{},
		NoAdvice: NoAdviceNoReview, Status: StatusQueued, Org: ref()}
	if err := r.Validate(); err == nil {
		t.Error("record accepted the status queued")
	}
}

func TestExposeRules(t *testing.T) {
	good := [][]string{nil, {}, {"processes"}, {"network"}, {"device:/dev/nvme0n1"}, {"device:/dev/disk/by-id/x", "network", "processes"}}
	for _, l := range good {
		if err := CheckExpose("request", l); err != nil {
			t.Errorf("%v: %v", l, err)
		}
	}
	bad := map[string][]string{
		"unknown":          {"journal"},
		"not sorted":       {"processes", "device:/dev/sda"},
		"network sorting":  {"processes", "network"},
		"duplicate":        {"processes", "processes"},
		"not in /dev":      {"device:/etc/shadow"},
		"dot dot":          {"device:/dev/../etc/shadow"},
		"double slash":     {"device:/dev//sda"},
		"final slash":      {"device:/dev/sda/"},
		"only the prefix":  {"device:/dev/"},
		"control":          {"device:/dev/sd\x07"},
		"relative":         {"device:dev/sda"},
		"too long":         {"device:/dev/" + strings.Repeat("a", 300)},
		"too many entries": {"device:/dev/a", "device:/dev/b", "device:/dev/c", "device:/dev/d", "device:/dev/e", "device:/dev/f", "device:/dev/g", "device:/dev/h", "device:/dev/i"},
	}
	for name, l := range bad {
		if err := CheckExpose("request", l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ExposeKind("processes") != "processes" || ExposeKind("device:/dev/x") != "devices" || ExposeKind("network") != "network" || ExposeKind("x") != "" {
		t.Error("ExposeKind")
	}
	// The field is checked in the three messages.
	r := goodRequest()
	r.Expose = []string{"nonsense"}
	if r.Validate() == nil {
		t.Error("request")
	}
	rv := goodReview()
	rv.Expose = []string{"nonsense"}
	if rv.Validate() == nil {
		t.Error("review")
	}
}

func TestRecordAdviceRules(t *testing.T) {
	good := func() *Record {
		return &Record{Env: "prod", Seq: 1, ID: "prod:1", Request: h("5"), Command: "ls", Mode: ModeRead,
			Unhide: []string{}, Expose: []string{}, Requester: kid("req"), User: h("a"), DecidedBy: []KeyID{},
			NoAdvice: NoAdviceFailed, Status: StatusRejected, Org: ref()}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{NoAdviceNoAdvisor, NoAdviceFailed, NoAdviceTimeout, NoAdviceBadOutput, NoAdviceNoReview} {
		r := good()
		r.NoAdvice = code
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", code, err)
		}
	}
	advice := func() *RecordAdvice {
		return &RecordAdvice{Name: "m", Recommendation: "reject", Strength: "weak", ModeStrength: "strong", Origin: OriginAdvisor, Advisor: kid("adv")}
	}
	cases := map[string]func(*Record){
		"why too long":       func(r *Record) { r.Why = strings.Repeat("a", MaxWhy+1) },
		"why control":        func(r *Record) { r.Why = "a\tb" },
		"neither":            func(r *Record) { r.NoAdvice = "" },
		"unknown reason":     func(r *Record) { r.NoAdvice = "because" },
		"both":               func(r *Record) { r.Advice = advice() },
		"bad recommendation": func(r *Record) { r.NoAdvice, r.Advice = "", advice(); r.Advice.Recommendation = "maybe" },
		"bad origin":         func(r *Record) { r.NoAdvice, r.Advice = "", advice(); r.Advice.Origin = "worker" },
	}
	for name, mutate := range cases {
		r := good()
		mutate(r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := good()
	r.NoAdvice, r.Advice = "", advice()
	if err := r.Validate(); err != nil {
		t.Errorf("advice: %v", err)
	}
}

// A record names the output only when the request is done (ADR 0057).
func TestRecordOutputRules(t *testing.T) {
	exit := 0
	good := func() *Record {
		return &Record{Env: "prod", Seq: 1, ID: "prod:1", Request: h("5"), Command: "ls", Mode: ModeRead,
			Unhide: []string{}, Expose: []string{}, Requester: kid("req"), User: h("a"), DecidedBy: []KeyID{kid("dev")},
			NoAdvice: NoAdviceFailed, Status: StatusDone, Exit: &exit, OutputBytes: 3,
			Stdout: &BlobRef{Blob: h("d"), Bytes: 3}, Org: ref()}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Record){
		"bad hash":      func(r *Record) { r.Stdout.Blob = "sha256:x" },
		"negative size": func(r *Record) { r.Stderr = &BlobRef{Blob: h("e"), Bytes: -1} },
		"withheld":      func(r *Record) { r.Status = StatusWithheld },
		"declined":      func(r *Record) { r.Status, r.Exit = StatusDeclined, nil },
	}
	for name, mutate := range cases {
		r := good()
		mutate(r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The reason of the agent is optional (ADR 0026). It can be empty, and it has a limit.
func TestWhyIsOptional(t *testing.T) {
	r := goodRequest()
	r.Why = ""
	if _, err := Marshal(r); err != nil {
		t.Errorf("a request with no why: %v", err)
	}
	r.Why = strings.Repeat("é", MaxWhy)
	if _, err := Marshal(r); err != nil {
		t.Errorf("a request with %d characters: %v", MaxWhy, err)
	}
	rv := goodReview()
	rv.Why = ""
	if _, err := Marshal(rv); err != nil {
		t.Errorf("a review with no why: %v", err)
	}
	rv.Why = strings.Repeat("a", MaxWhy+1)
	if _, err := Marshal(rv); err == nil {
		t.Error("a review with a why that is too long")
	}
	rv.Why = "a\tb"
	if _, err := Marshal(rv); err == nil {
		t.Error("a review with a control character in why")
	}
}

func goodJob() *Job {
	return &Job{ID: "prod:42", Request: h("5"), Env: "prod", Org: ref(), Nonce: strings.Repeat("c2", 16),
		Command: "ls", Mode: ModeRead, Unhide: []string{}, Expose: []string{}, Why: "look",
		Facts: []Fact{{"rules", "classified", "yes"}}}
}

// The runner signs a job and an advisor signs the answer. Each is read strictly, and a bad value is refused.
func TestJobAndAdviceAnswer(t *testing.T) {
	k := testKey("signer")
	job := goodJob()
	env, err := SignMessage(job, k)
	if err != nil {
		t.Fatal(err)
	}
	var got Job
	if _, err := env.Open(&got, lookupFor(k)); err != nil {
		t.Fatal(err)
	}
	jh, err := env.Hash()
	if err != nil {
		t.Fatal(err)
	}
	ans := &AdviceAnswer{Job: jh, Advice: Advice{Name: "m", Recommendation: "accept", Strength: "strong", ModeCorrect: true, ModeStrength: "weak"}}
	aenv, err := SignMessage(ans, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aenv.Open(&AdviceAnswer{}, lookupFor(k)); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Job){
		"id of another env": func(j *Job) { j.ID = "dev:42" },
		"bad nonce":         func(j *Job) { j.Nonce = "x" },
		"bad mode":          func(j *Job) { j.Mode = "none" },
		"empty command":     func(j *Job) { j.Command = "" },
		"bad request hash":  func(j *Job) { j.Request = "sha256:zz" },
		"empty fact name":   func(j *Job) { j.Facts = []Fact{{"g", "", "v"}} },
	} {
		j := goodJob()
		mutate(j)
		if _, err := Marshal(j); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Marshal(&AdviceAnswer{Job: "sha256:zz", Advice: ans.Advice}); err == nil {
		t.Error("bad job hash accepted")
	}
	bad := ans.Advice
	bad.Recommendation = "maybe"
	if _, err := Marshal(&AdviceAnswer{Job: jh, Advice: bad}); err == nil {
		t.Error("bad advice accepted")
	}
}

func TestProgressRules(t *testing.T) {
	good := func() *Progress {
		return &Progress{Env: "prod", ID: "prod:1", Seq: 1, Stdout: "a\n", Org: ref()}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Progress){
		"seq 0":       func(p *Progress) { p.Seq = 0 },
		"bad id":      func(p *Progress) { p.ID = "" },
		"bad env":     func(p *Progress) { p.Env = "" },
		"long stdout": func(p *Progress) { p.Stdout = strings.Repeat("a", MaxProgressText+1) },
		"long stderr": func(p *Progress) { p.Stderr = strings.Repeat("a", MaxProgressText+1) },
	}
	for name, mutate := range cases {
		p := good()
		mutate(p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
