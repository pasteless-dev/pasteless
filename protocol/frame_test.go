package protocol

import (
	"strings"
	"testing"
	"time"
)

func sampleSigned(t *testing.T) Envelope {
	t.Helper()
	x := h("c")
	m := &Decision{Approve: &x, User: ref(), Org: ref(), At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, err := SignMessage(m, testKey("dev"))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sampleSealed(t *testing.T) *Sealed {
	t.Helper()
	s, err := Seal(SealedRequest, "prod", pubs(xkey("runner")), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func u(n uint64) *uint64 { return &n }

func allFrames(t *testing.T) map[string]*Frame {
	env := sampleSigned(t)
	pol := PolicyFrame{Env: "prod", Org: h("a"), Version: 3, Envelope: env}
	return map[string]*Frame{
		KindAuth:         {Auth: &AuthFrame{Envelope: env}},
		KindHello:        {Hello: &Hello{Protocol: []int{1}, Role: RoleRunner, Env: "prod"}},
		KindSealed:       {Sealed: sampleSealed(t), Ref: u(7), Conn: u(2)},
		KindDecision:     {Decision: &DecisionFrame{Env: "prod", Envelope: env}},
		KindJoin:         {Join: &JoinFrame{Pin: h("a"), Envelope: env}},
		KindPolicy:       {Policy: &pol},
		KindKeyrings:     {Keyrings: &KeyringsFrame{Pin: h("a"), From: 1, Versions: []Envelope{env, env}, Policies: []PolicyFrame{pol}}},
		KindWait:         {Wait: &WaitFrame{Env: "prod", ID: "prod:42", Seconds: 90}, Ref: u(1)},
		KindGet:          {Get: &GetFrame{Env: "prod", Blob: h("d")}, Ref: u(1)},
		KindKeyring:      {Keyring: &KeyringQuestion{Pin: h("a"), After: 0}, Ref: u(1)},
		KindWatch:        {Watch: &WatchFrame{Env: "prod"}, Ref: u(1)},
		KindProposal:     {Proposal: &ProposalFrame{Pin: h("a"), Proposal: `{"x":1}`}, Ref: u(1)},
		KindReject:       {Reject: &RejectFrame{Pin: h("a"), Envelope: env}},
		KindEnvironments: {Environments: &Empty{}, Ref: u(1)},
		KindOnline:       {Online: &OnlineFrame{Envs: []string{"a", "b"}}},
		KindError:        {Error: &ErrorFrame{Code: ErrOffline, Text: "environment offline"}},
	}
}

func TestFramesRoundTrip(t *testing.T) {
	for kind, f := range allFrames(t) {
		if f.Kind() != kind {
			t.Errorf("%s: kind %q", kind, f.Kind())
		}
		line, err := f.Line()
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		g, err := ParseFrame(line)
		if err != nil {
			t.Fatalf("%s: %v\n%s", kind, err, line)
		}
		line2, err := g.Line()
		if err != nil || string(line) != string(line2) {
			t.Errorf("%s: round trip differs:\n%s\n%s", kind, line, line2)
		}
	}
}

func TestEnvironmentsQuestionIsAnObject(t *testing.T) {
	line, _ := (&Frame{Environments: &Empty{}}).Line()
	if string(line) != `{"environments":{}}` {
		t.Fatalf("%s", line)
	}
}

func TestFrameRefusals(t *testing.T) {
	good := allFrames(t)
	two := *good[KindWatch]
	two.Error = good[KindError].Error
	for name, f := range map[string]*Frame{
		"no body":          {},
		"only a ref":       {Ref: u(1)},
		"two bodies":       &two,
		"bad wait id":      {Wait: &WaitFrame{Env: "prod", ID: "staging:1", Seconds: 5}},
		"wait forever":     {Wait: &WaitFrame{Env: "prod", ID: "prod:1", Seconds: 99999}},
		"wait zero":        {Wait: &WaitFrame{Env: "prod", ID: "prod:1", Seconds: 0}},
		"bad blob":         {Get: &GetFrame{Env: "prod", Blob: "x"}},
		"negative after":   {Keyring: &KeyringQuestion{Pin: h("a"), After: -1}},
		"bad error code":   {Error: &ErrorFrame{Code: "boom"}},
		"error newline":    {Error: &ErrorFrame{Code: ErrOffline, Text: "a\nb"}},
		"empty online":     {Online: &OnlineFrame{Envs: []string{""}}},
		"unsigned join":    {Join: &JoinFrame{Pin: h("a"), Envelope: Envelope{PayloadType: "t", Payload: ""}}},
		"join without pin": {Join: &JoinFrame{Envelope: sampleSigned(t)}},
		"policy v0":        {Policy: &PolicyFrame{Env: "prod", Org: h("a"), Version: 0, Envelope: sampleSigned(t)}},
		"keyrings from0":   {Keyrings: &KeyringsFrame{Pin: h("a"), From: 0}},
		"proposal no pin":  {Proposal: &ProposalFrame{}},
		"proposal too big": {Proposal: &ProposalFrame{Pin: h("a"), Proposal: strings.Repeat("a", MaxProposal+1)}},
		"reject no pin":    {Reject: &RejectFrame{Envelope: sampleSigned(t)}},
		"reject unsigned":  {Reject: &RejectFrame{Pin: h("a"), Envelope: Envelope{PayloadType: "t", Payload: ""}}},
	} {
		if _, err := f.Line(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseFrameStrict(t *testing.T) {
	for name, line := range map[string]string{
		"unknown body":      `{"nope":{}}`,
		"unknown field":     `{"watch":{"env":"prod","x":1}}`,
		"duplicate body":    `{"watch":{"env":"a"},"watch":{"env":"b"}}`,
		"two bodies":        `{"watch":{"env":"a"},"environments":{}}`,
		"negative ref":      `{"ref":-1,"environments":{}}`,
		"ref is text":       `{"ref":"1","environments":{}}`,
		"not an object":     `[]`,
		"environments null": `{"environments":null}`,
	} {
		if _, err := ParseFrame([]byte(line)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFrameTooLarge(t *testing.T) {
	env := sampleSigned(t)
	f := &Frame{Keyrings: &KeyringsFrame{Pin: h("a"), From: 1}}
	for len(f.Keyrings.Versions) < 400 {
		f.Keyrings.Versions = append(f.Keyrings.Versions, env)
	}
	if _, err := f.Line(); err != ErrLineTooLong {
		t.Fatalf("err = %v", err)
	}
}

func TestMaySend(t *testing.T) {
	fs := allFrames(t)
	req := &Frame{Sealed: sampleSealed(t)}
	rev, _ := Seal(SealedReview, "prod", pubs(xkey("dev")), []byte("m"))
	review := &Frame{Sealed: rev}
	hello := func(r Role) *Frame {
		x := &Hello{Protocol: []int{1}, Role: r}
		if r == RoleRunner {
			x.Env = "prod"
		}
		return &Frame{Hello: x}
	}
	job, _ := Seal(SealedAdviceRequest, "prod", pubs(xkey("adv")), []byte("m"))
	advice, _ := Seal(SealedAdvice, "prod", pubs(xkey("run")), []byte("m"))
	jobFrame, adviceFrame, ready := &Frame{Sealed: job}, &Frame{Sealed: advice}, &Frame{Ready: &Empty{}}
	type c struct {
		who  Role
		f    *Frame
		want bool
	}
	for i, k := range []c{
		// Advisors (ADR 0021): a runner sends jobs and an advisor sends advice, and nobody else sends either.
		{RoleRunner, jobFrame, true},
		{RoleRunner, adviceFrame, false},
		{RoleAdvisor, adviceFrame, true},
		{RoleAdvisor, jobFrame, false},
		{RoleAdvisor, req, false},
		{RoleAdvisor, review, false},
		{RoleAdvisor, ready, true},
		{RoleAdvisor, fs[KindKeyring], true}, // to refresh the organization keyring
		{RoleAdvisor, fs[KindDecision], false},
		{RoleAdvisor, fs[KindKeyrings], false},
		{RoleAdvisor, hello(RoleAdvisor), true},
		{RoleAdvisor, hello(RoleDevice), false},
		{RoleRequester, jobFrame, false},
		{RoleRequester, adviceFrame, false},
		{RoleRequester, ready, false},
		{RoleDevice, jobFrame, false},
		{RoleDevice, adviceFrame, false},
		{RoleDevice, ready, false},
		{RoleRunner, ready, false},
		{RoleRequester, req, true},
		{RoleRequester, review, false},
		{RoleRequester, fs[KindJoin], true},
		{RoleRequester, fs[KindWait], true},
		{RoleRequester, fs[KindGet], true},
		{RoleRequester, fs[KindKeyring], true},
		{RoleRequester, fs[KindEnvironments], true},
		{RoleRequester, fs[KindWatch], false},    // design 4.6: refused from a requester
		{RoleRequester, fs[KindDecision], false}, // an agent cannot decide
		{RoleRequester, fs[KindKeyrings], false},
		{RoleRequester, fs[KindPolicy], false},
		{RoleRequester, fs[KindOnline], false},
		{RoleRequester, hello(RoleRequester), true},
		{RoleRequester, hello(RoleRunner), false}, // the role must be the role of the socket
		{RoleRequester, hello(RoleDevice), false},
		{RoleRunner, review, true},
		{RoleRunner, req, false},
		{RoleRunner, fs[KindDecision], false},
		{RoleRunner, fs[KindWatch], false},
		{RoleRunner, fs[KindKeyrings], true},
		{RoleRunner, hello(RoleRunner), true},
		{RoleRunner, hello(RoleDevice), false},
		{RoleDevice, fs[KindDecision], true},
		{RoleDevice, fs[KindWatch], true},
		{RoleDevice, fs[KindProposal], true},
		{RoleDevice, fs[KindReject], true},
		{RoleRequester, fs[KindProposal], false},
		{RoleRequester, fs[KindReject], false},
		{RoleRunner, fs[KindProposal], false},
		{RoleRunner, fs[KindReject], false},
		{RoleAdvisor, fs[KindProposal], false},
		{RoleAdvisor, fs[KindReject], false},
		{RoleDevice, req, false},
		{RoleDevice, review, false},
		{RoleDevice, fs[KindOnline], false},
		{RoleDevice, hello(RoleDevice), true},
	} {
		if got := k.f.MaySend(k.who); got != k.want {
			t.Errorf("case %d: %s may send %s: %v, want %v", i, k.who, k.f.Kind(), got, k.want)
		}
	}
	// No role may send an `online` frame, an `auth` frame (a relay has no use for it), or a frame with no body.
	for _, r := range []Role{RoleRequester, RoleRunner, RoleDevice} {
		if fs[KindOnline].MaySend(r) || fs[KindAuth].MaySend(r) || (&Frame{}).MaySend(r) {
			t.Errorf("%s", r)
		}
	}
}

func FuzzParseFrame(f *testing.F) {
	for _, fr := range allFramesForFuzz() {
		line, _ := fr.Line()
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := ParseFrame(b)
		if err != nil {
			return
		}
		// What we read, we can write, and read again.
		line, err := fr.Line()
		if err != nil {
			t.Fatalf("read but cannot write: %v", err)
		}
		if _, err := ParseFrame(line); err != nil {
			t.Fatal(err)
		}
		for _, r := range []Role{RoleRequester, RoleRunner, RoleDevice} {
			_ = fr.MaySend(r)
		}
	})
}

func allFramesForFuzz() []*Frame {
	env := func() Envelope {
		x := h("c")
		e, _ := SignMessage(&Decision{Approve: &x, User: ref(), Org: ref(), At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, testKey("dev"))
		return e
	}()
	return []*Frame{
		{Environments: &Empty{}, Ref: u(1)},
		{Wait: &WaitFrame{Env: "prod", ID: "prod:1", Seconds: 5}},
		{Decision: &DecisionFrame{Env: "prod", Envelope: env}},
		{Error: &ErrorFrame{Code: ErrPending}},
	}
}

func TestErrorCodesOfADR0012(t *testing.T) {
	for _, code := range []string{ErrBadRequest, ErrBadSignature, ErrUnknownKey,
		ErrNotMember, ErrUnknownID, ErrLoginExpired, ErrBlocked} {
		line := []byte(`{"error":{"code":"` + code + `","text":"x"}}`)
		f, err := ParseFrame(line)
		if err != nil {
			t.Errorf("%s: %v", code, err)
			continue
		}
		if !f.MaySend(RoleRunner) {
			t.Errorf("%s: a runner must be able to send it", code)
		}
	}
	if _, err := ParseFrame([]byte(`{"error":{"code":"nope","text":"x"}}`)); err == nil {
		t.Error("unknown code accepted")
	}
}

func TestChainFramesSplitAndKeepTheOrder(t *testing.T) {
	// Versions of about 100 KB each: three of them do not fit in one line.
	big := strings.Repeat("x", 70000)
	var envs []Envelope
	for i := 0; i < 5; i++ {
		e := Sign("application/test", []byte(big), testKey("chain"+string(rune('a'+i))))
		envs = append(envs, e)
	}
	pin := Hash("sha256:" + strings.Repeat("a", 64))
	frames := ChainFrames(pin, 3, envs)
	if len(frames) < 2 {
		t.Fatalf("%d frames", len(frames))
	}
	next, total := 3, 0
	for _, f := range frames {
		if f.Keyrings.From != next || f.Keyrings.Pin != pin {
			t.Fatalf("from %d, want %d", f.Keyrings.From, next)
		}
		if _, err := f.Line(); err != nil {
			t.Fatalf("a frame does not fit: %v", err)
		}
		next += len(f.Keyrings.Versions)
		total += len(f.Keyrings.Versions)
	}
	if total != 5 {
		t.Errorf("%d versions in the frames, want 5", total)
	}
	if got := ChainFrames(pin, 1, nil); len(got) != 0 {
		t.Errorf("no versions: %d frames", len(got))
	}
}
