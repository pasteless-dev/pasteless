package approval

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/couldyou"
	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// requesterNames gives the names of the requesters in the user keyring on disk.
func requesterNames(t *testing.T, l *lab) []string {
	t.Helper()
	st, _ := store.Open(l.dataDir, true)
	id, err := store.LoadIdentity(st)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range id.User.Latest().Requesters {
		names = append(names, r.Name)
	}
	return names
}

// The user decides the name: the suggestion of the sandbox is on the screen, and typing replaces it.
func TestTheUserDecidesTheNameOfARequester(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	l.joinAs("agent chose this", func() {
		waitFor(t, "the suggestion", func() bool {
			s := l.screen()
			return strings.Contains(s, `join as "agent chose this"`) && strings.Contains(s, "Pasteless does not check it")
		})
		l.key("claude@myproject")
		l.key("enter")
	}, "claude@myproject")
	if got := requesterNames(t, l); len(got) != 1 || got[0] != "claude@myproject" {
		t.Errorf("names: %q", got)
	}
}

// A name that a requester has is refused, and the UI asks again. esc adds nothing.
func TestARequesterNameThatExistsIsRefused(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	l.join() // test sandbox
	l.reqDir = privateDir(t)
	l.joinAs("test sandbox", func() {
		waitFor(t, "the question", func() bool { return strings.Contains(l.screen(), "Your invitation was used") })
		l.key("enter") // the suggestion is the name of the first requester
		waitFor(t, "the refusal", func() bool {
			return strings.Contains(l.screen(), `a requester has the name "test sandbox" already`)
		})
		l.key("other sandbox")
		l.key("enter")
	}, "other sandbox")
	if got := requesterNames(t, l); len(got) != 2 {
		t.Errorf("names: %q", got)
	}
}

func TestEscAddsNoRequester(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	_, str := l.invite(InviteOptions{})
	done := make(chan int, 1)
	go func() {
		var out, errb bytes.Buffer
		done <- couldyou.Execute([]string{"--join", str, "--name", "x", "-t", "2"}, &out, &errb,
			couldyou.Config{Dir: l.reqDir, Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	}()
	waitFor(t, "the question", func() bool { return strings.Contains(l.screen(), "Your invitation was used") })
	l.key("esc")
	if code := <-done; code != couldyou.NoResult {
		t.Errorf("the join ended with %d", code)
	}
	if got := requesterNames(t, l); len(got) != 0 {
		t.Errorf("names: %q", got)
	}
}

// An expired requester keeps its name in the keyring. Its sandbox must join again with it.
func TestAnExpiredRequesterDoesNotKeepItsName(t *testing.T) {
	l := newLab(t)
	l.startWithRunner(l.options())
	l.join()
	d := l.driver()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.m.u.requesterNameError("test sandbox"); err == nil {
		t.Error("a requester that has not expired can have the name again")
	}
	d.m.u.o.Now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if err := d.m.u.requesterNameError("test sandbox"); err != nil {
		t.Errorf("an expired requester keeps its name: %v", err)
	}
	if err := d.m.u.requesterNameError(""); err == nil {
		t.Error("an empty name")
	}
	if err := d.m.u.requesterNameError("a\nb"); err == nil {
		t.Error("a name with a control character")
	}
	if err := d.m.u.requesterNameError(strings.Repeat("x", 65)); err == nil {
		t.Error("a name of 65 characters")
	}
}

// runInviteJoin runs `pasteless invite` with this input, and a requester that suggests a name. It
// returns the text that the program wrote.
func runInviteJoin(t *testing.T, l *lab, input, suggestion string) string {
	t.Helper()
	o := l.options()
	o.In = strings.NewReader(input)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunInvite(ctx, o, InviteOptions{}) }()
	waitFor(t, "the invite", func() bool { return strings.Contains(l.out.String(), "couldyou --join ") })
	text := l.out.String()
	str := strings.Fields(text[strings.Index(text, "couldyou --join ")+len("couldyou --join "):])[0]
	var out, errb bytes.Buffer
	couldyou.Execute([]string{"--join", str, "--name", suggestion, "-t", "3"}, &out, &errb,
		couldyou.Config{Dir: privateDir(t), Socket: l.paths.Requesters, Every: 20 * time.Millisecond})
	select {
	case err := <-done:
		if input == "" && (err == nil || !strings.Contains(err.Error(), "no answer")) {
			t.Errorf("no answer: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("pasteless invite did not stop")
	}
	return l.out.String()
}

func newInviteLab(t *testing.T) *lab {
	l := newLab(t)
	st, _ := store.Open(l.dataDir, true)
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := store.NewKeyPair()
	pub, x := k.PublicKeys()
	if err := id.AddLocalRunner("dev", pub, x, false); err != nil {
		t.Fatal(err)
	}
	return l
}

// `pasteless invite` reads the answer from its input: enter takes the suggestion, a name
// replaces it, and a name that exists is refused. With no answer, it adds nothing.
func TestRunInviteAsksForTheName(t *testing.T) {
	l := newInviteLab(t)
	out := runInviteJoin(t, l, "claude@app\n", "the agent chose this")
	if !strings.Contains(out, `wants to join as "the agent chose this"`) || !strings.Contains(out, "Pasteless does not check it") {
		t.Errorf("no question:\n%s", out)
	}
	if got := requesterNames(t, l); len(got) != 1 || got[0] != "claude@app" {
		t.Fatalf("names: %q\n%s", got, out)
	}

	l.out = &syncBuf{}
	out = runInviteJoin(t, l, "claude@app\nsecond\n", "x")
	if !strings.Contains(out, `a requester has the name "claude@app" already`) {
		t.Errorf("no refusal:\n%s", out)
	}
	// The keyring sorts the requesters by key, so the order of the names is not the order of the joins.
	if got := requesterNames(t, l); len(got) != 2 || !(got[0] == "second" || got[1] == "second") {
		t.Errorf("names: %q", got)
	}

	l.out = &syncBuf{}
	out = runInviteJoin(t, l, "", "third")
	if got := requesterNames(t, l); len(got) != 2 {
		t.Errorf("a requester was added with no answer: %q", got)
	}
}

// Only an admin of the organization can invite an advisor (ADR 0044). Alice is an admin, and she makes
// Bob the only admin: then her own device must refuse.
func TestOnlyAnAdminInvitesAnAdvisor(t *testing.T) {
	l := newInviteLab(t)
	st, _ := store.Open(l.dataDir, true)
	id, err := store.LoadIdentity(st)
	if err != nil {
		t.Fatal(err)
	}
	run := func() error {
		o := l.options()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- RunInvite(ctx, o, InviteOptions{Kind: "advisor"}) }()
		select {
		case err := <-done:
			return err
		case <-time.After(time.Second):
			return nil // it made an invite and waits for the join
		}
	}
	if err := run(); err != nil {
		t.Fatalf("an admin: %v", err)
	}
	bob := protocol.Hash("sha256:" + strings.Repeat("b", 64))
	v, err := id.Org.Propose(id.Device.Signer(), id.UserRef(),
		keyring.OrgChange{Add: "member", User: bob, Name: "bob", Roles: []string{"admin"}},
		keyring.OrgChange{Set: "roles", User: id.User.Pin(), Roles: []string{"sre"}})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(p protocol.Hash, version int) (*keyring.UserState, error) {
		if s := id.User.State(version); s != nil && p == id.User.Pin() {
			return s, nil
		}
		return nil, keyring.ErrUnknownUser
	}
	if err := id.Org.Append(v, lookup); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || !strings.Contains(err.Error(), "only an admin") {
		t.Errorf("a member who is not an admin: %v", err)
	}
}
