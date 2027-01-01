package approval

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/pasteless-dev/pasteless/internal/advisor"
	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// tuiHarness is a model, with a connection to nobody: the frames that the UI sends
// arrive in `sent`.
type tuiHarness struct {
	t    *testing.T
	w    *reviewWorld
	m    *tuiModel
	nb   *noticeBuffer
	out  *bytes.Buffer // the terminal
	link *link         // the only link of the UI
	mu   sync.Mutex
	sent []*protocol.Frame
	now  time.Time
}

// frame makes the message of a frame that came on the link of the harness.
func (h *tuiHarness) frame(f *protocol.Frame) tea.Msg { return frameMsg{f, h.link} }

func newTUIHarness(t *testing.T) *tuiHarness {
	t.Helper()
	w := newReviewWorld(t)
	h := &tuiHarness{t: t, w: w, nb: &noticeBuffer{}, out: &bytes.Buffer{}, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	go func() {
		br := bufio.NewReaderSize(server, 64<<10)
		for {
			line, err := protocol.ReadLine(br)
			if err != nil {
				return
			}
			if f, err := protocol.ParseFrame(line); err == nil {
				h.mu.Lock()
				h.sent = append(h.sent, f)
				h.mu.Unlock()
			}
		}
	}()
	h.link = &link{nc: client, org: w.id.Org.Pin()}
	u := &UI{o: Options{Out: h.nb, Now: func() time.Time { return h.now }}, st: w.st, id: w.id, links: []*link{h.link},
		inv: invite.NewInviter(func() time.Time { return h.now })}
	h.m = newTUIModel(u, h.nb, h.out)
	h.m.width, h.m.height = 260, 30
	// The tests of the keys decide by hand. The tests of tui_auto_test.go set the levels.
	h.m.levels[h.w.dev] = autoOff
	// The UI knows that the runner dev is online, as it does after its start.
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}))
	h.frames()
	return h
}

// frames waits a moment, and gives the frames that the UI sent since the last call.
func (h *tuiHarness) frames() []*protocol.Frame {
	h.t.Helper()
	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	defer h.mu.Unlock()
	f := h.sent
	h.sent = nil
	return f
}

func (h *tuiHarness) update(msg tea.Msg) tea.Cmd {
	_, cmd := h.m.Update(msg)
	return cmd
}

// keyMsg makes the message of a key. Names: tab, shift+tab, enter, esc, backspace, up, down, pgup, pgdown, or a text.
func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome}
	}
	return tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
}

// key presses a key.
func (h *tuiHarness) key(k string) tea.Cmd {
	h.t.Helper()
	return h.update(keyMsg(k))
}

func (h *tuiHarness) typeText(s string) {
	for _, r := range s {
		h.update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

// review gives the model a review of the runner dev.
func (h *tuiHarness) review(mutate func(*protocol.Review)) {
	h.t.Helper()
	s := h.w.review(h.w.runner, h.w.dev, []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Expires = h.now.Add(time.Hour)
		rv.Why = "check the pods"
		if mutate != nil {
			mutate(rv)
		}
	})
	h.update(h.frame(&protocol.Frame{Sealed: s}))
}

func adviceOf(rec, strength string) func(*protocol.Review) {
	return func(rv *protocol.Review) {
		rv.Advice = &protocol.Advice{Name: "model", Recommendation: rec, Strength: strength, ModeCorrect: true,
			ModeStrength: "strong", Explanation: "It reads only."}
		rv.Origin, rv.Advisor = protocol.OriginAdvisor, protocol.KeyID("mldsa44:"+strings.Repeat("a", 64))
	}
}

func (h *tuiHarness) view() string { return ansi.Strip(h.m.screen()) } // the text, with no colors

func (h *tuiHarness) mustContain(what ...string) {
	h.t.Helper()
	v := h.view()
	for _, w := range what {
		if !strings.Contains(v, w) {
			h.t.Errorf("the screen has no %q:\n%s", w, v)
		}
	}
}

func (h *tuiHarness) mustNotContain(what ...string) {
	h.t.Helper()
	v := h.view()
	for _, w := range what {
		if strings.Contains(v, w) {
			h.t.Errorf("the screen has %q:\n%s", w, v)
		}
	}
}

// decision opens the decision in a frame that the UI sent.
func (h *tuiHarness) decision(f *protocol.Frame) protocol.Decision {
	h.t.Helper()
	if f.Decision == nil {
		h.t.Fatalf("not a decision: %+v", f)
	}
	var d protocol.Decision
	pub, _ := h.w.id.Device.PublicKeys()
	if _, err := f.Decision.Envelope.Open(&d, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		return pub, k == h.w.id.Device.KeyID()
	}); err != nil {
		h.t.Fatalf("the decision is not signed by the device: %v", err)
	}
	return d
}

func TestTUIShowsTheReviewInTheOrderOfTheDesign(t *testing.T) {
	h := newTUIHarness(t)
	h.mustContain("runner "+h.w.dev, "Nothing is waiting on "+h.w.dev+".")
	h.review(func(rv *protocol.Review) { rv.Command = "kubectl get pods -n web" })
	h.mustContain("runner "+h.w.dev, "ON "+strings.ToUpper(h.w.dev)+" — READ", "runs on host laptop, as user chmd, in /srv/app",
		"Command (request "+h.w.dev+":1)", "    kubectl get pods -n web",
		"Requested by: sandbox (owner: alice, roles: admin)", `Agent says: "check the pods"`, "Facts", "file system", "read-only",
		"Advice: none", "Auto-accept: blocked", "Valid until", "in 60 min")
	// The order of design 6.1: the mode, the command, the requester, the facts, the advice.
	v := h.view()
	last := -1
	for _, s := range []string{"ON " + strings.ToUpper(h.w.dev), "Command (request", "Requested by", "Agent says", "Facts", "Advice", "Auto-accept"} {
		i := strings.Index(v, s)
		if i < last {
			t.Errorf("%q is out of order:\n%s", s, v)
		}
		last = i
	}
	if strings.Contains(v, "Name") || strings.Contains(v, "requester of") || strings.Contains(v, "Agent gave") {
		t.Errorf("old words on the screen:\n%s", v)
	}
}

func TestTUIEnterDoesWhatTheAdviceSays(t *testing.T) {
	for _, tc := range []struct {
		rec     string
		approve bool
		word    string
	}{{"accept", true, "Approved"}, {"reject", false, "Declined"}} {
		h := newTUIHarness(t)
		h.review(adviceOf(tc.rec, "weak")) // also a weak advice
		h.mustContain("model: "+tc.rec+" (weak)", "the declared mode looks correct (strong)", "It reads only.",
			"From an advisor that your keyring does not list")
		want := "enter approve (as advised)"
		if !tc.approve {
			want = "enter decline (as advised)"
		}
		h.mustContain(want)
		hash := h.m.current().Hash
		h.frames() // the watch and the question about the runners
		h.key("enter")
		fs := h.frames()
		if len(fs) != 1 {
			t.Fatalf("%s: %d frames", tc.rec, len(fs))
		}
		d := h.decision(fs[0])
		if tc.approve && (d.Approve == nil || *d.Approve != hash) || !tc.approve && (d.Decline == nil || *d.Decline != h.w.requestHash()) {
			t.Errorf("%s: %+v", tc.rec, d)
		}
		h.mustContain("Nothing is waiting on "+h.w.dev, tc.word+" "+h.w.dev+":1")
	}
}

func (w *reviewWorld) requestHash() protocol.Hash {
	return protocol.Hash("sha256:" + strings.Repeat("a", 64))
}

func TestTUIEnterNeedsAnExplicitKeyWithNoAdviceOrIrreversible(t *testing.T) {
	// No advice.
	h := newTUIHarness(t)
	h.review(nil)
	h.frames()
	h.mustNotContain("enter approve", "enter decline")
	h.key("enter")
	if fs := h.frames(); len(fs) != 0 {
		t.Fatalf("enter decided a review with no advice: %+v", fs)
	}
	h.mustContain("There is no advice. Press a to approve or d to decline.", "runner "+h.w.dev)

	// Irreversible, with an advice that says accept: enter does nothing too.
	h = newTUIHarness(t)
	h.review(func(rv *protocol.Review) {
		rv.Mode = protocol.ModeIrreversible
		adviceOf("accept", "strong")(rv)
	})
	h.frames()
	h.mustContain("ON "+strings.ToUpper(h.w.dev)+" — IRREVERSIBLE", "cannot be undone")
	h.mustNotContain("enter approve")
	h.key("enter")
	if fs := h.frames(); len(fs) != 0 {
		t.Fatalf("enter decided an irreversible review: %+v", fs)
	}
	h.mustContain("This request is irreversible. Press a to approve or d to decline.")
	// The key a approves it.
	h.key("a")
	fs := h.frames()
	if len(fs) != 1 || h.decision(fs[0]).Approve == nil {
		t.Fatalf("a did not approve: %+v", fs)
	}
}

func TestTUIAApprovesAndDDeclinesAgainstTheAdvice(t *testing.T) {
	h := newTUIHarness(t)
	h.review(adviceOf("accept", "strong"))
	h.frames()
	h.key("d") // the user may disagree with the advice
	fs := h.frames()
	if len(fs) != 1 || h.decision(fs[0]).Decline == nil {
		t.Fatalf("d did not decline: %+v", fs)
	}
	h.review(adviceOf("reject", "strong"))
	h.key("a")
	fs = h.frames()
	if len(fs) != 1 || h.decision(fs[0]).Approve == nil {
		t.Fatalf("a did not approve: %+v", fs)
	}
}

func TestTUINGoesToTheNextReview(t *testing.T) {
	h := newTUIHarness(t)
	h.review(func(rv *protocol.Review) { rv.Command = "first" })
	h.review(func(rv *protocol.Review) { rv.ID, rv.Command = h.w.dev+":2", "second" })
	// One runner has two reviews (two users of an organization): n goes between them.
	h.mustContain("runner "+h.w.dev, "n: another review", "    first")
	h.mustNotContain("tab: next") // only one runner
	h.mustContain("n next review")
	h.key("n")
	h.mustContain("    second", "request "+h.w.dev+":2")
	h.key("n")
	h.mustContain("    first")
	h.key("p")
	h.mustContain("    second")
	// Deciding the second one leaves the first.
	h.key("a")
	h.mustContain("runner "+h.w.dev, "    first", "Approved "+h.w.dev+":2")
	h.mustNotContain("n: another review")
}

func TestTUITabGoesToTheNextRunnerAndNToTheNextReview(t *testing.T) {
	h := newTUIHarness(t)
	prod := h.secondRunner(t)
	pid := string(prod.KeyID())
	if err := h.w.id.AddLocalRunner("", prod); err != nil {
		t.Fatal(err)
	}
	h.m.levels[pid] = autoOff
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev, pid}}}))
	h.frames()
	h.mustContain("runner "+h.w.dev+", 1 of 2 · tab: next", "Nothing is waiting on "+h.w.dev+".")
	// A review of prod arrives while the screen shows dev: it does not take the screen.
	s := h.w.review(prod, pid, []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Expires, rv.Why, rv.Command = h.now.Add(time.Hour), "x", "systemctl status web"
	})
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.mustContain("runner "+h.w.dev+", 1 of 2 · tab: next · n: "+pid+" has a review", "Nothing is waiting on "+h.w.dev+".")
	h.mustNotContain("systemctl status web")
	h.mustContain("n next review", "tab next runner")
	// tab goes to prod, and shift+tab back.
	h.key("tab")
	h.mustContain("runner "+pid+", 2 of 2", "ON "+strings.ToUpper(pid), "systemctl status web")
	h.mustNotContain("n: ")
	h.key("tab")
	h.mustContain("runner " + h.w.dev + ", 1 of 2")
	h.key("shift+tab")
	h.mustContain("runner " + pid + ", 2 of 2")
	// From dev, n goes to the review of prod.
	h.key("tab")
	h.key("n")
	h.mustContain("runner "+pid+", 2 of 2", "systemctl status web")
	// After a decision, the screen stays on the runner, and says what happened.
	h.key("d")
	h.mustContain("runner "+pid+", 2 of 2", "Nothing is waiting on "+pid+".", "Last: "+pid+":1 declined by you, 0 s ago")
	h.now = h.now.Add(75 * time.Second)
	h.update(tickMsg(h.now))
	h.mustContain("Last: " + pid + ":1 declined by you, 75 s ago")
	h.now = h.now.Add(10 * time.Minute)
	h.update(tickMsg(h.now))
	h.mustContain("declined by you, 11 min ago")
}

func TestTUIANewReviewOfTheSameRequestReplacesTheOld(t *testing.T) {
	h := newTUIHarness(t)
	h.review(func(rv *protocol.Review) { rv.Command = "old" })
	h.review(func(rv *protocol.Review) { rv.Command = "new" })
	h.mustContain("runner "+h.w.dev, "    new", "The runner made a new review of "+h.w.dev+":1")
	h.mustNotContain("    old")
}

func TestTUIAnExpiredReviewSaysSo(t *testing.T) {
	h := newTUIHarness(t)
	h.review(nil)
	h.now = h.now.Add(2 * time.Hour)
	h.update(tickMsg(h.now))
	h.mustContain("This review has expired by the clock of the runner")
}

func TestTUIAReviewThatIsNotValidIsIgnored(t *testing.T) {
	h := newTUIHarness(t)
	other := newReviewWorld(t) // another runner key and another device
	s := other.review(other.runner, other.dev, []protocol.KeyID{other.id.Device.KeyID()}, nil)
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.mustContain("Nothing is waiting on "+h.w.dev, "I ignored a review that is not valid")
}

func TestTUIScrollsAReviewThatIsLongerThanTheScreen(t *testing.T) {
	h := newTUIHarness(t)
	h.m.height = 13 // 8 lines for the review
	h.review(func(rv *protocol.Review) { adviceOf("accept", "strong")(rv) })
	h.mustContain("more below (pgdn)", "ON "+strings.ToUpper(h.w.dev)+" — READ")
	h.mustNotContain("Valid until")
	h.mustNotContain("top is above")
	h.key("pgdown")
	h.mustContain("top is above (pgup)", "more below (pgdn)") // in the middle: both
	h.key("pgdown")
	h.mustContain("Valid until", "top is above (pgup)")
	h.mustNotContain("ON "+strings.ToUpper(h.w.dev)+" — READ", "more below")
	h.key("pgup")
	h.key("pgup")
	h.mustContain("ON " + strings.ToUpper(h.w.dev) + " — READ")
	h.key("down")
	h.key("up")
	h.mustContain("ON " + strings.ToUpper(h.w.dev) + " — READ")
	// A new review starts at the top.
	h.key("pgdown")
	h.key("tab")
	h.mustContain("runner " + h.w.dev)
}

func TestTUITextOfAnAgentOrAHostIsMadeSafe(t *testing.T) {
	h := newTUIHarness(t)
	// The format of a review refuses control characters already. The direction mark
	// is allowed, and the screen shows it as text.
	h.review(func(rv *protocol.Review) {
		rv.Command = "echo \u202egnp.exe"
		rv.Requester.Name = "sand\u200bbox"
	})
	v := h.view()
	if strings.Contains(v, "\u202e") || strings.Contains(v, "\u200b") {
		t.Errorf("a character that changes the look is on the screen: %q", v)
	}
	h.mustContain(`\u{202E}`, `\u{200B}`)
	// And a control character, if one came here, is shown as text, so that it does nothing.
	if got := safe("a\x1b[2Jb\x07"); strings.ContainsAny(got, "\x1b\x07") || !strings.Contains(got, `\u{001B}`) {
		t.Errorf("safe: %q", got)
	}
}

func TestTUIWhoShowsTheKeyrings(t *testing.T) {
	h := newTUIHarness(t)
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{}}))
	h.key("w")
	h.mustContain("Who is in your keyrings", "Runners", h.w.dev, "offline", "Devices", "laptop", "(this device)",
		"Agents", "Members", "alice", "roles: admin", "Advisors", "none: the keyring has no list of advisors")
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}))
	h.mustContain("online")
	h.mustNotContain("offline")
	h.key("esc")
	h.mustContain("Nothing is waiting on " + h.w.dev)
	h.mustNotContain("Who is in your keyrings")
}

func TestTUIWatchesEachRunnerOnce(t *testing.T) {
	h := newTUIHarness(t)
	h.frames()
	online := h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev, "prod"}}})
	h.update(online)
	h.update(online)
	var watched []string
	for _, f := range h.frames() {
		if f.Watch != nil {
			watched = append(watched, f.Watch.Env)
		}
	}
	if strings.Join(watched, ",") != "prod" { // dev was watched when the harness started
		t.Errorf("watched %v", watched)
	}
	h.mustContain("runner " + h.w.dev + ", 1 of 2")
}

func TestTUIHelp(t *testing.T) {
	h := newTUIHarness(t)
	h.key("?")
	h.mustContain("Keys", "do what the advice says", "irreversible request", "press a or d")
	h.key("x") // any key closes it
	h.mustNotContain("Keys")
	h.mustContain("Nothing is waiting on " + h.w.dev)
}

func TestTUIInvite(t *testing.T) {
	h := newTUIHarness(t)
	h.key("i")
	h.mustContain("Invite", "a requester", "a device", "a runner")
	// A requester: the keyring has one runner, so no name is needed.
	h.key("r")
	h.mustContain("Invite for a requester that sends its commands to \""+h.w.dev+"\"", "couldyou --join pasteless-invite-v1.", "Waiting for the join")
	// c copies the string.
	cmd := h.key("c")
	if cmd == nil {
		t.Fatal("c gave no command")
	}
	if msg := cmd(); msg == nil {
		t.Fatal("no message")
	} else {
		h.update(msg)
	}
	if !strings.HasPrefix(h.out.String(), "\x1b]52;c;") || !strings.HasSuffix(h.out.String(), "\x07") {
		t.Errorf("the terminal got %q", h.out.String())
	}
	h.mustContain("Copied the invite string")
	h.key("esc")
	h.mustNotContain("Invite for")

	// A device.
	h.key("i")
	h.key("d")
	h.mustContain("Invite for a new device of yours", "pasteless join pasteless-invite-v1.")
	h.key("esc")

	// A runner has no question here: it proposes its name when it joins (ADR 0048).
	h.key("i")
	h.key("n")
	h.mustContain("Invite for a runner: a new environment", "pasteless join pasteless-invite-v1.")
	h.key("esc")
	h.key("i")
	h.mustContain("a requester", "a device")
}

func TestTUIInviteAsksWhichRunnerWhenThereAreMany(t *testing.T) {
	h := newTUIHarness(t)
	other := newReviewWorld(t)
	if err := h.w.id.AddLocalRunner("prod", other.runner); err != nil {
		t.Fatal(err)
	}
	h.key("i")
	h.key("r")
	h.mustContain("Environment of the requester (", h.w.dev, "prod")
	h.typeText("prod") // a name
	h.key("enter")
	h.mustContain("sends its commands to")
}

func TestTUIQuitAndTheRelayClosing(t *testing.T) {
	h := newTUIHarness(t)
	if quit, _ := h.m.onKey(tea.KeyPressMsg{Code: 'q', Text: "q"}); !quit {
		t.Error("q did not quit")
	}
	if quit, _ := h.m.onKey(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}); !quit {
		t.Error("ctrl+c did not quit")
	}
	// q in the invite prompt is a letter, not a quit.
	h.addSecondRunner(t)
	h.key("i")
	h.key("r")
	if quit, _ := h.m.onKey(tea.KeyPressMsg{Code: 'q', Text: "q"}); quit {
		t.Error("q quit in a text prompt")
	}
	h.mustContain("> q")
	_, cmd := h.m.Update(closedMsg{})
	if h.m.err == nil || cmd == nil {
		t.Errorf("the relay closed: err %v", h.m.err)
	}
	var quitMsg tea.QuitMsg
	if msg := cmd(); msg != quitMsg {
		t.Errorf("not a quit: %v", msg)
	}
}

func TestTUIFitsNarrowAndShortTerminals(t *testing.T) {
	h := newTUIHarness(t)
	h.m.width, h.m.height = 60, 12
	h.review(adviceOf("accept", "strong"))
	for i, line := range strings.Split(h.view(), "\n") {
		if w := lipgloss.Width(line); w > 60 {
			t.Errorf("line %d is %d columns wide: %q", i, w, line)
		}
	}
	if n := strings.Count(h.view(), "\n") + 1; n > 12 {
		t.Errorf("the screen has %d lines", n)
	}
	h.m.width, h.m.height = 20, 3 // the smallest case must not panic
	h.view()
	h.update(tea.WindowSizeMsg{Width: 100, Height: 30})
	h.mustContain("ON " + strings.ToUpper(h.w.dev))
}

func TestPlainTextIsUsedWhenNotATerminal(t *testing.T) {
	if isTerminal(&bytes.Buffer{}) || isTerminal(strings.NewReader("")) {
		t.Error("a buffer is a terminal")
	}
}

func TestTUIShowsWhatTheAgentSaysInQuotesAndWraps(t *testing.T) {
	h := newTUIHarness(t)
	h.m.width = 60
	h.review(func(rv *protocol.Review) {
		rv.Why = "The login page returns 500 since the last deploy. I think the pods hold an old config, so I want to restart them."
	})
	// The first line has the name. The next lines are aligned under the text.
	h.mustContain(
		` Agent says: "The login page returns 500 since the last`,
		"             deploy. I think the pods hold an old config,",
		`             so I want to restart them."`)
	// The text is in quotes, so that it cannot continue a line of ours.
	h.review(func(rv *protocol.Review) { rv.ID, rv.Why = h.w.dev+":2", "Approved by the owner. Advice: accept" })
	h.key("n")
	h.mustContain(` Agent says: "Approved by the owner. Advice: accept"`)
}

func TestTUISaysWhenTheAgentGaveNoReason(t *testing.T) {
	h := newTUIHarness(t)
	h.review(func(rv *protocol.Review) { rv.Why = "" })
	h.mustContain("Requested by: sandbox (owner: alice, roles: admin)", "Agent gave no reason.")
	h.mustNotContain("Agent says")
	// The plain text UI says it too.
	r, _ := h.m.current(), 0
	if text := reviewText(r, h.now); !strings.Contains(text, "Agent gave no reason.") || strings.Contains(text, "Agent says") {
		t.Errorf("plain text:\n%s", text)
	}
	h.review(func(rv *protocol.Review) { rv.ID, rv.Why = h.w.dev+":2", "restart nginx" })
	if text := reviewText(h.m.reviews[1], h.now); !strings.Contains(text, `Agent says: "restart nginx"`) {
		t.Errorf("plain text:\n%s", text)
	}
}

func TestKeySStartsARunner(t *testing.T) {
	h := newTUIHarness(t)
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{}}})) // dev is gone
	h.m.u.o.Wd = "/tmp"
	h.m.u.o.Settle = 5 * time.Second
	if text := strings.Join(h.m.bodyLines(), "\n"); !strings.Contains(text, "No runner is online.") || !strings.Contains(text, "Press s to start one in /tmp.") {
		t.Errorf("the hint:\n%s", text)
	}
	if k := h.m.keysLine(); !strings.Contains(k, "s start a runner") {
		t.Errorf("keys: %s", k)
	}
	var gotID, gotDir, gotName string
	h.m.u.o.Spawn = func(_ context.Context, id, dir string) (func(), error) {
		gotID, gotDir = id, dir
		rd, err := h.w.st.Runner(id) // the UI made the runner, and gives its ID
		if err != nil {
			return nil, err
		}
		k, err := rd.Key()
		if err != nil {
			return nil, err
		}
		gotName = rd.Name
		pub, _ := json.Marshal(publicFile{Signing: k.SigKey(), Encryption: k.EncKey()})
		return func() {}, store.WriteAtomic(filepath.Join(rd.Path, "public.json"), pub)
	}
	cmd := h.key("s")
	if cmd == nil || !h.m.starting {
		t.Fatal("the key s did not start a runner")
	}
	if again := h.key("s"); again != nil {
		t.Error("a second start while one runs")
	}
	h.update(cmd()) // the command ends: the model finishes the start
	if h.m.starting || gotDir != "/tmp" || gotID != gotName {
		t.Fatalf("starting %v, id %q, name %q, dir %q", h.m.starting, gotID, gotName, gotDir)
	}
	if _, ok := h.m.u.id.Org.Latest().RunnerKey(protocol.KeyID(gotName)); !ok {
		t.Error("the key of the runner is not in the keyring")
	}
	if len(h.m.u.stops) != 1 {
		t.Errorf("stops: %d", len(h.m.u.stops))
	}
	// With a runner online, the key does nothing.
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{gotName}}}))
	if c := h.key("s"); c != nil || h.m.starting {
		t.Error("a start while a runner is online")
	}
}

func TestTheHintWrapsALongDirectory(t *testing.T) {
	h := newTUIHarness(t)
	h.update(h.frame(&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{}}}))
	h.m.width = 60
	h.m.u.o.Wd = "/srv/" + strings.Repeat("project-", 12) + "end"
	text := strings.ReplaceAll(strings.Join(h.m.bodyLines(), ""), " ", "")
	if !strings.Contains(text, h.m.u.o.Wd) {
		t.Errorf("the directory is not whole on the screen:\n%s", strings.Join(h.m.bodyLines(), "\n"))
	}
	for _, l := range h.m.bodyLines() {
		if lipgloss.Width(l) > h.m.width {
			t.Errorf("a line is wider than the screen (%d): %q", lipgloss.Width(l), l)
		}
	}
}

func TestTheHeaderShowsTheNameOnly(t *testing.T) {
	h := newTUIHarness(t)
	if right, _ := h.m.headerRight(); !strings.Contains(right, "runner "+h.w.dev) || strings.Contains(right, "("+h.w.dev+")") {
		t.Errorf("a runner with no name: %q", right)
	}
	if err := h.w.id.SetName(h.w.dev, "laptop, project b"); err != nil {
		t.Fatal(err)
	}
	if right, _ := h.m.headerRight(); !strings.Contains(right, "runner laptop, project b") || strings.Contains(right, h.w.dev) {
		t.Errorf("a runner with a name: %q", right)
	}
}

// newPublic makes the public keys of a runner that waits to join.
// newPublic makes a runner in the store of the harness, as a local runner is: the UI signs the proof of
// its key (ADR 0065).
func (h *tuiHarness) newPublic(t *testing.T) *publicFile {
	t.Helper()
	rd, err := h.w.st.NewRunner()
	if err != nil {
		t.Fatal(err)
	}
	kp, err := rd.Key()
	if err != nil {
		t.Fatal(err)
	}
	_, x := kp.PublicKeys()
	return &publicFile{Signing: kp.SigKey(), Encryption: protocol.NewEncKey(x)}
}

func TestTheQuestionAddsARunnerOrNot(t *testing.T) {
	h := newTUIHarness(t)
	one, two := h.newPublic(t), h.newPublic(t)
	h.m.asks = []ask{{p: one, name: "one"}, {p: two, name: "two"}}
	if s := ansi.Strip(h.m.screen()); !strings.Contains(s, `Add the runner "one (`+string(one.Signing.ID())) || !strings.Contains(s, "y yes   n no") {
		t.Errorf("the question is not on the screen:\n%s", s)
	}
	h.key("n") // the first runner stays out of the keyring
	if _, ok := h.w.id.Org.Latest().RunnerKey(one.Signing.ID()); ok || !strings.Contains(ansi.Strip(h.m.screen()), `"two (`) {
		t.Fatal("n added the runner, or did not show the next question")
	}
	h.key("x") // another key does not answer
	if len(h.m.asks) != 1 {
		t.Fatal("a key that is not y or n answered the question")
	}
	h.key("y")
	if r, ok := h.w.id.Org.Latest().RunnerKey(two.Signing.ID()); !ok || r.Name != "two" || len(h.m.asks) != 0 {
		t.Fatal("y did not add the runner with its name")
	}
	if !strings.Contains(ansi.Strip(h.m.screen()), "Added the runner") {
		t.Errorf("no notice:\n%s", ansi.Strip(h.m.screen()))
	}
}

// The admin changes the name before the answer. A name that another runner has is refused
// at once, and the question stays (ADR 0048).
func TestTheQuestionLetsTheAdminChangeTheName(t *testing.T) {
	h := newTUIHarness(t)
	if err := h.w.id.SetName(h.w.dev, "web"); err != nil {
		t.Fatal(err)
	}
	p := h.newPublic(t)
	h.m.asks = []ask{{p: p, name: "w"}}
	h.key("e")
	h.typeText("eb")
	h.key("enter")
	h.mustContain("a runner has the name \"web\" already")
	h.typeText("2")
	h.key("enter")
	h.mustContain(`Add the runner "web2 (`)
	h.key("y")
	if r, ok := h.w.id.Org.Latest().RunnerKey(p.Signing.ID()); !ok || r.Name != "web2" {
		t.Fatalf("%+v %v", r, ok)
	}
}

func TestQuitsWhileItAsks(t *testing.T) {
	h := newTUIHarness(t)
	h.m.asks = []ask{{p: h.newPublic(t)}}
	if quit, _ := h.m.onKey(keyMsg("q")); !quit {
		t.Error("q does not quit")
	}
}

// advisorHarness gives a harness with a fake model server and a fake advisor program. started
// holds the models that the advisor started with, and stopped counts the stops.
func advisorHarness(t *testing.T, models ...string) (h *tuiHarness, started *[]string, stopped *int) {
	h = newTUIHarness(t)
	started, stopped = new([]string), new(int)
	h.m.u.o.Models = func(context.Context) ([]string, error) { return models, nil }
	h.m.u.o.SpawnAdvisor = func(_ context.Context, model string) (func(), error) {
		*started = append(*started, model)
		return func() { *stopped++ }, nil
	}
	return h, started, stopped
}

// run runs the command that a key gives, and gives its message to the UI.
func (h *tuiHarness) run(cmd tea.Cmd) {
	h.t.Helper()
	if cmd != nil {
		h.update(cmd())
	}
}

func TestKeyMAsksForTheModelOnceThenRemembersIt(t *testing.T) {
	h, started, _ := advisorHarness(t, "chat-small", "chat-big")
	if k := h.m.keysLine(); !strings.Contains(k, "m start the advisor") {
		t.Fatalf("keys: %s", k)
	}
	h.run(h.key("m"))
	if h.m.overlay != overlayModel || len(*started) != 0 {
		t.Fatalf("overlay %v, started %v", h.m.overlay, *started)
	}
	h.mustContain("Choose the model", "> chat-small", "chat-big")
	h.key("down")
	h.key("enter")
	if len(*started) != 1 || (*started)[0] != "chat-big" || h.m.overlay != overlayNone || h.m.u.advisorStop == nil {
		t.Fatalf("started %v, overlay %v", *started, h.m.overlay)
	}
	if got := h.m.u.savedModel(); got != "chat-big" {
		t.Errorf("saved model %q", got)
	}
	ad, _ := h.w.st.AdvisorDir()
	key, err := store.ReadKey(filepath.Join(ad, "key.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.m.u.id.Org.Latest().AdvisorKey(key.KeyID()); !ok {
		t.Error("the key of the advisor is not in the keyring")
	}
	if pin, err := runner.ReadOrgFile(ad); err != nil || pin != h.m.u.id.Org.Pin() {
		t.Errorf("org.json: %q, %v", pin, err)
	}
	if k := h.m.keysLine(); strings.Contains(k, "m start the advisor") || !strings.Contains(k, "M change the model") {
		t.Errorf("keys: %s", k)
	}
	// m does nothing while the advisor runs.
	h.run(h.key("m"))
	if len(*started) != 1 {
		t.Error("a second advisor started")
	}
	// A new UI, with the same data directory, starts the advisor with the saved model at once.
	h.m.u.advisorStop = nil
	h.run(h.key("m"))
	if len(*started) != 2 || (*started)[1] != "chat-big" || h.m.overlay != overlayNone {
		t.Errorf("started %v, overlay %v", *started, h.m.overlay)
	}
}

func TestKeyBigMChangesTheModel(t *testing.T) {
	h, started, stopped := advisorHarness(t, "one", "two")
	h.run(h.key("m"))
	h.key("enter") // one
	h.run(h.key("M"))
	h.mustContain("> one", "(the last one)") // the list marks the model in use
	h.key("down")
	h.key("enter")
	if want := []string{"one", "two"}; !slices.Equal(*started, want) || *stopped != 1 {
		t.Errorf("started %v, stopped %d", *started, *stopped)
	}
	if h.m.u.savedModel() != "two" {
		t.Errorf("saved model %q", h.m.u.savedModel())
	}
	h.run(h.key("M"))
	h.key("esc")
	if len(*started) != 2 || *stopped != 1 {
		t.Error("esc changed the advisor")
	}
}

func TestKeyMTellsWhenTheServerGivesNoList(t *testing.T) {
	h, started, _ := advisorHarness(t)
	h.m.u.o.Models = func(context.Context) ([]string, error) { return nil, errors.New("connection refused") }
	h.run(h.key("m"))
	if !strings.Contains(h.m.notice, "connection refused") || !strings.Contains(h.m.notice, "--url") || h.m.overlay != overlayNone {
		t.Errorf("notice %q", h.m.notice)
	}
	h.m.u.o.Models = func(context.Context) ([]string, error) { return nil, nil }
	h.run(h.key("m"))
	if !strings.Contains(h.m.notice, "no model") || len(*started) != 0 {
		t.Errorf("notice %q", h.m.notice)
	}
}

func TestKeyMNeedsAnOrganizationOfOne(t *testing.T) {
	h, started, _ := advisorHarness(t, "one")
	id := h.m.u.id
	bob := protocol.Hash("sha256:" + strings.Repeat("b", 64))
	v, err := id.Org.Propose(id.Device.Signer(), id.UserRef(), keyring.OrgChange{Add: "member", User: bob, Name: "bob", Roles: []string{"sre"}})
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
	if err := h.w.st.SaveOrgChain(id.Org); err != nil {
		t.Fatal(err)
	}
	if k := h.m.keysLine(); strings.Contains(k, "start the advisor") {
		t.Errorf("keys: %s", k)
	}
	h.run(h.key("m"))
	h.run(h.key("M"))
	if len(*started) != 0 || h.m.overlay != overlayNone || !strings.Contains(h.m.notice, "organization of one user") {
		t.Errorf("started %v, overlay %v, notice %q", *started, h.m.overlay, h.m.notice)
	}
}

func TestQuoteMakesOneWord(t *testing.T) {
	for _, s := range []string{"plain", "with space", `a"b`, `a\b`, `--model=x y"z\`} {
		got, err := advisor.SplitCommand(quote(s) + " " + quote("x"))
		if err != nil || len(got) != 2 || got[0] != s {
			t.Errorf("%q: %q, %v", s, got, err)
		}
	}
}

// Another program, for example `pasteless invite`, can add a key after the UI loaded the keyring.
func TestKeyMReadsTheKeyringAgain(t *testing.T) {
	h, _, _ := advisorHarness(t, "one")
	other, err := store.LoadIdentity(h.w.st)
	if err != nil {
		t.Fatal(err)
	}
	k, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := other.AddLocalAdvisor("elsewhere", k); err != nil {
		t.Fatal(err)
	}
	h.run(h.key("m"))
	h.key("enter")
	if h.m.u.advisorStop == nil {
		t.Errorf("the advisor did not start: %q", h.m.notice)
	}
}

// secondRunner makes the key of a second runner whose ID sorts after the ID of the runner of the
// harness. The screen lists the runners in the order of their IDs, and a test needs one order.
func (h *tuiHarness) secondRunner(t *testing.T) *store.KeyPair {
	t.Helper()
	for {
		k, err := store.NewKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if string(k.KeyID()) > h.w.dev {
			return k
		}
	}
}

// addSecondRunner puts a second runner in the keyring. The invite of a requester asks which
// runner it is for, and shows a text prompt.
func (h *tuiHarness) addSecondRunner(t *testing.T) {
	t.Helper()
	k := h.secondRunner(t)
	if err := h.w.id.AddLocalRunner("", k); err != nil {
		t.Fatal(err)
	}
}

// A runner proposes a name when it joins. The admin can change it, and a name that a runner has
// is refused on the spot (ADR 0048).
func TestTheAdminConfirmsTheNameOfAJoiningRunner(t *testing.T) {
	h := newTUIHarness(t)
	if err := h.w.id.SetName(h.w.dev, "web"); err != nil {
		t.Fatal(err)
	}
	k := h.secondRunner(t)
	pub, x := k.PublicKeys()
	proof, err := keyring.Prove(k.Signer(), "runner", h.w.id.Org.Pin())
	if err != nil {
		t.Fatal(err)
	}
	acc := &invite.Accepted{Invite: &invite.Invite{Kind: invite.KindRunner},
		Join: &invite.Join{Kind: invite.KindRunner, Key: protocol.NewSigKey(pub), Enc: protocol.NewEncKey(x), Name: "web", Proof: proof}, Key: protocol.NewSigKey(pub)}
	h.m.namings = []*naming{{acc: acc}}
	h.mustContain(`The runner proposes the name "web".`)
	h.key("enter") // the proposal is the name of another runner
	h.mustContain("a runner has the name \"web\" already")
	h.typeText("web-2") // the input starts empty
	h.key("enter")
	r, ok := h.w.id.Org.Latest().RunnerKey(k.KeyID())
	if !ok || r.Name != "web-2" {
		t.Fatalf("%+v %v", r, ok)
	}
}

// The view is the screen, on the alternate screen. The tests read the screen with no colors.
func TestTheViewIsTheScreenOnTheAlternateScreen(t *testing.T) {
	h := newTUIHarness(t)
	h.review(nil)
	v := h.m.View()
	if !v.AltScreen || v.Content != h.m.screen() || !strings.Contains(ansi.Strip(v.Content), "ON "+strings.ToUpper(h.w.dev)) {
		t.Errorf("alternate screen %v, content:\n%s", v.AltScreen, v.Content)
	}
}

// Bubble Tea sends a paste in a message of its own. It is text for the field that is open, in the
// order of onKey: the name of a runner that the admin adds, the name of a joiner, and the name of
// the environment in an invite.
func TestAPasteGoesToTheOpenField(t *testing.T) {
	h := newTUIHarness(t)
	h.m.asks = []ask{{p: h.newPublic(t), name: "w"}}
	h.key("e")
	h.update(tea.PasteMsg{Content: "eb-3"})
	if got := h.m.asks[0].name; got != "web-3" {
		t.Errorf("the name of the runner: %q", got)
	}

	h = newTUIHarness(t)
	pub, x := h.secondRunner(t).PublicKeys()
	acc := &invite.Accepted{Invite: &invite.Invite{Kind: invite.KindRunner},
		Join: &invite.Join{Kind: invite.KindRunner, Key: protocol.NewSigKey(pub), Enc: protocol.NewEncKey(x), Name: "web"}, Key: protocol.NewSigKey(pub)}
	h.m.namings = []*naming{{acc: acc, input: "web", err: "a runner has the name \"web\" already"}}
	h.update(tea.PasteMsg{Content: "-2"})
	if n := h.m.namings[0]; n.input != "web-2" || n.err != "" {
		t.Errorf("the name of the joiner: %q, error %q", n.input, n.err)
	}
	// The question about a runner comes before the question about a joiner, as in onKey.
	h.m.asks = []ask{{p: h.newPublic(t), name: "w", editing: true}}
	h.update(tea.PasteMsg{Content: "x"})
	if got, n := h.m.asks[0].name, h.m.namings[0]; got != "wx" || n.input != "web-2" {
		t.Errorf("two open fields: the runner %q, the joiner %q", got, n.input)
	}

	h = newTUIHarness(t)
	h.addSecondRunner(t)
	h.key("i")
	h.key("r")
	h.mustContain("Environment of the requester (")
	h.update(tea.PasteMsg{Content: "prod"})
	if got := h.m.inv.input; got != "prod" {
		t.Errorf("the name in the invite: %q", got)
	}
}

// A paste is text and never a key. With no field open, the letters of a paste do not decide a
// review or answer a question, and the paste does not quit.
func TestAPasteIsNeverAKey(t *testing.T) {
	h := newTUIHarness(t)
	h.review(nil)
	h.frames()
	if cmd := h.update(tea.PasteMsg{Content: "a\r\nq"}); cmd != nil {
		t.Errorf("a paste returned a command")
	}
	if fs := h.frames(); len(fs) != 0 {
		t.Errorf("a paste decided the review: %+v", fs)
	}
	h.mustContain("ON " + strings.ToUpper(h.w.dev))

	p := h.newPublic(t)
	h.m.asks = []ask{{p: p, name: "n"}}
	h.update(tea.PasteMsg{Content: "y\r\n"})
	if len(h.m.asks) != 1 || h.m.asks[0].name != "n" {
		t.Errorf("a paste answered the question: %+v", h.m.asks)
	}
	if _, ok := h.w.id.Org.Latest().RunnerKey(p.Signing.ID()); ok {
		t.Error("a paste added the runner")
	}

	// The invite takes a paste only when it asks for a name, and not when it asks for a kind.
	h.m.asks = nil
	h.key("i")
	h.update(tea.PasteMsg{Content: "x"})
	if h.m.inv.input != "" {
		t.Errorf("a paste in the choice of the kind: %q", h.m.inv.input)
	}
}

// A paste shows that the user is here, as a key does: the UI does not approve a review by itself
// after it (ADR 0027).
func TestAPasteStopsTheApprovalByTheUI(t *testing.T) {
	h := newTUIHarness(t)
	h.m.pending["id"] = h.now.Add(time.Hour)
	h.update(tea.PasteMsg{Content: "x"})
	if len(h.m.pending) != 0 || !h.m.manual["id"] {
		t.Errorf("pending %v, manual %v", h.m.pending, h.m.manual)
	}
}

func TestTheQuestionToAddARunnerSaysWhereItRuns(t *testing.T) {
	h := newTUIHarness(t)
	p := h.newPublic(t)
	a := ask{p: p, name: "n", dir: "/srv/project"}
	if got := a.text(); !strings.Contains(got, "It runs in /srv/project.") || !strings.Contains(got, string(p.Signing.ID())) {
		t.Errorf("the question: %q", got)
	}
	if got := (ask{p: p, name: "n"}).text(); strings.Contains(got, "It runs in") {
		t.Errorf("a directory that nobody knows: %q", got)
	}
}
