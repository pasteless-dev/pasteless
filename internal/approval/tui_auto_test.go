package approval

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// decisions gives the decisions among the frames that the UI sent.
func (h *tuiHarness) decisions() []protocol.Decision {
	var out []protocol.Decision
	for _, f := range h.frames() {
		if f.Decision != nil {
			out = append(out, h.decision(f))
		}
	}
	return out
}

// advance moves the clock, and gives the model a tick of the pause.
func (h *tuiHarness) advance(d time.Duration) {
	h.now = h.now.Add(d)
	h.update(autoTickMsg(h.now))
}

func (h *tuiHarness) level(env string, l autoLevel) { h.m.levels[env] = l }

func advice(rec, strength string, modeCorrect bool, modeStrength string) func(*protocol.Review) {
	return func(rv *protocol.Review) {
		rv.Advice = &protocol.Advice{Name: "model", Recommendation: rec, Strength: strength, ModeCorrect: modeCorrect,
			ModeStrength: modeStrength, Explanation: "x"}
		rv.Origin, rv.Advisor = protocol.OriginAdvisor, protocol.KeyID("mldsa44:"+strings.Repeat("a", 64))
	}
}

func allowed(rv *protocol.Review) { rv.AutoAcceptable, rv.Blockers = true, []string{} }

func TestAutoStartsOff(t *testing.T) {
	h := newTUIHarness(t)
	delete(h.m.levels, h.w.dev) // the default of the UI
	h.frames()
	h.mustContain("runner "+h.w.dev, h.w.dev+" · Auto-follow advice: off", "cycle with +/-")
	h.review(advice("reject", "strong", true, "strong"))
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("decided at the start level: %+v", ds)
	}
}

func TestAutoDeclinesAtStrongReject(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoDeny)
	h.frames()
	h.mustContain("runner "+h.w.dev, h.w.dev+" · Auto-follow advice: strong reject", "cycle with +/-")
	h.frames()
	// A strong reject is declined at once, in any mode, and a weak one is not.
	h.review(func(rv *protocol.Review) {
		advice("reject", "strong", true, "strong")(rv)
		rv.Mode = protocol.ModeIrreversible
	})
	ds := h.decisions()
	if len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("a strong reject was not declined: %+v", ds)
	}
	h.mustContain("Nothing is waiting on "+h.w.dev, `Declined `+h.w.dev+`:1 "kubectl get pods" by advice`)
	h.key("l")
	h.mustContain("Decisions by advice", h.w.dev+":1", "declined", "advice reject, strong")
	h.key("esc")
	h.review(func(rv *protocol.Review) { advice("reject", "weak", true, "strong")(rv) })
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("a weak reject was decided: %+v", ds)
	}
	h.mustContain("runner "+h.w.dev, "Auto: waits for you — the advice is weak")
}

func TestAutoOffWaitsForTheUser(t *testing.T) {
	h := newTUIHarness(t)
	h.frames()
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}})
	h.frames()
	h.mustContain("Auto-follow advice: off")
	h.review(advice("reject", "strong", true, "strong"))
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("decided with the level off: %+v", ds)
	}
	h.mustContain("Auto: waits for you — following advice is off for " + h.w.dev + " (press + to turn it on)")
	// + turns strong reject on, and the review that waits is declined at once.
	h.key("+")
	ds := h.decisions()
	if len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("+ did not decline the review that waits: %+v", ds)
	}
	h.mustContain("Auto-follow advice: strong reject", "Nothing is waiting on "+h.w.dev)
}

func TestAutoApprovalWaitsThePauseAndThenApproves(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.mustContain("Approving "+h.w.dev+":1 in 3 s — press space to decide yourself (any key works)",
		"Auto: approving in 3 s (press space to decide yourself)")
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved before the pause: %+v", ds)
	}
	h.advance(1 * time.Second)
	h.mustContain("Approving " + h.w.dev + ":1 in 2 s")
	h.advance(1500 * time.Millisecond)
	h.mustContain("Approving " + h.w.dev + ":1 in 1 s")
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved during the pause: %+v", ds)
	}
	h.advance(600 * time.Millisecond)
	ds := h.decisions()
	if len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf("not approved after the pause: %+v", ds)
	}
	h.mustContain("Nothing is waiting on "+h.w.dev, `Approved `+h.w.dev+`:1 "kubectl get pods" by advice (accept, strong · model)`)
	h.mustNotContain("Approving " + h.w.dev)
	h.key("l")
	h.mustContain(h.w.dev+":1", "approved", "read")
}

func TestAnyKeyStopsTheApproval(t *testing.T) {
	for _, k := range []string{" ", "x", "tab", "esc"} {
		h := newTUIHarness(t)
		h.level(h.w.dev, autoAcceptRead)
		h.frames()
		h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
		h.mustContain("press space to decide yourself")
		h.key(k)
		h.mustContain("Stopped. Decide this review yourself.", "Auto: you took over this review")
		h.mustNotContain("Approving " + h.w.dev)
		h.advance(10 * time.Second)
		if ds := h.decisions(); len(ds) != 0 {
			t.Fatalf("key %q: approved after the user took over: %+v", k, ds)
		}
		// The user decides, with the keys as always.
		h.key("a")
		if ds := h.decisions(); len(ds) != 1 || ds[0].Approve == nil {
			t.Fatalf("key %q: a did not approve", k)
		}
	}
	// A key that is a command still does its work: d declines at once.
	h := newTUIHarness(t)
	h.level(h.w.dev, autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.key("d")
	if ds := h.decisions(); len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("d during the pause: %+v", ds)
	}
}

func TestMinusStopsAnApprovalAtOnce(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.key("-")
	h.mustContain("Auto-follow advice: strong reject")
	h.mustNotContain("Approving " + h.w.dev)
	h.advance(10 * time.Second)
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved after -: %+v", ds)
	}
}

func TestAutoWriteIsOneStep(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoAcceptRead)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}})
	h.frames()
	h.review(func(rv *protocol.Review) {
		advice("accept", "strong", true, "strong")(rv)
		allowed(rv)
		rv.Mode = protocol.ModeWrite
	})
	h.mustContain("Auto: waits for you — following strong accepts on writes is off for " + h.w.dev + " (press +)")
	// One press turns it on, and the pause starts.
	h.key("+")
	h.mustContain("Approving " + h.w.dev + ":1 in 3 s")
	h.mustNotContain("no diff")
	if h.m.levelOf(h.w.dev) != autoAcceptWrite {
		t.Fatal("one press of + did not set the highest level")
	}
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved before the pause: %+v", ds)
	}
	// The pause is the second chance: a key stops it.
	h.key(" ")
	h.mustContain("Stopped. Decide this review yourself.")
	h.advance(10 * time.Second)
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved after the user took over: %+v", ds)
	}
	// Without a key, the write is approved after the pause.
	h.review(func(rv *protocol.Review) {
		advice("accept", "strong", true, "strong")(rv)
		allowed(rv)
		rv.ID, rv.Mode = h.w.dev+":2", protocol.ModeWrite
	})
	h.advance(4 * time.Second)
	if ds := h.decisions(); len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf("the write was not approved: %+v", ds)
	}
	// Going down is one key too.
	h.key("-")
	h.mustContain("Automatic advice changed on "+h.w.dev+".", "strong accept on readonly commands")
	// The ends stop: + at the highest level, and - at "nothing", change nothing.
	h.key("+")
	h.key("+")
	if h.m.levelOf(h.w.dev) != autoAcceptWrite {
		t.Error("+ went past the highest level")
	}
	h.level(h.w.dev, autoOff)
	h.key("-")
	if h.m.levelOf(h.w.dev) != autoOff {
		t.Error("- from nothing changed the level")
	}
}

func TestAutoNeverApprovesIrreversibleOrWhatTheFactsBlock(t *testing.T) {
	cases := map[string]func(*protocol.Review){
		"irreversible": func(rv *protocol.Review) { rv.Mode = protocol.ModeIrreversible },
		"a fact blocks": func(rv *protocol.Review) {
			rv.AutoAcceptable, rv.Blockers = false, []string{"the command is on the always-ask list (sudo)"}
		},
		"mode in doubt": func(rv *protocol.Review) { advice("accept", "strong", true, "weak")(rv) },
		"weak accept":   func(rv *protocol.Review) { advice("accept", "weak", true, "strong")(rv) },
		"no advice":     func(rv *protocol.Review) { rv.Advice, rv.Origin, rv.Advisor = nil, "", "" },
		"expired":       func(rv *protocol.Review) { rv.Expires = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) },
	}
	for name, mutate := range cases {
		h := newTUIHarness(t)
		h.level(h.w.dev, autoAcceptWrite)
		h.frames()
		h.review(func(rv *protocol.Review) {
			advice("accept", "strong", true, "strong")(rv)
			allowed(rv)
			mutate(rv)
		})
		h.advance(10 * time.Second)
		if ds := h.decisions(); len(ds) != 0 {
			t.Errorf("%s: approved: %+v", name, ds)
		}
		h.mustNotContain("Approving " + h.w.dev)
	}
	// The reasons are on the screen.
	h := newTUIHarness(t)
	h.level(h.w.dev, autoAcceptWrite)
	h.review(func(rv *protocol.Review) {
		advice("accept", "strong", true, "strong")(rv)
		rv.AutoAcceptable, rv.Blockers = false, []string{"exposes a device"}
	})
	h.mustContain("Auto: waits for you — a fact blocks it: exposes a device")
	// A strong reject of an irreversible request is declined: a decline cannot run anything.
	h = newTUIHarness(t)
	h.level(h.w.dev, autoDeny)
	h.frames()
	h.review(func(rv *protocol.Review) {
		advice("reject", "strong", true, "strong")(rv)
		rv.Mode = protocol.ModeIrreversible
	})
	if ds := h.decisions(); len(ds) != 1 || ds[0].Decline == nil {
		t.Errorf("irreversible strong reject: %+v", ds)
	}
}

func TestAutoLevelsAreForEachRunner(t *testing.T) {
	h := newTUIHarness(t)
	prod := h.secondRunner(t)
	pid := string(prod.KeyID())
	pub, x := prod.PublicKeys()
	if err := h.w.id.AddLocalRunner("", pub, x); err != nil {
		t.Fatal(err)
	}
	h.level(h.w.dev, autoAcceptRead)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev, pid}}}})
	h.frames()
	// The screen shows dev, and the status line is about dev only.
	h.mustContain("runner "+h.w.dev+", 1 of 2", "Auto-follow advice: strong reject, strong accept on readonly commands")
	h.mustNotContain(pid + " accepts")
	// A strong accept on prod waits: prod has the default level.
	s := h.w.review(prod, pid, []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Expires = h.now.Add(time.Hour)
		rv.Why = "x"
		advice("accept", "strong", true, "strong")(rv)
		allowed(rv)
	})
	h.update(frameMsg{&protocol.Frame{Sealed: s}})
	h.advance(10 * time.Second)
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf(pid+" followed the level of "+h.w.dev+": %+v", ds)
	}
	// On prod, the status line is about prod, and the header says that dev accepts.
	h.key("n")
	h.mustContain("runner "+pid+", 2 of 2", "ON "+strings.ToUpper(pid), pid+" · Auto-follow advice: off", "cycle with +/-",
		h.w.dev+" accepts reads", "Auto: waits for you — following strong accepts is off for "+pid+" (press +)")
	// + changes prod, and not dev. Two steps go from off to accepting reads.
	h.key("+")
	h.key("+")
	h.mustContain("Approving "+pid+":1", h.w.dev+" accepts reads")
	if h.m.levelOf(h.w.dev) != autoAcceptRead {
		t.Error(h.w.dev + " changed")
	}
	h.advance(4 * time.Second)
	if ds := h.decisions(); len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf(pid+" was not approved: %+v", ds)
	}
	// With nothing waiting, tab chooses the runner that the keys change.
	h.mustContain("Nothing is waiting on "+pid+".", "Last: "+pid+":1 approved by advice")
	h.key("tab")
	h.mustContain("runner "+h.w.dev+", 1 of 2", pid+" accepts reads")
	h.key("-")
	h.key("-")
	if h.m.levelOf(h.w.dev) != autoOff || h.m.levelOf(pid) != autoAcceptRead {
		t.Errorf("- changed the wrong runner: %v", h.m.levels)
	}
	h.mustContain("Auto-follow advice: off", pid+" accepts reads")
}

func TestAutoKeysAreTextInAPrompt(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoOff)
	h.addSecondRunner(t)
	h.key("i")
	h.key("r") // with two runners, the invite of a requester asks which one
	h.typeText("web2+-")
	h.mustContain("> web2+-")
	if h.m.levelOf(h.w.dev) != autoOff {
		t.Error("a key of the level changed it in a prompt")
	}
}

func TestSettingsLineAtEachLevel(t *testing.T) {
	h := newTUIHarness(t)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{h.w.dev}}}})
	h.frames()
	for lvl, want := range map[autoLevel]string{
		autoOff:         "Auto-follow advice: off",
		autoDeny:        "Auto-follow advice: strong reject  ",
		autoAcceptRead:  "Auto-follow advice: strong reject, strong accept on readonly commands",
		autoAcceptWrite: "Auto-follow advice: strong reject, strong accept on reversible commands",
	} {
		h.level(h.w.dev, lvl)
		h.mustContain(want)
	}
	// The line above the line of the keys is always this line, and it fills the width.
	lines := strings.Split(h.view(), "\n")
	if !strings.Contains(lines[len(lines)-3], "Auto-follow advice") || lipgloss.Width(lines[len(lines)-3]) != h.m.width {
		t.Errorf("the settings line is not above the keys:\n%s", h.view())
	}
}

// A strong "the declared mode is wrong" declines the request, also when the advice is weak
// or says accept (design 6.3). A weak doubt about the mode does not.
func TestAutoDeclinesAStrongWrongMode(t *testing.T) {
	h := newTUIHarness(t)
	h.level(h.w.dev, autoDeny)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "weak", false, "strong")(rv) })
	if ds := h.decisions(); len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("a strong wrong mode: %+v", ds)
	}
	h.review(func(rv *protocol.Review) { advice("accept", "strong", false, "weak")(rv) })
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("a weak doubt about the mode: %+v", ds)
	}
	// With the level off, it waits, and the line says why.
	h = newTUIHarness(t)
	h.review(func(rv *protocol.Review) { advice("accept", "weak", false, "strong")(rv) })
	h.mustContain("Auto: waits for you — following advice is off for " + h.w.dev + " (press + to turn it on)")
}
