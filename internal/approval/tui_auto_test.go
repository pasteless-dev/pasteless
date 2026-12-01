package approval

import (
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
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
		rv.Origin = protocol.OriginCommand
	}
}

func allowed(rv *protocol.Review) { rv.AutoAcceptable, rv.Blockers = true, []string{} }

func TestAutoStartsOnDenyAlways(t *testing.T) {
	h := newTUIHarness(t)
	delete(h.m.levels, "dev") // the default of the UI
	h.frames()
	h.mustContain("runner dev", "Follow strong advice: deny always", "[0 off  1 deny  2 +read  3 +write]")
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
	h.mustContain("Nothing is waiting on dev", `Declined dev:1 "kubectl get pods" by advice`)
	h.key("l")
	h.mustContain("Decisions by advice", "dev:1", "declined", "advice reject, strong")
	h.key("esc")
	h.review(func(rv *protocol.Review) { advice("reject", "weak", true, "strong")(rv) })
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("a weak reject was decided: %+v", ds)
	}
	h.mustContain("runner dev", "Auto: waits for you — the advice is weak")
}

func TestAutoOffWaitsForTheUser(t *testing.T) {
	h := newTUIHarness(t)
	h.frames()
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev"}}}})
	h.frames()
	h.mustContain("Follow strong advice: off")
	h.review(advice("reject", "strong", true, "strong"))
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("decided with the level off: %+v", ds)
	}
	h.mustContain("Auto: waits for you — following strong advice is off for dev (press 1 to deny)")
	// 1 turns deny on, and the review that waits is declined at once.
	h.key("1")
	ds := h.decisions()
	if len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("1 did not decline the review that waits: %+v", ds)
	}
	h.mustContain("Follow strong advice: deny always", "Nothing is waiting on dev")
}

func TestAutoApprovalWaitsThePauseAndThenApproves(t *testing.T) {
	h := newTUIHarness(t)
	h.level("dev", autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.mustContain("Approving dev:1 in 3 s — press space to decide yourself (any key works)",
		"Auto: approving in 3 s (press space to decide yourself)")
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved before the pause: %+v", ds)
	}
	h.advance(1 * time.Second)
	h.mustContain("Approving dev:1 in 2 s")
	h.advance(1500 * time.Millisecond)
	h.mustContain("Approving dev:1 in 1 s")
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved during the pause: %+v", ds)
	}
	h.advance(600 * time.Millisecond)
	ds := h.decisions()
	if len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf("not approved after the pause: %+v", ds)
	}
	h.mustContain("Nothing is waiting on dev", `Approved dev:1 "kubectl get pods" by advice (accept, strong · model)`)
	h.mustNotContain("Approving dev")
	h.key("l")
	h.mustContain("dev:1", "approved", "read")
}

func TestAnyKeyStopsTheApproval(t *testing.T) {
	for _, k := range []string{" ", "x", "tab", "esc"} {
		h := newTUIHarness(t)
		h.level("dev", autoAcceptRead)
		h.frames()
		h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
		h.mustContain("press space to decide yourself")
		h.key(k)
		h.mustContain("Stopped. Decide this review yourself.", "Auto: you took over this review")
		h.mustNotContain("Approving dev")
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
	h.level("dev", autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.key("d")
	if ds := h.decisions(); len(ds) != 1 || ds[0].Decline == nil {
		t.Fatalf("d during the pause: %+v", ds)
	}
}

func TestZeroStopsEverythingAtOnce(t *testing.T) {
	h := newTUIHarness(t)
	h.level("dev", autoAcceptRead)
	h.frames()
	h.review(func(rv *protocol.Review) { advice("accept", "strong", true, "strong")(rv); allowed(rv) })
	h.key("0")
	h.mustContain("Follow strong advice: off")
	h.mustNotContain("Approving dev")
	h.advance(10 * time.Second)
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("approved after 0: %+v", ds)
	}
}

func TestAutoWriteNeedsLevel3AndASecondPress(t *testing.T) {
	h := newTUIHarness(t)
	h.level("dev", autoAcceptRead)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev"}}}})
	h.frames()
	h.review(func(rv *protocol.Review) {
		advice("accept", "strong", true, "strong")(rv)
		allowed(rv)
		rv.Mode = protocol.ModeWrite
	})
	h.mustContain("Auto: waits for you — accepting writes is off for dev (press 3)")
	h.key("3")
	h.mustContain("Press 3 again to accept write requests by advice for dev", "no diff in this version")
	h.mustContain("Follow strong advice: deny always, accept read-only") // not changed yet
	// Another key cancels the first press.
	h.key("x")
	h.key("3")
	h.mustContain("Press 3 again")
	h.mustContain("Follow strong advice: deny always, accept read-only")
	// The second press, in time, turns it on. The pause starts.
	h.key("3")
	h.mustContain("Follow strong advice on dev: deny always, accept read and write", "Approving dev:1 in 3 s")
	h.advance(4 * time.Second)
	if ds := h.decisions(); len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf("the write was not approved: %+v", ds)
	}
	// A second press that comes too late is a first press.
	h = newTUIHarness(t)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev"}}}})
	h.frames()
	h.key("3")
	h.now = h.now.Add(autoConfirm + time.Second)
	h.update(tickMsg(h.now))
	h.key("3")
	h.mustContain("Press 3 again")
	// Going down never needs a confirmation.
	h.level("dev", autoAcceptWrite)
	h.key("2")
	h.mustContain("Follow strong advice: deny always, accept read-only")
}

func TestAutoNeverApprovesIrreversibleOrWhatTheFactsBlock(t *testing.T) {
	cases := map[string]func(*protocol.Review){
		"irreversible": func(rv *protocol.Review) { rv.Mode = protocol.ModeIrreversible },
		"a fact blocks": func(rv *protocol.Review) {
			rv.AutoAcceptable, rv.Blockers = false, []string{"the command is on the always-ask list (sudo)"}
		},
		"mode in doubt": func(rv *protocol.Review) { advice("accept", "strong", true, "weak")(rv) },
		"weak accept":   func(rv *protocol.Review) { advice("accept", "weak", true, "strong")(rv) },
		"no advice":     func(rv *protocol.Review) { rv.Advice, rv.Origin = nil, "" },
		"expired":       func(rv *protocol.Review) { rv.Expires = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) },
	}
	for name, mutate := range cases {
		h := newTUIHarness(t)
		h.level("dev", autoAcceptWrite)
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
		h.mustNotContain("Approving dev")
	}
	// The reasons are on the screen.
	h := newTUIHarness(t)
	h.level("dev", autoAcceptWrite)
	h.review(func(rv *protocol.Review) {
		advice("accept", "strong", true, "strong")(rv)
		rv.AutoAcceptable, rv.Blockers = false, []string{"exposes a device"}
	})
	h.mustContain("Auto: waits for you — a fact blocks it: exposes a device")
	// A strong reject of an irreversible request is declined: a decline cannot run anything.
	h = newTUIHarness(t)
	h.level("dev", autoDeny)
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
	prod, err := store.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, x := prod.PublicKeys()
	if err := h.w.id.AddLocalRunner("prod", pub, x, false); err != nil {
		t.Fatal(err)
	}
	h.level("dev", autoAcceptRead)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev", "prod"}}}})
	h.frames()
	// The screen shows dev, and the status line is about dev only.
	h.mustContain("runner dev, 1 of 2", "Follow strong advice: deny always, accept read-only")
	h.mustNotContain("prod accepts")
	// A strong accept on prod waits: prod has the default level.
	s := h.w.review(prod, "prod", []protocol.KeyID{h.w.id.Device.KeyID()}, func(rv *protocol.Review) {
		rv.Expires = h.now.Add(time.Hour)
		rv.Why = "x"
		advice("accept", "strong", true, "strong")(rv)
		allowed(rv)
	})
	h.update(frameMsg{&protocol.Frame{Sealed: s}})
	h.advance(10 * time.Second)
	if ds := h.decisions(); len(ds) != 0 {
		t.Fatalf("prod followed the level of dev: %+v", ds)
	}
	// On prod, the status line is about prod, and the header says that dev accepts.
	h.key("n")
	h.mustContain("runner prod, 2 of 2", "ON PROD", "Follow strong advice: deny always   [0 off",
		"dev accepts reads", "Auto: waits for you — accepting is off for prod (press 2)")
	// 2 changes prod, and not dev.
	h.key("2")
	h.mustContain("Follow strong advice on prod: deny always, accept read-only", "Approving prod:1", "dev accepts reads")
	if h.m.levelOf("dev") != autoAcceptRead {
		t.Error("dev changed")
	}
	h.advance(4 * time.Second)
	if ds := h.decisions(); len(ds) != 1 || ds[0].Approve == nil {
		t.Fatalf("prod was not approved: %+v", ds)
	}
	// With nothing waiting, tab chooses the runner that the keys change.
	h.mustContain("Nothing is waiting on prod.", "Last: prod:1 approved by advice")
	h.key("tab")
	h.mustContain("runner dev, 1 of 2", "prod accepts reads")
	h.key("0")
	if h.m.levelOf("dev") != autoOff || h.m.levelOf("prod") != autoAcceptRead {
		t.Errorf("0 changed the wrong runner: %v", h.m.levels)
	}
	h.mustContain("Follow strong advice: off", "prod accepts reads")
}

func TestDigitsAreTextInAPrompt(t *testing.T) {
	h := newTUIHarness(t)
	h.level("dev", autoOff)
	h.key("i")
	h.key("n")
	h.typeText("web2")
	h.mustContain("> web2")
	if h.m.levelOf("dev") != autoOff {
		t.Error("a digit in a prompt changed the level")
	}
}

func TestSettingsLineAtEachLevel(t *testing.T) {
	h := newTUIHarness(t)
	h.update(frameMsg{&protocol.Frame{Online: &protocol.OnlineFrame{Envs: []string{"dev"}}}})
	h.frames()
	for lvl, want := range map[autoLevel]string{
		autoOff:         "Follow strong advice: off",
		autoDeny:        "Follow strong advice: deny always  ",
		autoAcceptRead:  "Follow strong advice: deny always, accept read-only",
		autoAcceptWrite: "Follow strong advice: deny always, accept read and write",
	} {
		h.level("dev", lvl)
		h.mustContain(want)
	}
	// The second line of the screen is always this line.
	if lines := strings.Split(h.view(), "\n"); !strings.Contains(lines[1], "Follow strong advice") {
		t.Errorf("the settings line is not under the header:\n%s", h.view())
	}
}

// A strong "the declared mode is wrong" declines the request, also when the advice is weak
// or says accept (design 6.3). A weak doubt about the mode does not.
func TestAutoDeclinesAStrongWrongMode(t *testing.T) {
	h := newTUIHarness(t)
	h.level("dev", autoDeny)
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
	h.mustContain("Auto: waits for you — following strong advice is off for dev (press 1 to deny)")
}
