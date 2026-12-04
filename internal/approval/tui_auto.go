package approval

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// Follow strong advice (ADR 0027). The approval UI can decide a review by itself, when
// the advice is strong. The level is a setting of each runner. The keys + and - change it,
// and the line above the keys always shows it.

// autoLevel is how far the UI follows a strong advice for one runner.
type autoLevel int

const (
	autoOff         autoLevel = iota // every review waits for the user
	autoDeny                         // a strong reject declines the review, in any mode
	autoAcceptRead                   // also: a strong accept approves a read request
	autoAcceptWrite                  // also: a strong accept approves a write request
)

const (
	// defaultAutoLevel is the level of each runner when the UI starts: the UI decides
	// nothing until the user turns it on (design 6.11).
	defaultAutoLevel = autoOff
	// autoPause is how long the UI waits before it approves a review by itself. Any key
	// stops it.
	autoPause  = 3 * time.Second
	autoLogMax = 200
)

// words says what the UI follows at a level. The line of the settings says it after
// "Auto-follow advice:".
func (l autoLevel) words() string {
	switch l {
	case autoOff:
		return "off"
	case autoDeny:
		return "strong reject"
	case autoAcceptRead:
		return "strong reject, strong accept on readonly commands"
	}
	return "strong reject, strong accept on reversible commands"
}

type autoAct int

const (
	autoWait autoAct = iota
	autoApprove
	autoDecline
)

// autoDecision says what the UI does with a review at a level, and when it waits for
// the user, why. Only a strong advice decides. The facts of the runner come first for
// an approval, as design 6.11 says: the review must say "Auto-accept: possible". A
// decline needs no such lock: it cannot make a command run.
func autoDecision(r *Review, lvl autoLevel, now time.Time) (autoAct, string) {
	rv := &r.Msg
	a := rv.Advice
	switch {
	case !now.Before(rv.Expires):
		return autoWait, "the review has expired"
	case a == nil:
		return autoWait, "there is no advice"
	}
	// A strong "the declared mode is wrong" declines the request, as design 6.3 says. The
	// recommendation does not matter: the agent declared something that is not true.
	if !a.ModeCorrect && a.ModeStrength == "strong" {
		if lvl >= autoDeny {
			return autoDecline, ""
		}
		return autoWait, "following advice is off for " + safe(rv.Env) + " (press + to turn it on)"
	}
	if a.Strength != "strong" {
		return autoWait, "the advice is weak"
	}
	if a.Recommendation == "reject" {
		if lvl >= autoDeny {
			return autoDecline, ""
		}
		return autoWait, "following advice is off for " + safe(rv.Env) + " (press + to turn it on)"
	}
	switch {
	case rv.Mode == protocol.ModeIrreversible:
		return autoWait, "the request is irreversible"
	case lvl < autoAcceptRead:
		return autoWait, "following strong accepts is off for " + safe(rv.Env) + " (press +)"
	case rv.Mode == protocol.ModeWrite && lvl < autoAcceptWrite:
		return autoWait, "following strong accepts on writes is off for " + safe(rv.Env) + " (press +)"
	case !a.ModeCorrect || a.ModeStrength != "strong":
		return autoWait, "the advice does not judge the mode correct with no doubt"
	case !rv.AutoAcceptable:
		return autoWait, "a fact blocks it: " + safe(strings.Join(rv.Blockers, "; "))
	}
	return autoApprove, ""
}

// autoEntry is one automatic decision, for the log.
type autoEntry struct {
	at       time.Time
	id       string
	command  string
	mode     protocol.Mode
	approved bool
	advice   string
}

func (m *tuiModel) levelOf(env string) autoLevel {
	if l, ok := m.levels[env]; ok {
		return l
	}
	return defaultAutoLevel
}

// focusEnv is the runner that the keys + and - change: the runner on the screen.
func (m *tuiModel) focusEnv() string { return m.activeEnv() }

// stepLevel moves the level of the runner on the screen one step up (+) or down (-). It
// stops at the ends, so that a press of - on "nothing" never gives the highest level.
func (m *tuiModel) stepLevel(step int) {
	env := m.focusEnv()
	if env == "" {
		m.setNotice("No runner is online: there is nothing to set.")
		return
	}
	m.setLevel(min(max(m.levelOf(env)+autoLevel(step), autoOff), autoAcceptWrite))
}

// setLevel changes the level of the runner on the screen.
func (m *tuiModel) setLevel(l autoLevel) {
	env := m.focusEnv()
	if env == "" {
		m.setNotice("No runner is online: there is nothing to set.")
		return
	}
	if m.levels == nil {
		m.levels = map[string]autoLevel{}
	}
	if m.levelOf(env) == l {
		return
	}
	m.levels[env] = l
	// The line above the keys shows the new level, so the notice does not repeat it.
	m.setNotice("Automatic advice changed on " + safe(env) + ".")
	if l == autoAcceptWrite {
		// A warning, not a gate: this version has no diff, and the pause before each approval
		// is the second chance.
		m.setNotice("There is no diff in this version: the advice cannot see what a write changes.")
	}
	m.autoEvaluate()
}

// cancelPending stops each approval that the UI was going to make, because the user
// pressed a key. The reviews stay on the screen, and the user decides them.
func (m *tuiModel) cancelPending() {
	if len(m.pending) == 0 {
		return
	}
	for id := range m.pending {
		m.manual[id] = true
		delete(m.pending, id)
	}
	m.setNotice("Stopped. Decide this review yourself.")
}

// autoEvaluate applies the levels to all the reviews that wait. A decline is at once. An
// approval starts a pause, and it happens when the pause ends.
func (m *tuiModel) autoEvaluate() {
	now := m.now()
	for _, r := range append([]*Review(nil), m.reviews...) {
		id := r.Msg.ID
		if m.manual[id] {
			continue
		}
		act, _ := autoDecision(r, m.levelOf(r.Msg.Env), now)
		switch act {
		case autoDecline:
			delete(m.pending, id)
			m.autoDo(r, false)
		case autoApprove:
			due, ok := m.pending[id]
			switch {
			case !ok:
				m.pending[id] = now.Add(autoPause)
			case !now.Before(due):
				delete(m.pending, id)
				m.autoDo(r, true)
			}
		default:
			delete(m.pending, id)
		}
	}
}

func (m *tuiModel) autoDo(r *Review, approve bool) {
	if !m.decideReview(r, approve, true) {
		return
	}
	m.pullNotices() // the plain line "Approved dev:1." gives way to the line below
	adv := ""
	if a := r.Msg.Advice; a != nil {
		adv = fmt.Sprintf("advice %s, %s · %s", a.Recommendation, a.Strength, safe(a.Name))
	}
	m.autolog = append([]autoEntry{{at: m.now(), id: r.Msg.ID, command: r.Msg.Command, mode: r.Msg.Mode,
		approved: approve, advice: adv}}, m.autolog...)
	if len(m.autolog) > autoLogMax {
		m.autolog = m.autolog[:autoLogMax]
	}
	word := "Declined"
	if approve {
		word = "Approved"
	}
	m.setNotice(fmt.Sprintf("%s %s %q by advice (%s)", word, safe(r.Msg.ID), safe(r.Msg.Command), strings.TrimPrefix(adv, "advice ")))
}

// autoTick is the clock of the pause.
type autoTickMsg time.Time

func autoTick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(t time.Time) tea.Msg { return autoTickMsg(t) })
}

// settingsLine is the bar above the line of the keys. It is always there, it fills the width
// of the terminal, and its color shows how far the UI goes by itself.
func (m *tuiModel) settingsLine() string {
	if len(m.pending) > 0 {
		// The countdown replaces the settings, so that no one can miss it.
		var soonest time.Time
		var id string
		for k, t := range m.pending {
			if soonest.IsZero() || t.Before(soonest) {
				soonest, id = t, k
			}
		}
		secs := int((soonest.Sub(m.now()) + time.Second - 1) / time.Second)
		if secs < 0 {
			secs = 0
		}
		return bar(styleIrrev, fmt.Sprintf(" Approving %s in %d s — press space to decide yourself (any key works)", safe(id), secs), "", m.width)
	}
	env := m.focusEnv()
	if env == "" {
		return bar(styleBarOff, " Auto-follow advice: no runner is online", "", m.width)
	}
	l := m.levelOf(env)
	text := " " + m.titleOf(env) + " · Auto-follow advice: " + l.words()
	// The colors of the two levels that approve are the colors of the banners of the modes.
	style := [...]lipgloss.Style{styleBarOff, styleBarReject, styleRead, styleWrite}[l]
	return bar(style, text, "cycle with +/-", m.width)
}

// bar is a line of width columns in one style: the text at the left and the hint at the
// right. On a narrow terminal the hint goes first, then the end of the text.
func bar(style lipgloss.Style, text, hint string, width int) string {
	if lipgloss.Width(text)+lipgloss.Width(hint)+3 > width {
		hint = ""
	}
	pad := max(0, width-lipgloss.Width(text)-lipgloss.Width(hint)-1)
	if hint == "" {
		pad = max(0, width-lipgloss.Width(text))
	}
	line := text + strings.Repeat(" ", pad) + hint
	if hint != "" {
		line += " "
	}
	return style.Render(ansi.Truncate(line, width, ""))
}

// autoLineFor is the line "Auto: ..." in a review: what the UI does with it, or why it
// waits for the user.
func (m *tuiModel) autoLineFor(r *Review) string {
	id := r.Msg.ID
	if m.manual[id] {
		return "Auto: you took over this review"
	}
	if due, ok := m.pending[id]; ok {
		secs := int((due.Sub(m.now()) + time.Second - 1) / time.Second)
		return fmt.Sprintf("Auto: approving in %d s (press space to decide yourself)", max(secs, 0))
	}
	act, why := autoDecision(r, m.levelOf(r.Msg.Env), m.now())
	if act == autoWait && why != "" {
		return "Auto: waits for you — " + why
	}
	return ""
}

func (m *tuiModel) logLines() []string {
	l := []string{styleBold.Render("Decisions by advice"), ""}
	if len(m.autolog) == 0 {
		return append(l, styleDim.Render("  None yet in this session."))
	}
	for _, e := range m.autolog {
		word := "declined"
		if e.approved {
			word = "approved"
		}
		l = append(l, fmt.Sprintf("  %s  %-8s %-9s %s", e.at.Local().Format("15:04:05"), safe(e.id), word, string(e.mode)))
		l = append(l, wrap(safe(e.command), 100, "      ")...)
		l = append(l, styleDim.Render("      "+e.advice))
	}
	return l
}
