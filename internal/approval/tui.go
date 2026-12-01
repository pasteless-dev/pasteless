package approval

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// The full-screen approval UI (ADR 0025). It shows one review at a time, in the
// order of design 6.1. Tab goes to the review of the next runner. Enter does what
// the advice says. The model is one value: Update takes a message and changes it,
// View draws it. A test gives it messages and reads the text of View.

// noticeBuffer takes what the UI would print in plain text, so that the TUI can
// show it on its status line.
type noticeBuffer struct {
	mu    sync.Mutex
	lines []string
}

func (n *noticeBuffer) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, l := range strings.Split(string(p), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			n.lines = append(n.lines, l)
		}
	}
	return len(p), nil
}

func (n *noticeBuffer) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.lines
	n.lines = nil
	return l
}

type overlayKind int

const (
	overlayNone overlayKind = iota
	overlayHelp
	overlayWho
	overlayInvite
)

type inviteStage int

const (
	invPick  inviteStage = iota // choose the kind
	invName                     // type a name
	invShown                    // the invite is on the screen
)

// tuiModel is the state of the TUI.
type tuiModel struct {
	u   *UI
	nb  *noticeBuffer
	out io.Writer // the terminal: for the copy to the clipboard

	width, height int
	reviews       []*Review // the reviews that wait. One for each runner, usually
	cur           int
	scroll        int // the first line that the screen shows
	overlay       overlayKind
	inv           struct {
		stage inviteStage
		kind  string // requester, device or runner
		input string
		text  string // the text of the invite for the user
		str   string // the string of the invite alone
		err   string
	}
	online   []string
	watched  map[string]bool // runners for which the UI sent `watch`
	notice   string
	noticeAt time.Time
	err      error // the reason why the UI stops, if it is not the user
}

type (
	frameMsg  struct{ f *protocol.Frame }
	closedMsg struct{}
	tickMsg   time.Time
	copiedMsg struct{ err error }
)

func newTUIModel(u *UI, nb *noticeBuffer, out io.Writer) *tuiModel {
	m := &tuiModel{u: u, nb: nb, out: out, width: 80, height: 24, watched: map[string]bool{}}
	for _, f := range u.early { // frames that came while the UI started
		m.onFrame(f)
	}
	u.early = nil
	m.pullNotices()
	return m
}

func (m *tuiModel) now() time.Time { return m.u.now() }

func (m *tuiModel) waitFrame() tea.Cmd {
	frames := m.u.frames
	return func() tea.Msg {
		f, ok := <-frames
		if !ok {
			return closedMsg{}
		}
		return frameMsg{f}
	}
}

func tick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// askOnline asks the relay which runners are connected. The answer comes as a
// frame, like every other frame.
func (m *tuiModel) askOnline() {
	m.u.nextRef++
	ref := m.u.nextRef
	m.u.send(&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}})
}

func (m *tuiModel) Init() tea.Cmd {
	m.askOnline()
	return tea.Batch(m.waitFrame(), tick())
}

func (m *tuiModel) setNotice(s string) {
	m.notice, m.noticeAt = s, m.now()
}

func (m *tuiModel) pullNotices() {
	if m.nb == nil {
		return
	}
	if l := m.nb.take(); len(l) > 0 {
		m.setNotice(l[len(l)-1])
	}
}

// ---- frames ----

func (m *tuiModel) onFrame(f *protocol.Frame) {
	switch {
	case f.Join != nil:
		if m.u.onJoin(f.Join) && m.overlay == overlayInvite {
			m.overlay = overlayNone
		}
	case f.Error != nil:
		m.setNotice(fmt.Sprintf("The relay said %s: %s", f.Error.Code, f.Error.Text))
	case f.Online != nil:
		m.online = append([]string(nil), f.Online.Envs...)
		sort.Strings(m.online)
		m.watchNew()
	case f.Sealed != nil && f.Sealed.Type == protocol.SealedReview:
		m.addReview(f.Sealed)
	}
}

// watchNew asks each runner that came online for the reviews that wait at it: the
// UI can have started after the request.
func (m *tuiModel) watchNew() {
	for _, env := range m.online {
		if m.watched[env] {
			continue
		}
		m.watched[env] = true
		m.u.nextRef++
		ref := m.u.nextRef
		m.u.send(&protocol.Frame{Ref: &ref, Watch: &protocol.WatchFrame{Env: env}})
	}
}

func (m *tuiModel) addReview(s *protocol.Sealed) {
	r, err := m.u.acceptReview(s)
	if err != nil {
		m.setNotice(fmt.Sprintf("I ignored a review that is not valid: %v", err))
		return
	}
	for i, x := range m.reviews {
		if x.Msg.ID == r.Msg.ID {
			m.reviews[i] = r
			if i == m.cur {
				m.scroll = 0
				m.setNotice("The runner made a new review of " + r.Msg.ID + ". This is the new one.")
			}
			return
		}
	}
	m.reviews = append(m.reviews, r)
}

// ---- keys ----

func (m *tuiModel) current() *Review {
	if m.cur < 0 || m.cur >= len(m.reviews) {
		return nil
	}
	return m.reviews[m.cur]
}

func (m *tuiModel) next(step int) {
	if n := len(m.reviews); n > 1 {
		m.cur = (m.cur + step + n) % n
		m.scroll = 0
	}
}

func (m *tuiModel) decide(approve bool) {
	r := m.current()
	if r == nil {
		return
	}
	if err := m.u.decide(r, approve); err != nil {
		m.setNotice("I could not send the decision: " + err.Error())
		return
	}
	m.reviews = append(m.reviews[:m.cur], m.reviews[m.cur+1:]...)
	if m.cur >= len(m.reviews) {
		m.cur = 0
	}
	m.scroll = 0
}

// enter does what the advice says. With no advice, or for a request that the
// agent declares irreversible, the user must press a or d.
func (m *tuiModel) enter() {
	r := m.current()
	if r == nil {
		return
	}
	adv := r.Msg.Advice
	switch {
	case r.Msg.Mode == protocol.ModeIrreversible:
		m.setNotice("This request is irreversible. Press a to approve or d to decline.")
	case adv == nil:
		m.setNotice("There is no advice. Press a to approve or d to decline.")
	case adv.Recommendation == "accept":
		m.decide(true)
	default:
		m.decide(false)
	}
}

func (m *tuiModel) bodyHeight() int {
	if h := m.height - 5; h > 1 {
		return h
	}
	return 1
}

func (m *tuiModel) scrollBy(n int) {
	m.scroll += n
	m.clampScroll()
}

func (m *tuiModel) clampScroll() {
	max := len(m.bodyLines()) - m.bodyHeight()
	if m.scroll > max {
		m.scroll = max
	}
	if m.scroll < 0 {
		m.scroll = 0
	}
}

func (m *tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.clampScroll()
	case frameMsg:
		m.onFrame(msg.f)
		cmd = m.waitFrame()
	case closedMsg:
		m.err = errors.New("the connection to the relay closed")
		return m, tea.Quit
	case tickMsg:
		m.askOnline()
		if m.notice != "" && m.now().Sub(m.noticeAt) > 8*time.Second {
			m.notice = ""
		}
		cmd = tick()
	case copiedMsg:
		if msg.err != nil {
			m.setNotice("I could not copy: " + msg.err.Error())
		} else {
			m.setNotice("Copied the invite string. If your terminal ignores this, select it with the mouse.")
		}
	case tea.KeyMsg:
		var quit bool
		quit, cmd = m.onKey(msg)
		if quit {
			return m, tea.Quit
		}
	}
	m.pullNotices()
	m.clampScroll()
	return m, cmd
}

func (m *tuiModel) onKey(k tea.KeyMsg) (quit bool, cmd tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" {
		return true, nil
	}
	switch m.overlay {
	case overlayHelp:
		m.overlay = overlayNone
		return false, nil
	case overlayWho:
		switch key {
		case "esc", "w", "q":
			m.overlay = overlayNone
		default:
			m.scrollKey(key)
		}
		return false, nil
	case overlayInvite:
		return false, m.inviteKey(k)
	}
	switch key {
	case "q":
		return true, nil
	case "tab", "right", "n":
		m.next(1)
	case "shift+tab", "left", "p":
		m.next(-1)
	case "a":
		m.decide(true)
	case "d":
		m.decide(false)
	case "enter":
		m.enter()
	case "i":
		m.u.reload()
		m.overlay, m.scroll = overlayInvite, 0
		m.inv.stage, m.inv.input, m.inv.err, m.inv.kind = invPick, "", "", ""
	case "w":
		m.u.reload()
		m.overlay, m.scroll = overlayWho, 0
	case "?":
		m.overlay = overlayHelp
	default:
		m.scrollKey(key)
	}
	return false, nil
}

func (m *tuiModel) scrollKey(key string) {
	page := m.bodyHeight() - 1
	switch key {
	case "up", "k":
		m.scrollBy(-1)
	case "down", "j":
		m.scrollBy(1)
	case "pgup", "b":
		m.scrollBy(-page)
	case "pgdown", " ":
		m.scrollBy(page)
	case "home", "g":
		m.scroll = 0
	case "end", "G":
		m.scroll = 1 << 30
	}
}

// ---- the invite ----

func (m *tuiModel) inviteKey(k tea.KeyMsg) tea.Cmd {
	key := k.String()
	switch m.inv.stage {
	case invPick:
		switch key {
		case "esc", "q":
			m.overlay = overlayNone
		case "r":
			m.inv.kind = "requester"
			if len(m.u.id.Org.Latest().Runners) > 1 {
				m.inv.stage = invName // the user must say which runner
			} else {
				m.makeInvite("")
			}
		case "d":
			m.inv.kind = "device"
			m.makeInvite("")
		case "n":
			m.inv.kind = "runner"
			m.inv.stage = invName
		}
	case invName:
		switch k.Type {
		case tea.KeyEsc:
			m.inv.stage, m.inv.input, m.inv.err = invPick, "", ""
		case tea.KeyEnter:
			m.makeInvite(strings.TrimSpace(m.inv.input))
		case tea.KeyBackspace:
			if r := []rune(m.inv.input); len(r) > 0 {
				m.inv.input = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			m.inv.input += string(k.Runes)
		}
	case invShown:
		switch key {
		case "esc", "q":
			m.overlay = overlayNone
		case "c":
			return copyCmd(m.out, m.inv.str)
		default:
			m.scrollKey(key)
		}
	}
	return nil
}

func (m *tuiModel) makeInvite(name string) {
	o := InviteOptions{Kind: m.inv.kind, Env: name}
	text, str, err := m.u.newInvite(o)
	if err != nil {
		m.inv.err = err.Error()
		if m.inv.stage == invPick {
			m.inv.stage = invName
		}
		return
	}
	m.inv.stage, m.inv.text, m.inv.str, m.inv.err = invShown, text, str, ""
}

// copyCmd writes the string to the clipboard of the terminal (OSC 52). Many
// terminals have it. A terminal that has not ignores it.
func copyCmd(w io.Writer, s string) tea.Cmd {
	return func() tea.Msg {
		_, err := fmt.Fprintf(w, "\x1b]52;c;%s\x07", base64.StdEncoding.EncodeToString([]byte(s)))
		return copiedMsg{err}
	}
}

// ---- the screen ----

var (
	styleBold  = lipgloss.NewStyle().Bold(true)
	styleDim   = lipgloss.NewStyle().Faint(true)
	styleGood  = lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Bold(true)
	styleBad   = lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true)
	styleHead  = lipgloss.NewStyle().Reverse(true).Bold(true)
	styleRead  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("2"))
	styleWrite = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("3"))
	styleIrrev = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("1"))
)

func modeStyle(m protocol.Mode) lipgloss.Style {
	switch m {
	case protocol.ModeWrite:
		return styleWrite
	case protocol.ModeIrreversible:
		return styleIrrev
	}
	return styleRead
}

// wrap cuts text at width columns. It keeps words together when it can.
func wrap(text string, width int, indent string) []string {
	if width < 10 {
		width = 10
	}
	var out []string
	for _, para := range strings.Split(text, "\n") {
		for _, l := range strings.Split(ansi.Wrap(para, width-len(indent), ""), "\n") {
			out = append(out, indent+l)
		}
	}
	return out
}

// reviewLines is the review in the order of design 6.1. Every text of an agent or
// of a host goes through safe.
func reviewLines(r *Review, now time.Time, width int) []string {
	rv := &r.Msg
	place := map[string]string{}
	for _, f := range rv.Facts {
		if f.Group == "location" {
			place[f.Name] = f.Value
		}
	}
	var l []string
	banner := fmt.Sprintf(" ON %s — %s ", strings.ToUpper(safe(rv.Env)), strings.ToUpper(string(rv.Mode)))
	l = append(l, modeStyle(rv.Mode).Render(banner))
	l = append(l, wrap(fmt.Sprintf("runs on host %s, as user %s, in %s", safe(place["host"]), safe(place["user"]), safe(place["directory"])), width, "")...)
	if rv.Mode == protocol.ModeIrreversible {
		l = append(l, styleBad.Render("!! The agent says that this command cannot be undone."))
	}
	l = append(l, "", styleBold.Render("Command (request "+safe(rv.ID)+")"))
	l = append(l, wrap(safe(rv.Command), width, "    ")...)
	if len(rv.Expose) > 0 {
		l = append(l, "", styleBold.Render("Exposes"))
		for _, e := range rv.Expose {
			l = append(l, wrap(exposureText(e), width, "    ")...)
		}
	}
	l = append(l, "")
	l = append(l, wrap(fmt.Sprintf("Requested by: %s (owner: %s, roles: %s)", safe(rv.Requester.Name), safe(rv.Requester.UserName),
		safe(strings.Join(rv.Requester.Roles, ", "))), width, "")...)
	l = append(l, agentSays(rv.Why, width, func(s string) string { return styleDim.Render(s) })...)

	l = append(l, "", styleBold.Render("Facts"))
	wg, wn := 0, 0
	for _, f := range rv.Facts {
		if f.Group == "location" {
			continue
		}
		wg, wn = max(wg, len([]rune(safe(f.Group)))), max(wn, len([]rune(safe(f.Name))))
	}
	for _, f := range rv.Facts {
		if f.Group == "location" {
			continue
		}
		row := fmt.Sprintf("  %-*s  %-*s  %s", wg, safe(f.Group), wn, safe(f.Name), safe(f.Value))
		l = append(l, ansi.Truncate(row, width, "…"))
	}

	l = append(l, "")
	if a := rv.Advice; a != nil {
		l = append(l, styleBold.Render("Advice")+styleDim.Render(" — an opinion, not a fact. "+adviceSource(rv.Origin)))
		rec := styleGood.Render("accept")
		if a.Recommendation != "accept" {
			rec = styleBad.Render("reject")
		}
		strength := a.Strength
		if a.Strength == "weak" {
			strength = styleDim.Render("weak")
		}
		l = append(l, wrap(fmt.Sprintf("%s: %s (%s)", safe(a.Name), rec, strength), width, "  ")...)
		mode := "the declared mode looks correct"
		if !a.ModeCorrect {
			mode = styleBad.Render("the declared mode looks wrong")
		}
		l = append(l, "  "+mode+" ("+a.ModeStrength+")")
		l = append(l, wrap(safe(a.Explanation), width, "  ")...)
	} else {
		l = append(l, styleBold.Render("Advice: none"))
	}
	l = append(l, "")
	if rv.AutoAcceptable {
		l = append(l, "Auto-accept: possible")
	} else {
		l = append(l, wrap("Auto-accept: blocked — "+safe(strings.Join(rv.Blockers, "; ")), width, "")...)
	}
	if !now.Before(rv.Expires) {
		l = append(l, styleBad.Render("!! This review has expired by the clock of the runner. The runner will refuse an approval."))
	} else {
		left := rv.Expires.Sub(now).Round(time.Minute)
		l = append(l, fmt.Sprintf("Valid until %s (in %d min), by the clock of the runner", rv.Expires.Local().Format("15:04"), int(left.Minutes())))
	}
	return l
}

// agentSays is the line of the reason that the agent gives. When the agent gave
// none, the line says so. The words "Agent
// says" are the source: the text is a claim, and Pasteless does not check it. It
// is in quotes, so that it cannot continue a line of ours.
func agentSays(why string, width int, style func(string) string) []string {
	const lead = "Agent says: "
	if strings.TrimSpace(why) == "" {
		return []string{style("Agent gave no reason.")}
	}
	body := wrap(`"`+safe(why)+`"`, width-len(lead), "")
	out := make([]string, len(body))
	for i, b := range body {
		if i == 0 {
			out[i] = style(lead) + b
		} else {
			out[i] = strings.Repeat(" ", len(lead)) + b
		}
	}
	return out
}

func adviceSource(origin string) string {
	switch origin {
	case protocol.OriginCommand:
		return "From the advice command of the runner. The name is not verified."
	case "advisor":
		return "From an advisor of the organization."
	}
	return ""
}

func shortKey(k protocol.KeyID) string {
	s := strings.TrimPrefix(string(k), "ed25519:")
	if len(s) > 8 {
		s = s[:8] + "…"
	}
	return "ed25519:" + s
}

// whoLines shows what the keyrings contain, and which runners are online.
func (m *tuiModel) whoLines() []string {
	id := m.u.id
	us, os := id.User.Latest(), id.Org.Latest()
	isOnline := func(env string) bool {
		for _, o := range m.online {
			if o == env {
				return true
			}
		}
		return false
	}
	var l []string
	section := func(title string) { l = append(l, "", styleBold.Render(title)) }
	l = append(l, styleBold.Render("Who is in your keyrings"))
	l = append(l, styleDim.Render(fmt.Sprintf("user keyring version %d, organization keyring version %d", id.User.Version(), id.Org.Version())))

	section("Runners")
	for _, r := range os.Runners {
		state := styleDim.Render("offline")
		if isOnline(r.Env) {
			state = styleGood.Render("online")
		}
		l = append(l, fmt.Sprintf("  %-24s %s  %s", safe(r.Env), shortKey(r.Key), state))
	}
	if len(os.Runners) == 0 {
		l = append(l, styleDim.Render("  none"))
	}
	section("Devices")
	for _, d := range us.Devices {
		mark := ""
		if d.Key == id.Device.KeyID() {
			mark = "  (this device)"
		}
		l = append(l, fmt.Sprintf("  %-24s %s%s", safe(d.Name), shortKey(d.Key), mark))
	}
	section("Agents (the requesters of your sandboxes)")
	now := m.now()
	for _, r := range us.Requesters {
		valid := "valid until " + r.Expires.Local().Format("2006-01-02")
		if !now.Before(r.Expires) {
			valid = styleBad.Render("expired")
		}
		l = append(l, fmt.Sprintf("  %-24s %s  %s", safe(r.Name), shortKey(r.Key), valid))
	}
	if len(us.Requesters) == 0 {
		l = append(l, styleDim.Render("  none"))
	}
	section("Members")
	for _, mb := range os.Members {
		l = append(l, fmt.Sprintf("  %-24s roles: %s", safe(mb.Name), safe(strings.Join(mb.Roles, ", "))))
	}
	section("Advisors")
	l = append(l, styleDim.Render("  none: the keyring has no list of advisors yet (ADR 0017)"))
	return l
}

func helpLines() []string {
	return []string{
		styleBold.Render("Keys"),
		"",
		"  enter        do what the advice says (approve on accept, decline on reject).",
		"               With no advice, or for an irreversible request, it does nothing:",
		"               press a or d.",
		"  a            approve",
		"  d            decline",
		"  tab          the review of the next runner (shift+tab: the previous one)",
		"  up, down     scroll the review (also j, k, pgup, pgdn, home, end)",
		"  w            who is in your keyrings, and which runners are online",
		"  i            invite a sandbox, a device or a runner",
		"  ?            this help",
		"  q            quit (a request that waits is not decided: it waits at its runner)",
		"",
		styleDim.Render("The text after \"Agent says:\" comes from the agent. Pasteless does not check it."),
		styleDim.Render("A review that you do not decide waits at its runner until it expires."),
		styleDim.Render("Press any key to close this help."),
	}
}

func (m *tuiModel) inviteLines() []string {
	l := []string{styleBold.Render("Invite"), ""}
	switch m.inv.stage {
	case invPick:
		l = append(l,
			"  r   a requester: a sandbox of an agent (couldyou --join)",
			"  d   a device: another machine of yours (pasteless join)",
			"  n   a runner: a server (pasteless join, then pasteless serve)",
			"",
			styleDim.Render("  esc closes"))
	case invName:
		prompt := "Name of the runner"
		if m.inv.kind == "requester" {
			var names []string
			for _, r := range m.u.id.Org.Latest().Runners {
				names = append(names, r.Env)
			}
			sort.Strings(names)
			prompt = "Environment of the requester (" + strings.Join(names, ", ") + ")"
		}
		l = append(l, "  "+prompt+":", "  > "+safe(m.inv.input)+"█")
		if m.inv.err != "" {
			l = append(l, "", styleBad.Render("  "+m.inv.err))
		}
		l = append(l, "", styleDim.Render("  enter makes the invite, esc goes back"))
	case invShown:
		for _, line := range strings.Split(strings.TrimSpace(m.inv.text), "\n") {
			l = append(l, strings.TrimRight(line, " "))
		}
		l = append(l, "", styleDim.Render("  c copies the string to the clipboard (terminals with OSC 52). If it does not work, run"),
			styleDim.Render("  `pasteless invite` in another terminal. Waiting for the join. esc closes."))
	}
	return l
}

// bodyLines gives the lines of what the screen shows between the header and the footer.
func (m *tuiModel) bodyLines() []string {
	w := m.width - 2
	switch m.overlay {
	case overlayHelp:
		return helpLines()
	case overlayWho:
		return m.whoLines()
	case overlayInvite:
		var out []string
		for _, line := range m.inviteLines() {
			if strings.Contains(line, "pasteless-invite-") {
				// The invite string is cut at the width and nowhere else: a
				// break at a hyphen would be a mistake in what the user selects.
				// `c` copies it whole.
				out = append(out, strings.Split(ansi.Hardwrap(line, w, true), "\n")...)
				continue
			}
			out = append(out, wrap(line, w, "")...)
		}
		return out
	}
	r := m.current()
	if r == nil {
		var l []string
		l = append(l, "", "  No review is waiting.", "")
		if len(m.online) > 0 {
			l = append(l, "  Online: "+strings.Join(m.online, ", "))
		} else {
			l = append(l, styleDim.Render("  No runner is online."))
		}
		l = append(l, "")
		for _, h := range wrap("A request of an agent shows here when it comes. w shows who is in your keyrings, i makes an invite.", w-2, "  ") {
			l = append(l, styleDim.Render(h))
		}
		return l
	}
	return reviewLines(r, m.now(), w)
}

func (m *tuiModel) header() string {
	name := "?"
	if m.u.id != nil {
		name = m.u.id.User.Latest().Name
	}
	left := " pasteless · " + safe(name)
	if len(m.online) > 0 {
		left += " · online: " + strings.Join(m.online, ", ")
	}
	right := "nothing waiting "
	if n := len(m.reviews); n > 0 {
		right = fmt.Sprintf("review %d of %d", m.cur+1, n)
		if n > 1 {
			right += " · tab: next"
		}
		right += " "
	}
	pad := m.width - lipgloss.Width(left) - lipgloss.Width(right)
	if pad < 1 {
		pad = 1
		left = ansi.Truncate(left, max(1, m.width-lipgloss.Width(right)-1), "…")
	}
	return styleHead.Render(left + strings.Repeat(" ", pad) + right)
}

func (m *tuiModel) keysLine() string {
	var k []string
	if r := m.current(); m.overlay == overlayNone && r != nil {
		if a := r.Msg.Advice; a != nil && r.Msg.Mode != protocol.ModeIrreversible {
			if a.Recommendation == "accept" {
				k = append(k, "enter approve (as advised)")
			} else {
				k = append(k, "enter decline (as advised)")
			}
		}
		k = append(k, "a approve", "d decline")
		if len(m.reviews) > 1 {
			k = append(k, "tab next")
		}
	}
	switch m.overlay {
	case overlayNone:
		k = append(k, "? help", "q quit", "w who", "i invite")
	case overlayWho:
		k = append(k, "up/down scroll", "esc back")
	case overlayInvite:
		k = append(k, "esc back")
	case overlayHelp:
		k = append(k, "any key: back")
	}
	// On a narrow terminal, the last keys go first: ? shows them all.
	for len(k) > 1 && lipgloss.Width(" "+strings.Join(k, "   ")) > m.width {
		k = k[:len(k)-1]
	}
	return " " + strings.Join(k, "   ")
}

func (m *tuiModel) View() string {
	w, bh := m.width, m.bodyHeight()
	lines := m.bodyLines()
	start := min(m.scroll, max(0, len(lines)-bh))
	end := min(len(lines), start+bh)
	shown := append([]string(nil), lines[start:end]...)
	for len(shown) < bh {
		shown = append(shown, "")
	}
	rule := strings.Repeat("─", w)
	if len(lines) > end {
		tag := " more below (pgdn) "
		rule = strings.Repeat("─", max(0, w-lipgloss.Width(tag)-2)) + tag + "──"
	} else if start > 0 {
		tag := " top is above (pgup) "
		rule = strings.Repeat("─", max(0, w-lipgloss.Width(tag)-2)) + tag + "──"
	}
	var b strings.Builder
	b.WriteString(m.header() + "\n")
	b.WriteString(strings.Repeat("─", w) + "\n")
	for _, l := range shown {
		b.WriteString(ansi.Truncate(" "+l, w, "") + "\n")
	}
	b.WriteString(rule + "\n")
	b.WriteString(ansi.Truncate(m.keysLine(), w, "") + "\n")
	b.WriteString(ansi.Truncate(" "+m.notice, w, "…"))
	return b.String()
}

// runTUI runs the full-screen UI until the user quits (ADR 0025).
func (u *UI) runTUI(ctx context.Context) error {
	realOut := u.o.Out
	nb := &noticeBuffer{}
	u.o.Out = nb // what the UI prints from now on goes to the status line
	defer func() { u.o.Out = realOut }()
	m := newTUIModel(u, nb, realOut)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithInput(u.o.In), tea.WithOutput(realOut), tea.WithContext(ctx))
	if _, err := p.Run(); err != nil && ctx.Err() == nil {
		return err
	}
	return m.err
}
