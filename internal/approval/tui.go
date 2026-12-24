package approval

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/protocol"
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
	overlayLog
	overlayModel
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
	active        string    // the runner on the screen. "": the first one that exists
	shownID       string    // the review on the screen, when the runner has several
	last          map[string]lastDecision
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
	online   []string           // the runners that are online: the union of onlineBy
	onlineBy map[*link][]string // the runners that each relay says are online
	watched  map[string]bool    // the runners for which the UI sent `watch`

	live map[string]*liveOutput // the output of the command that runs now, by runner (ADR 0058)

	// The output of the last request that settled on each runner (ADR 0057)
	results    map[string]*Result
	fetch      map[uint64]fetchWant // the questions `get` that wait for an answer, by ref
	liveWarned bool                 // the UI told that it ignored a snapshot, and no record came since

	// Follow strong advice (tui_auto.go, ADR 0027)
	levels      map[string]autoLevel // by runner. A runner that is not here has the default level
	pending     map[string]time.Time // review ID -> when the UI approves it
	manual      map[string]bool      // reviews that the user took over
	autolog     []autoEntry
	autoTicking bool

	// Start a runner (the key s)
	ctx      context.Context
	offer    string // the runner that started last in the current directory. "": none
	starting bool

	// The choice of the model of the advisor (the keys m and M)
	fetching bool     // the UI asks the model server for the list
	models   []string // the list that the overlay shows
	pick     int      // the model that the overlay marks

	// The questions at the start: add a runner to the keyring. The first one is
	// on the screen.
	asks []ask

	// The questions about the name of a requester, when an invite is used (design 5.8). The
	// first one is on the screen.
	namings []*naming

	// The questions `proposal` that the UI asked at its start, by ref (ADR 0063). proposals is
	// the relays that have a proposal that has not ended, in the order of the list.
	proposalAsked map[uint64]proposalQuestion
	proposals     map[*link]bool

	notice   string
	noticeAt time.Time
	err      error // the reason why the UI stops, if it is not the user
}

// fetchWant says which output a question `get` is for.
type fetchWant struct {
	r      *Result
	stderr bool
}

type (
	frameMsg struct {
		f    *protocol.Frame
		from *link // the link that got it
	}
	closedMsg struct{}
	tickMsg   time.Time
	copiedMsg struct{ err error }
	// modelsMsg is the list of models of the model server (the key m or M).
	modelsMsg struct {
		models []string
		err    error
	}
	// startedMsg is the end of the start of a runner (the key s).
	startedMsg struct {
		name string
		stop func()
		p    *publicFile
		err  error
	}
)

// naming is the question about the name of a requester or the name of a runner. The input
// starts empty: enter accepts the suggestion of the joiner, which is in acc.Join.Name.
type naming struct {
	acc   *invite.Accepted
	input string
	err   string
}

// editInput changes the text of a one-line input with a key. It returns false for a key that
// does not edit.
func editInput(s *string, k tea.KeyPressMsg) bool {
	switch {
	case k.Code == tea.KeyBackspace:
		if r := []rune(*s); len(r) > 0 {
			*s = string(r[:len(r)-1])
		}
	case k.Text != "":
		*s += k.Text
	default:
		return false
	}
	return true
}

// nameKey handles the keys of the question about a name. enter adds the joiner with the
// name, and esc does not add it.
func (m *tuiModel) nameKey(k tea.KeyPressMsg) {
	n := m.namings[0]
	switch k.String() {
	case "esc":
		m.namings = m.namings[1:]
		who, _ := nameWords(n.acc.Invite.Kind)
		m.setNotice("I did not add the " + who + ".")
	case "enter":
		name := strings.TrimSpace(n.input)
		if name == "" {
			name = n.acc.Join.Name
		}
		if err := m.u.nameError(n.acc.Invite.Kind, name); err != nil {
			n.err = err.Error()
			return
		}
		m.namings = m.namings[1:]
		n.acc.Join.Name = name
		if m.u.addJoined(n.acc) && m.overlay == overlayInvite {
			m.overlay = overlayNone
		}
	default:
		if editInput(&n.input, k) {
			n.err = ""
		}
	}
}

func (n *naming) lines() []string {
	who, what := nameWords(n.acc.Invite.Kind)
	first, second := nameIntro(n.acc.Invite.Kind, n.acc.Join.Name)
	l := []string{styleBold.Render("Your invitation was used."), first, styleDim.Render(second), ""}
	shown := n.input
	if shown == "" {
		shown = n.acc.Join.Name
	}
	l = append(l, "  "+strings.ToUpper(what[:1])+what[1:]+": "+safe(shown)+"█")
	if n.err != "" {
		l = append(l, "", styleBad.Render("  "+n.err))
	}
	return append(l, "", styleDim.Render("  enter adds the "+who+" with this "+what+", esc does not add it"))
}

// ask is a question with the answers y and n, about a runner that is in no keyring.
type ask struct {
	p       *publicFile
	name    string // the name that the UI suggests, and that the admin can change (ADR 0048)
	dir     string // where the runner started last. "": unknown
	editing bool   // the admin types the name
	err     string
}

func (a ask) text() string {
	if a.editing {
		s := fmt.Sprintf("Name of the runner %s: %s█   (enter keeps it, esc goes back; empty gives no name)", a.p.Signing.ID(), safe(a.name))
		if a.err != "" {
			s += "\n" + a.err
		}
		return s
	}
	return fmt.Sprintf("Add the runner %q to your environments? Press e to change the name.%s", titleWithID(string(a.p.Signing.ID()), a.name), a.where())
}

// where says in which directory the runner started last, when the UI knows it.
func (a ask) where() string {
	if a.dir == "" {
		return ""
	}
	return "\nIt runs in " + safe(tilde(a.dir)) + "."
}

// askToAdd makes one question for each local runner that is in no keyring.
func (m *tuiModel) askToAdd() error {
	ps, err := m.u.offers()
	for _, p := range ps {
		m.asks = append(m.asks, ask{p: p, name: runner.NewName(string(p.Signing.ID())), dir: m.u.dirOf(string(p.Signing.ID()))})
	}
	return err
}

// answer handles the keys of the first question. The user adds the runner with
// y, and skips it with n or esc.
func (m *tuiModel) answer(k tea.KeyPressMsg) {
	a := &m.asks[0]
	if a.editing {
		switch k.String() {
		case "esc":
			a.editing, a.err = false, ""
		case "enter":
			if err := m.u.runnerNameError(a.name); err != nil {
				a.err = err.Error()
				return
			}
			a.editing, a.err = false, ""
		default:
			editInput(&a.name, k)
		}
		return
	}
	switch k.String() {
	case "n", "esc":
		m.asks = m.asks[1:]
		return
	case "e":
		a.editing = true
		return
	case "y":
	default:
		return
	}
	m.asks = m.asks[1:]
	if err := m.u.addRunner(a.p, a.name); err != nil {
		m.setNotice(err.Error())
		return
	}
	m.setNotice("Added the runner " + safe(title(string(a.p.Signing.ID()), a.name)))
}

func newTUIModel(u *UI, nb *noticeBuffer, out io.Writer) *tuiModel {
	m := &tuiModel{u: u, nb: nb, out: out, width: 80, height: 24, watched: map[string]bool{}, fetch: map[uint64]fetchWant{}, live: map[string]*liveOutput{}, results: map[string]*Result{}, onlineBy: map[*link][]string{},
		levels: map[string]autoLevel{}, pending: map[string]time.Time{}, manual: map[string]bool{},
		last: map[string]lastDecision{}}
	m.pullNotices()
	return m
}

func (m *tuiModel) now() time.Time { return m.u.now() }

func (m *tuiModel) waitFrame() tea.Cmd {
	frames := m.u.frames
	return func() tea.Msg {
		m, ok := <-frames
		if !ok {
			return closedMsg{}
		}
		return m
	}
}

func tick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// askOnline asks each relay which runners are connected. The answers come as frames, like every
// other frame.
func (m *tuiModel) askOnline() {
	m.u.nextRef++
	ref := m.u.nextRef
	_ = m.u.broadcast(&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}})
}

func (m *tuiModel) Init() tea.Cmd {
	m.askOnline()
	m.proposalAsked = m.u.sendProposalQuestions()
	return tea.Batch(m.waitFrame(), tick())
}

func (m *tuiModel) setNotice(s string) {
	m.notice, m.noticeAt = s, m.now()
}

func (m *tuiModel) pullNotices() {
	lines := m.u.linkNotes.take()
	if m.nb != nil {
		lines = append(lines, m.nb.take()...)
	}
	if len(lines) > 0 {
		m.setNotice(lines[len(lines)-1])
	}
}

// ---- frames ----

func (m *tuiModel) onFrame(f *protocol.Frame, from *link) {
	switch {
	case f.Join != nil:
		acc := m.u.acceptJoin(f.Join)
		switch {
		case acc == nil:
		case acc.Invite.Kind == invite.KindRequester || acc.Invite.Kind == invite.KindRunner:
			m.namings = append(m.namings, &naming{acc: acc}) // the user decides the name
		case m.u.addJoined(acc) && m.overlay == overlayInvite:
			m.overlay = overlayNone
		}
	case f.Ref != nil && m.onProposalAnswer(f):
	case f.Error != nil && f.Ref != nil && m.failFetch(*f.Ref, f.Error):
	case f.Error != nil:
		m.setNotice(fmt.Sprintf("The relay said %s: %s", f.Error.Code, f.Error.Text))
	case f.Online != nil:
		m.onlineBy[from] = f.Online.Envs
		m.online = nil
		for _, l := range m.u.links {
			for _, env := range m.onlineBy[l] {
				if !slices.Contains(m.online, env) {
					m.online = append(m.online, env)
				}
			}
		}
		sort.Strings(m.online)
		m.watchNew()
	case f.Sealed != nil && f.Sealed.Type == protocol.SealedReview:
		m.addReview(f.Sealed, from)
	case f.Sealed != nil && f.Sealed.Type == protocol.SealedRecord:
		m.addResult(f.Sealed, from)
	case f.Sealed != nil && f.Sealed.Type == protocol.SealedProgress:
		m.addProgress(f.Sealed)
	case f.Sealed != nil && f.Sealed.Type == protocol.SealedBlob && f.Ref != nil:
		m.gotOutput(*f.Ref, f.Sealed)
	}
}

// onProposalAnswer takes the answer to a question `proposal` that the UI asked at its start. It
// returns false for any other frame. The header tells the user that a proposal waits.
func (m *tuiModel) onProposalAnswer(f *protocol.Frame) bool {
	if _, ok := m.proposalAsked[*f.Ref]; !ok || (f.Proposal == nil && f.Error == nil) {
		return false
	}
	q := m.proposalAsked[*f.Ref]
	delete(m.proposalAsked, *f.Ref)
	if f.Proposal != nil && f.Proposal.Proposal != "" {
		if p, err := protocol.ParseProposal(f.Proposal.Proposal); err == nil && !p.Expired(m.now()) {
			if m.proposals == nil {
				m.proposals = map[*link]bool{}
			}
			m.proposals[q.l] = true
		}
	}
	return true
}

// addProgress shows the output of a running command (ADR 0058). A snapshot that is not newer than
// the one on the screen is ignored: the runner sends a new one every 2 seconds. The UI tells
// once when it cannot verify a snapshot.
func (m *tuiModel) addProgress(s *protocol.Sealed) {
	p, err := VerifyProgress(s, m.u.id.Device, m.u.id.Org)
	if err != nil {
		m.u.reload()
		if p, err = VerifyProgress(s, m.u.id.Device, m.u.id.Org); err != nil {
			if !m.liveWarned {
				m.liveWarned = true
				m.setNotice(fmt.Sprintf("I ignored the output of a running command that is not valid: %v", err))
			}
			return
		}
	}
	old := m.live[p.Env]
	if old != nil && old.p.ID == p.ID && old.p.Seq >= p.Seq {
		return
	}
	if r := m.results[p.Env]; r != nil && r.Rec.ID == p.ID {
		return // the record came first
	}
	m.keepEnd(func() {
		o := &liveOutput{p: *p}
		if d, ok := m.last[p.Env]; ok && d.id == p.ID {
			o.command = d.command
		}
		m.live[p.Env] = o
	})
}

// keepEnd makes a change to the text on the screen. When the screen showed the end of the text,
// it shows the end after the change.
func (m *tuiModel) keepEnd(change func()) {
	atEnd := m.overlay == overlayNone && m.scroll >= len(m.bodyLines())-m.bodyHeight()
	change()
	if atEnd {
		m.scroll = len(m.bodyLines()) // Update cuts it to the end
	}
}

// addResult keeps the record of a request that settled, and asks for its output (ADR 0057).
func (m *tuiModel) addResult(s *protocol.Sealed, from *link) {
	r, err := VerifyRecord(s, m.u.id.Device, m.u.id.Org)
	if err != nil {
		m.u.reload()
		r, err = VerifyRecord(s, m.u.id.Device, m.u.id.Org)
	}
	if err != nil {
		m.setNotice(fmt.Sprintf("I ignored a record that is not valid: %v", err))
		return
	}
	r.from = from
	m.liveWarned = false
	m.keepEnd(func() {
		delete(m.live, r.Rec.Env) // the command ended
		m.results[r.Rec.Env] = r
	})
	for _, o := range []struct {
		ref    *protocol.BlobRef
		stderr bool
	}{{r.Rec.Stdout, false}, {r.Rec.Stderr, true}} {
		if o.ref == nil {
			continue
		}
		m.u.nextRef++
		ref := m.u.nextRef
		if err := from.send(&protocol.Frame{Ref: &ref, Get: &protocol.GetFrame{Env: r.Rec.Env, Blob: o.ref.Blob}}); err != nil {
			r.problem = "The UI could not ask for the output: " + err.Error()
			continue
		}
		m.fetch[ref] = fetchWant{r, o.stderr}
	}
	m.setNotice("Result of " + safe(r.Rec.ID) + ": " + r.outcome() + ".")
}

// gotOutput takes the answer to a question `get`.
func (m *tuiModel) gotOutput(ref uint64, s *protocol.Sealed) {
	w, ok := m.fetch[ref]
	if !ok {
		return
	}
	delete(m.fetch, ref)
	want := w.r.Rec.Stdout
	if w.stderr {
		want = w.r.Rec.Stderr
	}
	text, err := openOutput(s, want, m.u.id.Device)
	m.keepEnd(func() {
		switch {
		case err != nil:
			w.r.problem = "The output is not valid: " + err.Error()
		case w.stderr:
			w.r.stderr = text
		default:
			w.r.stdout = text
		}
	})
}

// failFetch takes an error that answers a question `get`. It tells if the error was one.
func (m *tuiModel) failFetch(ref uint64, e *protocol.ErrorFrame) bool {
	w, ok := m.fetch[ref]
	if !ok {
		return false
	}
	delete(m.fetch, ref)
	m.keepEnd(func() { w.r.problem = fmt.Sprintf("The runner did not give the output (%s).", e.Code) })
	return true
}

// watchNew asks each runner that came online for the reviews that wait at it: the UI can have
// started after the request. It asks on the relay that says that the runner is online.
func (m *tuiModel) watchNew() {
	for _, l := range m.u.links {
		for _, env := range m.onlineBy[l] {
			if m.watched[env] {
				continue
			}
			m.watched[env] = true
			m.u.nextRef++
			ref := m.u.nextRef
			_ = l.send(&protocol.Frame{Ref: &ref, Watch: &protocol.WatchFrame{Env: env}})
		}
	}
}

func (m *tuiModel) addReview(s *protocol.Sealed, from *link) {
	r, err := m.u.acceptReview(s)
	if err != nil {
		m.setNotice(fmt.Sprintf("I ignored a review that is not valid: %v", err))
		return
	}
	r.from = from
	shown := m.current()
	for i, x := range m.reviews {
		if x.Msg.ID == r.Msg.ID {
			delete(m.pending, r.Msg.ID) // a new review: the old pause and the old takeover end
			delete(m.manual, r.Msg.ID)
			m.reviews[i] = r
			if shown != nil && shown.Msg.ID == r.Msg.ID {
				m.scroll = 0
				m.setNotice("The runner made a new review of " + r.Msg.ID + ". This is the new one.")
			}
			return
		}
	}
	if m.activeEnv() == "" {
		m.active = r.Msg.Env // no runner was on the screen: this review shows at once
	}
	m.reviews = append(m.reviews, r) // a review of another runner does not take the screen
}

// ---- keys ----

// runners are the runners that are online or that have a review, in order.
func (m *tuiModel) runners() []string {
	seen := map[string]bool{}
	var out []string
	add := func(e string) {
		if e != "" && !seen[e] {
			seen[e], out = true, append(out, e)
		}
	}
	for _, e := range m.online {
		add(e)
	}
	for _, r := range m.reviews {
		add(r.Msg.Env)
	}
	sort.Strings(out)
	return out
}

// activeEnv is the runner on the screen: the one that the user chose, or the first one.
func (m *tuiModel) activeEnv() string {
	rs := m.runners()
	for _, e := range rs {
		if e == m.active {
			return e
		}
	}
	if len(rs) > 0 {
		return rs[0]
	}
	return ""
}

// current is the review on the screen: the review of the runner on the screen. When
// the runner has several, the one that n chose, or the first.
func (m *tuiModel) current() *Review {
	env := m.activeEnv()
	var first *Review
	for _, r := range m.reviews {
		if r.Msg.Env != env {
			continue
		}
		if r.Msg.ID == m.shownID {
			return r
		}
		if first == nil {
			first = r
		}
	}
	return first
}

// others are the reviews that wait and are not on the screen.
func (m *tuiModel) others() []*Review {
	cur := m.current()
	var out []*Review
	for _, r := range m.reviews {
		if r != cur {
			out = append(out, r)
		}
	}
	return out
}

func (m *tuiModel) next(step int) {
	rs := m.runners()
	n := len(rs)
	if n < 2 {
		return
	}
	i := 0
	for j, e := range rs {
		if e == m.activeEnv() {
			i = j
		}
	}
	m.active, m.shownID, m.scroll = rs[(i+step+n)%n], "", 0
}

// nextReview goes to the next or the previous review that waits, of any runner (n, p).
func (m *tuiModel) nextReview(step int) {
	n := len(m.reviews)
	if n == 0 {
		return
	}
	idx := -1
	cur := m.current()
	for i, r := range m.reviews {
		if r == cur {
			idx = i
		}
	}
	j := (idx + step + n) % n
	if idx < 0 && step < 0 {
		j = n - 1
	}
	r := m.reviews[j]
	m.active, m.shownID, m.scroll = r.Msg.Env, r.Msg.ID, 0
}

func (m *tuiModel) decide(approve bool) {
	if r := m.current(); r != nil {
		m.decideReview(r, approve, false)
	}
}

// lastDecision is the last decision for a runner. The screen of a runner that has no
// review shows it.
type lastDecision struct {
	id       string
	command  string
	approved bool
	byAdvice bool
	at       time.Time
}

// decideReview signs and sends the decision, and takes the review off the screen. It
// tells if it did.
func (m *tuiModel) decideReview(r *Review, approve, byAdvice bool) bool {
	if err := m.u.decide(r, approve); err != nil {
		m.setNotice("I could not send the decision: " + err.Error())
		return false
	}
	for i, x := range m.reviews {
		if x.Msg.ID == r.Msg.ID {
			m.reviews = append(m.reviews[:i], m.reviews[i+1:]...)
			break
		}
	}
	delete(m.results, r.Msg.Env) // the result of the request before is not the one of this request
	delete(m.live, r.Msg.Env)
	m.last[r.Msg.Env] = lastDecision{id: r.Msg.ID, command: r.Msg.Command, approved: approve, byAdvice: byAdvice, at: m.now()}
	if m.shownID == r.Msg.ID {
		m.shownID = ""
	}
	delete(m.pending, r.Msg.ID)
	delete(m.manual, r.Msg.ID)
	m.scroll = 0
	return true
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
		m.onFrame(msg.f, msg.from)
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
	case autoTickMsg:
		m.autoTicking = false
	case copiedMsg:
		if msg.err != nil {
			m.setNotice("I could not copy: " + msg.err.Error())
		} else {
			m.setNotice("Copied the invite string. If your terminal ignores this, select it with the mouse.")
		}
	case startedMsg:
		m.onStarted(msg)
	case modelsMsg:
		m.onModels(msg)
	case tea.PasteMsg:
		m.paste(msg.Content)
	case tea.KeyPressMsg:
		var quit bool
		quit, cmd = m.onKey(msg)
		if quit {
			return m, tea.Quit
		}
	}
	m.pullNotices()
	m.autoEvaluate()
	if len(m.pending) > 0 && !m.autoTicking {
		m.autoTicking = true
		cmd = tea.Batch(cmd, autoTick())
	}
	m.pullNotices()
	m.clampScroll()
	return m, cmd
}

// paste adds the text of a paste to the field that is open, in the order of onKey. A paste is
// text and never a key: with no open field it does nothing, so it cannot press y or enter.
func (m *tuiModel) paste(text string) {
	m.cancelPending() // as for a key: the user is here
	switch {
	case len(m.asks) > 0:
		if a := &m.asks[0]; a.editing {
			a.name += text
		}
	case len(m.namings) > 0:
		n := m.namings[0]
		n.input, n.err = n.input+text, ""
	case m.overlay == overlayInvite && m.inv.stage == invName:
		m.inv.input += text
	}
}

func (m *tuiModel) onKey(k tea.KeyPressMsg) (quit bool, cmd tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" {
		return true, nil
	}
	m.cancelPending() // a key means that the user is here: no approval by the UI now
	if len(m.asks) > 0 {
		if key == "q" && !m.asks[0].editing {
			return true, nil
		}
		m.answer(k)
		return false, nil
	}
	if len(m.namings) > 0 {
		m.nameKey(k)
		return false, nil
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
	case overlayLog:
		switch key {
		case "esc", "l", "q":
			m.overlay = overlayNone
		default:
			m.scrollKey(key)
		}
		return false, nil
	case overlayInvite:
		return false, m.inviteKey(k)
	case overlayModel:
		m.modelKey(key)
		return false, nil
	}
	switch key {
	case "q":
		return true, nil
	case "+":
		m.stepLevel(1)
	case "-":
		m.stepLevel(-1)
	case "l":
		m.overlay, m.scroll = overlayLog, 0
	case "tab", "right":
		m.next(1)
	case "shift+tab", "left":
		m.next(-1)
	case "n":
		m.nextReview(1)
	case "p":
		m.nextReview(-1)
	case "a":
		m.decide(true)
	case "d":
		m.decide(false)
	case "enter":
		m.enter()
	case "s":
		return false, m.startKey()
	case "m":
		return false, m.advisorKey(false)
	case "M":
		return false, m.advisorKey(true)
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

// ---- the start of a runner ----

// startKey starts a runner in the current directory, when no runner is online.
// The slow part runs in a command, and onStarted finishes it (design 2.1,
// rule 2).
func (m *tuiModel) startKey() tea.Cmd {
	switch {
	case m.starting:
		return nil
	case len(m.runners()) > 0:
		m.setNotice("A runner is online already.")
		return nil
	}
	name, _, err := m.u.runnerToStart()
	if err != nil {
		m.setNotice(err.Error())
		return nil
	}
	m.starting = true
	if name == "" {
		m.setNotice("Starting a new runner…")
	} else {
		m.setNotice("Starting the runner " + safe(m.titleOf(name)) + "…")
	}
	ctx, u := m.ctx, m.u
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		stop, p, err := u.spawnRunner(ctx, name, u.o.Wd)
		return startedMsg{name: name, stop: stop, p: p, err: err}
	}
}

// advisorKey is the key m, or the key M with change. In an organization of one user, m starts an
// advisor with the model that the user chose last, or shows the list of models when there is
// none. M shows the list, to change the model (design 2.1). The advisor is a child process, and
// stops when the UI stops.
func (m *tuiModel) advisorKey(change bool) tea.Cmd {
	m.u.reload() // another program, such as `pasteless invite`, can have changed the keyring
	saved := m.u.savedModel()
	switch {
	case !m.u.canStartAdvisor():
		m.setNotice("The key m is for an organization of one user. In yours, an admin invites an advisor (press i).")
		return nil
	case m.fetching:
		return nil
	case m.u.advisorStop != nil && !change:
		m.setNotice("The advisor runs already. M changes its model.")
		return nil
	case saved != "" && !change:
		m.startAdvisor(saved)
		return nil
	}
	m.fetching = true
	m.setNotice("Asking the model server for its models…")
	ctx, u := m.ctx, m.u
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		models, err := u.o.Models(ctx)
		return modelsMsg{models: models, err: err}
	}
}

// onModels shows the list of models, with the model of the last start marked.
func (m *tuiModel) onModels(msg modelsMsg) {
	m.fetching = false
	switch {
	case msg.err != nil:
		m.setNotice("I cannot list the models: " + safe(msg.err.Error()) + ". Start the model server, or give its URL with --url.")
	case len(msg.models) == 0:
		m.setNotice("The model server has no model.")
	default:
		m.models, m.pick = msg.models, 0
		if i := slices.Index(msg.models, m.u.savedModel()); i >= 0 {
			m.pick = i
		}
		m.overlay, m.scroll, m.notice = overlayModel, 0, ""
	}
}

func (m *tuiModel) modelKey(key string) {
	switch key {
	case "esc", "q":
		m.overlay = overlayNone
	case "up", "k":
		m.pick = max(m.pick-1, 0)
	case "down", "j":
		m.pick = min(m.pick+1, len(m.models)-1)
	case "enter":
		m.overlay = overlayNone
		m.startAdvisor(m.models[m.pick])
	}
}

// startAdvisor starts the advisor with the model. It stops the advisor that runs, if there is one.
func (m *tuiModel) startAdvisor(model string) {
	if m.u.advisorStop != nil {
		m.u.advisorStop()
		m.u.advisorStop = nil
	}
	ctx := m.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	stop, err := m.u.startAdvisor(ctx, model)
	if err != nil {
		m.setNotice(err.Error())
		return
	}
	m.u.advisorStop = stop
	m.setNotice("Started the advisor, with the model " + safe(model))
}

func (m *tuiModel) modelLines() []string {
	l := []string{"", "  Choose the model that the advisor asks.", ""}
	saved := m.u.savedModel()
	for i, name := range m.models {
		mark, note := "  ", ""
		if i == m.pick {
			mark = "> "
		}
		if name == saved {
			note = "  (the last one)"
		}
		l = append(l, "  "+mark+safe(name)+note)
	}
	return append(l, "", styleDim.Render("  The list can hold models that give no chat, for example models for embeddings."))
}

// onStarted adds the key of the runner to the keyring, with no question,
// because the UI started the runner.
func (m *tuiModel) onStarted(msg startedMsg) {
	m.starting = false
	if msg.err != nil {
		m.setNotice(msg.err.Error())
		return
	}
	m.u.stops = append(m.u.stops, msg.stop)
	name := ""
	if r, ok := m.u.id.Org.Latest().RunnerKey(msg.p.Signing.ID()); ok && r.Key == msg.p.Signing {
		name = r.Name
	} else {
		name = runner.NewName(string(msg.p.Signing.ID()))
		if err := m.u.addRunner(msg.p, name); err != nil {
			m.setNotice(err.Error())
			return
		}
	}
	m.setNotice("Started the runner " + safe(title(string(msg.p.Signing.ID()), name)))
}

// ---- the invite ----

func (m *tuiModel) inviteKey(k tea.KeyPressMsg) tea.Cmd {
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
			m.makeInvite("") // the runner proposes its name, and the admin confirms it at the join (ADR 0048)
		}
	case invName:
		switch k.String() {
		case "esc":
			m.inv.stage, m.inv.input, m.inv.err = invPick, "", ""
		case "enter":
			m.makeInvite(strings.TrimSpace(m.inv.input))
		default:
			editInput(&m.inv.input, k)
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
		if m.inv.stage == invPick && m.inv.kind == "requester" {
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
	styleBold = lipgloss.NewStyle().Bold(true)
	styleDim  = lipgloss.NewStyle().Faint(true)
	styleGood = lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Bold(true)
	styleBad  = lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true)
	styleHead = lipgloss.NewStyle().Reverse(true).Bold(true)
	// The bar of the level, for the levels that approve nothing by themselves.
	styleBarOff    = lipgloss.NewStyle().Foreground(lipgloss.Color("7")).Background(lipgloss.Color("8"))
	styleBarReject = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("4"))
	styleRead      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("2"))
	styleWrite     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("3"))
	styleIrrev     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("1"))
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
func reviewLines(r *Review, now time.Time, width int, auto string) []string {
	rv := &r.Msg
	place := map[string]string{}
	for _, f := range rv.Facts {
		if f.Group == "location" {
			place[f.Name] = f.Value
		}
	}
	var l []string
	banner := fmt.Sprintf(" ON %s — %s ", strings.ToUpper(titleWithID(rv.Env, r.Name)), strings.ToUpper(string(rv.Mode)))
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
		l = append(l, styleBold.Render("Advice")+styleDim.Render(" — an opinion, not a fact. "+adviceSource(r)))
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
	if auto != "" {
		l = append(l, wrap(auto, width, "")...)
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

func adviceSource(r *Review) string {
	if r.Advisor == "" {
		return "From an advisor that your keyring does not list."
	}
	return "From the advisor \"" + safe(r.Advisor) + "\"."
}

func shortKey(k protocol.SigKey) string { return shortID(string(k.ID())) }

// shortID shortens the text of a key id for the screen: the name of the
// algorithm and the first 8 hex digits of the hash.
func shortID(id string) string {
	name, h, _ := strings.Cut(id, ":")
	if len(h) > 8 {
		h = h[:8] + "…"
	}
	return name + ":" + h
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
		if isOnline(string(r.Key.ID())) {
			state = styleGood.Render("online")
		}
		line := fmt.Sprintf("  %s  %s", titleWithID(string(r.Key.ID()), r.Name), state)
		if d := m.u.dirOf(string(r.Key.ID())); d != "" {
			line += styleDim.Render("  in " + safe(tilde(d)))
		}
		l = append(l, line)
	}
	if len(os.Runners) == 0 {
		l = append(l, styleDim.Render("  none"))
	}
	section("Devices")
	for _, d := range us.Devices {
		mark := ""
		if d.Key == id.Device.SigKey() {
			mark = "  (this device)"
		}
		l = append(l, fmt.Sprintf("  %-24s %s%s", safe(d.Name), shortKey(d.Key), mark))
	}
	section("Agents (the requesters of your sandboxes)")
	for _, r := range us.Requesters {
		l = append(l, fmt.Sprintf("  %-24s %s", safe(r.Name), shortKey(r.Key)))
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
		"  tab          the next runner (shift+tab: the previous one)",
		"  n            the next review that waits, of any runner (p: the previous one)",
		"  up, down     scroll the review (also j, k, pgup, pgdn, home, end)",
		"  + -          change what the UI follows on this runner, one step at a time:",
		"               off, strong reject, also strong accept on readonly commands,",
		"               also strong accept on reversible commands (read or write,",
		"               never irreversible)",
		"  space        stops an approval that the UI is about to make (any key does)",
		"  s            start a runner in the current directory, when no runner is online",
		"  m            start an advisor that asks a model (an organization of one user). It asks you the model once",
		"  M            choose another model for the advisor",
		"  l            the decisions that the UI made by advice",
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
		if m.inv.err != "" {
			l = append(l, "", styleBad.Render("  "+m.inv.err))
		}
	case invName:
		var names []string
		for _, r := range m.u.id.Org.Latest().Runners {
			names = append(names, string(r.Key.ID())+nameSuffix(r.Name))
		}
		sort.Strings(names)
		prompt := "Environment of the requester (" + strings.Join(names, ", ") + ")"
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
	if len(m.asks) > 0 {
		return append(wrap(m.asks[0].text(), w, "  "), "", "  Press y for yes, n for no.")
	}
	if len(m.namings) > 0 {
		var out []string
		for _, line := range m.namings[0].lines() {
			out = append(out, wrap(line, w, "")...)
		}
		return out
	}
	switch m.overlay {
	case overlayHelp:
		return helpLines()
	case overlayWho:
		return m.whoLines()
	case overlayLog:
		return m.logLines()
	case overlayModel:
		return m.modelLines()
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
		env := m.activeEnv()
		if env == "" {
			l = append(l, "", "  No runner is online.")
			switch {
			case m.starting:
				l = append(l, "  Starting a runner…")
			case m.offer != "":
				l = append(l, wrap("Press s to start the runner "+m.titleOf(m.offer)+" in "+safe(tilde(m.u.o.Wd))+".", w-2, "  ")...)
			default:
				l = append(l, wrap("Press s to start one in "+safe(tilde(m.u.o.Wd))+".", w-2, "  ")...)
			}
		} else {
			l = append(l, "", "  Nothing is waiting on "+m.titleOf(env)+".")
			if d, ok := m.last[env]; ok {
				l = append(l, "", "  "+m.lastText(d))
			}
		}
		if o := m.live[env]; o != nil {
			return append(l, o.lines(w)...)
		}
		if res := m.results[env]; res != nil {
			return append(append(l, ""), res.lines(w)...)
		}
		l = append(l, "")
		for _, h := range wrap("A request of an agent shows here when it comes. w shows who is in your keyrings, i makes an invite.", w-2, "  ") {
			l = append(l, styleDim.Render(h))
		}
		return l
	}
	l := reviewLines(r, m.now(), w, m.autoLineFor(r))
	if o := m.live[r.Msg.Env]; o != nil {
		l = append(l, o.lines(w)...)
	}
	return l
}

func (m *tuiModel) header() string {
	name := "?"
	if m.u.id != nil {
		name = m.u.id.User.Latest().Name
	}
	left := " pasteless · " + safe(name)
	if names := m.proposalRelays(); len(names) > 0 {
		left += " · proposals for your keyrings at " + strings.Join(names, ", ") + ": run `pasteless proposals`"
	}
	right, warn := m.headerRight()
	warnWidth := 0
	if warn != "" {
		warn = " " + warn + " "
		warnWidth = lipgloss.Width(warn)
	}
	if room := m.width - warnWidth - 2; lipgloss.Width(right) > room {
		right = ansi.Truncate(right, max(1, room), "…") // a key ID is long: the line must fit
	}
	pad := m.width - lipgloss.Width(left) - lipgloss.Width(right) - warnWidth
	if pad < 1 {
		pad = 1
		left = ansi.Truncate(left, max(1, m.width-lipgloss.Width(right)-warnWidth-1), "…")
	}
	out := styleHead.Render(left + strings.Repeat(" ", pad) + right)
	if warn != "" {
		out += styleIrrev.Render(warn)
	}
	return out
}

// proposalRelays gives the relays that have a proposal, in the order of the list.
func (m *tuiModel) proposalRelays() []string {
	var names []string
	for _, l := range m.u.links {
		if m.proposals[l] {
			names = append(names, l.e.String())
		}
	}
	return names
}

// titleOf is how the TUI shows a runner: the name and the ID, or the ID alone
// (ADR 0038).
func (m *tuiModel) titleOf(env string) string {
	name := ""
	if m.u.id != nil {
		if r, ok := m.u.id.Org.Latest().RunnerKey(protocol.KeyID(env)); ok {
			name = r.Name
		}
	}
	return title(env, name)
}

// headerRight says which runner is on the screen, how to go to another one or to
// another review, and, in a different color, which other runner accepts by advice.
func (m *tuiModel) headerRight() (right, warn string) {
	env := m.activeEnv()
	if env == "" {
		return "no runner is online ", ""
	}
	rs := m.runners()
	right = "runner " + m.titleOf(env)
	if len(rs) > 1 {
		i := 0
		for j, e := range rs {
			if e == env {
				i = j
			}
		}
		right += fmt.Sprintf(", %d of %d · tab: next", i+1, len(rs))
	}
	switch others := m.others(); {
	case len(others) == 1 && others[0].Msg.Env == env:
		right += " · n: another review"
	case len(others) == 1:
		right += " · n: " + m.titleOf(others[0].Msg.Env) + " has a review"
	case len(others) > 1:
		right += fmt.Sprintf(" · n: %d more reviews", len(others))
	}
	right += " "
	var accepts []string
	for _, e := range rs {
		switch m.levelOf(e) {
		case autoAcceptRead:
			if e != env {
				accepts = append(accepts, m.titleOf(e)+" accepts reads")
			}
		case autoAcceptWrite:
			if e != env {
				accepts = append(accepts, m.titleOf(e)+" accepts writes")
			}
		}
	}
	return right, strings.Join(accepts, ", ")
}

// lastText says what the last decision for a runner was, and how long ago.
func (m *tuiModel) lastText(d lastDecision) string {
	word := "declined"
	if d.approved {
		word = "approved"
	}
	who := "by you"
	if d.byAdvice {
		who = "by advice"
	}
	ago := m.now().Sub(d.at)
	var when string
	switch {
	case ago < 90*time.Second:
		when = fmt.Sprintf("%d s ago", int(ago.Seconds()))
	case ago < 90*time.Minute:
		when = fmt.Sprintf("%d min ago", int(ago.Minutes()))
	default:
		when = fmt.Sprintf("%d h ago", int(ago.Hours()))
	}
	return fmt.Sprintf("Last: %s %s %s, %s", safe(d.id), word, who, when)
}

func (m *tuiModel) keysLine() string {
	if len(m.asks) > 0 {
		return " y yes   n no   q quit"
	}
	if len(m.namings) > 0 {
		return " enter add the requester   esc do not add it"
	}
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
	}
	if m.overlay == overlayNone {
		if len(m.runners()) > 1 {
			k = append(k, "tab next runner")
		}
		if len(m.others()) > 0 {
			k = append(k, "n next review")
		}
	}
	if m.overlay == overlayNone && !m.starting && len(m.runners()) == 0 {
		k = append(k, "s start a runner")
	}
	if m.overlay == overlayNone && m.u.canStartAdvisor() {
		if m.u.advisorStop == nil {
			k = append(k, "m start the advisor")
		} else {
			k = append(k, "M change the model")
		}
	}
	switch m.overlay {
	case overlayNone:
		k = append(k, "? help", "q quit", "l log", "w who", "i invite")
	case overlayWho, overlayLog:
		k = append(k, "up/down scroll", "esc back")
	case overlayInvite:
		k = append(k, "esc back")
	case overlayModel:
		k = append(k, "up/down choose", "enter start the advisor", "esc back")
	case overlayHelp:
		k = append(k, "any key: back")
	}
	// On a narrow terminal, the last keys go first: ? shows them all.
	for len(k) > 1 && lipgloss.Width(" "+strings.Join(k, "   ")) > m.width {
		k = k[:len(k)-1]
	}
	return " " + strings.Join(k, "   ")
}

func (m *tuiModel) View() tea.View {
	v := tea.NewView(m.screen())
	v.AltScreen = true
	return v
}

// screen is the text of the screen.
func (m *tuiModel) screen() string {
	w, bh := m.width, m.bodyHeight()
	lines := m.bodyLines()
	start := min(m.scroll, max(0, len(lines)-bh))
	end := min(len(lines), start+bh)
	shown := append([]string(nil), lines[start:end]...)
	for len(shown) < bh {
		shown = append(shown, "")
	}
	// The rule under the header says when the review goes on above or below the screen.
	rule := strings.Repeat("─", w)
	var tags string
	if start > 0 {
		tags += " top is above (pgup) "
	}
	if len(lines) > end {
		tags += " more below (pgdn) "
	}
	if tags != "" {
		rule = strings.Repeat("─", max(0, w-lipgloss.Width(tags)-2)) + tags + "──"
	}
	var b strings.Builder
	b.WriteString(m.header() + "\n")
	b.WriteString(rule + "\n")
	for _, l := range shown {
		b.WriteString(ansi.Truncate(" "+l, w, "") + "\n")
	}
	b.WriteString(m.settingsLine() + "\n")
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
	m.ctx = ctx
	if err := m.askToAdd(); err != nil {
		return err
	}
	if name, existing, err := u.runnerToStart(); err == nil && existing {
		m.offer = name
	}
	p := tea.NewProgram(m, tea.WithInput(u.o.In), tea.WithOutput(realOut), tea.WithContext(ctx))
	if _, err := p.Run(); err != nil && ctx.Err() == nil {
		return err
	}
	return m.err
}
