package approval

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// Options are the settings of the approval UI.
type Options struct {
	DataDir    string
	RelayDir   string
	StartRelay bool // start a relay when none runs
	NoServe    bool // do not start a runner (design 2.1, rule 3)
	In         io.Reader
	Out        io.Writer
	Plain      bool   // plain text, also when In and Out are a terminal
	Wd         string // the working directory. "": the current directory
	RunnerName string // the name of the runner that the UI starts. "": the runner of Wd, or a new name (ADR 0037)
	// Spawn starts a runner with this name in this directory, and returns the
	// function that stops it. nil: a child process of `pasteless serve`
	// (SpawnProcess).
	Spawn func(ctx context.Context, name, dir string) (stop func(), err error)
	Now   func() time.Time
	// Settle is how long the UI waits for a runner that it added to connect.
	// 0: 10 seconds.
	Settle time.Duration
}

// UI is a running approval UI.
type UI struct {
	o  Options
	st *store.Store
	id *store.Identity
	nc net.Conn

	wmu     sync.Mutex
	nextRef uint64
	frames  chan *protocol.Frame
	lines   chan string
	early   []*protocol.Frame // frames that came while the UI waited for an answer

	tui     bool          // the full-screen UI runs (tui.go). It reads In, not u.lines
	in      *bufio.Reader // the questions at the start of the TUI read from here
	pending []*Review     // reviews that wait for the user
	skipped []*Review     // reviews that the user skipped
	cur     *Review       // the review that the user sees now
	stops   []func()
	inv     *invite.Inviter // the invites that this UI made: in memory only (ADR 0011)
}

func (u *UI) now() time.Time {
	if u.o.Now != nil {
		return u.o.Now()
	}
	return time.Now()
}

func (u *UI) printf(format string, a ...any) { fmt.Fprintf(u.o.Out, format, a...) }

// open prepares the UI: the data directory, the keys, the relay and the
// goroutines that read the relay and the terminal. The caller must call the
// returned function when it is done.
func open(ctx context.Context, o Options) (*UI, context.Context, func(), error) {
	if o.Wd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, nil, err
		}
		o.Wd = wd
	}
	if o.Spawn == nil {
		o.Spawn = SpawnProcess(o.DataDir, o.RelayDir)
	}
	if o.Settle <= 0 {
		o.Settle = 10 * time.Second
	}
	dataDir, err := store.DataDir(o.DataDir)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := store.Open(dataDir, true)
	if err != nil {
		return nil, nil, nil, err
	}
	u := &UI{o: o, st: st, inv: invite.NewInviter(o.Now)}
	if err := u.identity(); err != nil {
		return nil, nil, nil, err
	}
	if o.StartRelay {
		if err := relay.EnsureRunning(o.RelayDir); err != nil {
			return nil, nil, nil, err
		}
	}
	nc, err := net.DialTimeout("unix", relay.PathsIn(o.RelayDir).UI, 5*time.Second)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cannot connect to the relay in %s: %w", o.RelayDir, err)
	}
	u.nc = nc
	ctx, cancel := context.WithCancel(ctx)
	go func() { <-ctx.Done(); nc.Close() }()
	u.frames = make(chan *protocol.Frame, 64)
	u.lines = make(chan string, 16)
	go u.readFrames()
	if u.tui = !o.Plain && isTerminal(o.In) && isTerminal(o.Out); u.tui {
		u.in = bufio.NewReader(o.In) // Bubble Tea reads the keys after the questions
	} else {
		go u.readLines()
	}
	return u, ctx, func() {
		cancel()
		for _, stop := range u.stops {
			stop()
		}
		nc.Close()
	}, nil
}

// Run runs the approval UI until the context ends, the input ends, or the
// relay closes. It starts a runner when the design says so (section 2.1).
func Run(ctx context.Context, o Options) error {
	u, ctx, done, err := open(ctx, o)
	if err != nil {
		return err
	}
	defer done()
	if err := u.connect(true); err != nil {
		return err
	}
	if err := u.runners(ctx); err != nil {
		return err
	}
	if u.tui {
		return u.runTUI(ctx)
	}
	return u.loop(ctx)
}

// isTerminal tells if a reader or a writer is a terminal.
func isTerminal(x any) bool {
	f, ok := x.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// identity loads the keys of the user, or does the first start (design 5.9).
func (u *UI) identity() error {
	id, err := store.LoadIdentity(u.st)
	if errors.Is(err, store.ErrNoSelf) {
		name, host := "user", "device"
		if cu, err := user.Current(); err == nil {
			name = cu.Username
		}
		if h, err := os.Hostname(); err == nil && h != "" {
			host = h
		}
		if id, err = store.FirstStart(u.st, name, host); err != nil {
			return err
		}
		u.printf("First start: I made the key of this device and your keyrings in %s.\n", u.st.Dir())
	} else if err != nil {
		return err
	}
	u.id = id
	return nil
}

// reload reads the keys again from the data directory: another program can
// have signed a new version.
func (u *UI) reload() {
	if id, err := store.LoadIdentity(u.st); err == nil {
		u.id = id
	}
}

// ---- the connection ----

func (u *UI) send(f *protocol.Frame) error {
	line, err := f.Line()
	if err != nil {
		return err
	}
	u.wmu.Lock()
	defer u.wmu.Unlock()
	u.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return protocol.WriteLine(u.nc, line)
}

func (u *UI) readFrames() {
	defer close(u.frames)
	br := bufio.NewReaderSize(u.nc, 32<<10)
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			return
		}
		if f, err := protocol.ParseFrame(line); err == nil {
			u.frames <- f
		}
	}
}

func (u *UI) readLines() {
	defer close(u.lines)
	sc := bufio.NewScanner(u.o.In)
	for sc.Scan() {
		u.lines <- sc.Text()
	}
}

// connect sends hello, and the chains and policies that this device has.
// With keys, the relay sends this connection the reviews for the device. A
// program that only makes an invite connects without them.
func (u *UI) connect(withKeys bool) error {
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleDevice,
		Keyrings: []protocol.KeyringRef{u.id.UserRef(), u.id.OrgRef()}}
	if withKeys {
		_, x := u.id.Device.PublicKeys()
		h.Keys = []protocol.X25519ID{protocol.NewX25519ID(x)}
	}
	if err := u.send(&protocol.Frame{Hello: h}); err != nil {
		return err
	}
	for _, f := range protocol.ChainFrames(u.id.User.Pin(), 1, u.id.User.Envelopes()) {
		if err := u.send(f); err != nil {
			return err
		}
	}
	return u.publishOrg(0)
}

// publishOrg sends the versions of the organization keyring after `have`, and
// the policy of each environment.
func (u *UI) publishOrg(have int) error {
	org := u.id.Org
	for _, f := range protocol.ChainFrames(org.Pin(), have+1, org.Envelopes()[have:]) {
		if err := u.send(f); err != nil {
			return err
		}
	}
	for _, r := range org.Latest().Runners {
		env, v, err := u.st.LoadPolicy(org.Pin(), r.Env)
		if err != nil {
			continue
		}
		if err := u.send(&protocol.Frame{Policy: &protocol.PolicyFrame{Env: r.Env, Org: org.Pin(), Version: v, Envelope: env}}); err != nil {
			return err
		}
	}
	return nil
}

// await reads frames until one answers the question with this ref. The other
// frames are kept for the loop.
func (u *UI) await(ctx context.Context, ref uint64, timeout time.Duration) (*protocol.Frame, error) {
	deadline := time.After(timeout)
	for {
		select {
		case f, ok := <-u.frames:
			if !ok {
				return nil, errors.New("the connection to the relay closed")
			}
			if f.Ref != nil && *f.Ref == ref {
				return f, nil
			}
			u.early = append(u.early, f)
		case <-deadline:
			return nil, errors.New("no answer from the relay")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// online asks which runners are connected to the relay.
func (u *UI) online(ctx context.Context) ([]string, error) {
	u.nextRef++
	ref := u.nextRef
	if err := u.send(&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}}); err != nil {
		return nil, err
	}
	f, err := u.await(ctx, ref, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if f.Online == nil {
		return nil, errors.New("the relay gave a wrong answer")
	}
	return f.Online.Envs, nil
}

// readAnswer reads one line that the user types, for a question at the start,
// in lower case.
func (u *UI) readAnswer(ctx context.Context, question string) string {
	return strings.ToLower(u.readLine(ctx, question))
}

// readLine reads one line that the user types, for a question at the start.
func (u *UI) readLine(ctx context.Context, question string) string {
	u.printf("%s", question)
	if u.in != nil { // the TUI has not started: read a line of the terminal
		line, err := u.in.ReadString('\n')
		if err != nil && line == "" {
			return ""
		}
		return strings.TrimSpace(line)
	}
	select {
	case line, ok := <-u.lines:
		if !ok {
			return ""
		}
		return strings.TrimSpace(line)
	case <-ctx.Done():
		return ""
	}
}

// ---- the runners ----

type publicFile struct {
	Name       string            `json:"name"`
	Signing    protocol.KeyID    `json:"signing"`
	Encryption protocol.X25519ID `json:"encryption"`
}

func readPublic(path string) (*publicFile, error) {
	b, err := store.ReadSmall(filepath.Join(path, "public.json"), 4096)
	if err != nil {
		return nil, err
	}
	var p publicFile
	if err := protocol.Decode(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// addRunner adds a runner to the personal organization (design 5.9), and
// publishes the new version and the policy.
func (u *UI) addRunner(ctx context.Context, p *publicFile, ask bool) error {
	pub, err := p.Signing.PublicKey()
	if err != nil {
		return err
	}
	x, err := p.Encryption.PublicKey()
	if err != nil {
		return err
	}
	have := u.id.Org.Version()
	err = u.id.AddLocalRunner(p.Name, pub, x, false)
	if errors.Is(err, store.ErrNameTaken) {
		if !ask || u.readAnswer(ctx, fmt.Sprintf("Another runner has the name %q in your keyring. Replace it? [y/N] ", p.Name)) != "y" {
			return fmt.Errorf("the runner %q was not added: its name is taken", p.Name)
		}
		err = u.id.AddLocalRunner(p.Name, pub, x, true)
	}
	if err != nil {
		return err
	}
	return u.publishOrg(have)
}

// runners follows design 2.1 and 5.9: it offers to add the local runners that
// are in no keyring, and starts a runner when none runs.
func (u *UI) runners(ctx context.Context) error {
	infos, err := u.st.ListRunners()
	if err != nil {
		return err
	}
	var added []string
	for _, info := range infos {
		p, err := readPublic(info.Path)
		if err != nil || p.Name != info.Name {
			continue
		}
		if r, ok := u.id.Org.Latest().RunnerFor(p.Name); ok && r.Key == p.Signing {
			continue
		}
		if u.readAnswer(ctx, fmt.Sprintf("Add the runner %q to your environments? [y/N] ", p.Name)) != "y" {
			continue
		}
		if err := u.addRunner(ctx, p, true); err != nil {
			u.printf("%v\n", err)
			continue
		}
		added = append(added, p.Name)
	}
	if len(added) > 0 {
		u.settle(ctx, added)
	}

	online, err := u.online(ctx)
	if err != nil {
		return err
	}
	switch {
	case len(online) > 0:
		for _, name := range online {
			label := ""
			if r, ok := u.id.Org.Latest().RunnerFor(name); ok {
				label = r.Label
			}
			u.printf("Connected to the runner %s\n", title(name, label))
		}
	case u.o.NoServe:
		u.printf("No local runner.\n")
	default:
		return u.startRunner(ctx, infos)
	}
	return nil
}

// settle waits until the runners that the UI added are connected.
func (u *UI) settle(ctx context.Context, names []string) {
	deadline := time.Now().Add(u.o.Settle)
	for time.Now().Before(deadline) {
		online, err := u.online(ctx)
		if err != nil {
			return
		}
		all := true
		for _, n := range names {
			found := false
			for _, o := range online {
				found = found || o == n
			}
			all = all && found
		}
		if all {
			return
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
	u.printf("The runner did not connect in %v. Look at its log in %s.\n", u.o.Settle, filepath.Join(u.st.Dir(), "runners"))
}

func tilde(p string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return p
}

// chooseRunner asks which runner to start, and where (design 2.1, rule 2). It
// first offers the runner of the current directory. When the user declines, it
// offers the other runners that started in a directory before. It returns an
// empty name when the user starts none.
func (u *UI) chooseRunner(ctx context.Context, infos []store.RunnerInfo) (name, dir string, err error) {
	name = u.o.RunnerName
	what := "one"
	if r, ok := runner.LastIn(infos, u.o.Wd); ok && name == "" {
		name = r.Name
	}
	if name == "" {
		if name, err = runner.NewName(); err != nil {
			return "", "", err
		}
	} else {
		what = "the runner " + name
	}
	if u.readAnswer(ctx, fmt.Sprintf("No pasteless runner is currently receiving commands. Start %s in %s? [y/N] ", what, tilde(u.o.Wd))) == "y" {
		return name, u.o.Wd, nil
	}
	var others []store.RunnerInfo
	for _, r := range infos {
		if r.Dir != "" && r.Dir != u.o.Wd {
			others = append(others, r)
		}
	}
	if len(others) > 0 {
		u.printf("Other runners that you started before:\n")
		for i, r := range others {
			missing := ""
			if _, err := os.Stat(r.Dir); err != nil {
				missing = " (this directory does not exist)"
			}
			u.printf("  %d. %s, in %s%s\n", i+1, r.Name, tilde(r.Dir), missing)
		}
		n, err := strconv.Atoi(u.readAnswer(ctx, "Start one of them? Type its number, or press Enter for none: "))
		if err == nil && n >= 1 && n <= len(others) {
			r := others[n-1]
			if _, err := os.Stat(r.Dir); err == nil {
				return r.Name, r.Dir, nil
			}
			dir := u.readLine(ctx, "Directory to start it in: ")
			if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
				return "", "", fmt.Errorf("%q is not a directory", dir)
			}
			return r.Name, dir, nil
		}
	}
	u.printf("No runner started. Use pasteless --no-serve (or no-serve: true in the config) to not be asked.\n")
	return "", "", nil
}

// startRunner starts the runner that the user chooses. The runner is a child
// process, and stops when the UI stops. The UI adds its key to the keyring with
// no question, because the UI started it.
func (u *UI) startRunner(ctx context.Context, infos []store.RunnerInfo) error {
	name, dir, err := u.chooseRunner(ctx, infos)
	if err != nil || name == "" {
		return err
	}
	stop, err := u.o.Spawn(ctx, name, dir)
	if err != nil {
		return err
	}
	u.stops = append(u.stops, stop)
	rd, err := u.st.Runner(name)
	if err != nil {
		return err
	}
	var p *publicFile
	deadline := time.Now().Add(u.o.Settle)
	for time.Now().Before(deadline) {
		if p, err = readPublic(rd.Path); err == nil && p.Name == name {
			break
		}
		p = nil
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if p == nil {
		return fmt.Errorf("the runner %q did not start: look at %s", name, filepath.Join(rd.Path, "serve.log"))
	}
	if r, ok := u.id.Org.Latest().RunnerFor(name); !ok || r.Key != p.Signing {
		if err := u.addRunner(ctx, p, true); err != nil {
			return err
		}
	}
	u.settle(ctx, []string{name})
	u.printf("Started the runner %s\n", name)
	return nil
}

// ---- the reviews ----

func (u *UI) loop(ctx context.Context) error {
	for _, f := range u.early {
		u.onFrame(f)
	}
	u.early = nil
	for {
		u.promptIfIdle()
		select {
		case <-ctx.Done():
			return nil
		case f, ok := <-u.frames:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("the connection to the relay closed")
			}
			u.onFrame(f)
		case line, ok := <-u.lines:
			if !ok {
				return nil // the input ended
			}
			if err := u.onLine(line); err != nil {
				return err
			}
		}
	}
}

// acceptReview opens and checks a sealed review. The review can name a newer
// version of the keyring that another program signed, so it reads the keys again
// when the first check fails.
func (u *UI) acceptReview(s *protocol.Sealed) (*Review, error) {
	r, err := VerifyReview(s, u.id.Device, u.id.Org)
	if err != nil {
		u.reload()
		r, err = VerifyReview(s, u.id.Device, u.id.Org)
	}
	return r, err
}

func (u *UI) onFrame(f *protocol.Frame) {
	if f.Join != nil {
		u.onJoin(f.Join)
		return
	}
	if f.Error != nil {
		u.printf("\nThe relay said %s: %s\n", f.Error.Code, f.Error.Text)
		return
	}
	if f.Sealed == nil || f.Sealed.Type != protocol.SealedReview {
		return
	}
	r, err := u.acceptReview(f.Sealed)
	if err != nil {
		u.printf("\nI ignored a review that is not valid: %v\n", err)
		return
	}
	replace := func(list []*Review) ([]*Review, bool) {
		for i, x := range list {
			if x.Msg.ID == r.Msg.ID {
				list[i] = r
				return list, true
			}
		}
		return list, false
	}
	if u.cur != nil && u.cur.Msg.ID == r.Msg.ID {
		u.printf("\nThe runner made a new review of %s. This is the new one:\n", r.Msg.ID)
		u.cur = nil
		u.pending = append([]*Review{r}, u.pending...)
		return
	}
	var found bool
	if u.pending, found = replace(u.pending); found {
		return
	}
	if u.skipped, found = replace(u.skipped); found {
		return
	}
	u.pending = append(u.pending, r)
}

func (u *UI) promptIfIdle() {
	if u.cur != nil || len(u.pending) == 0 {
		return
	}
	u.cur, u.pending = u.pending[0], u.pending[1:]
	u.printf("\n%s", Format(u.cur, u.now()))
	if n := len(u.pending); n > 0 {
		u.printf("(%d more waiting)\n", n)
	}
	u.printf("[a] approve   [d] decline   [s] skip > ")
}

func (u *UI) onLine(line string) error {
	if fields := strings.Fields(line); len(fields) > 0 && strings.EqualFold(fields[0], "invite") {
		u.cmdInvite(fields[1:])
		return nil
	}
	cmd := strings.ToLower(strings.TrimSpace(line))
	if u.cur == nil {
		if cmd == "r" && len(u.skipped) > 0 {
			u.pending, u.skipped = append(u.pending, u.skipped...), nil
		}
		return nil
	}
	r := u.cur
	switch cmd {
	case "a", "approve":
		u.cur = nil
		return u.decide(r, true)
	case "d", "decline":
		u.cur = nil
		return u.decide(r, false)
	case "s", "skip":
		u.cur = nil
		u.skipped = append(u.skipped, r)
		u.printf("Skipped %s. It waits at the runner. Type r to see the skipped reviews again.\n", r.Msg.ID)
	default:
		u.printf("Type a, d or s (or invite) > ")
	}
	return nil
}

// decide signs the decision of the user, and sends it to the runner.
func (u *UI) decide(r *Review, approve bool) error {
	u.reload()
	d := protocol.Decision{User: u.id.UserRef(), Org: u.id.OrgRef(), At: u.now().UTC().Truncate(time.Second)}
	word := "Declined"
	if approve {
		h := r.Hash
		d.Approve = &h
		word = "Approved"
	} else {
		rq := r.Msg.Request
		d.Decline = &rq
	}
	env, err := protocol.SignMessage(&d, u.id.Device.Signer())
	if err != nil {
		return err
	}
	if err := u.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: r.Msg.Env, Envelope: env}}); err != nil {
		return err
	}
	u.printf("%s %s.\n", word, r.Msg.ID)
	return nil
}
