package approval

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/pasteless-dev/pasteless/internal/advise"
	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Options are the settings of the approval UI.
type Options struct {
	DataDir    string
	Relays     []relaynet.Entry // the relays, in the order of PASTELESS_RELAY (ADR 0054)
	StartRelay bool             // start a relay when none runs
	In         io.Reader
	Out        io.Writer
	Wd         string // the working directory. "": the current directory
	// Spawn starts the runner with this ID in this directory, and returns the
	// function that stops it. nil: a child process of `pasteless serve`
	// (SpawnProcess).
	Spawn func(ctx context.Context, id, dir string) (stop func(), err error)
	// ModelURL is the chat completions URL of the model server of the advisor that the key m
	// starts. "": the default of `pasteless advise`, Ollama on this machine.
	ModelURL string
	// Models lists the models of the server. nil: ask the server at ModelURL (advise.ListModels).
	Models func(ctx context.Context) ([]string, error)
	// SpawnAdvisor starts the advisor with this model, and returns the function that stops it.
	// nil: a child process of `pasteless advisor` (SpawnAdvisorProcess).
	SpawnAdvisor func(ctx context.Context, model string) (stop func(), err error)
	Now          func() time.Time
	HTTPClient   *http.Client // for the claim of an organization. nil: a client with a time limit of 30 seconds
	// Settle is how long the UI waits for a runner that it added to connect.
	// 0: 10 seconds.
	Settle time.Duration
}

// UI is a running approval UI.
type UI struct {
	o  Options
	st *store.Store
	id *store.Identity

	links     []*link // one for each entry of the list of relays, and for each server and shared organization (ADR 0053)
	ctx       context.Context
	wg        sync.WaitGroup
	mu        sync.Mutex
	shared    map[protocol.Hash]*keyring.OrgChain // the chains of the shared organizations, by pin
	review    bool                                // the program shows reviews: its links send keys and connect again (open)
	nextRef   uint64
	frames    chan frameMsg
	linkNotes noticeBuffer // what the links say: the TUI shows it

	stops       []func()
	advisorStop func()          // stops the advisor that the key m started. nil: there is none
	inv         *invite.Inviter // the invites that this UI made: in memory only (ADR 0011)
	in          *bufio.Reader   // the input of a program with no TUI, for the name of a requester
}

func (u *UI) now() time.Time {
	if u.o.Now != nil {
		return u.o.Now()
	}
	return time.Now()
}

func (u *UI) printf(format string, a ...any) { fmt.Fprintf(u.o.Out, format, a...) }

// open prepares the UI: the data directory, the keys and the links to the relays. With review,
// the links send the keys of the device, and connect again after a loss. The caller must call the
// returned function when it is done.
func open(ctx context.Context, o Options, review bool) (*UI, context.Context, func(), error) {
	if o.Wd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, nil, err
		}
		o.Wd = wd
	}
	if o.Spawn == nil {
		o.Spawn = SpawnProcess(o.DataDir, childRelay(o.Relays))
	}
	if o.SpawnAdvisor == nil {
		o.SpawnAdvisor = SpawnAdvisorProcess(o.DataDir, childRelay(o.Relays), o.ModelURL)
	}
	if o.Models == nil {
		o.Models = func(ctx context.Context) ([]string, error) {
			return advise.ListModels(ctx, cmp.Or(o.ModelURL, advise.DefaultURL))
		}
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
	u := &UI{o: o, st: st, inv: invite.NewInviter(o.Now), shared: map[protocol.Hash]*keyring.OrgChain{}}
	if err := u.identity(); err != nil {
		return nil, nil, nil, err
	}
	if len(o.Relays) == 0 {
		return nil, nil, nil, errors.New("no relay in the list")
	}
	u.review = review
	u.frames = make(chan frameMsg, 64)
	ctx, cancel := context.WithCancel(ctx)
	if err := u.startLinks(ctx); err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if review {
		// An organization that a past run created, and that the server did not claim yet (ADR 0067).
		_ = u.signAccepted(proposalAnswer{}, true, nil)
	}
	return u, ctx, func() {
		cancel()
		for _, stop := range u.stops {
			stop()
		}
		if u.advisorStop != nil {
			u.advisorStop()
		}
	}, nil
}

// Run runs the approval UI until the context ends, the input ends, or the
// relay closes. It starts a runner when the design says so (section 2.1).
func Run(ctx context.Context, o Options) error {
	if !isTerminal(o.In) || !isTerminal(o.Out) {
		return errors.New("pasteless needs a terminal")
	}
	u, ctx, done, err := open(ctx, o, true)
	if err != nil {
		return err
	}
	defer done()
	return u.runTUI(ctx)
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

// ---- the runners ----

type publicFile struct {
	Signing    protocol.SigKey `json:"signing"`
	Encryption protocol.EncKey `json:"encryption"`
}

func readPublic(path string) (*publicFile, error) {
	b, err := store.ReadSmall(filepath.Join(path, "public.json"), 16<<10)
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
// publishes the new version and the policy. The admin gives the name (ADR 0048).
func (u *UI) addRunner(p *publicFile, name string) error {
	// The key of the runner is in the store of this user: it signs the proof (ADR 0065).
	rd, err := u.st.Runner(string(p.Signing.ID()))
	if err != nil {
		return err
	}
	key, err := rd.Key()
	if err != nil {
		return err
	}
	have := u.id.Org.Version()
	if err := u.id.AddLocalRunner(name, key); err != nil {
		return fmt.Errorf("the runner %s was not added: %w", p.Signing.ID(), err)
	}
	return u.publishOrg(u.id, u.id.Org, u.broadcastOrg(u.id.Org.Pin()), have)
}

// offers gives the local runners that are in no keyring (design 2.1 and 5.9).
// The TUI asks the user about each one.
func (u *UI) offers() ([]*publicFile, error) {
	infos, err := u.st.ListRunners()
	if err != nil {
		return nil, err
	}
	var out []*publicFile
	for _, info := range infos {
		p, err := readPublic(info.Path)
		if err != nil || string(p.Signing.ID()) != info.Name {
			continue
		}
		if r, ok := u.id.Org.Latest().RunnerKey(p.Signing.ID()); ok && r.Key == p.Signing {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// runnerName gives the name of the runner with this ID in the chain of the personal organization or
// of a shared organization. It gives "" when no chain names it.
func (u *UI) runnerName(env string) string {
	if u.id != nil {
		if r, ok := u.id.Org.Latest().RunnerKey(protocol.KeyID(env)); ok {
			return r.Name
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, ch := range u.shared {
		if r, ok := ch.Latest().RunnerKey(protocol.KeyID(env)); ok {
			return r.Name
		}
	}
	return ""
}

// dirOf gives the directory where the local runner with this ID started last,
// for the screen. It gives "" for a runner of another host, and when there is
// no file (ADR 0036).
func (u *UI) dirOf(id string) string {
	infos, err := u.st.ListRunners()
	if err != nil {
		return ""
	}
	for _, r := range infos {
		if r.Name == id {
			return r.Dir
		}
	}
	return ""
}

func tilde(p string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return p
}

// runnerToStart gives the ID of the runner that the TUI offers to start: the
// runner that started last in the current directory (ADR 0036). When there is
// none, existing is false and the key s makes a new runner (ADR 0048).
func (u *UI) runnerToStart() (id string, existing bool, err error) {
	infos, err := u.st.ListRunners()
	if err != nil {
		return "", false, err
	}
	if r, ok := runner.LastIn(infos, u.o.Wd); ok {
		return r.Name, true, nil
	}
	return "", false, nil
}

// spawnRunner starts the runner with this ID in this directory, and waits
// until it writes its public keys. With no ID, it makes a new runner first. It
// returns the function that stops it, and the keys. The runner is a child
// process, and stops when the UI stops. The caller adds the keys to the keyring
// with no question, because the UI started the runner.
func (u *UI) spawnRunner(ctx context.Context, id, dir string) (func(), *publicFile, error) {
	if id == "" {
		rd, err := runner.NewRunner(u.st)
		if err != nil {
			return nil, nil, err
		}
		id = rd.Name
	}
	stop, err := u.o.Spawn(ctx, id, dir)
	if err != nil {
		return nil, nil, err
	}
	rd, err := u.st.Runner(id)
	if err != nil {
		stop()
		return nil, nil, err
	}
	deadline := time.Now().Add(u.o.Settle)
	for time.Now().Before(deadline) {
		if p, err := readPublic(rd.Path); err == nil && string(p.Signing.ID()) == id {
			return stop, p, nil
		}
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			stop()
			return nil, nil, ctx.Err()
		}
	}
	stop()
	return nil, nil, fmt.Errorf("the runner %s did not start: look at %s", id, filepath.Join(rd.Path, "serve.log"))
}

// canStartAdvisor says whether the key m is on: the organization has one member. In a bigger
// organization an admin invites the advisor.
func (u *UI) canStartAdvisor() bool {
	return len(u.id.Org.Latest().Members) == 1
}

// modelFile is the file that keeps the model of the advisor (the key m). It has the name of the
// model, and nothing else.
func (u *UI) modelFile() (string, error) {
	ad, err := u.st.AdvisorDir()
	return filepath.Join(ad, "model"), err
}

// savedModel gives the model that the user chose last, or "".
func (u *UI) savedModel() string {
	f, err := u.modelFile()
	if err != nil {
		return ""
	}
	b, err := store.ReadSmall(f, 1024)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// startAdvisor makes this machine an advisor of the organization, when it is not one, starts the
// advisor program with the model, and keeps the model for the next start. The user is the admin
// of an organization of one, so there is no invite. It returns the function that stops the advisor.
func (u *UI) startAdvisor(ctx context.Context, model string) (func(), error) {
	ad, err := u.st.AdvisorDir()
	if err != nil {
		return nil, err
	}
	key, _, err := store.LoadOrCreateKey(filepath.Join(ad, "key.json"))
	if err != nil {
		return nil, err
	}
	name := "advisor"
	if h, err := os.Hostname(); err == nil && h != "" {
		name = h
	}
	have := u.id.Org.Version()
	if err := u.id.AddLocalAdvisor(name, key); err != nil {
		return nil, fmt.Errorf("the advisor was not added: %w", err)
	}
	if err := u.publishOrg(u.id, u.id.Org, u.broadcastOrg(u.id.Org.Pin()), have); err != nil {
		return nil, err
	}
	if err := runner.WriteOrgFile(ad, u.id.Org.Pin()); err != nil {
		return nil, err
	}
	stop, err := u.o.SpawnAdvisor(ctx, model)
	if err != nil {
		return nil, err
	}
	if f, err := u.modelFile(); err == nil {
		if err := store.WriteAtomic(f, []byte(model+"\n")); err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

// ---- the reviews ----

// acceptReview opens and checks a sealed review. The review can name a newer
// version of the keyring that another program signed, so it reads the keys again
// when the first check fails.
func (u *UI) acceptReview(s *protocol.Sealed, l *link) (*Review, error) {
	return verifyOn(u, l, func(org *keyring.OrgChain) (*Review, error) { return VerifyReview(s, u.id.Device, org) })
}

// verifyOn checks a sealed message with the chain of the organization of the link. When the
// check fails, it gets the keys again and tries once more. The personal organization reads them
// from the data directory. A shared organization gets them from its relay: the link connects again
// and syncs (resync).
func verifyOn[T any](u *UI, l *link, verify func(*keyring.OrgChain) (T, error)) (T, error) {
	try := func() (T, error) {
		org, err := u.chainOf(u.id, l)
		if err != nil {
			var zero T
			return zero, err
		}
		return verify(org)
	}
	v, err := try()
	if err != nil {
		if l == nil || l.org == u.id.Org.Pin() {
			u.reload()
		} else {
			l.resync(u.now())
		}
		v, err = try()
	}
	return v, err
}

// decide signs the decision of the user, and sends it to the runner.
func (u *UI) decide(r *Review, approve bool) error {
	u.reload()
	org, err := u.chainOf(u.id, r.from)
	if err != nil {
		return err
	}
	d := protocol.Decision{User: u.id.UserRef(), Org: protocol.KeyringRef{Pin: org.Pin(), Version: org.Version()}, At: u.now().UTC().Truncate(time.Second)}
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
	f := &protocol.Frame{Decision: &protocol.DecisionFrame{Env: r.Msg.Env, Envelope: env}}
	// The decision goes back on the relay of the review. A runner is on one relay (ADR 0055), so
	// the other relays cannot take it: when that link is down, the decision fails.
	if err := r.from.send(f); err != nil {
		return err
	}
	u.printf("%s %s.\n", word, r.Msg.ID)
	return nil
}
