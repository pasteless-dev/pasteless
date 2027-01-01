package approval

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// A link is the connection of the UI to one entry of the list of relays (ADR 0054), for one
// organization (ADR 0053). The UI has one link for each entry, for the personal organization.
// Each link connects, and connects again after a loss, alone.
type link struct {
	e        relaynet.Entry
	org      protocol.Hash      // the pin of the organization of the link
	label    string             // the name of a shared organization, for the lines. "": the personal one
	cancel   context.CancelFunc // stops the link of a shared organization
	resynced time.Time          // when resync closed the connection
	start    bool               // the UI starts the relay of this entry when none runs

	wmu sync.Mutex
	nc  net.Conn // nil: the link is down

	// The result of the first try: the error, or nil when the link is up and said hello.
	once     sync.Once
	settled  chan struct{}
	firstErr error
}

func newLink(e relaynet.Entry, org protocol.Hash) *link {
	return &link{e: e, org: org, settled: make(chan struct{})}
}

// settle records the result of the first try. Later calls do nothing.
func (l *link) settle(err error) {
	l.once.Do(func() { l.firstErr = err; close(l.settled) })
}

// write sends a frame. The caller holds wmu.
func (l *link) write(f *protocol.Frame) error {
	if l.nc == nil {
		return fmt.Errorf("the connection to %s is down", l.e)
	}
	line, err := f.Line()
	if err != nil {
		return err
	}
	return protocol.WriteLineDeadline(l.nc, line)
}

func (l *link) send(f *protocol.Frame) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	return l.write(f)
}

// resyncAfter is how long a link waits between two resyncs: a review that is not valid would
// otherwise make the link connect again and again.
const resyncAfter = 5 * time.Minute

// resync closes the connection of the link of a shared organization, so that it connects again and
// gets the newest versions of the keyring. It does this once in resyncAfter.
func (l *link) resync(now time.Time) {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.nc == nil || (!l.resynced.IsZero() && now.Sub(l.resynced) < resyncAfter) {
		return
	}
	l.resynced = now
	l.nc.Close()
}

// broadcastOrg sends a frame of the keyring of an organization on the links of this organization.
// It fails only when no link took it.
func (u *UI) broadcastOrg(pin protocol.Hash) func(*protocol.Frame) error {
	return func(f *protocol.Frame) error { return u.sendOn(func(l *link) bool { return l.org == pin }, f) }
}

// broadcast sends a frame on every link that is up. It fails only when no link took it. A link
// that is down gets the keyrings and the policies when it connects again (hello).
func (u *UI) broadcast(f *protocol.Frame) error {
	return u.sendOn(func(*link) bool { return true }, f)
}

func (u *UI) sendOn(want func(*link) bool, f *protocol.Frame) error {
	var first error
	sent := false
	for _, l := range u.links {
		if !want(l) {
			continue
		}
		if err := l.send(f); err == nil {
			sent = true
		} else if first == nil {
			first = err
		}
	}
	if sent {
		return nil
	}
	return first
}

// startLinks makes the links and starts them. A program that shows reviews connects again
// after a loss. The other programs try once. It waits for the first try of the local entries: it
// is quick, and the user must see the error at once. The servers connect in the background,
// unless no local entry is up. It fails when no link is up.
func (u *UI) startLinks(ctx context.Context) error {
	start := u.o.StartRelay
	for _, e := range u.o.Relays {
		l := newLink(e, u.id.Org.Pin())
		if start && !e.IsServer() {
			l.start, start = true, false // the UI starts the first local relay only
		}
		u.links = append(u.links, l)
	}
	u.ctx = ctx
	u.wg.Add(1) // the UI itself: the frames stay open while it runs, also when every link has stopped
	context.AfterFunc(ctx, u.wg.Done)
	for _, l := range u.links {
		u.runLink(ctx, l)
	}
	go func() { u.wg.Wait(); close(u.frames) }()
	wait := func(server bool) bool {
		up := false
		for _, l := range u.links {
			if l.e.IsServer() == server {
				<-l.settled
				up = up || l.firstErr == nil
			}
		}
		return up
	}
	if wait(false) || wait(true) {
		u.syncLinks()
		return nil
	}
	errs := make([]error, len(u.links))
	for i, l := range u.links {
		errs[i] = l.firstErr
	}
	return relaynet.NoRelay(u.o.Relays, errs)
}

// runLink runs a link until the context ends.
func (u *UI) runLink(ctx context.Context, l *link) {
	u.wg.Go(func() {
		defer l.settle(errors.New("the link stopped"))
		run := func(ctx context.Context) error { return u.session(ctx, l) }
		if !u.review {
			_ = run(ctx)
			return
		}
		logf := func(format string, a ...any) {
			if l.label != "" {
				format = "organization " + l.label + ": " + format
			}
			fmt.Fprintf(&u.linkNotes, format+"\n", a...)
		}
		// A server that does not know the organization stops the link with no line: a user
		// who did not log in has no organization there.
		_ = relaynet.Keep(ctx, l.e, "pasteless", logf, run)
	})
}

// syncLinks opens a link to each server for each organization that the user keyring lists, and
// closes the links of the organizations that it does not list any more (ADR 0053). The local
// relays have one link for all the organizations of their host. The caller is the loop of the TUI,
// the only one that reads the links. Only a program that shows reviews has shared links.
func (u *UI) syncLinks() {
	if u.ctx == nil || u.ctx.Err() != nil || !u.review {
		return
	}
	personal := u.id.Org.Pin()
	listed := map[protocol.Hash]string{}
	for _, o := range u.id.User.Latest().Orgs {
		if o.Pin != personal {
			listed[o.Pin] = o.Name
		}
	}
	links := u.links[:0]
	have := map[string]bool{}
	for _, l := range u.links {
		if _, ok := listed[l.org]; l.org != personal && !ok {
			l.cancel()
			continue
		}
		have[l.e.String()+" "+string(l.org)] = true
		links = append(links, l)
	}
	u.links = links
	for pin, name := range listed {
		for _, e := range u.o.Relays {
			if !e.IsServer() || have[e.String()+" "+string(pin)] {
				continue
			}
			ctx, cancel := context.WithCancel(u.ctx)
			l := newLink(e, pin)
			l.label, l.cancel = name, cancel
			u.links = append(u.links, l)
			u.runLink(ctx, l)
		}
	}
}

// childRelay is the relay of the runner and the advisor that the UI starts (ADR 0055): the first
// entry that is not a server. "": the list has none.
func childRelay(list []relaynet.Entry) string {
	for _, e := range list {
		if !e.IsServer() {
			return e.String()
		}
	}
	return ""
}

// dial connects to the relay of the link, and starts it first when this program may. The chain of
// the user makes the device key known to the relay (ADR 0049). A server gets the pin of the
// personal organization (ADR 0053).
func (u *UI) dial(l *link, id *store.Identity) (net.Conn, error) {
	if l.start {
		if err := relaynet.EnsureRunning(l.e.String(), u.st.Dir()); err != nil {
			return nil, err
		}
	}
	userChain := protocol.ChainFrames(id.User.Pin(), 1, id.User.Envelopes())
	return relaynet.ConnectEntry(l.e, l.org, protocol.RoleDevice, id.Device.Signer(), userChain)
}

// session connects to the relay of the link, says hello, and reads the frames until the
// connection ends or the context ends. It reads the keys from the data directory, and not from
// the memory of the UI: the UI changes them in its own goroutine, and every change is saved.
func (u *UI) session(ctx context.Context, l *link) error {
	id, err := store.LoadIdentity(u.st)
	if err != nil {
		l.settle(err)
		return err
	}
	nc, err := u.dial(l, id)
	if err != nil {
		l.settle(err)
		return err
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	br := bufio.NewReaderSize(nc, 32<<10)
	// No other frame goes before hello: wmu is held until the hello and the keyrings are sent.
	l.wmu.Lock()
	l.nc = nc
	err = u.hello(id, l, l.write)
	l.wmu.Unlock()
	defer func() {
		l.wmu.Lock()
		l.nc = nil
		l.wmu.Unlock()
	}()
	l.settle(err)
	if err != nil {
		return err
	}
	if l.org != id.Org.Pin() {
		// The relay answers a question only after hello. The frames that come meanwhile wait until
		// the UI has the chain: it verifies a review with it.
		ch, held, err := syncOrg(l.send, nc, br, id, l.org)
		if err != nil {
			return fmt.Errorf("the keyring of the organization: %w", err)
		}
		u.mu.Lock()
		u.shared[l.org] = ch
		u.mu.Unlock()
		for _, f := range held {
			select {
			case u.frames <- frameMsg{f, l}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			return fmt.Errorf("the connection to the relay closed: %w", err)
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			continue
		}
		select {
		case u.frames <- frameMsg{f, l}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// hello sends hello, and the organization chain and the policies that this device has. With
// keys, the relay sends this connection the reviews for the device. A program that only makes an
// invite connects without them.
func (u *UI) hello(id *store.Identity, l *link, send func(*protocol.Frame) error) error {
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleDevice, Keyrings: []protocol.KeyringRef{id.UserRef()}}
	if l.org == id.Org.Pin() {
		h.Keyrings = append(h.Keyrings, id.OrgRef())
	}
	if u.review {
		_, x := id.Device.PublicKeys()
		h.Keys = []protocol.EncID{protocol.NewEncID(x)}
	}
	if err := send(&protocol.Frame{Hello: h}); err != nil {
		return err
	}
	if l.org != id.Org.Pin() {
		return nil // the UI does not upload the keyring of a shared organization
	}
	return u.publishOrg(id, id.Org, send, 0)
}

// chainOf gives the chain of the organization of a link. A link with no organization is the personal one.
func (u *UI) chainOf(id *store.Identity, l *link) (*keyring.OrgChain, error) {
	if l == nil || l.org == id.Org.Pin() {
		return id.Org, nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if ch := u.shared[l.org]; ch != nil {
		return ch, nil
	}
	return nil, fmt.Errorf("the UI has no keyring for the organization %s", l.org)
}

// publishOrg sends the versions of the organization keyring after `have`, and the policy of each
// environment.
func (u *UI) publishOrg(id *store.Identity, org *keyring.OrgChain, send func(*protocol.Frame) error, have int) error {
	for _, f := range protocol.ChainFrames(org.Pin(), have+1, org.Envelopes()[have:]) {
		if err := send(f); err != nil {
			return err
		}
	}
	for _, r := range org.Latest().Runners {
		id := string(r.Key.ID())
		env, v, err := u.st.LoadPolicy(org.Pin(), id)
		if err != nil {
			continue
		}
		if err := send(&protocol.Frame{Policy: &protocol.PolicyFrame{Env: id, Org: org.Pin(), Version: v, Envelope: env}}); err != nil {
			return err
		}
	}
	return nil
}
