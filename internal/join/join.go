package join

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// Options are the settings of `pasteless join`.
type Options struct {
	DataDir  string // "": the default data directory
	RelayDir string // the directory of the sockets of the relay
	Socket   string // the socket of the requesters. "": PASTELESS_SOCKET, then RelayDir
	Name     string // a device: its name. "": the name of the host
	Out      io.Writer
	Wait     time.Duration // how long to wait for the approval. 0: 60 seconds
	Every    time.Duration // the time between two questions. 0: 1 second
	Now      func() time.Time
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Options) printf(format string, a ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, format, a...)
	}
}

func (o *Options) socket() string {
	if o.Socket != "" {
		return o.Socket
	}
	if v := os.Getenv("PASTELESS_SOCKET"); v != "" {
		return v
	}
	return relay.PathsIn(o.RelayDir).Requesters
}

func truncate(s string, n int) string {
	for utf8.RuneCountInString(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// Run reads an invite and joins (ADR 0015). It handles the kinds `device` and
// `runner`.
func Run(ctx context.Context, o Options, str string) error {
	iv, err := invite.Parse(str)
	if err != nil {
		return fmt.Errorf("bad invite: %w", err)
	}
	if err := iv.Check(o.now()); err != nil {
		if errors.Is(err, invite.ErrExpired) {
			return errors.New("the invite has expired: ask for a new one")
		}
		return err
	}
	switch iv.Kind {
	case invite.KindDevice:
		return joinDevice(ctx, &o, iv)
	case invite.KindRunner:
		if o.Name != "" {
			return errors.New("a runner has no nickname: its name is the environment of the invite")
		}
		return joinRunner(ctx, &o, iv)
	case invite.KindAdvisor:
		return joinAdvisor(ctx, &o, iv)
	case invite.KindRequester:
		return errors.New("this invite is for a requester: use couldyou --join")
	}
	return fmt.Errorf("pasteless join does not handle the kind %q", iv.Kind)
}

func (o *Options) wait() time.Duration {
	if o.Wait > 0 {
		return o.Wait
	}
	return 60 * time.Second
}

func (o *Options) every() time.Duration {
	if o.Every > 0 {
		return o.Every
	}
	return time.Second
}

// sendJoin sends the join frame, and remembers its ref.
func sendJoin(c *conn, iv *invite.Invite, who invite.Joiner) error {
	jf, err := invite.NewJoin(iv, who)
	if err != nil {
		return err
	}
	ref := c.nextRef()
	c.joinRef = ref
	return c.send(&protocol.Frame{Ref: &ref, Join: jf})
}

// poll runs try every o.every() until it returns true, an error, or the time
// of the invite is over. A try that returns errUnknownKeyring or errTimeout is
// tried again: the approval UI has not answered yet.
func (o *Options) poll(ctx context.Context, try func() (bool, error)) error {
	deadline := time.Now().Add(o.wait())
	for {
		done, err := try()
		switch {
		case done:
			return nil
		case err == nil, errors.Is(err, errUnknownKeyring), errors.Is(err, errTimeout):
		default:
			return err
		}
		if time.Now().Add(o.every()).After(deadline) {
			return errors.New("no answer: the invite may be wrong, used or expired")
		}
		select {
		case <-time.After(o.every()):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// appendUser adds versions to a user chain, or starts it.
func appendUser(chain *keyring.UserChain, envs []protocol.Envelope) (*keyring.UserChain, error) {
	var err error
	for _, e := range envs {
		if chain == nil {
			chain, err = keyring.NewUserChain(e)
		} else {
			err = chain.Append(e)
		}
		if err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// ---- a device ----

func joinDevice(ctx context.Context, o *Options, iv *invite.Invite) error {
	dir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dir, true)
	if err != nil {
		return err
	}
	if _, err := st.LoadSelf(); err == nil {
		return fmt.Errorf("this machine has a keyring already (%s)", dir)
	} else if !errors.Is(err, store.ErrNoSelf) {
		return err
	}
	key, _, err := store.LoadOrCreateKey(st.DeviceKeyPath())
	if err != nil {
		return err
	}
	name := o.Name
	if name == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			name = h
		} else {
			name = "device"
		}
	}
	name = truncate(name, invite.MaxName)

	c, err := dial(o.socket())
	if err != nil {
		return err
	}
	defer c.close()
	_, x := key.PublicKeys()
	if err := sendJoin(c, iv, invite.Joiner{Signer: key.Signer(), Enc: x, Name: name}); err != nil {
		return err
	}

	var chain *keyring.UserChain
	err = o.poll(ctx, func() (bool, error) {
		after := 0
		if chain != nil {
			after = chain.Version()
		}
		envs, _, err := c.fetch(iv.Pin, after, 5*time.Second)
		if err != nil {
			return false, err
		}
		if chain, err = appendUser(chain, envs); err != nil {
			return false, fmt.Errorf("the relay sent a keyring that does not verify: %w", err)
		}
		if chain.Pin() != iv.Pin {
			return false, errors.New("the relay sent a keyring with another pin")
		}
		return invite.InUserChain(chain, iv, key.SigKey(), o.now()), nil
	})
	if err != nil {
		return err
	}

	// The personal organization: the user keyring names it.
	var orgPin protocol.Hash
	for _, r := range chain.Latest().Orgs {
		if r.Name == store.PersonalOrgName {
			orgPin = r.Pin
		}
	}
	if orgPin == "" {
		return errors.New("the user keyring names no personal organization")
	}
	lookup := func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		if pin == chain.Pin() {
			if s := chain.State(version); s != nil {
				return s, nil
			}
		}
		return nil, keyring.ErrUnknownUser
	}
	org, pols, err := fetchOrg(c, orgPin, lookup)
	if err != nil {
		return err
	}
	if err := st.SaveUserChain(chain); err != nil {
		return err
	}
	if err := st.SaveOrgChain(org); err != nil {
		return err
	}
	savePolicies(st, org, lookup, pols)
	if err := st.SaveSelf(store.Self{User: chain.Pin(), PersonalOrg: org.Pin()}); err != nil {
		return err
	}
	o.printf("This machine is a device of %s. Run `pasteless`.\n", chain.Latest().Name)
	return nil
}

// fetchOrg gets an organization chain and its policies, and verifies the
// chain from its pin.
func fetchOrg(c *conn, pin protocol.Hash, lookup keyring.UserLookup) (*keyring.OrgChain, []protocol.PolicyFrame, error) {
	envs, pols, err := c.fetch(pin, 0, 10*time.Second)
	if errors.Is(err, errUnknownKeyring) {
		return nil, nil, errors.New("the relay does not have the organization keyring: is pasteless running on the first machine?")
	}
	if err != nil {
		return nil, nil, err
	}
	org, err := keyring.VerifyOrgChain(envs, lookup)
	if err != nil {
		return nil, nil, fmt.Errorf("the organization keyring does not verify: %w", err)
	}
	if org.Pin() != pin {
		return nil, nil, errors.New("the relay sent an organization keyring with another pin")
	}
	return org, pols, nil
}

// savePolicies keeps the policies that verify. A policy that does not verify is
// dropped: the runner would refuse it too.
func savePolicies(st *store.Store, org *keyring.OrgChain, lookup keyring.UserLookup, pols []protocol.PolicyFrame) {
	for _, pf := range pols {
		if pf.Org != org.Pin() {
			continue
		}
		if p, err := policy.Verify(pf.Envelope, org, lookup); err == nil {
			st.SavePolicy(org.Pin(), p.Env, p.Version, pf.Envelope)
		}
	}
}

// waitOrg waits until the organization keyring has the key that joined. It returns the chain, the
// user chains that verify it, the policies, and the lookup for the user chains.
func waitOrg(ctx context.Context, o *Options, c *conn, iv *invite.Invite, key *store.KeyPair) (
	org *keyring.OrgChain, users map[protocol.Hash]*keyring.UserChain, pols []protocol.PolicyFrame, lookup keyring.UserLookup, err error) {
	users = map[protocol.Hash]*keyring.UserChain{}
	lookup = func(pin protocol.Hash, version int) (*keyring.UserState, error) {
		uc := users[pin]
		if uc == nil || uc.State(version) == nil {
			envs, _, err := c.fetch(pin, 0, 10*time.Second)
			if err != nil {
				return nil, keyring.ErrUnknownUser
			}
			if uc, err = appendUser(nil, envs); err != nil || uc.Pin() != pin {
				return nil, keyring.ErrUnknownUser
			}
			users[pin] = uc
		}
		if s := uc.State(version); s != nil {
			return s, nil
		}
		return nil, keyring.ErrUnknownUser
	}
	err = o.poll(ctx, func() (bool, error) {
		var err error
		org, pols, err = fetchOrg(c, iv.Pin, lookup)
		if err != nil {
			org = nil
			return false, err
		}
		return invite.InOrgChain(org, iv, key.SigKey(), ""), nil
	})
	return org, users, pols, lookup, err
}

// ---- a runner ----

func joinRunner(ctx context.Context, o *Options, iv *invite.Invite) error {
	env := *iv.Env
	dir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dir, true)
	if err != nil {
		return err
	}
	rd, err := st.Runner(env)
	if err != nil {
		return err
	}
	lock, err := rd.Lock() // a runner that runs has the lock
	if err != nil {
		var le *store.LockedError
		if errors.As(err, &le) {
			return fmt.Errorf("the runner %q is running: stop it first", env)
		}
		return err
	}
	defer lock.Close()
	if runner.HasOrgFile(rd.Path) {
		return fmt.Errorf("the runner %q has joined an organization already (%s)", env, filepath.Join(rd.Path, "org.json"))
	}
	key, _, err := rd.Key()
	if err != nil {
		return err
	}

	c, err := dial(o.socket())
	if err != nil {
		return err
	}
	defer c.close()
	_, x := key.PublicKeys()
	if err := sendJoin(c, iv, invite.Joiner{Signer: key.Signer(), Enc: x, Name: truncate(env, invite.MaxName)}); err != nil {
		return err
	}

	org, users, pols, lookup, err := waitOrg(ctx, o, c, iv, key)
	if err != nil {
		return err
	}
	for _, uc := range users {
		if err := st.SaveUserChain(uc); err != nil {
			return err
		}
	}
	if err := st.SaveOrgChain(org); err != nil {
		return err
	}
	savePolicies(st, org, lookup, pols)
	if err := runner.WriteOrgFile(rd.Path, org.Pin()); err != nil {
		return err
	}
	o.printf("The runner %q joined your keyring. Start it with: pasteless serve %s\n", env, shellWord(env))
	return nil
}

// ---- an advisor ----

func joinAdvisor(ctx context.Context, o *Options, iv *invite.Invite) error {
	dir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dir, true)
	if err != nil {
		return err
	}
	ad, err := st.AdvisorDir()
	if err != nil {
		return err
	}
	if runner.HasOrgFile(ad) {
		return fmt.Errorf("this machine is an advisor already (%s)", ad)
	}
	name := o.Name
	if name == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			name = h
		} else {
			name = "advisor"
		}
	}
	name = truncate(name, invite.MaxName)
	key, _, err := store.LoadOrCreateKey(filepath.Join(ad, "key.json"))
	if err != nil {
		return err
	}
	c, err := dial(o.socket())
	if err != nil {
		return err
	}
	defer c.close()
	_, x := key.PublicKeys()
	if err := sendJoin(c, iv, invite.Joiner{Signer: key.Signer(), Enc: x, Name: name}); err != nil {
		return err
	}
	org, users, pols, lookup, err := waitOrg(ctx, o, c, iv, key)
	if err != nil {
		return err
	}
	for _, uc := range users {
		if err := st.SaveUserChain(uc); err != nil {
			return err
		}
	}
	if err := st.SaveOrgChain(org); err != nil {
		return err
	}
	savePolicies(st, org, lookup, pols)
	if err := runner.WriteOrgFile(ad, org.Pin()); err != nil {
		return err
	}
	o.printf("This machine is the advisor %q of your keyring. Start it with: pasteless advisor --advice-command COMMAND\n", name)
	return nil
}

// shellWord quotes a name for a command line, if it needs it.
func shellWord(s string) string {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '@' || r == '%' || r == '+' ||
			r == '=' || r == ':' || r == ',' || r == '.' || r == '/' || r == '-' || r == '_') {
			return "'" + replaceQuote(s) + "'"
		}
	}
	return s
}

func replaceQuote(s string) string {
	out := ""
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
		} else {
			out += string(r)
		}
	}
	return out
}
