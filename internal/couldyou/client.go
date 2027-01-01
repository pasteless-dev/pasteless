package couldyou

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// maxQuestions is the number of `keyring` questions in one run (ADR 0012).
const maxQuestions = 16

// Client is one run of couldyou.
type Client struct {
	Dir    string           // the requester directory
	Relays []relaynet.Entry // the relays, in the order of PASTELESS_RELAY (ADR 0054)
	Now    func() time.Time // nil: the real clock

	cache store.ChainCache
	key   *store.KeyPair
	conn  *conn
	entry relaynet.Entry // the relay of this attempt
	pin   protocol.Hash  // the organization that a connection to a server names (ADR 0053)

	questions int
	users     map[protocol.Hash]*keyring.UserChain
	orgs      map[protocol.Hash]*keyring.OrgChain
	fresh     map[protocol.Hash]bool // chains that the relay has updated in this run
}

// Failure is an error whose text is for the agent: couldyou prints it as
// `couldyou: TEXT`.
type Failure struct {
	Text  string
	cause error // what a caller can test with errors.Is
}

func (f *Failure) Error() string { return f.Text }
func (f *Failure) Unwrap() error { return f.cause }

// errNoRunner is the cause of the failure when no kept keyring has the runner.
var errNoRunner = errors.New("no runner")

func fail(format string, a ...any) error { return &Failure{Text: fmt.Sprintf(format, a...)} }

// rejected turns a failure before the request left this machine into the line `rejected (WHY)`.
// A script that reads the first word of the line sees the same word as for a rejection by the
// runner. Another error stays as it is.
func rejected(err error) error {
	var f *Failure
	if errors.As(err, &f) {
		return fail("rejected (%s)", f.Text)
	}
	return err
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) init() {
	c.questions = 0
	c.cache = store.ChainCache{Dir: c.Dir}
	c.users = map[protocol.Hash]*keyring.UserChain{}
	c.orgs = map[protocol.Hash]*keyring.OrgChain{}
	c.fresh = map[protocol.Hash]bool{}
}

// Close closes the connection.
func (c *Client) Close() {
	if c.conn != nil {
		c.conn.close()
		c.conn = nil
	}
}

// loadState reads requester.json and the key.
func (c *Client) loadState() (*store.RequesterFile, error) {
	c.init()
	rf, err := store.ReadRequester(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fail("this requester has not joined: ask the user for an invite, then run couldyou --join STRING")
	}
	if err != nil {
		return nil, fail("%v", err)
	}
	k, err := store.ReadKey(store.RequesterKeyPath(c.Dir))
	if err != nil {
		return nil, fail("%v", err)
	}
	c.key = k
	c.pin = rf.Connect
	return rf, nil
}

// onRelays calls f for each relay in order, until a relay does not refuse (ADR 0054). A relay
// refuses when it does not run, when it does not accept the connection, and when it says
// that the environment is offline. When every relay refuses, the error lists the answers.
// With reject, its text starts with `rejected`, as for a request that did not run.
func (c *Client) onRelays(reject bool, f func() (*Result, error)) (*Result, error) {
	var res *Result
	err := relaynet.Each(c.Relays, func(e relaynet.Entry) error {
		c.entry = e
		defer c.Close()
		r, err := f()
		if err == nil && r != nil && r.Reason == protocol.ErrOffline {
			return relaynet.Refused(errors.New(reasons[r.Reason]))
		}
		res = r
		return err
	})
	if errors.Is(err, relaynet.ErrNoRelay) {
		if reject {
			return nil, fail("rejected (%v)", err)
		}
		return nil, fail("%v", err)
	}
	return res, err
}

// connect opens the connection and sends hello. With proof, the requester proves
// its key (ADR 0049). A requester that joins has no key in a keyring yet, so it
// connects without proof, and can only join and ask for keyrings.
func (c *Client) connect(proof bool) error {
	c.Close()
	var signer crypto.Signer
	if proof {
		signer = c.key.Signer()
	}
	nc, err := dial(c.entry, c.pin, signer)
	if err != nil {
		return err // a refusal: onRelays goes on to the next relay
	}
	c.conn = nc
	known := []protocol.KeyringRef{}
	for pin, ch := range c.users {
		known = append(known, protocol.KeyringRef{Pin: pin, Version: ch.Version()})
	}
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRequester, Keyrings: known}
	return c.conn.send(&protocol.Frame{Hello: h})
}

// switchTo closes the connection and opens one to the relay of another organization on the server
// of c.entry (ADR 0053). A connection has its own limit of questions.
func (c *Client) switchTo(pin protocol.Hash) error {
	c.pin = pin
	c.questions = 0
	return c.connect(true)
}

// ---- chains ----

var errUnknownKeyring = errors.New("unknown keyring")

// fetch asks for the versions of a keyring after version `after`.
func (c *Client) fetch(pin protocol.Hash, after int) ([]protocol.Envelope, error) {
	if c.questions >= maxQuestions {
		return nil, fail("too many keyring questions in one run")
	}
	c.questions++
	ref := c.conn.nextRef()
	if err := c.conn.send(&protocol.Frame{Ref: &ref, Keyring: &protocol.KeyringQuestion{Pin: pin, After: after}}); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	var out []protocol.Envelope
	next := after + 1
	for {
		f, err := c.conn.recvRef(ref, deadline)
		var we *wireError
		if errors.As(err, &we) && we.Code == protocol.ErrUnknownKeyring {
			return nil, errUnknownKeyring
		}
		if err != nil {
			return nil, err
		}
		k := f.Keyrings
		if k == nil || k.Pin != pin || k.From != next {
			return nil, fail("the relay sent a keyring answer that does not fit the question")
		}
		out = append(out, k.Versions...)
		next += len(k.Versions)
		if !k.More {
			return out, nil
		}
	}
}

// refreshUser loads the cached chain of a user keyring and asks the relay for
// the newer versions. A chain that the relay does not know is not an error
// when the cache has it.
func (c *Client) refreshUser(pin protocol.Hash) (*keyring.UserChain, error) {
	ch, err := c.cache.LoadUserChain(pin)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fail("%v", err)
	}
	after := 0
	if ch != nil {
		after = ch.Version()
	}
	envs, err := c.fetch(pin, after)
	switch {
	case errors.Is(err, errUnknownKeyring):
		if ch == nil {
			return nil, fail("the keyring %s is unknown", pin)
		}
		c.users[pin] = ch
		return ch, nil
	case err != nil:
		return nil, err
	}
	for _, e := range envs {
		if ch == nil {
			if ch, err = keyring.NewUserChain(e); err != nil {
				return nil, fail("bad user keyring: %v", err)
			}
			if ch.Pin() != pin {
				return nil, fail("the relay sent a keyring that does not match the pin")
			}
			continue
		}
		if err := ch.Append(e); err != nil {
			return nil, fail("the relay sent a keyring version that does not extend the chain: %v", err)
		}
	}
	if ch == nil {
		return nil, fail("the keyring %s is unknown", pin)
	}
	if len(envs) > 0 {
		if err := c.cache.SaveUserChain(ch); err != nil {
			return nil, fail("%v", err)
		}
	}
	c.users[pin] = ch
	c.fresh[pin] = true
	return ch, nil
}

// userLookup gives the user keyrings that organization versions name.
func (c *Client) userLookup(pin protocol.Hash, version int) (*keyring.UserState, error) {
	ch := c.users[pin]
	if ch == nil || (ch.State(version) == nil && !c.fresh[pin]) {
		var err error
		if ch, err = c.refreshUser(pin); err != nil {
			return nil, err
		}
	}
	if s := ch.State(version); s != nil {
		return s, nil
	}
	return nil, keyring.ErrUnknownUser
}

// userLatest gives the latest state of a user keyring. It asks the relay once in a run.
func (c *Client) userLatest(pin protocol.Hash) (*keyring.UserState, error) {
	ch := c.users[pin]
	if ch == nil || !c.fresh[pin] {
		var err error
		if ch, err = c.refreshUser(pin); err != nil {
			return nil, err
		}
	}
	return ch.Latest(), nil
}

func (c *Client) refreshOrg(pin protocol.Hash) (*keyring.OrgChain, error) {
	ch, err := c.cache.LoadOrgChain(pin, c.userLookup)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fail("%v", err)
	}
	if c.entry.IsServer() && pin != c.pin { // the server has the keyring of its organization only
		if ch == nil {
			return nil, errUnknownKeyring
		}
		c.orgs[pin] = ch
		return ch, nil
	}
	after := 0
	if ch != nil {
		after = ch.Version()
	}
	envs, err := c.fetch(pin, after)
	switch {
	case errors.Is(err, errUnknownKeyring):
		if ch == nil {
			return nil, errUnknownKeyring
		}
		c.orgs[pin] = ch
		return ch, nil
	case err != nil:
		return nil, err
	}
	held := ch != nil // the chain is in the cache: the versions that the relay adds are new (ADR 0062)
	for _, e := range envs {
		if ch == nil {
			if ch, err = keyring.NewOrgChain(e, c.userLookup); err != nil {
				return nil, fail("bad organization keyring: %v", err)
			}
			if ch.Pin() != pin {
				return nil, fail("the relay sent a keyring that does not match the pin")
			}
			continue
		}
		add := func() error { return ch.Append(e, c.userLookup) }
		if held {
			add = func() error { return ch.AppendNew(e, c.userLookup, c.userLatest) }
		}
		if err := add(); err != nil {
			return nil, fail("the relay sent a keyring version that does not extend the chain: %v", err)
		}
	}
	if ch == nil {
		return nil, errUnknownKeyring
	}
	if len(envs) > 0 {
		if err := c.cache.SaveOrgChain(ch); err != nil {
			return nil, fail("%v", err)
		}
	}
	c.orgs[pin] = ch
	return ch, nil
}

// syncChains updates the user keyring and the organizations that it lists
// (design 5.7).
func (c *Client) syncChains(pin protocol.Hash) (*keyring.UserChain, []*keyring.OrgChain, error) {
	user, err := c.refreshUser(pin)
	if err != nil {
		return nil, nil, err
	}
	var orgs []*keyring.OrgChain
	for _, o := range user.Latest().Orgs {
		oc, err := c.refreshOrg(o.Pin)
		if errors.Is(err, errUnknownKeyring) {
			continue // nobody knows it now: the other organizations still work
		}
		if err != nil {
			return nil, nil, err
		}
		orgs = append(orgs, oc)
	}
	return user, orgs, nil
}

// target is the runner of an environment, found in the keyrings.
type target struct {
	Env    string
	Runner keyring.Runner
	Org    *keyring.OrgChain
	User   *keyring.UserChain
}

// findRunner finds the runner that `on` names (design 5.7, 4.11). `on` is the key ID of a runner,
// or the name of a runner in the keyrings that the user trusts. A key ID is unambiguous. A name
// that two runners have is an error that lists their IDs: it never picks one (ADR 0048).
func findRunner(on string, user *keyring.UserChain, orgs []*keyring.OrgChain) (*target, error) {
	if label, name, ok := strings.Cut(on, "/"); ok {
		pin, err := orgByLabel(label, user.Latest().Orgs)
		if err != nil {
			return nil, err
		}
		var one []*keyring.OrgChain
		for _, o := range orgs {
			if o.Pin() == pin {
				one = append(one, o)
			}
		}
		return findRunner(name, user, one)
	}
	byID := protocol.KeyID(on).Validate() == nil
	var found []*target
	for _, o := range orgs {
		for _, r := range o.Latest().Runners {
			if (byID && string(r.Key.ID()) == on) || (!byID && on != "" && r.Name == on) {
				found = append(found, &target{Env: string(r.Key.ID()), Runner: r, Org: o, User: user})
			}
		}
	}
	switch len(found) {
	case 0:
		return nil, &Failure{Text: fmt.Sprintf("unknown environment %q", on), cause: errNoRunner}
	case 1:
		return found[0], nil
	}
	var list []string
	for _, t := range found {
		list = append(list, t.Env+" ("+t.Org.Latest().Name+")")
	}
	return nil, fail("ambiguous environment %q: use one of these IDs: %s", on, strings.Join(list, ", "))
}

// orgByLabel finds the organization that has the label in the user keyring (design 4.11). A label
// that no organization has, or that two have, is an error: it never picks one.
func orgByLabel(label string, have []keyring.OrgRef) (protocol.Hash, error) {
	var pin protocol.Hash
	n := 0
	var labels []string
	for _, o := range have {
		labels = append(labels, o.Name)
		if o.Name == label {
			pin = o.Pin
			n++
		}
	}
	switch n {
	case 0:
		return "", fail("unknown organization %q: the labels are %s", label, strings.Join(labels, ", "))
	case 1:
		return pin, nil
	}
	return "", fail("%d organizations have the label %q: use the ID of the runner", n, label)
}

// checkOwnKey says why the key of this requester is not valid, or nil.
func (c *Client) checkOwnKey(user *keyring.UserChain) error {
	if _, err := user.Latest().Requester(c.key.KeyID()); err != nil {
		return fail("the key of this requester is not valid (unknown key): ask the user for a new invite")
	}
	return nil
}

func randomNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// prepare loads the state, connects, updates the chains, and finds the runner
// of the environment. env is empty for the default environment.
func (c *Client) prepare(env string) (*store.RequesterFile, *target, error) {
	rf, err := c.loadState()
	if err != nil {
		return nil, nil, err
	}
	if env == "" {
		env = rf.Env
	}
	if err := c.connect(true); err != nil {
		return nil, nil, err
	}
	user, orgs, err := c.syncChains(rf.Pin)
	if err != nil {
		return nil, nil, err
	}
	if err := c.checkOwnKey(user); err != nil {
		return nil, nil, err
	}
	t, err := findRunner(env, user, orgs)
	if errors.Is(err, errNoRunner) && c.entry.IsServer() {
		// A server has one organization for each connection. No kept keyring has the runner:
		// get the keyrings of the other organizations, and keep them (ADR 0053).
		if orgs, err = c.fetchOrgs(user); err != nil {
			return nil, nil, err
		}
		t, err = findRunner(env, user, orgs)
	}
	if err != nil {
		return nil, nil, err
	}
	if c.entry.IsServer() && t.Org.Pin() != c.pin {
		// The request goes to the relay of the organization of the runner. The kept keyring can be
		// old: the runner must still be in the new one.
		if err := c.switchTo(t.Org.Pin()); err != nil {
			return nil, nil, err
		}
		oc, err := c.refreshOrg(t.Org.Pin())
		if err != nil {
			return nil, nil, err
		}
		if t, err = findRunner(t.Env, user, []*keyring.OrgChain{oc}); err != nil {
			return nil, nil, err
		}
	}
	return rf, t, nil
}

// fetchOrgs gets the keyring of each organization of the user that no kept keyring has, one
// connection at a time, and keeps it. A server that does not know an organization is skipped.
// It returns the keyrings of all the organizations that it has.
func (c *Client) fetchOrgs(user *keyring.UserChain) ([]*keyring.OrgChain, error) {
	for _, o := range user.Latest().Orgs {
		if c.orgs[o.Pin] != nil {
			continue
		}
		if err := c.switchTo(o.Pin); relaynet.IsRefused(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if _, err := c.refreshOrg(o.Pin); err != nil && !errors.Is(err, errUnknownKeyring) {
			return nil, err
		}
	}
	return c.loaded(user), nil
}

// loaded gives the keyrings that the client has of the organizations of the user.
func (c *Client) loaded(user *keyring.UserChain) []*keyring.OrgChain {
	var out []*keyring.OrgChain
	for _, o := range user.Latest().Orgs {
		if ch := c.orgs[o.Pin]; ch != nil {
			out = append(out, ch)
		}
	}
	return out
}
