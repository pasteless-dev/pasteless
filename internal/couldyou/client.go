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

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// maxQuestions is the number of `keyring` questions in one run (ADR 0012).
const maxQuestions = 16

// Client is one run of couldyou.
type Client struct {
	Dir    string           // the requester directory
	Socket string           // the path of the socket of the relay
	Now    func() time.Time // nil: the real clock

	cache store.ChainCache
	key   *store.KeyPair
	conn  *conn

	questions int
	users     map[protocol.Hash]*keyring.UserChain
	orgs      map[protocol.Hash]*keyring.OrgChain
	fresh     map[protocol.Hash]bool // chains that the relay has updated in this run
}

// Failure is an error whose text is for the agent: couldyou prints it as
// `couldyou: TEXT`.
type Failure struct{ Text string }

func (f *Failure) Error() string { return f.Text }

func fail(format string, a ...any) error { return &Failure{fmt.Sprintf(format, a...)} }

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
	return rf, nil
}

// connect opens the connection and sends hello. With proof, the requester proves
// its key (ADR 0049). A requester that joins has no key in a keyring yet, so it
// connects without proof, and can only join and ask for keyrings.
func (c *Client) connect(proof bool) error {
	c.Close()
	nc, err := dial(c.Socket)
	if err != nil {
		return fail("%v", err)
	}
	c.conn = nc
	var signer crypto.Signer
	if proof {
		signer = c.key.Signer()
	}
	if err := relay.Start(nc.nc, protocol.RoleRequester, signer, nil); err != nil {
		c.Close()
		return fail("%v", err)
	}
	known := []protocol.KeyringRef{}
	for pin, ch := range c.users {
		known = append(known, protocol.KeyringRef{Pin: pin, Version: ch.Version()})
	}
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRequester, Keyrings: known}
	return c.conn.send(&protocol.Frame{Hello: h})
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

func (c *Client) refreshOrg(pin protocol.Hash) (*keyring.OrgChain, error) {
	ch, err := c.cache.LoadOrgChain(pin, c.userLookup)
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
			return nil, errUnknownKeyring
		}
		c.orgs[pin] = ch
		return ch, nil
	case err != nil:
		return nil, err
	}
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
		if err := ch.Append(e, c.userLookup); err != nil {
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
	if strings.Contains(on, "/") {
		return nil, fail("--on %q: ORG/NAME is not available yet: use the ID of the runner", on)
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
		return nil, fail("unknown environment %q", on)
	case 1:
		return found[0], nil
	}
	var list []string
	for _, t := range found {
		list = append(list, t.Env+" ("+t.Org.Latest().Name+")")
	}
	return nil, fail("ambiguous environment %q: use one of these IDs: %s", on, strings.Join(list, ", "))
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
	if err != nil {
		return nil, nil, err
	}
	return rf, t, nil
}
