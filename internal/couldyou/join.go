package couldyou

import (
	"errors"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/keysync"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// DefaultJoinWait is the time that --join waits for the approval.
const DefaultJoinWait = 120

// maxJoinEvery is the longest time between two questions of --join. The relay
// closes a connection that has no proven key after 128 frames (ADR 0051). With
// this value, the longest wait (MaxWait, 3600 seconds) uses about 70 frames.
const maxJoinEvery = time.Minute

// Paragraph is what `couldyou --join` prints for the instructions of the
// agent (ADR 0012).
const Paragraph = `You can run commands on other machines with ` + "`couldyou COMMAND`" + `. A user
approves each command before it runs. Say why you need the command, in one
short sentence: --why "check the pods after the deploy". The user reads it
next to the command, and a command with a reason is easier to approve. Say
what the command does: use --write for a change
that you can undo and --irreversible for one that you cannot undo. The
default is --read. If couldyou prints "pending ID", run
"couldyou --resume ID". Do not send the request again. Couldyou does not
read stdin: put the data in the command, for example with a here-document.
A command that uses credentials fails until you name the files with
--unhide. A command has no network until you add --expose network.
"couldyou --help" has the details.
`

// DefaultName is the name that a requester suggests when the user gives none: the host name. The user
// decides the name when the invite is used (design 5.8).
func DefaultName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	name := host
	for utf8.RuneCountInString(name) > 64 {
		_, n := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-n]
	}
	return name
}

// Join enrolls this requester with an invite (design 5.8, ADR 0011, ADR
// 0012). It waits until the user keyring has the key, or until the time is
// over. every is the time before the second question. The time doubles after
// each question, up to maxJoinEvery, so that a long wait stays under the limit
// of the relay for a connection with no proven key.
func (c *Client) Join(iv *invite.Invite, name string, wait, every time.Duration) error {
	c.init()
	if iv.Kind != invite.KindRequester {
		return fail("this invite is for a %s: use pasteless join", iv.Kind)
	}
	if err := iv.Check(c.now()); err != nil {
		if errors.Is(err, invite.ErrExpired) {
			return fail("the invite has expired: ask the user for a new one")
		}
		return fail("%v", err)
	}
	k, _, err := store.LoadOrCreateKey(store.RequesterKeyPath(c.Dir))
	if err != nil {
		return fail("%v", err)
	}
	c.key = k
	c.pin = iv.RelayPin()
	_, err = c.onRelays(false, func() (*Result, error) { return nil, c.joinOn(iv, name, wait, every) })
	return err
}

// joinOn is Join on the relay of c.entry.
func (c *Client) joinOn(iv *invite.Invite, name string, wait, every time.Duration) error {
	k := c.key
	if err := c.connect(false); err != nil {
		return err
	}
	_, x := k.PublicKeys()
	jf, err := invite.NewJoin(iv, invite.Joiner{Signer: k.Signer(), Enc: x, Name: name})
	if err != nil {
		return fail("%v", err)
	}
	c.conn.joinRef = c.conn.nextRef()
	if err := c.conn.send(&protocol.Frame{Ref: &c.conn.joinRef, Join: jf}); err != nil {
		return fail("the connection to pasteless closed")
	}

	deadline := time.Now().Add(wait)
	for {
		c.questions = 0
		c.fresh = map[protocol.Hash]bool{}
		ch, err := c.refreshUser(iv.Pin)
		var f *Failure
		switch {
		case err == nil:
			if invite.InUserChain(ch, iv, k.SigKey()) {
				rf, err := store.NewRequesterFile(iv.Pin, *iv.Connect, *iv.Env)
				if err != nil {
					return fail("%v", err)
				}
				if err := store.WriteRequester(c.Dir, rf); err != nil {
					return fail("%v", err)
				}
				return nil
			}
		case errors.As(err, &f):
			// The relay may not have the keyring yet: ask again.
		default:
			// The relay found no approval UI for the keyring. Nobody will answer the join.
			var we *wireError
			if errors.As(err, &we) && we.Code == protocol.ErrOffline {
				return relaynet.Refused(fail("%s: start pasteless, then run this command again", we.Text))
			}
			return err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return fail("the join was not approved in time")
		}
		time.Sleep(min(every, left))
		every = min(2*every, maxJoinEvery)
	}
}

// EnvStatus is one line of --environments.
type EnvStatus struct {
	Env    string
	Name   string // the name in the keyring (ADR 0038). "": none
	Org    string
	Online bool
}

// Environments lists the runners of the organizations of the user keyring, and tells which
// ones are connected to a relay. It asks every relay: a runner is online when one says so.
func (c *Client) Environments() ([]EnvStatus, error) {
	rf, err := c.loadState()
	if err != nil {
		return nil, err
	}
	online := map[string]bool{}
	var orgs []*keyring.OrgChain
	var answers []string
	asked := false
	for _, e := range c.Relays {
		c.entry = e
		o, err := c.askOnline(rf, online)
		c.Close()
		if relaynet.IsRefused(err) {
			answers = append(answers, e.String()+": "+err.Error())
			continue
		}
		if err != nil {
			return nil, err
		}
		if !asked {
			asked, orgs = true, o // the organizations come from the keyrings that are kept
		}
	}
	if !asked {
		return nil, fail("%v: %s", relaynet.ErrNoRelay, strings.Join(answers, "; "))
	}
	var out []EnvStatus
	for _, o := range orgs {
		st := o.Latest()
		for _, r := range st.Runners {
			env := string(r.Key.ID())
			out = append(out, EnvStatus{Env: env, Name: r.Name, Org: st.Name, Online: online[env]})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Env != out[j].Env {
			return out[i].Env < out[j].Env
		}
		return out[i].Org < out[j].Org
	})
	return out, nil
}

// askOnline asks the relay of c.entry which environments are connected, and adds them to
// online. A server has one relay for each organization, so it asks each of them (ADR 0053). It
// returns the organizations of the user keyring.
func (c *Client) askOnline(rf *store.RequesterFile, online map[string]bool) ([]*keyring.OrgChain, error) {
	if err := c.connect(true); err != nil {
		return nil, err
	}
	user, orgs, err := c.syncChains(rf.Pin)
	if err != nil {
		return nil, err
	}
	if err := c.askEnvironments(online); err != nil {
		return nil, err
	}
	if !c.entry.IsServer() {
		return orgs, nil
	}
	for _, o := range user.Latest().Orgs {
		if o.Pin == rf.Connect {
			continue // asked above
		}
		if err := c.switchTo(o.Pin); relaynet.IsRefused(err) {
			continue // the server does not know this organization
		} else if err != nil {
			return nil, err
		}
		if _, err := c.refreshOrg(o.Pin); errors.Is(err, keysync.ErrUnknownKeyring) {
			continue
		} else if err != nil {
			return nil, err
		}
		if err := c.askEnvironments(online); err != nil {
			return nil, err
		}
	}
	return c.loaded(user), nil
}

// askEnvironments asks the relay of the connection which environments are connected.
func (c *Client) askEnvironments(online map[string]bool) error {
	ref := c.conn.nextRef()
	if err := c.conn.send(&protocol.Frame{Ref: &ref, Environments: &protocol.Empty{}}); err != nil {
		return fail("the connection to pasteless closed")
	}
	for {
		f, err := c.conn.recvRef(ref, time.Now().Add(10*time.Second))
		if err != nil {
			return fail("no answer to the question about environments (%v)", err)
		}
		if f.Online != nil {
			for _, e := range f.Online.Envs {
				online[e] = true
			}
			return nil
		}
	}
}
