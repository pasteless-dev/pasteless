package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// inviteEnv finds the environment for an invite: the one that the user names,
// or the only runner of the keyring.
func (u *UI) inviteEnv(name string) (string, error) {
	runners := u.id.Org.Latest().Runners
	if name != "" {
		for _, r := range runners {
			if r.Env == name {
				return name, nil
			}
		}
		return "", fmt.Errorf("no runner of your keyring has the environment %q", name)
	}
	switch len(runners) {
	case 0:
		return "", errors.New("your keyring has no runner: start a runner first")
	case 1:
		return runners[0].Env, nil
	}
	var names []string
	for _, r := range runners {
		names = append(names, r.Env)
	}
	return "", fmt.Errorf("name the environment of the requester: %s", strings.Join(names, ", "))
}

// makeInvite makes an invite for a requester, and prints it (design 5.8,
// ADR 0011). The invite lives in the memory of this process only.
func (u *UI) makeInvite(env string, life time.Duration) error {
	env, err := u.inviteEnv(env)
	if err != nil {
		return err
	}
	iv, err := u.inv.New(invite.Request{Kind: invite.KindRequester, Pin: u.id.User.Pin(), Env: env, Lifetime: life})
	if err != nil {
		return err
	}
	u.printf("\nInvite for a requester that sends its commands to %q. It is valid until %s, and works once.\n",
		env, iv.Expires.Local().Format("15:04:05"))
	u.printf("In the sandbox of the agent, run:\n\n    couldyou --join %s\n\n", iv)
	return nil
}

// cmdInvite is the command `invite [ENV]` that the user types.
func (u *UI) cmdInvite(args []string) {
	env := ""
	if len(args) > 1 {
		u.printf("Use: invite [ENVIRONMENT]\n")
		return
	}
	if len(args) == 1 {
		env = args[0]
	}
	if err := u.makeInvite(env, 0); err != nil {
		u.printf("%v\n", err)
	}
}

// exists tells the invite code whether a key is in the user keyring.
func (u *UI) exists(k protocol.KeyID) bool {
	s := u.id.User.Latest()
	if _, ok := s.Device(k); ok {
		return true
	}
	for _, r := range s.Requesters {
		if r.Key == k {
			return true
		}
	}
	return false
}

// onJoin handles a `join` frame (ADR 0011). A join that is not valid gets no
// answer: the UI writes it on the terminal, and does nothing else.
func (u *UI) onJoin(jf *protocol.JoinFrame) {
	u.reload() // another program can have signed a version
	acc, err := u.inv.Handle(jf, u.exists)
	if errors.Is(err, invite.ErrUnknownInvite) {
		return // an invite of another program: it answers
	}
	if err != nil {
		u.printf("\nI ignored a join: %v\n", err)
		return
	}
	changes, err := acc.UserChanges(u.now())
	if err != nil {
		u.printf("\nI cannot add this key: %v\n", err)
		return
	}
	v, err := u.id.User.Propose(u.id.Device.Signer(), changes...)
	if err == nil {
		err = u.id.User.Append(v)
	}
	if err == nil {
		err = u.st.SaveUserChain(u.id.User)
	}
	if err != nil {
		u.printf("\nI could not sign the new version of your keyring: %v\n", err)
		return
	}
	for _, f := range protocol.ChainFrames(u.id.User.Pin(), u.id.User.Version(), []protocol.Envelope{v}) {
		u.send(f)
	}
	u.printf("\nAdded the %s %q to your keyring (version %d). Its key works for %s.\n",
		acc.Invite.Kind, acc.Join.Name, u.id.User.Version(), "7 days")
}

// RunInvite is `pasteless invite`: it makes an invite, prints it, and waits
// for the join of the new key. It does not show reviews and does not start a
// runner. The invite lives in this process, so it must keep running.
func RunInvite(ctx context.Context, o Options, env string, life time.Duration) error {
	u, ctx, done, err := open(ctx, o)
	if err != nil {
		return err
	}
	defer done()
	if err := u.connect(false); err != nil {
		return err
	}
	if err := u.makeInvite(env, life); err != nil {
		return err
	}
	for {
		select {
		case f, ok := <-u.frames:
			if !ok {
				return errors.New("the connection to the relay closed")
			}
			if f.Join != nil {
				before := u.id.User.Version()
				u.onJoin(f.Join)
				if u.id.User.Version() > before {
					return nil
				}
			}
		case <-time.After(time.Second):
			if u.inv.Pending() == 0 {
				return errors.New("the invite is gone: it expired, or it was used, or it had too many wrong joins")
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
