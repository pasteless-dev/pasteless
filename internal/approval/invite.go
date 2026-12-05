package approval

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// InviteOptions say what invite to make (ADR 0011, ADR 0015).
type InviteOptions struct {
	Kind    string // "requester" (the default), "device", "runner" or "advisor"
	Env     string // requester: the environment of its requests. runner: its name
	Replace bool   // runner: it replaces the runner that has this name
	Life    time.Duration
}

// inviteEnv finds the environment for a requester invite: the one that the user
// names, or the only runner of the keyring.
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

// makeInvite makes an invite and prints it (design 5.8, ADR 0011, ADR 0015).
// The invite lives in the memory of this process only.
func (u *UI) makeInvite(o InviteOptions) error {
	text, _, err := u.newInvite(o)
	if err != nil {
		return err
	}
	u.printf("%s", text)
	return nil
}

// newInvite makes an invite. It returns the text for the user, and the string
// of the invite alone.
func (u *UI) newInvite(o InviteOptions) (text, str string, err error) {
	u.reload() // another program, such as `pasteless invite`, can have signed a version
	req := invite.Request{Lifetime: o.Life}
	var what, run string
	switch o.Kind {
	case "", "requester":
		env, err := u.inviteEnv(o.Env)
		if err != nil {
			return "", "", err
		}
		req.Kind, req.Pin, req.Env = invite.KindRequester, u.id.User.Pin(), env
		what = fmt.Sprintf("a requester that sends its commands to %q", env)
		run = "In the sandbox of the agent, run:\n\n    couldyou --join %s\n\n"
	case "device":
		req.Kind, req.Pin = invite.KindDevice, u.id.User.Pin()
		what = "a new device of yours"
		run = "On the new machine, run:\n\n    pasteless join %s\n\n"
	case "runner":
		if o.Env == "" {
			return "", "", errors.New("name the environment of the runner: invite runner NAME")
		}
		if _, taken := u.id.Org.Latest().RunnerFor(o.Env); taken && !o.Replace {
			return "", "", fmt.Errorf("a runner has the name %q already: use replace to replace it", o.Env)
		}
		req.Kind, req.Pin, req.Env, req.Replace = invite.KindRunner, u.id.Org.Pin(), o.Env, o.Replace
		what = fmt.Sprintf("a runner for the environment %q", o.Env)
		if o.Replace {
			what += " that replaces the runner that has this name now"
		}
		run = "On the server, run:\n\n    pasteless join %s\n\nThen start the runner with: pasteless serve " + shellWord(o.Env) + "\n\n"
	case "advisor":
		if m, ok := u.id.Org.Latest().Member(u.id.User.Pin()); !ok || !m.HasRole(keyring.RoleAdmin) {
			return "", "", errors.New("only an admin of the organization can invite an advisor")
		}
		req.Kind, req.Pin = invite.KindAdvisor, u.id.Org.Pin()
		what = "an advisor: a machine that reads your reviews and gives advice on them"
		run = "On the machine of the advisor, run:\n\n    pasteless join --name NAME %s\n\n"
	default:
		return "", "", fmt.Errorf("unknown kind of invite %q", o.Kind)
	}
	iv, err := u.inv.New(req)
	if err != nil {
		return "", "", err
	}
	text = fmt.Sprintf("\nInvite for %s. It is valid until %s, and works once.\n", what, iv.Expires.Local().Format("15:04:05")) +
		fmt.Sprintf(run, iv)
	return text, fmt.Sprint(iv), nil
}

// shellWord quotes a name for a command line, if it needs it.
func shellWord(s string) string {
	if strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./-_", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// exists tells the invite code whether a key is in the user keyring.
func (u *UI) exists(k protocol.SigKey) bool {
	s := u.id.User.Latest()
	if _, ok := s.Device(k.ID()); ok {
		return true
	}
	for _, r := range s.Requesters {
		if r.Key == k {
			return true
		}
	}
	return false
}

// onJoin handles a `join` frame in a program that reads the answers from its input
// (ADR 0011, ADR 0015). It returns true when it added a key to a keyring. It returns an
// error when the user gives no answer to the question about a name.
func (u *UI) onJoin(jf *protocol.JoinFrame) (bool, error) {
	acc := u.acceptJoin(jf)
	if acc == nil {
		return false, nil
	}
	if acc.Invite.Kind == invite.KindRequester {
		name, err := u.askName(acc.Join.Name)
		if err != nil {
			return false, err
		}
		acc.Join.Name = name
	}
	return u.addJoined(acc), nil
}

// acceptJoin checks a `join` frame against the invites of this program. A join that is not
// valid gets no answer: the UI writes it on the terminal, and does nothing else. It returns
// nil for a join that it does not accept.
func (u *UI) acceptJoin(jf *protocol.JoinFrame) *invite.Accepted {
	u.reload() // another program can have signed a version
	acc, err := u.inv.Handle(jf, u.exists)
	if errors.Is(err, invite.ErrUnknownInvite) {
		return nil // an invite of another program: it answers
	}
	if err != nil {
		u.printf("\nI ignored a join: %v\n", err)
		return nil
	}
	return acc
}

// requesterNameError says why a name of a requester is not valid, or returns nil. A
// requester that has not expired must not have the name: an old requester can keep its name
// in the keyring, and its sandbox must be able to join again (design 5.8).
func (u *UI) requesterNameError(name string) error {
	if invite.CheckName(name) != nil {
		return fmt.Errorf("the name has 1 to %d characters, and no control character", invite.MaxName)
	}
	now := u.now()
	for _, r := range u.id.User.Latest().Requesters {
		if r.Name == name && now.Before(r.Expires) {
			return fmt.Errorf("a requester has the name \"%s\" already", safe(name))
		}
	}
	return nil
}

// askName asks the user for the name of a requester, on the output and the input of the
// program. Enter accepts the suggestion of the joiner. It asks again for a name that is not
// valid. With no answer (the end of the input), it returns an error.
func (u *UI) askName(suggestion string) (string, error) {
	if u.in == nil {
		u.in = bufio.NewReader(u.o.In)
	}
	u.printf("\nYour invitation was used. The requester wants to join as \"%s\".\n", safe(suggestion))
	u.printf("The sandbox chose this name: Pasteless does not check it.\n")
	for {
		u.printf("Name: [%s] ", safe(suggestion))
		line, err := u.in.ReadString('\n')
		if line == "" && err != nil {
			return "", errors.New("no answer to the question about the name: I did not add the requester")
		}
		name := strings.TrimSpace(line)
		if name == "" {
			name = suggestion
		}
		if e := u.requesterNameError(name); e != nil {
			u.printf("%v\n", e)
			if err != nil {
				return "", errors.New("no answer to the question about the name: I did not add the requester")
			}
			continue
		}
		return name, nil
	}
}

// addJoined adds the key of an accepted join to a keyring.
func (u *UI) addJoined(acc *invite.Accepted) bool {
	switch acc.Invite.Kind {
	case invite.KindRequester, invite.KindDevice:
		return u.joinUserKey(acc)
	case invite.KindRunner:
		return u.joinRunner(acc)
	case invite.KindAdvisor:
		return u.joinAdvisor(acc)
	}
	u.printf("\nI cannot add a %s: this program does not handle this kind of invite.\n", acc.Invite.Kind)
	return false
}

// joinUserKey adds a requester or a device to the user keyring.
func (u *UI) joinUserKey(acc *invite.Accepted) bool {
	changes, err := acc.UserChanges(u.now())
	if err != nil {
		u.printf("\nI cannot add this key: %v\n", err)
		return false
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
		return false
	}
	for _, f := range protocol.ChainFrames(u.id.User.Pin(), u.id.User.Version(), []protocol.Envelope{v}) {
		u.send(f)
	}
	extra := ""
	if acc.Invite.Kind == invite.KindRequester {
		extra = " Its key works for 7 days."
	}
	u.printf("\nAdded the %s %q to your keyring (version %d).%s\n", acc.Invite.Kind, acc.Join.Name, u.id.User.Version(), extra)
	return true
}

// joinRunner adds a runner to the personal organization keyring, with the
// default policy for its environment (ADR 0015).
func (u *UI) joinRunner(acc *invite.Accepted) bool {
	pub, err := acc.Key.PublicKey()
	if err != nil {
		u.printf("\nI cannot add this runner: %v\n", err)
		return false
	}
	x, err := acc.Join.Enc.PublicKey()
	if err != nil {
		u.printf("\nI cannot add this runner: %v\n", err)
		return false
	}
	env := *acc.Invite.Env
	have := u.id.Org.Version()
	if err := u.id.AddLocalRunner(env, pub, x, acc.Replace); err != nil {
		if errors.Is(err, store.ErrNameTaken) {
			u.printf("\nI did not add the runner: a runner has the name %q already.\n", env)
		} else {
			u.printf("\nI could not sign the new version of your keyring: %v\n", err)
		}
		return false
	}
	if err := u.publishOrg(have); err != nil {
		u.printf("\nI signed the version, but I could not send it to the relay: %v\n", err)
	}
	u.printf("\nAdded the runner %q to your keyring (version %d).\n", env, u.id.Org.Version())
	return true
}

// joinAdvisor adds an advisor to the personal organization keyring (ADR 0017, ADR 0044).
func (u *UI) joinAdvisor(acc *invite.Accepted) bool {
	pub, err := acc.Key.PublicKey()
	if err != nil {
		u.printf("\nI cannot add this advisor: %v\n", err)
		return false
	}
	x, err := acc.Join.Enc.PublicKey()
	if err != nil {
		u.printf("\nI cannot add this advisor: %v\n", err)
		return false
	}
	for _, a := range u.id.Org.Latest().Advisors {
		if a.Name == acc.Join.Name && a.Key != acc.Key {
			u.printf("\nI did not add the advisor: an advisor has the name %q already.\n", safe(acc.Join.Name))
			return false
		}
	}
	have := u.id.Org.Version()
	if err := u.id.AddLocalAdvisor(acc.Join.Name, pub, x); err != nil {
		u.printf("\nI could not sign the new version of your keyring: %v\n", err)
		return false
	}
	if err := u.publishOrg(have); err != nil {
		u.printf("\nI signed the version, but I could not send it to the relay: %v\n", err)
	}
	u.printf("\nAdded the advisor %q to your keyring (version %d).\n", safe(acc.Join.Name), u.id.Org.Version())
	return true
}

// RunLabel is `pasteless label`: it sets the label of a runner of your keyring
// and sends the new version to the relay (ADR 0038). It does not show reviews.
func RunLabel(ctx context.Context, o Options, env, label string) error {
	u, ctx, done, err := open(ctx, o)
	if err != nil {
		return err
	}
	defer done()
	if err := u.connect(false); err != nil {
		return err
	}
	have := u.id.Org.Version()
	if err := u.id.SetLabel(env, label); err != nil {
		return err
	}
	return u.publishOrg(have)
}

// RunInvite is `pasteless invite`: it makes an invite, prints it, and waits
// for the join of the new key. It does not show reviews and does not start a
// runner. The invite lives in this process, so it must keep running.
func RunInvite(ctx context.Context, o Options, opt InviteOptions) error {
	u, ctx, done, err := open(ctx, o)
	if err != nil {
		return err
	}
	defer done()
	if err := u.connect(false); err != nil {
		return err
	}
	if err := u.makeInvite(opt); err != nil {
		return err
	}
	for {
		select {
		case f, ok := <-u.frames:
			if !ok {
				return errors.New("the connection to the relay closed")
			}
			if f.Join == nil {
				continue
			}
			added, err := u.onJoin(f.Join)
			if err != nil {
				return err
			}
			if added {
				return nil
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
