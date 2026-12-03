// Package approval is the approval UI (design 2.1, 6.1, ADR 0012): it shows
// each review to the user, and signs the decision of the user with the device
// key. It has a full-screen UI (tui.go, ADR 0025) and a plain text UI.
package approval

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// Review is a review that this device checked.
type Review struct {
	Msg   protocol.Review
	Hash  protocol.Hash // the hash of the review message: the approval names it
	Label string        // the label of the runner in the keyring (ADR 0038). "": none
}

// VerifyReview opens a sealed review with the device key and checks it
// (design 5.7): the runner key of the environment, found in the organization
// keyring, signed it, it names this organization, and this device is a
// recipient. The UI shows only a review that passes.
func VerifyReview(s *protocol.Sealed, dev *store.KeyPair, org *keyring.OrgChain) (*Review, error) {
	if s.Type != protocol.SealedReview {
		return nil, errors.New("not a review")
	}
	env, err := s.OpenEnvelope(dev.Opener())
	if err != nil {
		return nil, fmt.Errorf("cannot open it: %w", err)
	}
	runner, ok := org.Latest().RunnerFor(s.Env)
	if !ok {
		return nil, fmt.Errorf("the environment %q has no runner in the keyring", s.Env)
	}
	pub, err := runner.Key.PublicKey()
	if err != nil {
		return nil, err
	}
	var rv protocol.Review
	signers, err := env.Open(&rv, func(k protocol.KeyID) (ed25519.PublicKey, bool) { return pub, k == runner.Key })
	if err != nil || len(signers) != 1 {
		return nil, errors.New("the runner key did not sign it")
	}
	switch {
	case rv.Env != s.Env:
		return nil, errors.New("the environment of the review is not the one of the envelope")
	case rv.Org.Pin != org.Pin():
		return nil, errors.New("the review names another organization")
	}
	found := false
	for _, k := range rv.To {
		if k == dev.KeyID() {
			found = true
		}
	}
	if !found {
		return nil, errors.New("this device is not a recipient")
	}
	h, err := env.Hash()
	if err != nil {
		return nil, err
	}
	return &Review{Msg: rv, Hash: h, Label: runner.Label}, nil
}

// title is how the UI shows a runner: the label and the ID, or the ID alone
// (ADR 0038). It never hides the ID.
func title(env, label string) string {
	if label == "" {
		return safe(env)
	}
	return safe(label) + " (" + safe(env) + ")"
}

// safe makes text from an agent or from a host safe to show in a terminal. It
// writes a character that can change how text looks (a direction mark, a
// zero-width character, a control character) as \u{XXXX}, so that the user sees
// what is there.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		control := unicode.Is(unicode.Cc, r) && r != '\n' && r != '\t' // for example an escape sequence
		if control || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) || r == unicode.ReplacementChar {
			fmt.Fprintf(&b, "\\u{%04X}", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func exposureText(e string) string {
	if e == protocol.ExposeProcesses {
		return "host processes (the command can see all processes, and can send signals to all processes of the runner's user)"
	}
	if p, ok := protocol.ExposeDevice(e); ok {
		return "the device " + safe(p)
	}
	return safe(e)
}

// Format writes a review for the user, in the order of design 6.1. now is the
// clock of this device: it only helps the user to see an old review.
func Format(r *Review, now time.Time) string {
	rv := &r.Msg
	var b strings.Builder
	line := strings.Repeat("=", 72)
	place := map[string]string{}
	for _, f := range rv.Facts {
		if f.Group == "location" {
			place[f.Name] = f.Value
		}
	}
	fmt.Fprintf(&b, "%s\nON %s — %s\n", line, strings.ToUpper(title(rv.Env, r.Label)), strings.ToUpper(string(rv.Mode)))
	fmt.Fprintf(&b, "runs on host %s, as user %s, in %s\n", safe(place["host"]), safe(place["user"]), safe(place["directory"]))
	if rv.Mode == protocol.ModeIrreversible {
		fmt.Fprintf(&b, "!! The agent says that this command cannot be undone.\n")
	}
	fmt.Fprintf(&b, "\nCommand (request %s):\n    %s\n", safe(rv.ID), safe(rv.Command))
	if len(rv.Expose) > 0 {
		fmt.Fprintf(&b, "\nExposes:\n")
		for _, e := range rv.Expose {
			fmt.Fprintf(&b, "    %s\n", exposureText(e))
		}
	}
	fmt.Fprintf(&b, "\nRequested by: %s (owner: %s, roles: %s)\n", safe(rv.Requester.Name), safe(rv.Requester.UserName),
		safe(strings.Join(rv.Requester.Roles, ", ")))
	for _, l := range agentSays(rv.Why, 72, func(s string) string { return s }) {
		fmt.Fprintf(&b, "%s\n", l)
	}
	fmt.Fprintf(&b, "\nFacts:\n")
	for _, f := range rv.Facts {
		if f.Group == "location" {
			continue
		}
		fmt.Fprintf(&b, "    %s: %s: %s\n", safe(f.Group), safe(f.Name), safe(f.Value))
	}
	if rv.Advice != nil {
		fmt.Fprintf(&b, "\nAdvice (an opinion, not a fact; from the command of the runner; the name is not verified) %s: %s %s; %s\n",
			safe(rv.Advice.Name), rv.Advice.Recommendation, rv.Advice.Strength, safe(rv.Advice.Explanation))
	} else {
		fmt.Fprintf(&b, "\nAdvice: none\n")
	}
	if rv.AutoAcceptable {
		fmt.Fprintf(&b, "Auto-accept: possible\n")
	} else {
		fmt.Fprintf(&b, "Auto-accept: blocked (%s)\n", safe(strings.Join(rv.Blockers, "; ")))
	}
	if !now.Before(rv.Expires) {
		fmt.Fprintf(&b, "!! This review has expired by the clock of the runner. The runner will refuse an approval.\n")
	} else {
		fmt.Fprintf(&b, "Valid until %s (by the clock of the runner)\n", rv.Expires.Format(time.RFC3339))
	}
	return b.String()
}
