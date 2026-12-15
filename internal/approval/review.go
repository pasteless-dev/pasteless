// Package approval is the approval UI (design 2.1, 6.1, ADR 0012): it shows
// each review to the user, and signs the decision of the user with the device
// key. It has a full-screen UI (tui.go, ADR 0025) and needs a terminal.
package approval

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Review is a review that this device checked.
type Review struct {
	Msg  protocol.Review
	Hash protocol.Hash // the hash of the review message: the approval names it
	Name string        // the name of the runner in the keyring (ADR 0038). "": none
	// Advisor is the name of the advisor that gave the advice, from the keyring. "": the advice has
	// none, or the keyring of this device does not list the advisor.
	Advisor string
	from    *link // the link where the review came: the decision goes back on it. nil: none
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
	runner, ok := org.Latest().RunnerKey(protocol.KeyID(s.Env))
	if !ok {
		return nil, fmt.Errorf("the environment %q has no runner in the keyring", s.Env)
	}
	pub, err := runner.Key.PublicKey()
	if err != nil {
		return nil, err
	}
	var rv protocol.Review
	signers, err := env.Open(&rv, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == runner.Key.ID() })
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
	r := &Review{Msg: rv, Hash: h, Name: runner.Name}
	if a, ok := org.Latest().AdvisorKey(rv.Advisor); ok {
		r.Advisor = a.Name
	}
	return r, nil
}

// title is how the UI shows a runner in a list, a banner or a notice: the
// name, or the ID when the runner has no name. The name of a runner ends with
// the first digits of its key (design 5.5).
func title(env, name string) string {
	if name == "" {
		return safe(env)
	}
	return safe(name)
}

// titleWithID is how the UI shows a runner when the user decides something
// about it: the name and the full ID, or the ID alone (ADR 0038).
func titleWithID(env, name string) string {
	if name == "" {
		return safe(env)
	}
	return safe(name) + " (" + safe(env) + ")"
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
	if e == protocol.ExposeNetwork {
		return "network (the command can reach every service that the machine of the runner reaches, and can send data to any host)"
	}
	if e == protocol.ExposeProcesses {
		return "host processes (the command can see all processes, and can send signals to all processes of the runner's user)"
	}
	if p, ok := protocol.ExposeDevice(e); ok {
		return "the device " + safe(p)
	}
	return safe(e)
}
