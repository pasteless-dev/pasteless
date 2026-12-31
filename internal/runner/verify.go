package runner

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/internal/verbs"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Keyrings gives the runner the keyrings and the rules that it needs (design
// 5.6). The implementation keeps them up to date: it can ask the relay for a
// version that it does not have.
type Keyrings interface {
	// Org is the organization keyring that this runner serves.
	Org() *keyring.OrgChain
	// User returns the state of a user keyring at a version.
	User(pin protocol.Hash, version int) (*keyring.UserState, error)
	// UserLatest returns the latest state of a user keyring that the runner
	// knows. It is used to find the devices that get a review.
	UserLatest(pin protocol.Hash) (*keyring.UserState, error)
	// Rules returns the rules of the environment, with the local file applied.
	// It returns nil when there is no policy: then the runner rejects every request.
	Rules() *policy.Rules
	// PolicyVersion is the version of the signed policy that Rules comes from.
	PolicyVersion() int
}

// orgRefresher is a Keyrings that can ask for a newer organization keyring.
type orgRefresher interface{ RefreshOrg() bool }

// refreshOrg asks for a newer organization keyring, when the Keyrings can.
func refreshOrg(k Keyrings) bool {
	r, ok := k.(orgRefresher)
	return ok && r.RefreshOrg()
}

// Refusal is an answer with no ID: an `error` frame (ADR 0012). The runner
// sends it when it cannot say who sent the request.
type Refusal struct{ Code, Text string }

func (r *Refusal) Error() string { return r.Code + ": " + r.Text }

// Verified is a request that came from a known requester. Reject is empty
// when the runner can queue it. Else it is the reason of `rejected ID (...)`:
// the request gets an ID and a final status.
type Verified struct {
	Envelope  protocol.Envelope
	Hash      protocol.Hash
	Request   protocol.Request
	Requester keyring.Requester
	Member    keyring.Member
	Reject    string
}

// Verifier checks the requests that come to one runner.
type Verifier struct {
	Env  string
	Key  *store.KeyPair
	Keys Keyrings
	// Device says whether a path is a device node of the host. nil: DeviceNode.
	Device func(path string) error
}

func refuse(code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Text: fmt.Sprintf(format, a...)}
}

// Check opens a sealed request and verifies the requester, as design 5.6
// says. It does not give an ID and does not look at the queue.
func (v *Verifier) Check(s *protocol.Sealed) (*Verified, *Refusal) {
	if s.Type != protocol.SealedRequest || s.Env != v.Env {
		return nil, refuse(protocol.ErrBadRequest, "not a request for %s", v.Env)
	}
	env, err := s.OpenEnvelope(v.Key.Opener())
	if err != nil {
		return nil, refuse(protocol.ErrBadRequest, "cannot open the request")
	}
	payload, err := env.Bytes()
	if err != nil || env.PayloadType != protocol.TypeRequest || len(env.Signatures) != 1 {
		return nil, refuse(protocol.ErrBadRequest, "not a signed request")
	}
	var req protocol.Request
	if err := protocol.Decode(payload, &req); err != nil {
		return nil, refuse(protocol.ErrBadRequest, "cannot read the request")
	}
	key := env.Signatures[0].KeyID

	member, ok := v.Keys.Org().Latest().Member(req.User.Pin)
	if !ok && refreshOrg(v.Keys) { // a member that the runner does not know yet
		member, ok = v.Keys.Org().Latest().Member(req.User.Pin)
	}
	if !ok {
		return nil, refuse(protocol.ErrNotMember, "the user is not a member")
	}
	us, err := v.Keys.User(req.User.Pin, req.User.Version)
	if err != nil {
		return nil, refuse(protocol.ErrUnknownKey, "the user keyring is not known")
	}
	rq, err := us.Requester(key)
	switch {
	case err != nil || !member.KeyAllowed(key):
		return nil, refuse(protocol.ErrUnknownKey, "the key is not in the keyring")
	}
	// The key must also be in the latest user keyring that the runner knows: the user
	// can have removed it after the version that the request names (ADR 0062).
	latest, err := v.Keys.UserLatest(req.User.Pin)
	if err != nil {
		return nil, refuse(protocol.ErrUnknownKey, "the user keyring is not known")
	}
	if _, err := latest.Requester(key); err != nil {
		return nil, refuse(protocol.ErrUnknownKey, "the key was removed from the keyring")
	}
	if !latest.ListsOrg(v.Keys.Org().Pin()) {
		return nil, refuse(protocol.ErrNotMember, "the user did not join the organization")
	}
	pub, err := rq.Key.PublicKey()
	if err != nil {
		return nil, refuse(protocol.ErrBadSignature, "bad key")
	}
	if _, signers, err := env.Verify(protocol.TypeRequest, func(k protocol.KeyID) (*mldsa.PublicKey, bool) {
		return pub, k == key
	}); err != nil || len(signers) != 1 {
		return nil, refuse(protocol.ErrBadSignature, "the signature is not valid")
	}
	if req.To != v.Key.KeyID() || req.Env != v.Env {
		return nil, refuse(protocol.ErrBadRequest, "the request is for another runner")
	}
	hash, err := env.Hash()
	if err != nil {
		return nil, refuse(protocol.ErrBadRequest, "bad request")
	}
	out := &Verified{Envelope: env, Hash: hash, Request: req, Requester: rq, Member: member}
	out.Reject = v.reject(&req, member.Roles)
	return out, nil
}

// reject returns the reason to reject a request that has a known requester,
// or "" (ADR 0012, ADR 0013).
func (v *Verifier) reject(req *protocol.Request, roles []string) string {
	if err := req.Validate(); err != nil {
		return reasonOf(err)
	}
	rules := v.Keys.Rules()
	if rules == nil {
		return "no policy" // ADR 0009
	}
	if !rules.AllowsRequest(roles, req.Mode, nil) {
		return "mode not allowed"
	}
	if !rules.AllowsRequest(roles, req.Mode, req.Expose) {
		return "exposure not allowed"
	}
	check := v.Device
	if check == nil {
		check = DeviceNode
	}
	for _, e := range req.Expose {
		if path, ok := protocol.ExposeDevice(e); ok && check(path) != nil {
			return "device not found"
		}
	}
	// The verb rules (ADR 0014): a sure verb above the declared mode is a lie.
	return verbs.Analyze(req.Command, rules.AlwaysAsk).Reason(modeClass(req.Mode))
}

// modeClass is the highest class that a mode allows.
func modeClass(m protocol.Mode) verbs.Class {
	switch m {
	case protocol.ModeWrite:
		return verbs.Write
	case protocol.ModeIrreversible:
		return verbs.Irreversible
	}
	return verbs.Read
}

// reasonOf turns the error of a request that is not valid into the short
// reason of design 4.8.
func reasonOf(err error) string {
	msg := err.Error()
	for _, r := range []string{"too long", "control characters", "unknown exposure"} {
		if strings.Contains(msg, r) {
			return r
		}
	}
	return "bad request"
}

// DeviceNode returns nil when path is a device node of the host. It follows
// links first, so that a link in /dev cannot name another kind of file.
func DeviceNode(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(real, "/dev/") {
		return errors.New("not in /dev")
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeDevice == 0 {
		return errors.New("not a device")
	}
	return nil
}
