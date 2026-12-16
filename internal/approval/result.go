package approval

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
	"github.com/pasteless-dev/pasteless/protocol"
)

// maxResults is how many results the UI keeps: the output of the last requests that settled.
const maxResults = 20

// Result is the history record of a request that settled, with the output that the agent got
// (ADR 0057). The UI keeps the last ones, to read them.
type Result struct {
	Rec  protocol.Record
	Name string // the name of the runner in the keyring. "": none
	from *link  // the link where the record came: the questions `get` go back on it

	stdout, stderr string // the text of the output, when it came
	problem        string // why an output did not come. "": none
	waiting        int    // the blobs that the UI asked for and did not get
}

// VerifyRecord opens a sealed record with the device key and checks it (design 5.7): the runner
// key of the environment signed it, and it names this organization. Only a recipient can open it.
func VerifyRecord(s *protocol.Sealed, dev *store.KeyPair, org *keyring.OrgChain) (*Result, error) {
	if s.Type != protocol.SealedRecord {
		return nil, errors.New("not a record")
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
	var rec protocol.Record
	signers, err := env.Open(&rec, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == runner.Key.ID() })
	if err != nil || len(signers) != 1 {
		return nil, errors.New("the runner key did not sign it")
	}
	switch {
	case rec.Env != s.Env:
		return nil, errors.New("the environment of the record is not the one of the envelope")
	case rec.Org.Pin != org.Pin():
		return nil, errors.New("the record names another organization")
	}
	return &Result{Rec: rec, Name: runner.Name}, nil
}

// openOutput opens a sealed blob that a record names. It checks the hash and the size.
func openOutput(s *protocol.Sealed, ref *protocol.BlobRef, dev *store.KeyPair) (string, error) {
	if s.Type != protocol.SealedBlob {
		return "", errors.New("not a blob")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s.Sealed)
	if err != nil || protocol.HashBytes(raw) != ref.Blob {
		return "", errors.New("the blob is not the one of the record")
	}
	b, err := s.Open(dev.Opener())
	if err != nil {
		return "", fmt.Errorf("cannot open it: %w", err)
	}
	if len(b) != ref.Bytes {
		return "", errors.New("the size of the blob is not the one of the record")
	}
	return string(b), nil
}

// outcome says how a request ended: its status, and the exit code when the command ran.
func (r *Result) outcome() string {
	s := r.Rec.Status
	if r.Rec.Exit != nil {
		s += fmt.Sprintf(", exit %d", *r.Rec.Exit)
	}
	return s
}

// lines shows a result: what ran, how it ended, and the output that the agent got.
func (r *Result) lines(width int) []string {
	l := []string{styleBold.Render("Result of " + safe(r.Rec.ID) + " at " + title(r.Rec.Env, r.Name)), ""}
	l = append(l, wrap("Command: "+safe(r.Rec.Command), width, "         ")...)
	l = append(l, "Status:  "+r.outcome())
	if r.Rec.Status != protocol.StatusDone {
		return append(l, "", styleDim.Render("  The output did not leave the runner."))
	}
	l = append(l, styleDim.Render("This is the output that the agent got, after the runner replaced the secrets."))
	for _, o := range []struct {
		name string
		ref  *protocol.BlobRef
		text string
	}{{"stdout", r.Rec.Stdout, r.stdout}, {"stderr", r.Rec.Stderr, r.stderr}} {
		l = append(l, "", styleBold.Render(o.name))
		switch {
		case o.ref == nil:
			l = append(l, styleDim.Render("  (empty)"))
		case r.problem != "" && o.text == "":
			l = append(l, styleBad.Render("  "+r.problem))
		case o.text == "":
			l = append(l, styleDim.Render("  (loading)"))
		default:
			for _, line := range strings.Split(strings.TrimRight(safe(o.text), "\n"), "\n") {
				l = append(l, strings.Split(ansi.Hardwrap("  "+line, width, true), "\n")...)
			}
		}
	}
	return l
}
