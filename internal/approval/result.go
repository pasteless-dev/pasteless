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
}

// openFromRunner opens a sealed message with the device key, and checks that the runner key of
// the environment signed it (design 5.7). Only a recipient can open it. It returns the name of the
// runner in the keyring.
func openFromRunner(s *protocol.Sealed, dev *store.KeyPair, org *keyring.OrgChain, m protocol.Message) (string, error) {
	env, err := s.OpenEnvelope(dev.Opener())
	if err != nil {
		return "", fmt.Errorf("cannot open it: %w", err)
	}
	runner, ok := org.Latest().RunnerKey(protocol.KeyID(s.Env))
	if !ok {
		return "", fmt.Errorf("the environment %q has no runner in the keyring", s.Env)
	}
	pub, err := runner.Key.PublicKey()
	if err != nil {
		return "", err
	}
	signers, err := env.Open(m, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == runner.Key.ID() })
	if err != nil || len(signers) != 1 {
		return "", errors.New("the runner key did not sign it")
	}
	return runner.Name, nil
}

// VerifyRecord opens a sealed record with the device key and checks it: the runner key of the
// environment signed it, and it names this organization.
func VerifyRecord(s *protocol.Sealed, dev *store.KeyPair, org *keyring.OrgChain) (*Result, error) {
	if s.Type != protocol.SealedRecord {
		return nil, errors.New("not a record")
	}
	var rec protocol.Record
	name, err := openFromRunner(s, dev, org, &rec)
	if err != nil {
		return nil, err
	}
	switch {
	case rec.Env != s.Env:
		return nil, errors.New("the environment of the record is not the one of the envelope")
	case rec.Org.Pin != org.Pin():
		return nil, errors.New("the record names another organization")
	}
	return &Result{Rec: rec, Name: name}, nil
}

// VerifyProgress opens a sealed snapshot of a running command (ADR 0058), with the same checks.
func VerifyProgress(s *protocol.Sealed, dev *store.KeyPair, org *keyring.OrgChain) (*protocol.Progress, error) {
	if s.Type != protocol.SealedProgress {
		return nil, errors.New("not a snapshot")
	}
	var p protocol.Progress
	if _, err := openFromRunner(s, dev, org, &p); err != nil {
		return nil, err
	}
	switch {
	case p.Env != s.Env:
		return nil, errors.New("the environment of the snapshot is not the one of the envelope")
	case p.Org.Pin != org.Pin():
		return nil, errors.New("the snapshot names another organization")
	}
	return &p, nil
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
			l = append(l, textLines(o.text, width)...)
		}
	}
	return l
}

// textLines shows the text of an output: each line indented and cut at the width.
func textLines(text string, width int) []string {
	var l []string
	for _, line := range strings.Split(strings.TrimRight(safe(text), "\n"), "\n") {
		l = append(l, strings.Split(ansi.Hardwrap("  "+line, width, true), "\n")...)
	}
	return l
}

// liveOutput is the output of a command that runs now, as the last snapshot gave it (ADR 0058).
type liveOutput struct {
	p       protocol.Progress
	command string // what the UI knows of the command. "": nothing
}

// lines shows the output so far, under the command that runs.
func (o *liveOutput) lines(width int) []string {
	l := []string{"", styleBold.Render("Running " + safe(o.p.ID))}
	if o.command != "" {
		l = append(l, wrap("Command: "+safe(o.command), width, "         ")...)
	}
	l = append(l, styleDim.Render("The output so far, after the runner replaced the secrets. It can change at the end."))
	if o.p.Stdout == "" && o.p.Stderr == "" {
		return append(l, "", styleDim.Render("  (no output yet)"))
	}
	for _, s := range []struct{ name, text string }{{"stdout", o.p.Stdout}, {"stderr", o.p.Stderr}} {
		if s.text != "" {
			l = append(append(l, "", styleBold.Render(s.name)), textLines(s.text, width)...)
		}
	}
	return l
}
