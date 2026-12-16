package approval

import (
	"crypto/hpke"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// record makes a sealed record and the sealed blobs that it names (ADR 0057).
func (w *reviewWorld) record(signer *store.KeyPair, env string, mutate func(*protocol.Record)) (*protocol.Sealed, map[protocol.Hash]*protocol.Sealed) {
	w.t.Helper()
	_, x := w.id.Device.PublicKeys()
	blobs := map[protocol.Hash]*protocol.Sealed{}
	put := func(text string) *protocol.BlobRef {
		b, err := protocol.Seal(protocol.SealedBlob, env, []hpke.PublicKey{x}, []byte(text))
		if err != nil {
			w.t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(b.Sealed)
		h := protocol.HashBytes(raw)
		blobs[h] = b
		return &protocol.BlobRef{Blob: h, Bytes: len(text)}
	}
	exit := 3
	rec := protocol.Record{Env: env, Seq: 1, ID: env + ":1", Request: protocol.Hash("sha256:" + strings.Repeat("a", 64)),
		Command: "make check", Mode: protocol.ModeRead, Unhide: []string{}, Expose: []string{},
		Requester: w.id.Device.KeyID(), User: w.id.User.Pin(), DecidedBy: []protocol.KeyID{w.id.Device.KeyID()},
		NoAdvice: protocol.NoAdviceNoAdvisor, Status: protocol.StatusDone, Exit: &exit, OutputBytes: 20,
		Stdout: put("line one\n\x1b[31mred\x1b[0m\n"), Stderr: put("oops\n"), Org: w.id.OrgRef()}
	if mutate != nil {
		mutate(&rec)
	}
	e, err := protocol.SignMessage(&rec, signer.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := protocol.SealEnvelope(protocol.SealedRecord, env, []hpke.PublicKey{x}, e)
	if err != nil {
		w.t.Fatal(err)
	}
	return s, blobs
}

func TestVerifyRecord(t *testing.T) {
	w := newReviewWorld(t)
	stranger, _ := store.NewKeyPair()
	s, _ := w.record(w.runner, w.dev, nil)
	r, err := VerifyRecord(s, w.id.Device, w.id.Org)
	if err != nil || r.Rec.Command != "make check" || r.outcome() != "done, exit 3" {
		t.Fatalf("%+v %v", r, err)
	}
	bad := map[string]*protocol.Sealed{}
	bad["signed by a key that is not the runner"], _ = w.record(stranger, w.dev, nil)
	bad["an environment with no runner"], _ = w.record(w.runner, "prod", nil)
	bad["another organization"], _ = w.record(w.runner, w.dev, func(r *protocol.Record) {
		r.Org.Pin = protocol.Hash("sha256:" + strings.Repeat("e", 64))
	})
	bad["another environment in the record"], _ = w.record(w.runner, w.dev, func(r *protocol.Record) { r.Env = "prod" })
	rv := w.review(w.runner, w.dev, []protocol.KeyID{w.id.Device.KeyID()}, nil)
	bad["a review"] = rv
	for name, s := range bad {
		if _, err := VerifyRecord(s, w.id.Device, w.id.Org); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTUIShowsTheOutputOfARequest(t *testing.T) {
	h := newTUIHarness(t)
	s, blobs := h.w.record(h.w.runner, h.w.dev, nil)
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.mustContain("Result of "+h.w.dev+":1: done, exit 3", "make check", "(loading)")
	// The UI asks the runner for the two blobs.
	var asked []*protocol.Frame
	for _, f := range h.frames() {
		if f.Get != nil {
			asked = append(asked, f)
		}
	}
	if len(asked) != 2 || asked[0].Get.Env != h.w.dev {
		t.Fatalf("the questions: %+v", asked)
	}
	// The answers: the first one is the real blob, the second one is not the one of the record.
	h.update(h.frame(&protocol.Frame{Ref: asked[0].Ref, Sealed: blobs[asked[0].Get.Blob]}))
	h.update(h.frame(&protocol.Frame{Ref: asked[1].Ref, Sealed: blobs[asked[0].Get.Blob]}))
	h.mustContain("line one", "The output is not valid")
	// A control character of the output does not reach the terminal.
	if strings.Contains(h.view(), "\x1b[31m") {
		t.Error("the output has an escape sequence")
	}
	h.mustContain(`\u{001B}[31mred`)

	// The runner does not have a blob. The result of the new request replaces the old one.
	s2, _ := h.w.record(h.w.runner, h.w.dev, func(r *protocol.Record) { r.ID = h.w.dev + ":2" })
	h.update(h.frame(&protocol.Frame{Sealed: s2}))
	var asked2 []*protocol.Frame
	for _, f := range h.frames() {
		if f.Get != nil {
			asked2 = append(asked2, f)
		}
	}
	h.update(h.frame(&protocol.Frame{Ref: asked2[0].Ref, Error: &protocol.ErrorFrame{Code: protocol.ErrUnknownBlob, Text: "no such blob"}}))
	h.mustContain("Result of "+h.w.dev+":2", "did not give the output")
	h.mustNotContain("Result of " + h.w.dev + ":1")

	// A review of the next request takes the screen, and the approval takes the result off it.
	h.mustContain("This is the output that the agent got")
	h.review(func(rv *protocol.Review) { rv.ID = h.w.dev + ":3" })
	h.mustNotContain("This is the output that the agent got")
	h.key("a")
	h.mustNotContain("This is the output that the agent got")
}

// A request that did not run has no output to read.
func TestTUIShowsAResultWithNoOutput(t *testing.T) {
	h := newTUIHarness(t)
	s, _ := h.w.record(h.w.runner, h.w.dev, func(r *protocol.Record) {
		r.Status, r.Exit, r.Stdout, r.Stderr, r.OutputBytes = protocol.StatusDeclined, nil, nil, nil, 0
	})
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.mustContain("declined", "did not leave the runner")
}

// progress makes a sealed snapshot of a running command (ADR 0058).
func (w *reviewWorld) progress(signer *store.KeyPair, env, id string, seq int64, stdout string) *protocol.Sealed {
	w.t.Helper()
	_, x := w.id.Device.PublicKeys()
	p := protocol.Progress{Env: env, ID: id, Seq: seq, Stdout: stdout, Org: w.id.OrgRef()}
	e, err := protocol.SignMessage(&p, signer.Signer())
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := protocol.SealEnvelope(protocol.SealedProgress, env, []hpke.PublicKey{x}, e)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func TestVerifyProgress(t *testing.T) {
	w := newReviewWorld(t)
	stranger, _ := store.NewKeyPair()
	p, err := VerifyProgress(w.progress(w.runner, w.dev, w.dev+":1", 1, "hi\n"), w.id.Device, w.id.Org)
	if err != nil || p.Stdout != "hi\n" {
		t.Fatalf("%+v %v", p, err)
	}
	bad := map[string]*protocol.Sealed{
		"signed by a key that is not the runner": w.progress(stranger, w.dev, w.dev+":1", 1, "hi"),
		"an environment with no runner":          w.progress(w.runner, "prod", "prod:1", 1, "hi"),
	}
	s, _ := w.record(w.runner, w.dev, nil)
	bad["a record"] = s
	for name, s := range bad {
		if _, err := VerifyProgress(s, w.id.Device, w.id.Org); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The output of a running command shows under the command, and the screen follows the end of it.
func TestTUIShowsTheOutputWhileTheCommandRuns(t *testing.T) {
	h := newTUIHarness(t)
	h.m.height = 14
	id := h.w.dev + ":1"
	h.review(func(rv *protocol.Review) { rv.ID, rv.Command = id, "make check-deploy" })
	h.key("a")
	h.mustContain("Last: " + id + " approved")
	many := func(n int) string {
		var b strings.Builder
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, "task %d\n", i)
		}
		return b.String()
	}
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 1, "")}))
	h.mustContain("Running "+id, "Command: make check-deploy", "(no output yet)")
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 2, many(3))}))
	h.mustContain("task 1", "task 3")
	// A long output: the screen shows the end, and follows it.
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 3, many(60))}))
	h.mustContain("task 60")
	h.mustNotContain("task 20", "Nothing is waiting")
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 4, many(70))}))
	h.mustContain("task 70")
	// An older snapshot does not replace a newer one.
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 2, "old\n")}))
	h.mustContain("task 70")
	h.mustNotContain("old")
	// The user scrolls up: the screen stays where it is.
	h.key("home")
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 5, many(80))}))
	h.mustNotContain("task 80")
	// A snapshot that a stranger signed is ignored.
	stranger, _ := store.NewKeyPair()
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(stranger, h.w.dev, id, 9, "fake\n")}))
	h.mustNotContain("fake")
	h.mustContain("I ignored the output of a running command that is not valid")
	// The record ends it.
	s, _ := h.w.record(h.w.runner, h.w.dev, func(r *protocol.Record) { r.ID = id })
	h.update(h.frame(&protocol.Frame{Sealed: s}))
	h.mustNotContain("Running")
	// A snapshot that comes after the record is ignored.
	h.update(h.frame(&protocol.Frame{Sealed: h.w.progress(h.w.runner, h.w.dev, id, 6, "late\n")}))
	h.mustNotContain("Running")
}
