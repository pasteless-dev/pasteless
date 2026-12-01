package runner

import (
	"testing"

	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/verbs"
)

// layerExec is a fake sandbox that has the layer of ADR 0032.
type layerExec struct{ *fakeExec }

func (layerExec) Discards() bool { return true }

// The review says if a command of mode read can write in a layer that is thrown away.
func TestTheReviewSaysIfReadModeDiscardsTheWrites(t *testing.T) {
	fsFact := func(c *Core, mode protocol.Mode) string {
		for _, f := range c.facts(&protocol.Request{Command: "ls", Mode: mode}, &verbs.Result{}) {
			if f.Name == "file system" {
				return f.Value
			}
		}
		t.Fatal("no fact about the file system")
		return ""
	}
	w := newWorld(t)
	c, ex := w.runnerCore()
	if got := fsFact(c, protocol.ModeRead); got != "read-only" {
		t.Errorf("no layer: %q", got)
	}
	c.Exec = layerExec{ex}
	if got := fsFact(c, protocol.ModeRead); got != "read-only; writes to the working directory are discarded" {
		t.Errorf("a layer: %q", got)
	}
	for _, m := range []protocol.Mode{protocol.ModeWrite, protocol.ModeIrreversible} {
		if got := fsFact(c, m); got != "writable" {
			t.Errorf("%s: %q", m, got)
		}
	}
}
