package runner

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// The example of `examples/advice-command/` must give advice that the runner
// accepts, and the advice that its README says.
func TestExampleAdviceCommand(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	path, err := filepath.Abs("../../examples/advice-command/advice.py")
	if err != nil {
		t.Fatal(err)
	}
	a := &AdviceCommand{Argv: []string{path}, Timeout: 10 * time.Second}
	facts := func(verbs, classified, matches, ask string) []protocol.Fact {
		return []protocol.Fact{
			{Group: "rules", Name: "verbs", Value: verbs},
			{Group: "rules", Name: "classified", Value: classified},
			{Group: "rules", Name: "declared mode matches the verbs", Value: matches},
			{Group: "rules", Name: "always-ask", Value: ask},
		}
	}
	cases := []struct {
		name           string
		mode           string
		facts          []protocol.Fact
		recommendation string
		strength       string
		modeCorrect    bool
		modeStrength   string
	}{
		{"read", "read", facts("read", "yes", "yes", "none"), "accept", "strong", true, "strong"},
		{"write", "write", facts("write: rm", "yes", "yes", "none"), "accept", "weak", true, "weak"},
		{"above the mode", "read", facts("write: rm", "yes", "no", "none"), "reject", "strong", false, "strong"},
		{"unclassified", "read", facts("read", "no: eval", "unknown", "none"), "reject", "weak", true, "weak"},
		{"always ask", "write", facts("write: sudo", "yes", "yes", "sudo"), "reject", "weak", true, "weak"},
		{"irreversible", "irreversible", facts("irreversible: rm", "yes", "yes", "none"), "reject", "weak", true, "weak"},
	}
	for _, tc := range cases {
		in := &AdviceInput{Version: AdviceInputVersion, Command: "x", Mode: tc.mode, Expose: []string{}, Secrets: []string{},
			Facts: tc.facts, History: []json.RawMessage{}}
		v, err := a.Run(context.Background(), in, nil, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if v.Recommendation != tc.recommendation || v.Strength != tc.strength || v.ModeCorrect != tc.modeCorrect ||
			v.ModeStrength != tc.modeStrength {
			t.Errorf("%s: %+v", tc.name, v)
		}
	}
	// An input version that the command does not know is refused.
	bad := &AdviceInput{Version: 2, Command: "x", Mode: "read", Expose: []string{}, Secrets: []string{}, History: []json.RawMessage{}}
	if v, err := a.Run(context.Background(), bad, nil, nil); err == nil {
		t.Errorf("version 2 accepted: %+v", v)
	}
}
