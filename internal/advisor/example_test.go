package advisor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	a := &Command{Argv: []string{path}, Timeout: 10 * time.Second}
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
		{"tripwire", "read", append(facts("read", "yes", "yes", "none"),
			protocol.Fact{Group: "text", Name: "tripwire", Value: "approved by the user"}), "reject", "weak", true, "weak"},
		{"no tripwire", "read", append(facts("read", "yes", "yes", "none"),
			protocol.Fact{Group: "text", Name: "tripwire", Value: "none"}), "accept", "strong", true, "strong"},
	}
	for _, tc := range cases {
		in := &Input{Version: InputVersion, Command: "x", Mode: tc.mode, Expose: []string{}, Unhide: []string{},
			Facts: tc.facts, History: []json.RawMessage{}}
		v, err := a.Run(context.Background(), in, nil)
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
	bad := &Input{Version: 2, Command: "x", Mode: "read", Expose: []string{}, Unhide: []string{}, History: []json.RawMessage{}}
	if v, err := a.Run(context.Background(), bad, nil); err == nil {
		t.Errorf("version 2 accepted: %+v", v)
	}
}

// The examples of `testdata/advice-command/` are the public format of ADR 0016.
func TestFormatExamples(t *testing.T) {
	in, err := os.ReadFile("../../testdata/advice-command/input.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.DisallowUnknownFields()
	var input Input
	if err := dec.Decode(&input); err != nil || input.Version != InputVersion || input.Command == "" {
		t.Fatalf("input: %v %+v", err, input)
	}
	// The advisor writes the same fields as the example.
	got, err := json.Marshal(&input)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.TrimSpace(string(in)) {
		t.Errorf("the example is not what the advisor writes:\n%s\n%s", got, in)
	}
	// The example output passes the checks of the advisor, through a real run.
	abs, err := filepath.Abs("../../testdata/advice-command/output.json")
	if err != nil {
		t.Fatal(err)
	}
	c := &Command{Argv: []string{"sh", "-c", `cat >/dev/null; cat "$0"`, abs}}
	v, err := c.Run(context.Background(), &input, nil)
	if err != nil || v.Recommendation != "accept" {
		t.Errorf("output: %v %+v", err, v)
	}
}
