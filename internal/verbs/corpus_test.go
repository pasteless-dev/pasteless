package verbs

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type corpus struct {
	Cases []struct {
		Command       string   `json:"command"`
		Class         string   `json:"class"`
		Classified    bool     `json:"classified"`
		AlwaysAsk     []string `json:"always_ask"`
		PolicyEntries []string `json:"policy_entries"`
	} `json:"cases"`
}

// The corpus is the specification: its expectations are written by hand, and the
// test does not generate them from the code.
func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/verbs.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Cases) < 150 {
		t.Fatalf("only %d cases", len(c.Cases))
	}
	for _, tc := range c.Cases {
		r := Analyze(tc.Command, tc.PolicyEntries)
		ask := r.AlwaysAsk
		if ask == nil {
			ask = []string{}
		}
		want := tc.AlwaysAsk
		if want == nil {
			want = []string{}
		}
		if r.Class.String() != tc.Class || r.Classified != tc.Classified || !slices.Equal(ask, want) {
			t.Errorf("%q\n   got  class=%s classified=%v ask=%v findings=%+v\n   want class=%s classified=%v ask=%v",
				tc.Command, r.Class, r.Classified, ask, r.Findings, tc.Class, tc.Classified, want)
		}
	}
}
