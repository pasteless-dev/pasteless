package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// script writes an executable shell script and returns its path.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "advice.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodAdvice = `{"name":"fake","recommendation":"accept","strength":"strong","mode_correct":true,"mode_strength":"strong","explanation":"reads only"}`

func testInput() *AdviceInput {
	return &AdviceInput{Version: AdviceInputVersion, Command: "ls", Mode: "read", Expose: []string{}, Secrets: []string{},
		History: nil}
}

func TestSplitCommand(t *testing.T) {
	good := map[string][]string{
		"adv":                      {"adv"},
		"adv --model  qwen3":       {"adv", "--model", "qwen3"},
		`adv --prompt "a b" 'c d'`: {"adv", "--prompt", "a b", "c d"},
		`adv a\ b`:                 {"adv", "a b"},
		`adv "" x`:                 {"adv", "", "x"},
		`adv $HOME *`:              {"adv", "$HOME", "*"}, // no expansion: there is no shell
	}
	for in, want := range good {
		got, err := SplitCommand(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "   ", `adv "open`, `adv 'open`, `adv end\`} {
		if got, err := SplitCommand(in); err == nil {
			t.Errorf("%q: accepted as %q", in, got)
		}
	}
}

func TestAdviceCommandRun(t *testing.T) {
	dir := t.TempDir()
	got := filepath.Join(dir, "stdin.json")
	envOut := filepath.Join(dir, "env.txt")
	t.Setenv("PASTELESS_SECRET_FOR_TEST", "must-not-leak")
	a := &AdviceCommand{Argv: []string{script(t, `cat > "$1"; env > "$2"; pwd >> "$2"; echo '`+goodAdvice+`'`), got, envOut}}
	v, err := a.Run(context.Background(), testInput(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Name != "fake" || v.Recommendation != "accept" || v.Strength != "strong" || !v.ModeCorrect || v.Explanation != "reads only" {
		t.Errorf("%+v", v)
	}
	in, _ := os.ReadFile(got)
	for _, want := range []string{`"version":1`, `"command":"ls"`, `"diff":null`, `"history":null`} {
		if !strings.Contains(string(in), want) {
			t.Errorf("stdin has no %s: %s", want, in)
		}
	}
	env, _ := os.ReadFile(envOut)
	if strings.Contains(string(env), "must-not-leak") || strings.Contains(string(env), "PASTELESS_SECRET") {
		t.Errorf("the advice command sees the environment of the runner:\n%s", env)
	}
	if !strings.Contains(string(env), "pasteless-advice-") {
		t.Errorf("the advice command does not run in its own directory:\n%s", env)
	}
}

func TestAdviceCommandFailures(t *testing.T) {
	cases := map[string]string{
		"exit code":          `echo '` + goodAdvice + `'; exit 3`,
		"not json":           `echo hello`,
		"empty":              `true`,
		"unknown field":      `echo '{"name":"x","recommendation":"accept","strength":"strong","mode_correct":true,"mode_strength":"strong","explanation":"","extra":1}'`,
		"two objects":        `echo '` + goodAdvice + `'; echo '` + goodAdvice + `'`,
		"bad recommendation": `echo '{"name":"x","recommendation":"maybe","strength":"strong","mode_correct":true,"mode_strength":"strong","explanation":""}'`,
		"bad strength":       `echo '{"name":"x","recommendation":"accept","strength":"huge","mode_correct":true,"mode_strength":"strong","explanation":""}'`,
		"too long":           `yes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | head -c 100000`,
		"no program":         ``,
	}
	for name, body := range cases {
		a := &AdviceCommand{Argv: []string{script(t, body)}, Timeout: 10 * time.Second}
		if name == "no program" {
			a.Argv = []string{"/nonexistent/advice-command"}
		}
		if v, err := a.Run(context.Background(), testInput(), nil, nil); err == nil {
			t.Errorf("%s: accepted %+v", name, v)
		}
	}
}

func TestAdviceCommandTimeoutKillsChildren(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child-alive")
	// The child would write the marker after 2 seconds. The kill at the timeout must stop it.
	a := &AdviceCommand{Argv: []string{script(t, `(sleep 2; echo alive > "$1") & sleep 30`), marker}, Timeout: 300 * time.Millisecond}
	start := time.Now()
	_, err := a.Run(context.Background(), testInput(), nil, nil)
	if err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Fatalf("error: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Error("a child of the advice command survived the kill")
	}
}

func TestAdviceCommandStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	a := &AdviceCommand{Argv: []string{script(t, `sleep 30`)}, Timeout: time.Minute}
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	start := time.Now()
	if _, err := a.Run(ctx, testInput(), nil, nil); err == nil {
		t.Fatal("no error")
	}
	if time.Since(start) > 3*time.Second {
		t.Error("the advice command did not stop")
	}
}

// The examples of `testdata/advice-command/` are the public format of ADR 0016.
func TestAdviceCommandExamples(t *testing.T) {
	in, err := os.ReadFile("../../testdata/advice-command/input.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.DisallowUnknownFields()
	var input AdviceInput
	if err := dec.Decode(&input); err != nil || input.Version != AdviceInputVersion || input.Command == "" {
		t.Fatalf("input: %v %+v", err, input)
	}
	// The runner writes the same fields as the example.
	got, err := json.Marshal(&input)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.TrimSpace(string(in)) {
		t.Errorf("the example is not what the runner writes:\n%s\n%s", got, in)
	}
	// The example output passes the checks of the runner, through a real run.
	out, err := os.ReadFile("../../testdata/advice-command/output.json")
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs("../../testdata/advice-command/output.json")
	if err != nil {
		t.Fatal(err)
	}
	a := &AdviceCommand{Argv: []string{script(t, `cat >/dev/null; cat "$1"`), abs}}
	v, err := a.Run(context.Background(), &input, nil, nil)
	if err != nil || v.Recommendation != "accept" || len(out) == 0 {
		t.Errorf("output: %v %+v", err, v)
	}
}
