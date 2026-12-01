// Package redact removes secrets from the output of a command (design 6.4, ADR 0031). It runs a
// scanner, gitleaks or betterleaks, on the text. The scanner finds the secrets. This package
// replaces them: every place where a value that the scanner found is in the text.
package redact

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Mark replaces each secret in the text.
const Mark = "[REDACTED]"

// Timeout is the time limit of one run of the scanner. The output is withheld when it is over.
const Timeout = 30 * time.Second

// ErrCannotTell is the error when the scanner cannot say that the text is clean: it failed, it
// timed out, or it found a value that is not in the text as it is (a decoded one).
var ErrCannotTell = errors.New("the scanner cannot check the text")

//go:embed rules.toml
var rules []byte

// Scanner is a program that finds secrets. A nil Scanner does nothing.
type Scanner struct {
	Path string   // the program
	Name string   // the name that people read: gitleaks, betterleaks
	read []string // the words that make it read the standard input
}

// Find chooses the scanner. "off" is no scanner. An empty name is betterleaks, or else gitleaks,
// from PATH, and none if there is none. Another name is a program that must exist.
func Find(name string) (*Scanner, error) {
	switch name {
	case "off":
		return nil, nil
	case "":
		for _, n := range []string{"betterleaks", "gitleaks"} {
			if p, err := exec.LookPath(n); err == nil {
				return open(p), nil
			}
		}
		return nil, nil
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("output scanner: %w", err)
	}
	return open(p), nil
}

func open(path string) *Scanner {
	s := &Scanner{Path: path, Name: filepath.Base(path), read: []string{"detect", "--pipe"}}
	// A recent version has the command `stdin`; an older one has `detect --pipe`.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, path, "stdin", "--help").Run() == nil {
		s.read = []string{"stdin"}
	}
	return s
}

type finding struct {
	RuleID string
	Secret string
}

// Redact gives the text with each secret replaced by Mark, and the names of the rules that
// matched. It returns ErrCannotTell when it cannot say that the rest is clean.
func (s *Scanner) Redact(text []byte) (out []byte, rulesFound []string, err error) {
	if s == nil || len(bytes.TrimSpace(text)) == 0 {
		return text, nil, nil
	}
	dir, err := os.MkdirTemp("", "pasteless-scan-")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrCannotTell, err)
	}
	defer os.RemoveAll(dir)
	cfg := filepath.Join(dir, "rules.toml")
	if err := os.WriteFile(cfg, rules, 0o600); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrCannotTell, err)
	}
	// Two passes: the rules of the scanner, then ours alone. The first pass runs in an empty
	// directory, with no .gitleaks.toml of a project, and with no variable that names a config.
	var all []finding
	for i, args := range [][]string{nil, {"-c", cfg}} {
		f, err := s.pass(dir, fmt.Sprintf("report%d.json", i), args, text)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCannotTell, err)
		}
		all = append(all, f...)
	}
	var values []string
	names := map[string]bool{}
	for _, f := range all {
		if f.Secret == "" || (f.RuleID == "kv-secret" && notASecret(f.Secret)) {
			continue
		}
		if !bytes.Contains(text, []byte(f.Secret)) {
			// The scanner decoded the text (base64, for example) and found a secret that is not
			// there as it is. This package cannot find where it is.
			return nil, nil, fmt.Errorf("%w: a finding of rule %s is not in the text as it is", ErrCannotTell, f.RuleID)
		}
		values = append(values, f.Secret)
		names[f.RuleID] = true
	}
	if len(values) == 0 {
		return text, nil, nil
	}
	slices.Sort(values)
	values = slices.Compact(values)
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) }) // the longest first
	out = text
	for _, v := range values {
		out = bytes.ReplaceAll(out, []byte(v), []byte(Mark))
	}
	for n := range names {
		rulesFound = append(rulesFound, n)
	}
	slices.Sort(rulesFound)
	return out, rulesFound, nil
}

var plainValue = regexp.MustCompile(`(?i)^(true|false|null|none|yes|no|~)$|^[0-9.]+$|^[/~.]`)

// notASecret is what the rule kv-secret matches and that is not a secret: a boolean, a number, a
// path.
func notASecret(v string) bool { return plainValue.MatchString(v) }

func (s *Scanner) pass(dir, report string, extra []string, text []byte) ([]finding, error) {
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	path := filepath.Join(dir, report)
	args := append(slices.Clone(s.read), "--no-banner", "-l", "error", "--exit-code", "0",
		"--report-format", "json", "--report-path", path)
	cmd := exec.CommandContext(ctx, s.Path, append(args, extra...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
	cmd.Stdin = bytes.NewReader(text)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		return nil, fmt.Errorf("%s failed: %v %.200s", s.Name, err, msg)
	}
	b, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return nil, nil // the scanner writes no report when it finds nothing
	}
	var f []finding
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s gave a report that is not valid: %v", s.Name, err)
	}
	return f, nil
}
