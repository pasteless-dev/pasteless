package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// Limits of the advisor command (ADR 0016).
const (
	AdvisorVersion        = 1
	DefaultAdvisorTimeout = 30 * time.Second
	maxAdvisorOutput      = 16 << 10 // bytes on stdout
	maxAdvisorStderr      = 4 << 10  // bytes of stderr that the log keeps
)

// Advisor is the advisor command that the runner starts (design 6.7, ADR 0016).
type Advisor struct {
	Argv    []string      // the program and its arguments. The runner starts it with no shell.
	Timeout time.Duration // 0: DefaultAdvisorTimeout
}

// AdvisorInput is the object that the advisor command reads on stdin. Its
// format is public (ADR 0016, `testdata/advisor/`).
type AdvisorInput struct {
	Version int             `json:"version"`
	Command string          `json:"command"`
	Mode    string          `json:"mode"`
	Expose  []string        `json:"expose"`
	Secrets []string        `json:"secrets"` // names only
	Label   string          `json:"label"`   // text that the agent wrote
	Facts   []protocol.Fact `json:"facts"`
	// Diff and History are null and empty until the runner makes them (design
	// 6.5 and 6.9; see `docs/todo.md`, advisor command).
	Diff    *string           `json:"diff"`
	History []json.RawMessage `json:"history"`
}

func (a *Advisor) timeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	return DefaultAdvisorTimeout
}

// adviceError is a failure of the advisor. Code is the reason that the history
// record keeps (ADR 0020).
type adviceError struct {
	Code string
	Err  error
}

func (e *adviceError) Error() string { return e.Err.Error() }
func (e *adviceError) Unwrap() error { return e.Err }

func failure(code string, err error) error { return &adviceError{Code: code, Err: err} }

// noAdviceCode returns the reason for the record that an error of Run gives.
func noAdviceCode(err error) string {
	var ae *adviceError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return protocol.NoAdviceFailed
}

// Run starts the command with the input, and checks the output. An error means
// that the review has no advice. The runner kills the command, and its
// children, at the timeout or when ctx ends.
func (a *Advisor) Run(ctx context.Context, in *AdvisorInput, logf func(string, ...any)) (*protocol.Advice, error) {
	if len(a.Argv) == 0 {
		return nil, failure(protocol.NoAdviceNoAdvisor, errors.New("no advisor command"))
	}
	input, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "pasteless-advisor-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, a.timeout())
	defer cancel()

	var stdout, stderr limitBuffer
	stdout.max, stderr.max = maxAdvisorOutput, maxAdvisorStderr
	cmd := exec.CommandContext(ctx, a.Argv[0], a.Argv[1:]...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no secret, no variable of the runner
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second // a child that holds a pipe must not hold the runner
	stdout.onFull = cancel
	err = cmd.Run()
	if logf != nil && stderr.Len() > 0 {
		logf("runner: advisor stderr: %q", stderr.String())
	}
	switch {
	case stdout.full:
		return nil, failure(protocol.NoAdviceBadOutput, errors.New("the advisor printed more than 16 KiB"))
	case ctx.Err() == context.DeadlineExceeded:
		return nil, failure(protocol.NoAdviceTimeout, fmt.Errorf("the advisor did not end in %s", a.timeout()))
	case err != nil:
		return nil, failure(protocol.NoAdviceFailed, fmt.Errorf("the advisor failed: %w", err))
	}
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	dec.DisallowUnknownFields()
	var out protocol.Advice
	if err := dec.Decode(&out); err != nil {
		return nil, failure(protocol.NoAdviceBadOutput, fmt.Errorf("the output of the advisor is not advice: %w", err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, failure(protocol.NoAdviceBadOutput, errors.New("the output of the advisor has more than one object"))
	}
	if err := out.Validate(); err != nil {
		return nil, failure(protocol.NoAdviceBadOutput, fmt.Errorf("the output of the advisor: %w", err))
	}
	return &out, nil
}

// limitBuffer keeps the first max bytes. When more arrive, it sets full and
// calls onFull, so that the runner can kill the command.
type limitBuffer struct {
	bytes.Buffer
	max    int
	full   bool
	onFull func()
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); len(p) > room {
		b.Buffer.Write(p[:room])
		if !b.full && b.onFull != nil {
			b.full = true
			b.onFull()
		}
		return len(p), nil // swallow the rest, so the command does not block on a full pipe
	}
	return b.Buffer.Write(p)
}

// SplitCommand splits the value of `--advisor` into a program and its
// arguments. It knows single quotes, double quotes and the backslash. It does
// not expand a variable or a pattern, because the runner starts the command
// with no shell (ADR 0016).
func SplitCommand(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord := false
	var quote rune
	esc := false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\' && quote != '\'':
			esc, inWord = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 || esc {
		return nil, errors.New("the advisor command has an open quote or a final backslash")
	}
	if inWord {
		out = append(out, cur.String())
	}
	if len(out) == 0 {
		return nil, errors.New("the advisor command is empty")
	}
	return out, nil
}
