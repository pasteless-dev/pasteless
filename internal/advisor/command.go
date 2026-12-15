package advisor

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

	"github.com/pasteless-dev/pasteless/protocol"
)

// Limits of the advice command (ADR 0016).
const (
	InputVersion   = 1
	DefaultTimeout = 30 * time.Second
	maxOutput      = 16 << 10 // bytes on stdout
	maxStderr      = 4 << 10  // bytes of stderr that the log keeps
)

// Input is the object that the advice command reads on stdin. Its format is
// public (ADR 0016, `testdata/advice-command/`).
type Input struct {
	Version int             `json:"version"`
	Command string          `json:"command"`
	Mode    string          `json:"mode"`
	Expose  []string        `json:"expose"`
	Unhide  []string        `json:"unhide"` // names only
	Why     string          `json:"why"`    // text that the agent wrote
	Facts   []protocol.Fact `json:"facts"`
	// Diff and History are null and empty until the runner makes them (design 6.5 and 6.9).
	Diff    *string           `json:"diff"`
	History []json.RawMessage `json:"history"`
}

// Command is the program that the advisor starts for each job (ADR 0016). The advisor starts it
// with no shell.
type Command struct {
	Argv    []string
	Timeout time.Duration // 0: DefaultTimeout
}

func (c *Command) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return DefaultTimeout
}

// Run starts the command with the input, and checks the output. An error means that the advisor
// gives no advice. The advisor gives the command no secret and no variable but PATH, and an empty
// directory to work in. It kills the command, and its children, at the timeout.
func (c *Command) Run(ctx context.Context, in *Input, logf func(string, ...any)) (*protocol.Advice, error) {
	if len(c.Argv) == 0 {
		return nil, errors.New("no advice command")
	}
	input, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "pasteless-advice-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	var stdout, stderr limitBuffer
	stdout.max, stderr.max = maxOutput, maxStderr
	cmd := exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second // a child that holds a pipe must not hold the advisor
	stdout.onFull = cancel
	err = cmd.Run()
	if logf != nil && stderr.buf.Len() > 0 {
		logf("advisor: advice command stderr: %q", stderr.buf.String())
	}
	switch {
	case stdout.full:
		return nil, errors.New("the advice command printed more than 16 KiB")
	case ctx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("the advice command did not end in %s", c.timeout())
	case err != nil:
		return nil, fmt.Errorf("the advice command failed: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(stdout.buf.Bytes()))
	dec.DisallowUnknownFields()
	var out protocol.Advice
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("the output of the advice command is not advice: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the output of the advice command has more than one object")
	}
	if err := out.Validate(); err != nil {
		return nil, fmt.Errorf("the output of the advice command: %w", err)
	}
	return &out, nil
}

// limitBuffer keeps the first max bytes. When more arrive, it sets full and calls onFull, so that
// the advisor can kill the command. It must not embed bytes.Buffer: io.Copy would use the ReadFrom
// of the buffer, and Write would never run.
type limitBuffer struct {
	buf    bytes.Buffer
	max    int
	full   bool
	onFull func()
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		b.buf.Write(p[:room])
		if !b.full && b.onFull != nil {
			b.full = true
			b.onFull()
		}
		return len(p), nil // swallow the rest, so the command does not block on a full pipe
	}
	return b.buf.Write(p)
}

// SplitCommand splits the value of `--advice-command` into a program and its
// arguments. It knows single quotes, double quotes and the backslash. It does
// not expand a variable or a pattern, because the advisor starts the command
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
		return nil, errors.New("the advice command has an open quote or a final backslash")
	}
	if inWord {
		out = append(out, cur.String())
	}
	if len(out) == 0 {
		return nil, errors.New("the advice command is empty")
	}
	return out, nil
}
