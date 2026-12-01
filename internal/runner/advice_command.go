package runner

import (
	"bufio"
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

// Limits of the advice command (ADR 0016).
const (
	AdviceInputVersion   = 1
	DefaultAdviceTimeout = 30 * time.Second
	maxAdviceOutput      = 16 << 10 // bytes on stdout
	maxAdviceStderr      = 4 << 10  // bytes of stderr that the log keeps
)

// AdviceCommand is the program that the runner starts to get advice (design
// 6.7, ADR 0016).
type AdviceCommand struct {
	Argv    []string      // the program and its arguments. The runner starts it with no shell.
	Timeout time.Duration // 0: DefaultAdviceTimeout
}

// AdviceInput is the object that the advice command reads on stdin. Its
// format is public (ADR 0016, `testdata/advice-command/`).
type AdviceInput struct {
	Version int             `json:"version"`
	Command string          `json:"command"`
	Mode    string          `json:"mode"`
	Expose  []string        `json:"expose"`
	Secrets []string        `json:"secrets"` // names only
	Why     string          `json:"why"`     // text that the agent wrote
	Facts   []protocol.Fact `json:"facts"`
	// Diff and History are null and empty until the runner makes them (design
	// 6.5 and 6.9; see `docs/todo.md`, advice command).
	Diff    *string           `json:"diff"`
	History []json.RawMessage `json:"history"`
}

func (a *AdviceCommand) timeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	return DefaultAdviceTimeout
}

// adviceError is a failure of the advice command. Code is the reason that the history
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

// The messages on descriptor 3 of the advice command (ADR 0017). The command
// writes one line, AskLine. The runner answers with one line, an AskReply.
const (
	AskLine         = `{"ask":"advisors"}`
	ErrNoAdvisor    = "no-advisor"
	maxAskLineBytes = 1024
)

// AskReply is the answer of the runner to the line AskLine. Error is
// ErrNoAdvisor when no advisor can give advice. Else Output is the output
// that the command must print (ADR 0017).
type AskReply struct {
	Error  string          `json:"error,omitempty"`
	Output json.RawMessage `json:"output,omitempty"`
}

// Asker answers the question of an advice command about the advisors.
type Asker interface {
	AskAdvisors(ctx context.Context, in *AdviceInput) AskReply
}

// serveAsk reads the line of the command on its descriptor 3, and answers it.
// It returns the code of the answer, or "" when the command did not ask.
func serveAsk(ctx context.Context, conn *os.File, asker Asker, in *AdviceInput) string {
	defer conn.Close()
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxAskLineBytes), maxAskLineBytes).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != AskLine {
		return ""
	}
	reply := AskReply{Error: ErrNoAdvisor}
	if asker != nil {
		reply = asker.AskAdvisors(ctx, in)
	}
	b, err := json.Marshal(reply)
	if err != nil {
		return ""
	}
	conn.Write(append(b, '\n'))
	return reply.Error
}

// socketPair makes the two ends of a connected unix socket.
func socketPair() (parent, child *os.File, err error) {
	// SOCK_CLOEXEC does not exist on every system, so the close-on-exec flag is set
	// after the call, under the lock that a new process takes (the way the standard
	// library does it for a pipe).
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	// The end of the runner is not blocking, so that Close stops a read of serveAsk
	// even when a child of the command keeps the other end open.
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		syscall.Close(fds[0])
		syscall.Close(fds[1])
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "advice-parent"), os.NewFile(uintptr(fds[1]), "advice-child"), nil
}

// Run starts the command with the input, and checks the output. An error means
// that the review has no advice. The runner kills the command, and its
// children, at the timeout or when ctx ends. The command gets a connected
// socket as descriptor 3, to ask the advisors (ADR 0017). asker can be nil:
// then no advisor exists.
func (a *AdviceCommand) Run(ctx context.Context, in *AdviceInput, asker Asker, logf func(string, ...any)) (*protocol.Advice, error) {
	if len(a.Argv) == 0 {
		return nil, failure(protocol.NoAdviceFailed, errors.New("no advice command"))
	}
	input, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "pasteless-advice-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, a.timeout())
	defer cancel()

	var stdout, stderr limitBuffer
	stdout.max, stderr.max = maxAdviceOutput, maxAdviceStderr
	cmd := exec.CommandContext(ctx, a.Argv[0], a.Argv[1:]...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no secret, no variable of the runner
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second // a child that holds a pipe must not hold the runner
	stdout.onFull = cancel
	parent, child, err := socketPair()
	if err != nil {
		return nil, failure(protocol.NoAdviceFailed, err)
	}
	cmd.ExtraFiles = []*os.File{child}
	if err := cmd.Start(); err != nil {
		parent.Close()
		child.Close()
		return nil, failure(protocol.NoAdviceFailed, fmt.Errorf("the advice command failed: %w", err))
	}
	child.Close() // the command has its own copy
	asked := make(chan string, 1)
	go func() { asked <- serveAsk(ctx, parent, asker, in) }()
	err = cmd.Wait()
	parent.Close() // ends serveAsk, if the command did not ask
	reply := <-asked
	if logf != nil && stderr.Len() > 0 {
		logf("runner: advice command stderr: %q", stderr.String())
	}
	switch {
	case stdout.full:
		return nil, failure(protocol.NoAdviceBadOutput, errors.New("the advice command printed more than 16 KiB"))
	case ctx.Err() == context.DeadlineExceeded:
		return nil, failure(protocol.NoAdviceTimeout, fmt.Errorf("the advice command did not end in %s", a.timeout()))
	case err != nil && reply == ErrNoAdvisor:
		return nil, failure(protocol.NoAdviceNoAdvisor, errors.New("no advisor can give advice"))
	case err != nil:
		return nil, failure(protocol.NoAdviceFailed, fmt.Errorf("the advice command failed: %w", err))
	}
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	dec.DisallowUnknownFields()
	var out protocol.Advice
	if err := dec.Decode(&out); err != nil {
		return nil, failure(protocol.NoAdviceBadOutput, fmt.Errorf("the output of the advice command is not advice: %w", err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, failure(protocol.NoAdviceBadOutput, errors.New("the output of the advice command has more than one object"))
	}
	if err := out.Validate(); err != nil {
		return nil, failure(protocol.NoAdviceBadOutput, fmt.Errorf("the output of the advice command: %w", err))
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

// SplitCommand splits the value of `--advice-command` into a program and its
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
