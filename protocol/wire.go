package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// MaxLine is the largest envelope on the wire (design 4.4). Larger content
// goes in blobs.
const MaxLine = 256 << 10

// ErrLineTooLong is returned by ReadLine for a line over the limit.
var ErrLineTooLong = errors.New("protocol: line too long")

// ReadLine reads one line (one envelope, design 4.4) of at most MaxLine
// bytes, without the final newline. A line ends with "\n" only. It returns
// io.EOF at a clean end of input, and io.ErrUnexpectedEOF when the input
// ends inside a line. After ErrLineTooLong, the connection must be closed.
func ReadLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > MaxLine+1 { // +1 for the newline
			return nil, ErrLineTooLong
		}
		line = append(line, chunk...)
		switch err {
		case nil:
			return line[:len(line)-1], nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(line) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, io.EOF
		default:
			return nil, err
		}
	}
}

// WriteLine writes one line. The line must hold no newline.
func WriteLine(w io.Writer, line []byte) error {
	if len(line) > MaxLine {
		return ErrLineTooLong
	}
	if bytes.ContainsAny(line, "\r\n") {
		return errors.New("protocol: newline in a line")
	}
	_, err := w.Write(append(line[:len(line):len(line)], '\n'))
	return err
}

// WriteTimeout is how long WriteLineDeadline waits for a write.
var WriteTimeout = 10 * time.Second

// DeadlineWriter is a connection with a write deadline.
type DeadlineWriter interface {
	io.Writer
	SetWriteDeadline(t time.Time) error
}

// WriteLineDeadline writes one line like WriteLine, and fails after
// WriteTimeout. It clears the deadline when it returns. A WebSocket library
// can write a pong inside a read, and a deadline that is still set makes that
// write fail.
func WriteLineDeadline(w DeadlineWriter, line []byte) error {
	_ = w.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer func() { _ = w.SetWriteDeadline(time.Time{}) }()
	return WriteLine(w, line)
}

// Role is what a connection is. The key decides it at the relay
// (design 2.4, ADR 0049), and a client states it in its hello.
type Role string

const (
	RoleRequester Role = "requester" // couldyou
	RoleRunner    Role = "runner"
	RoleDevice    Role = "device" // an approval UI
	RoleAdvisor   Role = "advisor"
)

// Versions of the protocol that this code knows.
var Versions = []int{1}

// Hello starts each connection (design 4.4, 4.6). It is a question: it is
// not signed and gives no authority.
type Hello struct {
	Protocol []int        `json:"protocol"`
	Role     Role         `json:"role"`
	Env      string       `json:"env,omitempty"`  // a runner: its environment
	Keys     []EncID      `json:"keys,omitempty"` // a device or an advisor: the ids of its encryption keys
	Keyrings []KeyringRef `json:"keyrings"`       // what the sender knows
}

func (h *Hello) Validate() error {
	if len(h.Protocol) == 0 || len(h.Protocol) > 16 {
		return errors.New("hello: bad protocol versions")
	}
	for _, v := range h.Protocol {
		if v < 1 {
			return errors.New("hello: bad protocol version")
		}
	}
	switch h.Role {
	case RoleRunner:
		if err := checkName("hello: env", h.Env, MaxEnv); err != nil {
			return err
		}
	case RoleDevice, RoleRequester, RoleAdvisor:
		if h.Env != "" {
			return errors.New("hello: only a runner names an environment")
		}
	default:
		return fmt.Errorf("hello: bad role %q", string(h.Role))
	}
	if len(h.Keys) > 0 && h.Role != RoleDevice && h.Role != RoleAdvisor {
		return errors.New("hello: only a device or an advisor sends keys")
	}
	if len(h.Keys) > MaxApprover || len(h.Keyrings) > MaxApprover {
		return errors.New("hello: too many entries")
	}
	for _, k := range h.Keys {
		if err := k.Validate(); err != nil {
			return fmt.Errorf("hello: %w", err)
		}
	}
	for _, r := range h.Keyrings {
		if err := r.validate("hello: keyring"); err != nil {
			return err
		}
	}
	return nil
}

// Negotiate returns the highest version that both sides know.
func Negotiate(ours, theirs []int) (int, bool) {
	best, ok := 0, false
	for _, v := range ours {
		if slices.Contains(theirs, v) && v > best {
			best, ok = v, true
		}
	}
	return best, ok
}
