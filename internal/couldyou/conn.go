// Package couldyou is the client of the agent (design 4.11, ADR 0012). It
// holds the logic. The program is cmd/couldyou.
//
// This package must not import the runner, the sandbox or the approver: a
// sandbox that has couldyou must not get their code.
package couldyou

import (
	"bufio"
	"crypto"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Errors that the callers tell apart.
var (
	errTimeout = errors.New("couldyou: timeout")
	errClosed  = errors.New("couldyou: the connection closed")
)

// wireError is an `error` frame that the other side sent.
type wireError struct{ Code, Text string }

func (e *wireError) Error() string { return "the other side said " + e.Code + ": " + e.Text }

// conn is one connection to the relay.
type conn struct {
	nc  net.Conn
	br  *bufio.Reader
	ref uint64
	// joinRef is the ref of a join that the relay can refuse (0: none). The relay
	// answers a join only when it fails, so recvRef returns that error while it
	// waits for the answer to another question.
	joinRef uint64
}

func dial(e relaynet.Entry, pin protocol.Hash, signer crypto.Signer) (*conn, error) {
	nc, err := relaynet.ConnectEntry(e, pin, protocol.RoleRequester, signer, nil)
	if err != nil {
		return nil, err
	}
	return &conn{nc: nc, br: bufio.NewReaderSize(nc, 32<<10)}, nil
}

func (c *conn) close() { c.nc.Close() }

// nextRef returns a new number for a question.
func (c *conn) nextRef() uint64 {
	c.ref++
	return c.ref
}

func (c *conn) send(f *protocol.Frame) error {
	line, err := f.Line()
	if err != nil {
		return err
	}
	c.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteLine(c.nc, line); err != nil {
		return fmt.Errorf("%w: %v", errClosed, err)
	}
	return nil
}

// recv reads one frame. It returns errTimeout when the deadline passes, and
// errClosed when the other side closed the connection.
func (c *conn) recv(deadline time.Time) (*protocol.Frame, error) {
	c.nc.SetReadDeadline(deadline)
	for {
		line, err := protocol.ReadLine(c.br)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, errTimeout
			}
			return nil, fmt.Errorf("%w: %v", errClosed, err)
		}
		f, err := protocol.ParseFrame(line)
		if err != nil {
			continue // a line that is not a frame is dropped
		}
		return f, nil
	}
}

// recvRef reads frames until one has this ref. An `error` frame becomes a
// *wireError. An `error` frame for the join (joinRef) also ends the wait.
func (c *conn) recvRef(ref uint64, deadline time.Time) (*protocol.Frame, error) {
	for {
		f, err := c.recv(deadline)
		if err != nil {
			return nil, err
		}
		if f.Error != nil && c.joinRef != 0 && f.Ref != nil && *f.Ref == c.joinRef {
			return nil, &wireError{f.Error.Code, f.Error.Text}
		}
		if f.Ref == nil || *f.Ref != ref {
			continue
		}
		if f.Error != nil {
			return nil, &wireError{f.Error.Code, f.Error.Text}
		}
		return f, nil
	}
}
