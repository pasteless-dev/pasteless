// Package join is `pasteless join` (design 5.8, ADR 0011, ADR 0015): a new
// machine makes its key, sends a `join` message with an invite, and stores the
// keyrings that it gets back.
package join

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/protocol"
)

var (
	errTimeout        = errors.New("join: timeout")
	errUnknownKeyring = errors.New("join: unknown keyring")
	errNoUI           = errors.New("no approval UI is running")
)

// conn is a connection to the socket of the requesters. A requester can send
// `join` and `keyring` and a few other frames (ADR 0007): the joiner has no
// more power than that.
type conn struct {
	nc      net.Conn
	br      *bufio.Reader
	ref     uint64
	joinRef uint64 // the ref of the join frame: an `offline` error for it means no UI
}

// withRelay calls f with a connection to each relay of the list in order, until a relay
// takes the join. A relay refuses when it does not run or does not accept the connection,
// and when it says that no approval UI is connected (ADR 0054). pin names the organization
// for a server (ADR 0053).
func (o *Options) withRelay(pin protocol.Hash, f func(c *conn) error) error {
	return relaynet.Each(o.Relays, func(e relaynet.Entry) error {
		c, err := dial(e, pin)
		if err != nil {
			return err
		}
		defer c.close()
		err = f(c)
		if errors.Is(err, errNoUI) {
			return relaynet.Refused(err)
		}
		return err
	})
}

func dial(e relaynet.Entry, pin protocol.Hash) (*conn, error) {
	// A key that joins is in no keyring yet, so it connects without proof (ADR 0049).
	nc, err := relaynet.ConnectEntry(e, pin, protocol.RoleRequester, nil, nil)
	if err != nil {
		return nil, err
	}
	c := &conn{nc: nc, br: bufio.NewReaderSize(nc, 32<<10)}
	h := &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRequester, Keyrings: []protocol.KeyringRef{}}
	if err := c.send(&protocol.Frame{Hello: h}); err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

func (c *conn) close() { c.nc.Close() }

func (c *conn) nextRef() uint64 { c.ref++; return c.ref }

func (c *conn) send(f *protocol.Frame) error {
	line, err := f.Line()
	if err != nil {
		return err
	}
	c.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return protocol.WriteLine(c.nc, line)
}

func (c *conn) recv(deadline time.Time) (*protocol.Frame, error) {
	c.nc.SetReadDeadline(deadline)
	for {
		line, err := protocol.ReadLine(c.br)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, errTimeout
			}
			return nil, fmt.Errorf("the connection to the relay closed: %w", err)
		}
		if f, err := protocol.ParseFrame(line); err == nil {
			return f, nil
		}
	}
}

// fetch asks for the versions of a keyring after a version, and returns them
// with the policies of the answer. It returns errNoUI when the relay says that
// no approval UI got the join.
func (c *conn) fetch(pin protocol.Hash, after int, timeout time.Duration) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
	ref := c.nextRef()
	if err := c.send(&protocol.Frame{Ref: &ref, Keyring: &protocol.KeyringQuestion{Pin: pin, After: after}}); err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(timeout)
	var out []protocol.Envelope
	var pols []protocol.PolicyFrame
	next := after + 1
	for {
		f, err := c.recv(deadline)
		if err != nil {
			return nil, nil, err
		}
		if f.Ref == nil {
			continue
		}
		if c.joinRef != 0 && *f.Ref == c.joinRef && f.Error != nil && f.Error.Code == protocol.ErrOffline {
			return nil, nil, errNoUI
		}
		if *f.Ref != ref {
			continue
		}
		if f.Error != nil {
			if f.Error.Code == protocol.ErrUnknownKeyring {
				return nil, nil, errUnknownKeyring
			}
			return nil, nil, fmt.Errorf("the relay said %s: %s", f.Error.Code, f.Error.Text)
		}
		k := f.Keyrings
		if k == nil || k.Pin != pin || k.From != next {
			return nil, nil, errors.New("the relay gave an answer that does not fit the question")
		}
		out = append(out, k.Versions...)
		pols = append(pols, k.Policies...)
		next += len(k.Versions)
		if !k.More {
			return out, pols, nil
		}
	}
}
