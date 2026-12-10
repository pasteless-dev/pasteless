package relaynet

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Address returns the address of the relay for a client: PASTELESS_RELAY, or DefaultAddr.
// "host:port" is plain TCP. "tls://host:port" is TLS with the system roots.
func Address() string {
	if v := os.Getenv("PASTELESS_RELAY"); v != "" {
		return v
	}
	return DefaultAddr
}

// Dial connects to the relay at addr ("": Address()). It returns the connection and the
// host that `auth` must name: the address as dialed, in lower case (ADR 0046).
func Dial(addr string) (net.Conn, string, error) {
	if addr == "" {
		addr = Address()
	}
	host, useTLS := strings.CutPrefix(addr, "tls://")
	host = strings.ToLower(host)
	d := &net.Dialer{Timeout: 5 * time.Second}
	var nc net.Conn
	var err error
	if useTLS {
		nc, err = tls.DialWithDialer(d, "tcp", host, nil)
	} else {
		nc, err = d.Dial("tcp", host)
	}
	if err != nil {
		return nil, "", fmt.Errorf("cannot connect to the relay at %s (start pasteless, or run pasteless relay): %w", addr, err)
	}
	return nc, host, nil
}

// Connect dials the relay and does Start.
func Connect(addr string, role protocol.Role, signer crypto.Signer, upload []*protocol.Frame) (net.Conn, error) {
	nc, host, err := Dial(addr)
	if err != nil {
		return nil, err
	}
	if err := Start(nc, host, role, signer, upload); err != nil {
		nc.Close()
		return nil, err
	}
	return nc, nil
}

// Start does the start of a connection for a client (ADR 0049). It reads the
// challenge of the relay, sends the frames in upload (the chains of keyrings
// that make the key known), and then sends `auth` with a proof of the key of
// signer. With no signer, it sends no `auth`: the connection can only join and
// ask for keyrings. The caller sends `hello` next.
//
// The relay sends nothing between the challenge and the answer of the client,
// so this function does not read more than the challenge.
func Start(nc net.Conn, host string, role protocol.Role, signer crypto.Signer, upload []*protocol.Frame) error {
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := protocol.ReadLine(bufio.NewReaderSize(nc, 4<<10))
	nc.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("relay: no challenge: %w", err)
	}
	f, err := protocol.ParseFrame(line)
	if err != nil || f.Challenge == nil {
		return errors.New("relay: the other side is not a pasteless relay: it sent no challenge")
	}
	for _, u := range upload {
		if err := writeFrame(nc, u); err != nil {
			return err
		}
	}
	if signer == nil {
		return nil
	}
	env, err := protocol.SignAuth(signer, host, f.Challenge.Challenge, role)
	if err != nil {
		return err
	}
	return writeFrame(nc, &protocol.Frame{Auth: &protocol.AuthFrame{Envelope: env}})
}

func writeFrame(nc net.Conn, f *protocol.Frame) error {
	line, err := f.Line()
	if err != nil {
		return err
	}
	return protocol.WriteLine(nc, line)
}
