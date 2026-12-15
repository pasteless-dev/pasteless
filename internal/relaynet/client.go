package relaynet

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Dial connects to the relay at addr. "host:port" is plain TCP. "tls://host:port" is TLS
// with the system roots. It returns the connection and the host that `auth` must name:
// the address as dialed, in lower case (ADR 0046).
func Dial(addr string) (net.Conn, string, error) {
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

// ConnectEntry connects to an entry of the list and does Start. A server needs the pin of
// the organization (ADR 0053): the other entries ignore it. Every error is a refusal (see
// Refused), so the caller can go on to the next entry.
func ConnectEntry(e Entry, pin protocol.Hash, role protocol.Role, signer crypto.Signer, upload []*protocol.Frame) (net.Conn, error) {
	var nc net.Conn
	var host string
	var err error
	if e.IsServer() {
		nc, host, err = dialServer(e.server, pin, nil)
	} else {
		nc, host, err = Dial(e.raw)
	}
	if err == nil {
		if err = Start(nc, host, role, signer, upload); err != nil {
			nc.Close()
		}
	}
	if err != nil {
		return nil, Refused(err)
	}
	return nc, nil
}

// ErrUnknownOrg is the error of a server that does not know the organization: it answers
// HTTP 404 before the upgrade (ADR 0054). A program that retries a connection must not
// retry this one.
var ErrUnknownOrg = errors.New("the server does not know the organization")

// dialServer opens the WebSocket of a server for one organization, at
// <URL>/v1/orgs/<pin>/relay. It returns the connection and the host that `auth` must name:
// the host and the port of the URL, as dialed, in lower case. A nil tlsConfig verifies the
// certificate with the system roots.
func dialServer(u *url.URL, pin protocol.Hash, tlsConfig *tls.Config) (net.Conn, string, error) {
	hostport := u.Host
	if u.Port() == "" {
		hostport = net.JoinHostPort(u.Hostname(), "443")
	}
	nc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", hostport, tlsConfig)
	if err != nil {
		return nil, "", fmt.Errorf("cannot connect to %s: %w", u, err)
	}
	cfg, err := websocket.NewConfig("wss://"+u.Host+"/v1/orgs/"+string(pin)+"/relay", u.String())
	if err != nil {
		_ = nc.Close()
		return nil, "", err
	}
	// The library has no time limit for the handshake.
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = nc.Close()
		return nil, "", err
	}
	sn := &statusReader{Conn: nc}
	ws, err := websocket.NewClient(cfg, sn)
	if err != nil {
		_ = nc.Close()
		if sn.status() == "404" {
			return nil, "", fmt.Errorf("%s: %w", u, ErrUnknownOrg)
		}
		return nil, "", fmt.Errorf("cannot open the WebSocket at %s: %w", u, err)
	}
	if err := nc.SetDeadline(time.Time{}); err != nil {
		_ = nc.Close()
		return nil, "", err
	}
	return ws, strings.ToLower(u.Host), nil
}

// statusReader keeps the first bytes that the other side sends. The WebSocket library
// returns the same error for every HTTP status that is not 101, and we need to tell a 404.
type statusReader struct {
	net.Conn
	first []byte
}

func (r *statusReader) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if room := 32 - len(r.first); room > 0 {
		r.first = append(r.first, p[:min(n, room)]...)
	}
	return n, err
}

// status returns the status code of the answer: "404" in "HTTP/1.1 404 Not Found".
func (r *statusReader) status() string {
	if f := strings.Fields(string(r.first)); len(f) >= 2 {
		return f[1]
	}
	return ""
}

// Connect dials the relay at addr and does Start.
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
