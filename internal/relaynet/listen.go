package relaynet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/relay"
)

// DefaultAddr is where the relay listens and where a client connects, unless
// the user says otherwise. 7785 is PSTL on a phone keyboard. IANA lists the
// port as unassigned (checked 2026-12-09).
const DefaultAddr = "localhost:7785"

// ErrAlreadyRunning is returned by Listen when a relay answers on the address.
var ErrAlreadyRunning = errors.New("relay: already running")

// Server is a relay on a TCP port. It gives each connection of the port to the
// relay (ADR 0050).
type Server struct {
	r *relay.Relay
	l net.Listener
}

// Listen opens addr ("": DefaultAddr) and makes the relay that serves it. The
// `auth` of a client must name the address, or a host in cfg.Hosts (ADR 0046).
// It returns ErrAlreadyRunning when the port is in use. Call Serve next.
func Listen(addr string, cfg relay.Config) (*Server, error) {
	if addr == "" {
		addr = DefaultAddr
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, fmt.Errorf("%s: %w", addr, ErrAlreadyRunning)
		}
		return nil, err
	}
	// A client dials addr, for example localhost:7785, and `auth` names it as dialed (ADR 0046).
	cfg.Hosts = append([]string{l.Addr().String(), strings.ToLower(addr)}, cfg.Hosts...)
	r, err := relay.New(cfg)
	if err != nil {
		l.Close()
		return nil, err
	}
	return &Server{r: r, l: l}, nil
}

// Addr returns the address that the server listens on.
func (s *Server) Addr() string { return s.l.Addr().String() }

// Serve gives the connections to the relay until ctx ends or Close is called.
// It returns after the relay has closed all connections.
func (s *Server) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); s.Close() }()
	for {
		nc, err := s.l.Accept()
		if err != nil {
			break
		}
		s.r.Accept(nc)
	}
	s.r.Close()
	return nil
}

// Close stops the server and closes all connections.
func (s *Server) Close() {
	s.l.Close()
	s.r.Close()
}
