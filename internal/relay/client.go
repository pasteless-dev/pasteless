package relay

import (
	"bufio"
	"crypto"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// Start does the start of a connection for a client (ADR 0049). It reads the
// challenge of the relay, sends the frames in upload (the chains of keyrings
// that make the key known), and then sends `auth` with a proof of the key of
// signer. With no signer, it sends no `auth`: the connection can only join and
// ask for keyrings. The caller sends `hello` next.
//
// The relay sends nothing between the challenge and the answer of the client,
// so this function does not read more than the challenge.
func Start(nc net.Conn, role protocol.Role, signer crypto.Signer, upload []*protocol.Frame) error {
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
	env, err := protocol.SignAuth(signer, Host, f.Challenge.Challenge, role)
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
