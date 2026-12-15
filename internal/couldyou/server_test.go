package couldyou

import (
	"bytes"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/websocket"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

// closeSignal tells when the relay has closed the connection, so that the handler of the
// WebSocket can end.
type closeSignal struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *closeSignal) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// server starts a server for the organization of the world: a relay behind a WebSocket at
// /v1/orgs/<pin>/relay, as ADR 0054 says. It has the keyrings and no runner. It returns the
// entry of the list. The test trusts its certificate through SSL_CERT_FILE, which only Linux
// reads, so the test is skipped on the other systems.
func (w *world) server() string {
	w.t.Helper()
	if runtime.GOOS != "linux" {
		w.t.Skip("the system roots come from SSL_CERT_FILE on Linux only")
	}
	var rel *relay.Relay
	mux := http.NewServeMux()
	mux.Handle("/v1/orgs/"+string(w.id.Org.Pin())+"/relay", websocket.Handler(func(ws *websocket.Conn) {
		cs := &closeSignal{Conn: ws, done: make(chan struct{})}
		rel.Accept(cs)
		<-cs.done
	}))
	srv := httptest.NewTLSServer(mux)
	w.t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	var err error
	if rel, err = relay.New(relay.Config{Hosts: []string{host}, Logf: w.t.Logf}); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(rel.Close)

	pemFile := filepath.Join(tempDir(w.t, "cs"), "roots.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(pemFile, cert, 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.t.Setenv("SSL_CERT_FILE", pemFile)

	a, b := net.Pipe() // the device of the user gives the keyrings to the relay
	rel.Accept(a)
	w.t.Cleanup(func() { b.Close() })
	up := protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes())
	up = append(up, protocol.ChainFrames(w.id.Org.Pin(), 1, w.id.Org.Envelopes())...)
	if err := relaynet.Start(b, host, protocol.RoleDevice, w.id.Device.Signer(), up); err != nil {
		w.t.Fatal(err)
	}
	return srv.URL
}

// A server is a refusal when the environment is offline there, and the next relay runs the
// command. The connection to the server names the organization of the invite (ADR 0053), and
// asks for the keyrings of that organization only.
func TestServerInList(t *testing.T) {
	w := newWorld(t)
	w.runner.connect()
	w.join() // the keyrings that the server has must have the requester
	cfg := w.config()

	cfg.Relays = relaynet.MustParseList(w.server() + "," + w.addr)
	var out, errb bytes.Buffer
	if code := Execute(withWhy([]string{"ls"}), &out, &errb, cfg); code != 0 {
		t.Fatalf("the runner is on the second relay: %q exit %d", errb.String(), code)
	}

	cfg.Relays = relaynet.MustParseList(w.server())
	errb.Reset()
	if code := Execute(withWhy([]string{"ls"}), &out, &errb, cfg); code != NoResult || errb.String() != "couldyou: rejected (environment offline)\n" {
		t.Fatalf("the server says offline: %q exit %d", errb.String(), code)
	}
}
