package relaynet

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

const testPin = protocol.Hash("sha256:0000000000000000000000000000000000000000000000000000000000000000")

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

// testServer is a server for one organization: the package relay behind a WebSocket, as
// ADR 0054 says. Another pin gets a 404. The pin "busy" gets a 503. The pin "silent"
// never gets an answer.
func testServer(t *testing.T) (*url.URL, *tls.Config) {
	t.Helper()
	var rel *relay.Relay
	mux := http.NewServeMux()
	mux.Handle("/v1/orgs/"+string(testPin)+"/relay", websocket.Handler(func(ws *websocket.Conn) {
		cs := &closeSignal{Conn: ws, done: make(chan struct{})}
		rel.Accept(cs)
		<-cs.done
	}))
	mux.HandleFunc("/v1/orgs/silent/relay", func(w http.ResponseWriter, r *http.Request) {
		select { // no answer to the handshake
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	})
	mux.HandleFunc("/v1/orgs/busy/relay", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var rerr error
	rel, rerr = relay.New(relay.Config{Hosts: []string{u.Host}, Logf: t.Logf})
	if rerr != nil {
		t.Fatal(rerr)
	}
	t.Cleanup(rel.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return u, &tls.Config{RootCAs: pool}
}

func TestDialServer(t *testing.T) {
	u, cfg := testServer(t)
	nc, host, err := dialServer(u, testPin, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if host != u.Host {
		t.Fatalf("auth names %q, want %q", host, u.Host)
	}
	// The protocol is the one of the TCP port: Start reads the challenge line, and the client
	// with no key can ask for a keyring.
	if err := Start(nc, host, protocol.RoleRequester, nil, nil); err != nil {
		t.Fatal(err)
	}
	ref := uint64(1)
	for _, f := range []*protocol.Frame{
		{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRequester, Keyrings: []protocol.KeyringRef{}}},
		{Ref: &ref, Keyring: &protocol.KeyringQuestion{Pin: testPin}},
	} {
		if err := writeFrame(nc, f); err != nil {
			t.Fatal(err)
		}
	}
	br := bufio.NewReader(nc)
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := protocol.ReadLine(br)
		if err != nil {
			t.Fatalf("no answer to the question: %v", err)
		}
		f, err := protocol.ParseFrame(line)
		if err != nil || f.Ref == nil || *f.Ref != ref {
			continue
		}
		if f.Error == nil || f.Error.Code != protocol.ErrUnknownKeyring {
			t.Fatalf("answer: %+v", f)
		}
		return
	}
}

func TestDialServerStatus(t *testing.T) {
	u, cfg := testServer(t)
	if _, _, err := dialServer(u, "sha256:1111111111111111111111111111111111111111111111111111111111111111", cfg); !errors.Is(err, ErrUnknownOrg) {
		t.Fatalf("an unknown organization: %v", err)
	}
	_, _, err := dialServer(u, "busy", cfg)
	if err == nil || errors.Is(err, ErrUnknownOrg) {
		t.Fatalf("a 503 is not an unknown organization: %v", err)
	}
}

func TestDialServerCertificate(t *testing.T) {
	u, _ := testServer(t)
	if _, _, err := dialServer(u, testPin, nil); err == nil {
		t.Fatal("the system roots must not trust the certificate of the test server")
	}
}

func TestDialServerSilent(t *testing.T) {
	t.Parallel() // the time limit of the handshake is 5 seconds
	u, cfg := testServer(t)
	start := time.Now()
	_, _, err := dialServer(u, "silent", cfg)
	if err == nil || time.Since(start) > 7*time.Second {
		t.Fatalf("a server that does not answer the handshake: %v after %v", err, time.Since(start))
	}
}

func TestConnectEntryRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens on addr now
	list, err := ParseList(addr + ",https://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		_, err := ConnectEntry(e, testPin, protocol.RoleRequester, nil, nil)
		if !IsRefused(err) {
			t.Errorf("%s: a relay that is not running must be a refusal: %v", e, err)
		}
	}
	err = Each(list, func(e Entry) error {
		_, err := ConnectEntry(e, testPin, protocol.RoleRequester, nil, nil)
		return err
	})
	if !errors.Is(err, ErrNoRelay) || strings.Count(err.Error(), addr) < 2 {
		t.Fatalf("the error lists both answers: %v", err)
	}
}

func TestConnectEntryTCP(t *testing.T) {
	s, err := Listen("localhost:0", relay.Config{})
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(context.Background())
	t.Cleanup(s.Close)
	// The client dials the name that the user wrote, and `auth` names it as dialed (ADR 0046).
	_, port, _ := net.SplitHostPort(s.Addr())
	e, err := parseEntry("LOCALHOST:" + port)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := ConnectEntry(e, "", protocol.RoleRequester, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	nc.Close()
}
