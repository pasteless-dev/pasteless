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
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/keyring"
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
	return w.serverFor(w.id.Org)
}

// serverFor starts a server with one relay for each organization (ADR 0053). Each relay has the
// user keyring and the keyring of its organization.
func (w *world) serverFor(orgs ...*keyring.OrgChain) string {
	w.t.Helper()
	if runtime.GOOS != "linux" {
		w.t.Skip("the system roots come from SSL_CERT_FILE on Linux only")
	}
	relays := map[protocol.Hash]*relay.Relay{}
	mux := http.NewServeMux()
	for _, o := range orgs {
		mux.Handle("/v1/orgs/"+string(o.Pin())+"/relay", websocket.Handler(func(ws *websocket.Conn) {
			cs := &closeSignal{Conn: ws, done: make(chan struct{})}
			relays[o.Pin()].Accept(cs)
			<-cs.done
		}))
	}
	srv := httptest.NewTLSServer(mux)
	w.t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	for _, o := range orgs {
		rel, err := relay.New(relay.Config{Hosts: []string{host}, Logf: w.t.Logf})
		if err != nil {
			w.t.Fatal(err)
		}
		w.t.Cleanup(rel.Close)
		relays[o.Pin()] = rel

		a, b := net.Pipe() // the device of the user gives the keyrings to the relay
		rel.Accept(a)
		w.t.Cleanup(func() { b.Close() })
		up := protocol.ChainFrames(w.id.User.Pin(), 1, w.id.User.Envelopes())
		up = append(up, protocol.ChainFrames(o.Pin(), 1, o.Envelopes())...)
		if err := relaynet.Start(b, host, protocol.RoleDevice, w.id.Device.Signer(), up); err != nil {
			w.t.Fatal(err)
		}
	}

	pemFile := filepath.Join(tempDir(w.t, "cs"), "roots.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(pemFile, cert, 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.t.Setenv("SSL_CERT_FILE", pemFile)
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

// A user has a second organization, with a runner, on the same server. `--on` with the name of
// that runner connects to the relay of its organization (ADR 0053). The first request gets the
// keyring of each organization, and keeps it. `--environments` asks each organization.
func TestRunnerOfAnotherOrganizationOnAServer(t *testing.T) {
	w := newWorld(t)
	acme, prod := w.addOrg("acme", "prod")
	w.join()
	cfg := w.config()
	cfg.Relays = relaynet.MustParseList(w.serverFor(w.id.Org, acme))
	prod.connectTo(cfg.Relays[0], acme.Pin())

	var out, errb bytes.Buffer
	for i := 0; i < 2; i++ { // the second time, the kept keyring finds the organization
		out.Reset()
		errb.Reset()
		if code := Execute(withWhy([]string{"--on", "prod", "ls"}), &out, &errb, cfg); code != 0 || out.String() != "ok\n" {
			t.Fatalf("run %d: %q %q exit %d", i, out.String(), errb.String(), code)
		}
		if n := len(prod.requests); n != i+1 {
			t.Fatalf("run %d: the runner of the other organization saw %d requests", i, n)
		}
	}
	if _, err := (store.ChainCache{Dir: w.reqDir}).LoadOrgChain(acme.Pin(), w.id.Lookup); err != nil {
		t.Errorf("the requester did not keep the keyring of the other organization: %v", err)
	}

	out.Reset()
	errb.Reset()
	if code := Execute([]string{"--environments"}, &out, &errb, cfg); code != 0 {
		t.Fatalf("environments: %q exit %d", errb.String(), code)
	}
	for _, want := range []string{devEnv + " offline dev\n", prod.env + " online prod\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("environments has no %q: %q", want, out.String())
		}
	}

	errb.Reset()
	if code := Execute(withWhy([]string{"--on", "nobody", "ls"}), &out, &errb, cfg); code != NoResult || !strings.Contains(errb.String(), `unknown environment "nobody"`) {
		t.Errorf("an unknown name: %q exit %d", errb.String(), code)
	}
}

// The kept keyring of an organization can be old. `couldyou` asks the relay of the organization
// for the newer versions before it sends the request: a runner that left gets no request.
func TestAKeptKeyringIsRefreshedBeforeARequest(t *testing.T) {
	w := newWorld(t)
	acme, prod := w.addOrg("acme", "prod")
	w.join()
	old, err := keyring.VerifyOrgChain(acme.Envelopes(), w.id.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := (store.ChainCache{Dir: w.reqDir}).SaveOrgChain(old); err != nil {
		t.Fatal(err)
	}
	r, _ := acme.Latest().RunnerKey(prod.key.KeyID())
	v3, err := acme.Propose(w.id.Device.Signer(), w.id.UserRef(), keyring.OrgChange{Remove: "runner", Key: r.Key})
	if err == nil {
		err = acme.Append(v3, w.id.Lookup)
	}
	if err != nil {
		t.Fatal(err)
	}
	cfg := w.config()
	cfg.Relays = relaynet.MustParseList(w.serverFor(w.id.Org, acme))
	prod.connectTo(cfg.Relays[0], acme.Pin())

	var out, errb bytes.Buffer
	if code := Execute(withWhy([]string{"--on", prod.env, "ls"}), &out, &errb, cfg); code != NoResult || !strings.Contains(errb.String(), "unknown environment") {
		t.Errorf("a runner that left: %q exit %d", errb.String(), code)
	}
	if len(prod.requests) != 0 {
		t.Errorf("the runner that left saw %d requests", len(prod.requests))
	}
}
