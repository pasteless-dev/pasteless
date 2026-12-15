package approval

import (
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
	"time"

	"golang.org/x/net/websocket"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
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

// tlsServer starts a TLS server and trusts its certificate through SSL_CERT_FILE, which only Linux
// reads: the test is skipped on the other systems. It returns the URL.
func tlsServer(t *testing.T, h http.Handler) (string, *httptest.Server) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the system roots come from SSL_CERT_FILE on Linux only")
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pemFile := filepath.Join(privateDir(t), "roots.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(pemFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", pemFile)
	return srv.URL, srv
}

// A server that does not know the organization gets no more tries, and the UI does not show a line:
// a user who did not log in has no organization there. The UI works with the other entries.
func TestAServerThatDoesNotKnowTheOrganization(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	url, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	l := newLab(t)
	o := l.options() // the runner is on the local relay only
	o.Relays = relaynet.MustParseList(l.addr + "," + url)
	l.startWithRunner(o)
	waitFor(t, "the server to be asked", func() bool { mu.Lock(); defer mu.Unlock(); return asked > 0 })
	time.Sleep(2500 * time.Millisecond) // two pauses of Keep
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Errorf("the server was asked %d times", asked)
	}
	if strings.Contains(l.screen(), "server does not know") {
		t.Errorf("the UI shows the line:\n%s", l.screen())
	}
}

// The UI connects to a server for the personal organization. A runner that is online on the
// server only is online for the UI.
func TestTheUIConnectsToAServer(t *testing.T) {
	l := newLab(t)
	st, err := store.Open(l.dataDir, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.FirstStart(st, "alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	var rel *relay.Relay
	mux := http.NewServeMux()
	mux.Handle("/v1/orgs/"+string(id.Org.Pin())+"/relay", websocket.Handler(func(ws *websocket.Conn) {
		cs := &closeSignal{Conn: ws, done: make(chan struct{})}
		rel.Accept(cs)
		<-cs.done
	}))
	url, srv := tlsServer(t, mux)
	host := strings.TrimPrefix(srv.URL, "https://")
	if rel, err = relay.New(relay.Config{Hosts: []string{host}, Logf: t.Logf}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rel.Close)

	rd, err := runner.NewRunner(st)
	if err != nil {
		t.Fatal(err)
	}
	l.dev = rd.Name
	l.runnerRelay = url // the runner is on the server only
	l.serve(l.dev)
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd.Path, "public.json")); return err == nil })
	l.relays = l.addr + "," + url // the UI is on both
	l.start(l.options())
	waitFor(t, "the question", func() bool {
		return strings.Contains(l.screen(), l.dev+`)" to your environments?`)
	})
	l.key("y")
	waitFor(t, "the runner to be online through the server", func() bool { return l.online(l.dev) })
}
