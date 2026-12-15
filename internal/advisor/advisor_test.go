package advisor

import (
	"bufio"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "adv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// lab is an organization with a runner and an advisor, and a relay.
type lab struct {
	data, relayDir string
	id             *store.Identity
	runnerKey      *store.KeyPair
	advisorKey     *store.KeyPair
}

const goodAdvice = `{"name":"fake","recommendation":"accept","strength":"strong","mode_correct":true,"mode_strength":"strong","explanation":"fine"}`

// env is the ID of the environment of the runner of the lab: the ID of its key (ADR 0048).
func (l *lab) env() string { return string(l.runnerKey.KeyID()) }

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{data: privateDir(t), relayDir: ""}
	st, err := store.Open(l.data, true)
	must(t, err)
	l.id, err = store.FirstStart(st, "alice", "laptop")
	must(t, err)
	l.runnerKey, err = store.NewKeyPair()
	must(t, err)
	pub, x := l.runnerKey.PublicKeys()
	err = l.id.AddLocalRunner("prod", pub, x)
	must(t, err)
	ad, err := st.AdvisorDir()
	must(t, err)
	l.advisorKey, err = store.CreateKey(filepath.Join(ad, "key.json"))
	must(t, err)
	pub, x = l.advisorKey.PublicKeys()
	must(t, l.id.AddLocalAdvisor("gpu-box", pub, x))
	must(t, runner.WriteOrgFile(ad, l.id.Org.Pin()))
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{Logf: t.Logf})
	must(t, err)
	l.relayDir = r.Addr()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return l
}

func (l *lab) startAdvisor(t *testing.T, script string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, Options{DataDir: l.data, Relays: relaynet.MustParseList(l.relayDir), Logf: t.Logf,
			Command: Command{Argv: []string{"sh", "-c", script}, Timeout: 5 * time.Second}})
	}()
	t.Cleanup(func() { cancel(); <-done })
}

type fakeRunner struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

func (l *lab) connectRunner(t *testing.T) *fakeRunner {
	t.Helper()
	return l.connectRunnerTo(t, l.relayDir)
}

func (l *lab) connectRunnerTo(t *testing.T, addr string) *fakeRunner {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	must(t, err)
	t.Cleanup(func() { nc.Close() })
	up := protocol.ChainFrames(l.id.User.Pin(), 1, l.id.User.Envelopes())
	up = append(up, protocol.ChainFrames(l.id.Org.Pin(), 1, l.id.Org.Envelopes())...)
	must(t, relaynet.Start(nc, addr, protocol.RoleRunner, l.runnerKey.Signer(), up))
	r := &fakeRunner{t: t, nc: nc, br: bufio.NewReader(nc)}
	r.send(&protocol.Frame{Hello: &protocol.Hello{Protocol: protocol.Versions, Role: protocol.RoleRunner, Env: l.env(), Keyrings: []protocol.KeyringRef{}}})
	return r
}

func (r *fakeRunner) send(f *protocol.Frame) {
	line, err := f.Line()
	must(r.t, err)
	must(r.t, protocol.WriteLine(r.nc, line))
}

func (r *fakeRunner) recv() *protocol.Frame {
	r.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := protocol.ReadLine(r.br)
	must(r.t, err)
	f, err := protocol.ParseFrame(line)
	must(r.t, err)
	return f
}

// job makes a job, signs it with key, and seals it for the advisor of the lab.
func (l *lab) job(t *testing.T, key *store.KeyPair, mutate func(*protocol.Job)) (*protocol.Sealed, protocol.Hash) {
	t.Helper()
	j := &protocol.Job{ID: l.env() + ":1", Request: protocol.Hash("sha256:" + strings.Repeat("5", 64)), Env: l.env(),
		Org: protocol.KeyringRef{Pin: l.id.Org.Pin(), Version: l.id.Org.Version()}, Nonce: strings.Repeat("ab", 16),
		Command: "ls", Mode: protocol.ModeRead, Unhide: []string{}, Expose: []string{}, Why: "look",
		Facts: []protocol.Fact{{Group: "rules", Name: "classified", Value: "yes"}}}
	if mutate != nil {
		mutate(j)
	}
	env, err := protocol.SignMessage(j, key.Signer())
	must(t, err)
	h, err := env.Hash()
	must(t, err)
	_, x := l.advisorKey.PublicKeys()
	s, err := protocol.SealEnvelope(protocol.SealedAdviceRequest, l.env(), []hpke.PublicKey{x}, env)
	must(t, err)
	return s, h
}

// A runner sends a job through the relay. The advisor answers with advice that the advisor signed,
// for the hash of the job, sealed for the runner.
func TestAdviceThroughTheRelay(t *testing.T) {
	l := newLab(t)
	l.startAdvisor(t, "cat >/dev/null; echo '"+goodAdvice+"'")
	r := l.connectRunner(t)
	time.Sleep(500 * time.Millisecond) // the advisor connects
	for i := uint64(1); i <= 2; i++ {  // the second job proves that `ready` was sent
		s, hash := l.job(t, l.runnerKey, nil)
		r.send(&protocol.Frame{Ref: &i, Sealed: s})
		f := r.recv()
		if f.Sealed == nil || f.Sealed.Type != protocol.SealedAdvice || *f.Ref != i {
			t.Fatalf("%+v", f)
		}
		env, err := f.Sealed.OpenEnvelope(l.runnerKey.Opener())
		must(t, err)
		var ans protocol.AdviceAnswer
		signers, err := env.Open(&ans, func(id protocol.KeyID) (*mldsa.PublicKey, bool) {
			pub, _ := l.advisorKey.PublicKeys()
			return pub, id == l.advisorKey.KeyID()
		})
		must(t, err)
		if signers[0] != l.advisorKey.KeyID() || ans.Job != hash || ans.Advice.Recommendation != "accept" {
			t.Fatalf("%v %+v", signers, ans)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// bareRelay starts another relay.
func bareRelay(t *testing.T) string {
	t.Helper()
	r, err := relaynet.Listen("127.0.0.1:0", relay.Config{Logf: t.Logf})
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); r.Close(); <-done })
	return r.Addr()
}

// The advisor connects to every relay of the list. A relay that does not run does not stop the
// others. Two relays can give a job each at the same time, and the advisor does one job at a time
// (ADR 0054).
func TestAdviceThroughTwoRelays(t *testing.T) {
	l := newLab(t)
	second := bareRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, Options{DataDir: l.data, Logf: t.Logf,
			Relays:  relaynet.MustParseList("127.0.0.1:1," + l.relayDir + "," + second),
			Command: Command{Argv: []string{"sh", "-c", "cat >/dev/null; sleep 0.4; echo '" + goodAdvice + "'"}, Timeout: 5 * time.Second}})
	}()
	t.Cleanup(func() { cancel(); <-done })
	r1, r2 := l.connectRunnerTo(t, l.relayDir), l.connectRunnerTo(t, second)
	time.Sleep(500 * time.Millisecond) // the advisor connects

	start := time.Now()
	var wg sync.WaitGroup
	for i, r := range []*fakeRunner{r1, r2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ref := uint64(1)
			s, _ := l.job(t, l.runnerKey, nil)
			r.send(&protocol.Frame{Ref: &ref, Sealed: s})
			if f := r.recv(); f.Sealed == nil || f.Sealed.Type != protocol.SealedAdvice {
				t.Errorf("relay %d: %+v", i+1, f)
			}
		}()
	}
	wg.Wait()
	if took := time.Since(start); took < 750*time.Millisecond {
		t.Errorf("two jobs took %v: the advisor must do one at a time (0.4 s each)", took)
	}
}

// The advisor gives no advice for a job that the organization did not send, or that the command cannot answer.
func TestNoAdviceForABadJob(t *testing.T) {
	l := newLab(t)
	stranger, err := store.NewKeyPair()
	must(t, err)
	otherOrg := func(j *protocol.Job) { j.Org.Pin = protocol.Hash("sha256:" + strings.Repeat("9", 64)) }
	otherEnv := func(j *protocol.Job) { j.Env, j.ID = "dev", "dev:1" }
	l.startAdvisor(t, "cat >/dev/null; echo '"+goodAdvice+"'")
	r := l.connectRunner(t)
	time.Sleep(500 * time.Millisecond)
	for name, s := range map[string]*protocol.Sealed{
		"a stranger signs": first(l.job(t, stranger, nil)),
		"another org":      first(l.job(t, l.runnerKey, otherOrg)),
		"another env":      first(l.job(t, l.runnerKey, otherEnv)),
	} {
		one := uint64(1)
		r.send(&protocol.Frame{Ref: &one, Sealed: s})
		r.nc.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if _, err := protocol.ReadLine(r.br); err == nil {
			t.Errorf("%s: got advice", name)
		}
		r.br = bufio.NewReader(r.nc)
		time.Sleep(100 * time.Millisecond) // `ready`
	}
}

func TestCommandFailures(t *testing.T) {
	in := &Input{Version: 1, Command: "ls", Mode: "read", Expose: []string{}, Unhide: []string{}, Facts: []protocol.Fact{}}
	for name, script := range map[string]string{
		"exit code":   "cat >/dev/null; echo '" + goodAdvice + "'; exit 1",
		"not advice":  "cat >/dev/null; echo nope",
		"two objects": "cat >/dev/null; echo '" + goodAdvice + goodAdvice + "'",
		"bad value":   `cat >/dev/null; echo '{"name":"x","recommendation":"maybe","strength":"strong","mode_correct":true,"mode_strength":"strong","explanation":""}'`,
		"too long":    "cat >/dev/null; head -c 20000 /dev/zero | tr '\\0' a",
		"timeout":     "sleep 10",
		"no variable": `cat >/dev/null; [ -z "$HOME" ] && echo '` + goodAdvice + `'`,
	} {
		c := Command{Argv: []string{"sh", "-c", script}, Timeout: time.Second}
		adv, err := c.Run(context.Background(), in, nil)
		if name == "no variable" {
			if err != nil || adv == nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := SplitCommand(`prog 'a b' "c d" e\ f`); err != nil {
		t.Error(err)
	}
	if got, _ := SplitCommand(`prog 'a b' "c d" e\ f`); len(got) != 4 || got[1] != "a b" || got[3] != "e f" {
		t.Errorf("%q", got)
	}
	if _, err := SplitCommand(`prog 'open`); err == nil {
		t.Error("an open quote")
	}
}

func first(s *protocol.Sealed, _ protocol.Hash) *protocol.Sealed { return s }
