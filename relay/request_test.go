package relay

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// A requestLog records the environments that OnRequest got.
type requestLog struct {
	mu   sync.Mutex
	envs []string
}

func (l *requestLog) hook(env string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.envs = append(l.envs, env)
}

func (l *requestLog) seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.envs...)
}

// wait returns the environments when there are at least n. The relay calls the
// hook after it queued the frame, so the hook can run after the runner got it.
func (l *requestLog) wait(t *testing.T, n int) []string {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if got := l.seen(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("the hook ran %d times, want %d", len(l.seen()), n)
	return nil
}

func requestTo(t *testing.T, env string, to *store.KeyPair, ref uint64) *protocol.Frame {
	t.Helper()
	return &protocol.Frame{Sealed: sealedTo(t, protocol.SealedRequest, env, to), Ref: u(ref)}
}

// OnRequest gets the environment of each request that the relay hands to a runner
// (ADR 0061), and of nothing else.
func TestOnRequest(t *testing.T) {
	var log requestLog
	_, addr := startConfig(t, Config{OnRequest: log.hook})
	w := newWorld(t, addr, "alice")
	b := newWorld(t, addr, "bob")
	req := w.requester()
	reqB := b.requester()
	dev := w.device()
	runB := b.runner()
	settle()

	// A request to a runner that is offline, to an environment that nobody has, and
	// to the environment of another organization.
	nowhere := string(newKeys(t).KeyID())
	req.send(requestTo(t, w.env(), w.run, 1))
	req.expectError(protocol.ErrOffline)
	req.send(requestTo(t, nowhere, w.run, 2))
	req.expectError(protocol.ErrOffline)
	req.send(requestTo(t, b.env(), b.run, 3))
	req.expectError(protocol.ErrOffline)

	run := w.runner()
	settle()
	req.send(requestTo(t, w.env(), w.run, 4))
	if f := run.recv(); f.Sealed == nil {
		t.Fatalf("the runner got %+v", f)
	}
	if got := log.wait(t, 1); got[0] != w.env() {
		t.Fatalf("the hook got %q, want %q", got[0], w.env())
	}

	// The other frames that go to a runner do not call the hook.
	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: w.decision()}})
	if f := run.recv(); f.Decision == nil {
		t.Fatalf("%+v", f)
	}
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: w.env(), ID: w.env() + ":1", Seconds: 5}, Ref: u(5)})
	if f := run.recv(); f.Wait == nil {
		t.Fatalf("%+v", f)
	}
	req.send(&protocol.Frame{Get: &protocol.GetFrame{Env: w.env(), Blob: hash("d")}, Ref: u(6)})
	if f := run.recv(); f.Get == nil {
		t.Fatalf("%+v", f)
	}
	settle()
	if got := log.seen(); len(got) != 1 {
		t.Fatalf("the hook ran for %q, want one request", got)
	}

	// Each organization has its environments.
	reqB.send(requestTo(t, b.env(), b.run, 1))
	if f := runB.recv(); f.Sealed == nil {
		t.Fatalf("%+v", f)
	}
	if got := log.wait(t, 2); got[1] != b.env() {
		t.Fatalf("the hook got %q, want %q", got[1], b.env())
	}
}

// A blocked relay refuses each request, and goes on with everything else
// (ADR 0061).
func TestBlock(t *testing.T) {
	var log requestLog
	r, addr := startConfig(t, Config{OnRequest: log.hook})
	w := newWorld(t, addr, "alice")
	run := w.runner()
	dev := w.device()
	req := w.requester()
	settle()
	nowhere := string(newKeys(t).KeyID())

	r.Block()
	r.Block() // a second call changes nothing
	req.send(requestTo(t, w.env(), w.run, 1))
	f := req.expectError(protocol.ErrForbidden)
	if f.Error.Text != protocol.TextRequestsBlocked || f.Ref == nil || *f.Ref != 1 {
		t.Fatalf("the refusal is %+v with ref %v", f.Error, f.Ref)
	}
	run.expectNothing()
	// The relay refuses before it looks for a runner.
	req.send(requestTo(t, nowhere, w.run, 2))
	if f := req.expectError(protocol.ErrForbidden); f.Error.Text != protocol.TextRequestsBlocked {
		t.Fatalf("%+v", f.Error)
	}

	// A person can decide a request that the relay forwarded before the block.
	dev.send(&protocol.Frame{Decision: &protocol.DecisionFrame{Env: w.env(), Envelope: w.decision()}})
	if f := run.recv(); f.Decision == nil {
		t.Fatalf("%+v", f)
	}
	req.send(&protocol.Frame{Wait: &protocol.WaitFrame{Env: w.env(), ID: w.env() + ":1", Seconds: 5}, Ref: u(3)})
	if f := run.recv(); f.Wait == nil {
		t.Fatalf("%+v", f)
	}
	// The relay closes no connection.
	req.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(4)})
	if f := req.recv(); f.Online == nil || len(f.Online.Envs) != 1 {
		t.Fatalf("%+v", f)
	}
	settle()
	if got := log.seen(); len(got) != 0 {
		t.Fatalf("the hook ran for a blocked relay: %q", got)
	}

	r.Unblock()
	r.Unblock()
	req.send(requestTo(t, w.env(), w.run, 5))
	if f := run.recv(); f.Sealed == nil || *f.Ref != 5 {
		t.Fatalf("%+v", f)
	}
	log.wait(t, 1)
}

// A hook can call Block: the next request is refused.
func TestBlockFromTheHook(t *testing.T) {
	var rl atomic.Pointer[Relay]
	r, addr := startConfig(t, Config{OnRequest: func(string) { rl.Load().Block() }})
	rl.Store(r)
	w := newWorld(t, addr, "alice")
	run := w.runner()
	req := w.requester()
	settle()

	req.send(requestTo(t, w.env(), w.run, 1))
	if f := run.recv(); f.Sealed == nil {
		t.Fatalf("%+v", f)
	}
	settle()
	req.send(requestTo(t, w.env(), w.run, 2))
	req.expectError(protocol.ErrForbidden)
	run.expectNothing()
}

// The relay calls the hook after it queued the request for the runner, and it
// holds no lock then (ADR 0061).
func TestOnRequestRunsAfterTheSend(t *testing.T) {
	ran, free := make(chan struct{}), make(chan struct{})
	var once, release sync.Once
	_, addr := startConfig(t, Config{OnRequest: func(string) {
		once.Do(func() { close(ran) })
		<-free
	}})
	t.Cleanup(func() { release.Do(func() { close(free) }) })
	w := newWorld(t, addr, "alice")
	run := w.runner()
	req := w.requester()
	ask := w.requester()
	settle()

	req.send(requestTo(t, w.env(), w.run, 1))
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("the hook did not run")
	}
	// The hook waits. The runner has the request already.
	if f := run.recv(); f.Sealed == nil {
		t.Fatalf("%+v", f)
	}
	// The relay holds no lock: it answers a question of another client.
	ask.send(&protocol.Frame{Environments: &protocol.Empty{}, Ref: u(2)})
	if f := ask.recv(); f.Online == nil {
		t.Fatalf("%+v", f)
	}
	release.Do(func() { close(free) })
}

// A runner that is too slow does not get the request, so the relay does not
// count it (ADR 0061).
func TestOnRequestNotForASlowRunner(t *testing.T) {
	var log requestLog
	r, addr := startConfig(t, Config{OnRequest: log.hook})
	w := newWorld(t, addr, "alice")
	run := w.runner()
	req := w.requester()
	settle()

	r.mu.Lock()
	slow := r.runners[w.env()]
	r.mu.Unlock()
	slow.queued.Store(maxQueueBytes) // its queue is full

	req.send(requestTo(t, w.env(), w.run, 1))
	run.expectClosed() // the relay closes a runner that is too slow
	settle()
	if got := log.seen(); len(got) != 0 {
		t.Fatalf("the hook ran for a request that the runner did not get: %q", got)
	}
}
