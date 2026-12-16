package approval

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/join"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// second makes the lab of another machine of the same user: the same relay, its
// own data directory and its own screen.
func (l *lab) second(data string) *lab {
	return &lab{t: l.t, addr: l.addr, dataDir: data, reqDir: l.reqDir, out: &syncBuf{}}
}

func (l *lab) joinOptions(data string) join.Options {
	return join.Options{DataDir: data, Relays: relaynet.MustParseList(l.addr), Out: &syncBuf{},
		Wait: 10 * time.Second, Every: 20 * time.Millisecond}
}

func (l *lab) serveOn(data, id string) {
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- runner.Serve(ctx, runner.ServeOptions{ID: id, DataDir: data, Relay: relaynet.MustParseList(l.addr)[0],
			RunTimeout: 20 * time.Second, KeyPoll: 20 * time.Millisecond,
			AuditLog: "off"})
	}()
	l.t.Cleanup(func() { cancel(); <-served })
}

// A runner on another machine joins, and the UI of the first machine approves
// its commands.
func TestJoinARunnerAndApprove(t *testing.T) {
	l := newLab(t)
	l.start(l.options())
	_, str := l.invite(InviteOptions{Kind: "runner"})

	// The server: its own data directory. It joins, and then it runs.
	data2 := privateDir(t)
	o := l.joinOptions(data2)
	joined := make(chan error, 1)
	go func() { joined <- join.Run(context.Background(), o, str) }()
	// The runner proposes a name. The admin accepts it.
	waitFor(t, "the question about the name", func() bool { return strings.Contains(l.screen(), "The runner proposes the name") })
	l.key("enter")
	if err := <-joined; err != nil {
		t.Fatal(err)
	}
	st2, _ := store.Open(data2, false)
	rs, err := st2.ListRunners()
	if err != nil || len(rs) != 1 {
		t.Fatalf("%v %v", rs, err)
	}
	id := rs[0].Name
	if got := o.Out.(*syncBuf).String(); !strings.Contains(got, "joined your keyring. Start it with: pasteless serve "+id) {
		t.Errorf("message: %q", got)
	}
	waitFor(t, "the UI to say that it added the runner", func() bool {
		return strings.Contains(l.screen(), "Added the runner") && strings.Contains(l.screen(), id)
	})
	rd, err := st2.Runner(id)
	if err != nil {
		t.Fatal(err)
	}
	if !runner.HasOrgFile(rd.Path) {
		t.Error("no org.json")
	}
	if _, err := st2.LoadSelf(); err == nil {
		t.Error("a runner that joined has a self.json")
	}
	if _, err := os.Stat(st2.DeviceKeyPath()); err == nil {
		t.Error("a runner that joined has a device key")
	}

	// It serves, and a requester of the first machine uses it.
	l.serveOn(data2, id)
	l.join()
	waitFor(t, "the runner to connect", func() bool {
		out, _, _ := l.couldyou("--environments")
		return strings.Contains(out, id+" online")
	})
	res := l.asyncCouldyou("echo", "from the server")
	waitReview(t, l, res, "echo from the server")
	// The review names the policy that the UI signed at the join.
	if !strings.Contains(l.screen(), "approvals needed") {
		t.Errorf("no policy on the review:\n%s", l.screen())
	}
	l.key("a")
	if r := get(t, res); r.out != "from the server\n" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

// A device that joined is a real device: it shows the reviews, and its
// approval makes a command run.
func TestAJoinedDeviceApproves(t *testing.T) {
	l := newLab(t)
	// The first machine has its keyrings. A runner waits for its key, and the
	// first UI offers to add it.
	st0, err := store.Open(l.dataDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.FirstStart(st0, "alice", "laptop"); err != nil {
		t.Fatal(err)
	}
	rd0, err := runner.NewRunner(st0)
	if err != nil {
		t.Fatal(err)
	}
	l.dev = rd0.Name
	l.serveOn(l.dataDir, l.dev)
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd0.Path, "public.json")); return err == nil })
	l.start(l.options())
	waitFor(t, "the offer", func() bool { return strings.Contains(l.screen(), l.dev+`)" to your environments?`) })
	l.key("y")
	waitFor(t, "the runner", func() bool { return l.online(l.dev) })

	// The second machine joins as a device, and the requester joins.
	data2 := privateDir(t)
	_, str := l.invite(InviteOptions{Kind: "device"})
	if err := join.Run(context.Background(), l.joinOptions(data2), str); err != nil {
		t.Fatal(err)
	}
	l.join()
	l2 := l.second(data2)
	o2 := l.options()
	o2.DataDir, o2.Out = data2, l2.out
	l2.start(o2)
	waitFor(t, "the second UI", func() bool { return l2.online(l.dev) })

	res := l.asyncCouldyou("echo", "approved by the second device")
	// Both devices get the review. Only the second one answers.
	waitFor(t, "the review on the second device", func() bool {
		s := l2.screen()
		return strings.Contains(s, "echo approved by the second device") && strings.Contains(s, "a approve")
	})
	waitFor(t, "the review on the first device", func() bool {
		return strings.Contains(l.screen(), "echo approved by the second device")
	})
	l2.key("a")
	if r := get(t, res); r.out != "approved by the second device\n" || r.code != 0 {
		t.Fatalf("%+v", r)
	}
	// The record names the device that approved.
	st1, _ := store.Open(l.dataDir, false)
	rd, _ := st1.Runner(l.dev)
	b, err := os.ReadFile(filepath.Join(rd.Path, "history.jsonl"))
	if err != nil || !strings.Contains(string(b), "record") {
		t.Fatalf("history: %v", err)
	}
	waitFor(t, "the answer on the second device", func() bool { return strings.Contains(l2.screen(), "Result of "+l.dev+":1: done, exit 0") })
	if strings.Contains(l.screen(), "Approved "+l.dev+":1.") {
		t.Errorf("the wrong device answered")
	}
}

// `pasteless invite` is a separate program. It signs a version on disk, and the
// UI that runs must see it when it makes its next invite.
func TestTheUISeesWhatAnotherProgramSigned(t *testing.T) {
	l := newLab(t)
	l.start(l.options())
	l.driver() // the UI has made the keyrings of the first start
	// The separate command makes a runner invite, and waits for the join.
	out := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunInvite(ctx, Options{DataDir: l.dataDir, Relays: relaynet.MustParseList(l.addr), Out: out, In: strings.NewReader("\n")},
			InviteOptions{Kind: "runner"})
	}()
	waitFor(t, "the invite", func() bool { return strings.Contains(out.String(), "pasteless-invite-v1.") })
	text := out.String()
	str := strings.Fields(text[strings.Index(text, "pasteless-invite-v1."):])[0]
	if err := join.Run(context.Background(), l.joinOptions(privateDir(t)), str); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The long-running UI has the runner in its next requester invite.
	text, _ = l.invite(InviteOptions{})
	if !strings.Contains(text, `sends its commands to "mldsa44:`) {
		t.Errorf("the UI did not see the runner that the other program added:\n%s", text)
	}
}
