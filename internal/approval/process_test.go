package approval

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/internal/runner"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// TestChildProcess starts the runner as the design says: a child process of
// `pasteless serve`. It builds the real program.
func TestChildProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the program")
	}
	l := newLab(t)
	bin := filepath.Join(privateDir(t), "pasteless")
	build := exec.Command("go", "build", "-o", bin, "github.com/pasteless-dev/pasteless/cmd/pasteless")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	old := executable
	executable = func() (string, error) { return bin, nil }
	t.Cleanup(func() { executable = old })

	t.Setenv("PASTELESS_SECRET_FOR_THE_TEST", "x") // the child must not get it
	o := l.options()
	o.Settle = 30 * time.Second
	ds, _ := store.Open(l.dataDir, true)
	if _, err := store.FirstStart(ds, "alice", "laptop"); err != nil { // a runner needs the keyring of the user
		t.Fatal(err)
	}
	rd, err := runner.NewRunner(ds)
	if err != nil {
		t.Fatal(err)
	}
	l.dev = rd.Name
	stop, err := SpawnProcess(l.dataDir, filepath.Dir(l.paths.UI))(context.Background(), l.dev, "/tmp") // the real one
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	waitFor(t, "public.json", func() bool { _, err := os.Stat(filepath.Join(rd.Path, "public.json")); return err == nil })
	l.start(o)
	waitFor(t, "the question", func() bool {
		return strings.Contains(l.screen(), l.dev+`)" to your environments?`)
	})
	l.key("y")
	waitFor(t, "the connection", func() bool { return l.online(l.dev) })
	l.join()

	res := l.asyncCouldyou("sh", "-c", "'echo [$PASTELESS_SECRET_FOR_THE_TEST]'")
	waitReview(t, l, res, "a approve")
	l.key("a")
	if r := get(t, res); r.out != "[]\n" || r.code != 0 {
		t.Fatalf("the command got a variable of Pasteless: %+v", r)
	}

	// The runner has a log file, and the function that SpawnProcess returns stops it.
	st, _ := os.ReadDir(filepath.Join(l.dataDir, "runners"))
	found := false
	for _, e := range st {
		if _, err := os.Stat(filepath.Join(l.dataDir, "runners", e.Name(), "serve.log")); err == nil {
			found = true
		}
	}
	if !found {
		t.Error("no serve.log")
	}
	l.cancel()
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the UI did not stop")
	}
	stop()
	out, _, _ := l.couldyou("--environments")
	if strings.Contains(out, "dev online") {
		t.Errorf("the runner still runs after its stop function: %q", out)
	}
}
