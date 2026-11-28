package approval

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	o.Spawn = nil // the real one
	o.Settle = 30 * time.Second
	l.start(o)
	waitFor(t, "the runner to start", func() bool { return strings.Contains(l.out.String(), "Started the runner dev") })
	l.addRequester()

	res := l.asyncCouldyou("sh", "-c", "'echo [$PASTELESS_SECRET_FOR_THE_TEST]'")
	waitFor(t, "the review", func() bool { return strings.Contains(l.out.String(), "[a] approve") })
	l.type_("a")
	if r := get(t, res); r.out != "[]\n" || r.code != 0 {
		t.Fatalf("the command got a variable of Pasteless: %+v", r)
	}

	// The runner has a log file, and stops when the UI stops.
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
	out, _, _ := l.couldyou("--environments")
	if strings.Contains(out, "dev online") {
		t.Errorf("the runner still runs after the UI stopped: %q", out)
	}
}
