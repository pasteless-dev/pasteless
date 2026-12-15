package approval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pasteless-dev/pasteless/internal/parent"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// executable gives the path of the program that SpawnProcess starts. A test
// sets another one.
var executable = os.Executable

// SpawnProcess returns a Spawn function that starts `pasteless serve` in a
// directory, as a child process (design 2.1). The child gets the environment of the user,
// without the variables of Pasteless, and no open file of the UI. It writes
// its log to serve.log in its own directory. SIGTERM stops it.
func SpawnProcess(dataDir, relay string) func(ctx context.Context, id, dir string) (func(), error) {
	return func(ctx context.Context, id, dir string) (func(), error) {
		exe, err := executable()
		if err != nil {
			return nil, err
		}
		dd, err := store.DataDir(dataDir)
		if err != nil {
			return nil, err
		}
		st, err := store.Open(dd, true)
		if err != nil {
			return nil, err
		}
		rd, err := st.Runner(id)
		if err != nil {
			return nil, err
		}
		logf, err := os.OpenFile(filepath.Join(rd.Path, "serve.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		defer logf.Close() // the child has its own copy
		cmd := exec.Command(exe, "serve", "--data-dir", dd, id)
		cmd.Dir = dir
		return startChild(cmd, logf, relay, "the runner")
	}
}

// startChild starts a child process of the UI. The child gets the environment of the user,
// without the variables of Pasteless, and writes to logf. The child stops when the UI stops,
// also in a crash (package parent). The function that it returns sends SIGTERM, and kills the
// child after 5 seconds.
func startChild(cmd *exec.Cmd, logf *os.File, relay, what string) (func(), error) {
	if relay == "" {
		return nil, fmt.Errorf("cannot start %s: PASTELESS_RELAY has no relay on a TCP port (host:port or tls://host:port)", what)
	}
	cmd.Env = []string{} // not nil: nil would mean the whole environment
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "PASTELESS_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "PASTELESS_RELAY="+relay) // the child uses one relay (ADR 0055)
	cmd.Stdout, cmd.Stderr = logf, logf
	pipe, err := parent.Start(cmd)
	if err != nil {
		return nil, fmt.Errorf("cannot start %s: %w", what, err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); pipe.Close(); close(done) }()
	return func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}, nil
}

// SpawnAdvisorProcess returns a function that starts `pasteless advisor` as a child process,
// with `pasteless advise` as its advice command (the key m). The function takes the name of the
// model. url is the URL of the server of the model. "": the default of `pasteless advise`. The
// advisor writes its log to advisor.log in its own directory.
func SpawnAdvisorProcess(dataDir, relay, url string) func(ctx context.Context, model string) (func(), error) {
	return func(ctx context.Context, model string) (func(), error) {
		exe, err := executable()
		if err != nil {
			return nil, err
		}
		dd, err := store.DataDir(dataDir)
		if err != nil {
			return nil, err
		}
		st, err := store.Open(dd, true)
		if err != nil {
			return nil, err
		}
		ad, err := st.AdvisorDir()
		if err != nil {
			return nil, err
		}
		logf, err := os.OpenFile(filepath.Join(ad, "advisor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		defer logf.Close() // the child has its own copy
		command := quote(exe) + " advise " + quote("--model="+model)
		if url != "" {
			command += " " + quote("--url="+url)
		}
		cmd := exec.Command(exe, "advisor", "--data-dir", dd, "--advice-command", command)
		cmd.Dir = ad
		return startChild(cmd, logf, relay, "the advisor")
	}
}

// quote writes s as one word of an advice command (advisor.SplitCommand).
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
