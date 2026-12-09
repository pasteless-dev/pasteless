package runner

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/audit"
	"github.com/pasteless-dev/pasteless/internal/policy"
	"github.com/pasteless-dev/pasteless/internal/protocol"
	"github.com/pasteless-dev/pasteless/internal/relay"
	"github.com/pasteless-dev/pasteless/internal/sandbox"
	"github.com/pasteless-dev/pasteless/internal/store"
)

// ServeOptions are the settings of `pasteless serve` (design 2.1, ADR 0012).
type ServeOptions struct {
	ID          string        // the key ID of the runner. "": the runner of this directory, or a new runner (ADR 0048)
	DataDir     string        // "": the default (ADR 0010)
	RelayAddr   string        // the directory of the sockets of the relay
	StartRelay  bool          // start a relay when none runs
	LocalPolicy string        // the path of a local policy file that narrows the policy
	RunTimeout  time.Duration // the time limit of a command
	// AdviceTimeout is how long the runner waits for advice. 0: DefaultAdviceTimeout.
	AdviceTimeout time.Duration
	AuditLog      string // where the audit log goes (ADR 0030): "" (syslog, or stderr), syslog, stderr, file:PATH or off
	Exec          sandbox.Executor
	Logf          func(format string, args ...any)
	// KeyPoll is the time between two looks for the key of the runner in the
	// keyring, while the runner waits. 0: 1 second.
	KeyPoll time.Duration
}

func (o *ServeOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// NewName makes the name that a new runner proposes: the user, the host and 6 random
// hexadecimal digits, for example `chmd@laptop-3f9a1c` (ADR 0048). The admin can change it.
func NewName() (string, error) {
	name := "user"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "host"
	}
	var r [3]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s@%s-%x", name, host, r), nil
}

// LastIn returns the first runner, in the order of the IDs, that started last
// in this directory. It returns false when there is none (ADR 0036).
func LastIn(runners []store.RunnerInfo, dir string) (store.RunnerInfo, bool) {
	for _, r := range runners {
		if r.Dir == dir {
			return r, true
		}
	}
	return store.RunnerInfo{}, false
}

type orgFile struct {
	Format string        `json:"format"`
	Pin    protocol.Hash `json:"pin"`
}

const orgFormat = "runner-org-v1"

// orgPin finds the organization that a runner serves: runners/NAME/org.json,
// or else the personal organization of the user (ADR 0012).
func orgPin(st *store.Store, rd *store.RunnerDir) (protocol.Hash, error) {
	pin, err := ReadOrgFile(rd.Path)
	if err == nil {
		return pin, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	self, err := st.LoadSelf()
	if err != nil {
		return "", fmt.Errorf("runner: no organization for this runner: there is no org.json, and no personal keyring in %s (start `pasteless` first)", st.Dir())
	}
	return self.PersonalOrg, nil
}

// ReadOrgFile reads the pin in `org.json` of a runner directory, or of the directory of an
// advisor. The error wraps os.ErrNotExist when there is no file.
func ReadOrgFile(dir string) (protocol.Hash, error) {
	b, err := store.ReadSmall(filepath.Join(dir, "org.json"), 4096)
	if err != nil {
		return "", err
	}
	var f orgFile
	if err := protocol.Decode(b, &f); err != nil || f.Format != orgFormat || !f.Pin.Valid() {
		return "", fmt.Errorf("%s/org.json is not valid", dir)
	}
	return f.Pin, nil
}

// WriteOrgFile writes `org.json` in the directory of a runner: the pin of the
// organization keyring that the runner serves (ADR 0012, ADR 0015). `pasteless
// join` writes it, and `pasteless serve` reads it.
func WriteOrgFile(runnerDir string, pin protocol.Hash) error {
	if !pin.Valid() {
		return fmt.Errorf("runner: bad pin %q", string(pin))
	}
	b, err := json.Marshal(orgFile{Format: orgFormat, Pin: pin})
	if err != nil {
		return err
	}
	return store.WriteAtomic(filepath.Join(runnerDir, "org.json"), b)
}

// HasOrgFile reports whether the runner directory has `org.json`.
func HasOrgFile(runnerDir string) bool {
	_, err := os.Stat(filepath.Join(runnerDir, "org.json"))
	return err == nil
}

// publicFile is what `public.json` has: the public keys of the runner, and the name that it
// proposes. The approval UI reads it to add a local runner to the keyring (ADR 0012, ADR 0048).
type publicFile struct {
	Signing    protocol.SigKey `json:"signing"`
	Encryption protocol.EncKey `json:"encryption"`
}

// runnerFor finds the runner that starts. With an ID, it is the runner of the data directory that
// has this key ID, and there is no other choice: an ID that no runner has is an error. With no ID, it
// is the runner that started last in this directory, or else a new runner (ADR 0048). The second
// result is true for a new runner.
func runnerFor(st *store.Store, id, wd string) (*store.RunnerDir, bool, error) {
	runners, err := st.ListRunners()
	if err != nil {
		return nil, false, err
	}
	if id != "" {
		for _, r := range runners {
			if r.Name == id {
				rd, err := st.Runner(id)
				return rd, false, err
			}
		}
		return nil, false, fmt.Errorf("no runner %q in %s: use the ID that `pasteless join` or `couldyou --environments` shows", id, st.Dir())
	}
	if r, ok := LastIn(runners, wd); ok {
		rd, err := st.Runner(r.Name)
		return rd, false, err
	}
	rd, err := NewRunner(st)
	return rd, true, err
}

// NewRunner makes a new runner: a new key, and `public.json` with its public keys (ADR 0048). The
// approval UI adds it to the keyring, with the name that the admin gives.
func NewRunner(st *store.Store) (*store.RunnerDir, error) {
	rd, err := st.NewRunner()
	if err != nil {
		return nil, err
	}
	pub, err := newPublic(rd)
	if err != nil {
		_ = rd.Remove()
		return nil, err
	}
	if err := store.WriteAtomic(filepath.Join(rd.Path, "public.json"), pub); err != nil {
		_ = rd.Remove()
		return nil, err
	}
	return rd, nil
}

func newPublic(rd *store.RunnerDir) ([]byte, error) {
	key, err := rd.Key()
	if err != nil {
		return nil, err
	}
	return json.Marshal(publicFile{Signing: key.SigKey(), Encryption: key.EncKey()})
}

// Serve runs a runner until the context ends. It follows the steps of ADR 0012.
func Serve(ctx context.Context, o ServeOptions) error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	if o.Exec == nil {
		b := sandbox.Bwrap{}
		if err := b.Check(); err != nil { // step 1: a runner does not run with no sandbox
			return err
		}
		if l, err := b.ProbeLayer(); err != nil { // ADR 0032: the layer is a bonus, not a need
			o.logf("runner: mode read has no writable layer: %v", err)
		} else {
			b = l
			o.logf("runner: mode read gives a layer that is thrown away")
		}
		o.Exec = b
	}
	dataDir, err := store.DataDir(o.DataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(dataDir, true)
	if err != nil {
		return err
	}
	rd, created, err := runnerFor(st, o.ID, wd)
	if err != nil {
		return err
	}
	env := rd.Name         // the ID of the environment is the key ID of the runner (ADR 0048)
	lock, err := rd.Lock() // step 2
	if err != nil {
		var le *store.LockedError
		if errors.As(err, &le) && le.PID > 0 {
			return fmt.Errorf("%q is already running (pid %d)", env, le.PID)
		}
		return err
	}
	defer lock.Close()
	if err := rd.SetWorkingDirectory(wd); err != nil {
		return err
	}
	key, err := rd.Key()
	if err != nil {
		return err
	}
	if created {
		o.logf("runner: made the runner %s", env)
	}

	var local *policy.Rules // the local file can only narrow (ADR 0009)
	if o.LocalPolicy != "" {
		b, err := os.ReadFile(o.LocalPolicy)
		if err != nil {
			return err
		}
		if local, err = policy.ParseLocal(b); err != nil {
			return fmt.Errorf("%s: %w", o.LocalPolicy, err)
		}
	}
	pin, err := orgPin(st, rd) // step 3
	if err != nil {
		return err
	}
	keys, err := NewChainKeys(st, pin, env, local)
	if err != nil {
		return fmt.Errorf("runner: cannot load the organization keyring: %w", err)
	}
	if err := waitForKey(ctx, &o, keys, key); err != nil { // step 4
		return err
	}

	state, err := OpenState(rd.Path, env)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	uname := "unknown"
	if u, err := user.Current(); err == nil {
		uname = u.Username
	}
	home, _ := os.UserHomeDir()
	core := &Core{Env: env, Key: key, State: state, Keys: keys, AdviceTimeout: o.AdviceTimeout,
		Place: Place{Host: host, User: uname, Dir: wd}, Exec: o.Exec,
		Run: RunConfig{Dir: wd, Env: processEnv(), Timeout: o.RunTimeout, Home: home,
			Always: sandbox.StatePaths(dataDir), Hide: sandbox.DefaultSecrets(home)}}
	auditLog, closeAudit, err := audit.New(o.AuditLog, o.logf)
	if err != nil {
		return err
	}
	defer func() {
		if err := closeAudit(); err != nil {
			o.logf("cannot close the audit log: %v", err)
		}
	}()
	core.Audit = auditLog
	auditStart(auditLog, env, key.KeyID(), core.orgRef(), keys.PolicyVersion())
	core.Verifier = &Verifier{Env: env, Key: key, Keys: keys}
	ignored, err := core.IgnoreOpen() // step 6
	if err != nil {
		return err
	}
	if len(ignored) > 0 {
		o.logf("runner: %d requests did not finish before the last stop: they have the status ignored", len(ignored))
	}

	loop := &Loop{Core: core, Keys: keys, Logf: o.Logf, Dial: func() (net.Conn, error) {
		if o.StartRelay {
			if err := relay.EnsureRunning(o.RelayAddr); err != nil {
				return nil, err
			}
		}
		// The chains make the key of the runner known to the relay (ADR 0049).
		return relay.Connect(o.RelayAddr, protocol.RoleRunner, key.Signer(), keys.Upload())
	}}
	o.logf("runner: %q serves %s", env, o.RelayAddr)
	return serveLoop(ctx, &o, loop)
}

// serveLoop connects again after a loss, with a pause that grows to 10 seconds.
func serveLoop(ctx context.Context, o *ServeOptions, loop *Loop) error {
	pause := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := loop.Run(ctx)
		if ctx.Err() != nil {
			return nil
		}
		o.logf("runner: %v", err)
		if time.Since(start) > time.Minute {
			pause = time.Second
		}
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return nil
		}
		pause = min(pause*2, 10*time.Second)
	}
	return nil
}

// waitForKey waits until the organization keyring has the key of this runner
// (ADR 0012). The approval UI writes the keyring to the data directory.
func waitForKey(ctx context.Context, o *ServeOptions, keys *ChainKeys, key *store.KeyPair) error {
	poll := o.KeyPoll
	if poll <= 0 {
		poll = time.Second
	}
	told := false
	for {
		if keys.InOrg(key.KeyID()) {
			r, _ := keys.Org().Latest().RunnerKey(key.KeyID())
			if r.Enc != key.EncKey() {
				return fmt.Errorf("runner: the keyring has another encryption key for %q", key.KeyID())
			}
			return nil
		}
		if !told {
			o.logf("runner: the key of this runner is in no keyring; waiting (an approval UI must add %s)", key.KeyID())
			told = true
		}
		select {
		case <-time.After(poll):
			keys.Reload()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// processEnv is the environment that the commands get: the one of the runner,
// without the variables of Pasteless itself (design 2.1), and without BASH_ENV
// and ENV (design 6.3).
func processEnv() []string {
	var out []string
	for _, e := range os.Environ() {
		// BASH_ENV and ENV name a file that a shell reads at its start. A function
		// or an alias in it can change what a command means, and the verb rules
		// cannot see it (ADR 0014).
		if strings.HasPrefix(e, "PASTELESS_") || strings.HasPrefix(e, "BASH_ENV=") || strings.HasPrefix(e, "ENV=") {
			continue
		}
		out = append(out, e)
	}
	return out
}
