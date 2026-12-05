package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pasteless-dev/pasteless/internal/runner"
)

// runServe is `pasteless serve [ID]` (design 2.1, ADR 0012).
func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, $STATE_DIRECTORY, or ~/.local/share/pasteless)")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	policyFile := fs.String("policy", "", "a local policy file that can only narrow the signed policy")
	timeout := fs.Int("run-timeout", 600, "the time limit of a command, in seconds")
	adviceTimeout := fs.Duration("advice-timeout", runner.DefaultAdviceTimeout, "how long the runner waits for the advice of the advisors")
	auditLog := fs.String("audit-log", "", "where the audit log goes: syslog, stderr, file:PATH, or off (default: syslog, or stderr when there is no syslog)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless serve [flags] [ID]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 1 {
		fs.Usage()
		os.Exit(2)
	}
	if *timeout < 1 {
		log.Fatal("pasteless: --run-timeout must be at least 1")
	}
	if *adviceTimeout < time.Second {
		log.Fatal("pasteless: --advice-timeout must be at least 1s")
	}
	if *relayDir == "" {
		d, err := defaultDir()
		if err != nil {
			log.Fatalf("pasteless: %v", err)
		}
		*relayDir = d
	}
	opts := runner.ServeOptions{Name: fs.Arg(0), DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true,
		LocalPolicy: *policyFile, RunTimeout: time.Duration(*timeout) * time.Second, AuditLog: *auditLog, AdviceTimeout: *adviceTimeout, Logf: log.Printf}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runner.Serve(ctx, opts); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
