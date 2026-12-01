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

// runServe is `pasteless serve [NAME]` (design 2.1, ADR 0012).
func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, $STATE_DIRECTORY, or ~/.local/share/pasteless)")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	policyFile := fs.String("policy", "", "a local policy file that can only narrow the signed policy")
	timeout := fs.Int("run-timeout", 600, "the time limit of a command, in seconds")
	command := fs.String("advice-command", "", "the advice command: a program and its arguments, started with no shell (ADR 0016)")
	scanner := fs.String("output-scanner", "", "program that finds secrets in the output: gitleaks or betterleaks, or off (default: the one in PATH)")
	auditLog := fs.String("audit-log", "", "where the audit log goes: syslog, stderr, file:PATH, or off (default: syslog, or stderr when there is no syslog)")
	advTimeout := fs.Int("advice-timeout", 30, "the time limit of the advice command, in seconds")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless serve [flags] [NAME]")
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
	var adv *runner.AdviceCommand
	if *command != "" {
		argv, err := runner.SplitCommand(*command)
		if err != nil {
			log.Fatalf("pasteless: --advice-command: %v", err)
		}
		if *advTimeout < 1 {
			log.Fatal("pasteless: --advice-timeout must be at least 1")
		}
		adv = &runner.AdviceCommand{Argv: argv, Timeout: time.Duration(*advTimeout) * time.Second}
	}
	if *relayDir == "" {
		d, err := defaultDir()
		if err != nil {
			log.Fatalf("pasteless: %v", err)
		}
		*relayDir = d
	}
	opts := runner.ServeOptions{Name: fs.Arg(0), DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true,
		LocalPolicy: *policyFile, RunTimeout: time.Duration(*timeout) * time.Second, AdviceCommand: adv, AuditLog: *auditLog, OutputScanner: *scanner, Logf: log.Printf}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runner.Serve(ctx, opts); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
