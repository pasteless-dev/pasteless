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

	"github.com/pasteless-dev/pasteless/internal/advisor"
)

// runAdvisor is `pasteless advisor --advice-command CMD` (ADR 0017, ADR 0044). The machine must
// have joined an organization as an advisor (`pasteless join`, with an invite of an admin).
func runAdvisor(args []string) {
	fs := flag.NewFlagSet("advisor", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, $STATE_DIRECTORY, or ~/.local/share/pasteless)")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	command := fs.String("advice-command", "", "the program that gives the advice, with its arguments. It reads the input of ADR 0016 on stdin, and writes the advice on stdout")
	timeout := fs.Duration("advice-timeout", advisor.DefaultTimeout, "the time limit of the advice command for one job")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless advisor [flags] --advice-command CMD")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 0 || *command == "" {
		fs.Usage()
		os.Exit(2)
	}
	argv, err := advisor.SplitCommand(*command)
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
	if *timeout < time.Second {
		log.Fatal("pasteless: --advice-timeout must be at least 1s")
	}
	if *relayDir == "" {
		d, err := defaultDir()
		if err != nil {
			log.Fatalf("pasteless: %v", err)
		}
		*relayDir = d
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = advisor.Serve(ctx, advisor.Options{DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true,
		Command: advisor.Command{Argv: argv, Timeout: *timeout}, Logf: log.Printf})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
