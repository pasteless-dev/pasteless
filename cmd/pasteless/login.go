package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/login"
)

// runLogin is `pasteless login`: it links the device key to an account of the server
// (design 5.10, ADR 0046).
func runLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, or ~/.local/share/pasteless)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless login [flags]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := login.Run(ctx, login.Options{DataDir: *dataDir, Out: os.Stdout}); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
