package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/relaynet"

	"github.com/pasteless-dev/pasteless/internal/join"
)

// runJoin is `pasteless join STRING`: it adds this machine as a device, or as
// a runner, with an invite (design 5.8, ADR 0015).
func runJoin(args []string) {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, or ~/.local/share/pasteless)")
	name := fs.String("name", "", "the name that the new key proposes: a device, an advisor or a runner (default: the name of the host, or for a runner the user, the host and 6 hexadecimal digits)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless join [flags] STRING")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := join.Options{DataDir: *dataDir, RelayAddr: relaynet.Address(), Name: *name, Out: os.Stdout}
	if err := join.Run(ctx, o, fs.Arg(0)); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
