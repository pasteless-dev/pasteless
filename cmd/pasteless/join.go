package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/join"
)

// runJoin is `pasteless join STRING`: it adds this machine as a device, or as
// a runner, with an invite (design 5.8, ADR 0015).
func runJoin(args []string) {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, or ~/.local/share/pasteless)")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless). PASTELESS_SOCKET names the socket of the requesters itself")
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
	if *relayDir == "" {
		d, err := defaultDir()
		if err != nil && os.Getenv("PASTELESS_SOCKET") == "" {
			log.Fatalf("pasteless: %v", err)
		}
		*relayDir = d
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := join.Options{DataDir: *dataDir, RelayDir: *relayDir, Name: *name, Out: os.Stdout}
	if err := join.Run(ctx, o, fs.Arg(0)); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
