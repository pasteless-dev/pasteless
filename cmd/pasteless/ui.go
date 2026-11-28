package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/approval"
)

// configNoServe reads `no-serve: true` from ~/.config/pasteless/config
// (design 2.1). A missing file is the same as `no-serve: false`.
func configNoServe() bool {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return false
		}
		dir = filepath.Join(home, ".config")
	}
	f, err := os.Open(filepath.Join(dir, "pasteless", "config"))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == "no-serve" {
			return strings.EqualFold(strings.TrimSpace(v), "true")
		}
	}
	return false
}

// runUI is `pasteless` with no subcommand: the approval UI (design 2.1).
func runUI(args []string) {
	fs := flag.NewFlagSet("pasteless", flag.ExitOnError)
	noServe := fs.Bool("no-serve", configNoServe(), "do not start a runner when none runs")
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, or ~/.local/share/pasteless)")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless [flags]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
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
	err := approval.Run(ctx, approval.Options{DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true,
		NoServe: *noServe, In: os.Stdin, Out: os.Stdout})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runInvite is `pasteless invite`: it makes an invite for a requester, prints
// it, and waits until the requester joins (design 5.8, ADR 0011).
func runInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	env := fs.String("env", "", "the environment that the requester uses (default: the only runner of your keyring)")
	life := fs.Duration("lifetime", 0, "how long the invite lasts (default 10m, at most 24h)")
	dataDir := fs.String("data-dir", "", "the data directory")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: pasteless invite [--env NAME] [--lifetime DURATION]")
		os.Exit(2)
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
	o := approval.Options{DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true, In: strings.NewReader(""), Out: os.Stdout}
	if err := approval.RunInvite(ctx, o, *env, *life); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
