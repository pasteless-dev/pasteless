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
	plain := fs.Bool("plain", false, "plain text, also when the input and the output are a terminal")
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
		NoServe: *noServe, Plain: *plain, In: os.Stdin, Out: os.Stdout})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runInvite is `pasteless invite`: it makes an invite, prints it, and waits
// until the new key joins (design 5.8, ADR 0011, ADR 0015).
func runInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	device := fs.Bool("device", false, "invite a new device of yours")
	runnerKind := fs.Bool("runner", false, "invite a runner (with --env ID)")
	env := fs.String("env", "", "requester: the environment that it uses (default: the only runner of your keyring). runner: its ID")
	replace := fs.Bool("replace", false, "runner: it replaces the runner that has this ID")
	life := fs.Duration("lifetime", 0, "how long the invite lasts (default 10m, at most 24h)")
	dataDir := fs.String("data-dir", "", "the data directory")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Parse(args)
	if fs.NArg() > 0 || *device && *runnerKind || *replace && !*runnerKind {
		fmt.Fprintln(os.Stderr, "usage: pasteless invite [--env ID] [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --device [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --runner --env ID [--replace] [--lifetime D]")
		os.Exit(2)
	}
	if *relayDir == "" {
		d, err := defaultDir()
		if err != nil {
			log.Fatalf("pasteless: %v", err)
		}
		*relayDir = d
	}
	kind := "requester"
	switch {
	case *device:
		kind = "device"
	case *runnerKind:
		kind = "runner"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := approval.Options{DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true, In: strings.NewReader(""), Out: os.Stdout}
	err := approval.RunInvite(ctx, o, approval.InviteOptions{Kind: kind, Env: *env, Replace: *replace, Life: *life})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runLabel is `pasteless label ID [LABEL]`: it sets the label of a runner of
// your keyring. With no LABEL, it removes the label (ADR 0038).
func runLabel(args []string) {
	fs := flag.NewFlagSet("label", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Parse(args)
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprintln(os.Stderr, "usage: pasteless label [--data-dir DIR] [--dir DIR] ID [LABEL]")
		os.Exit(2)
	}
	label := ""
	if fs.NArg() == 2 {
		label = fs.Arg(1)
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
	if err := approval.RunLabel(ctx, o, fs.Arg(0), label); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
