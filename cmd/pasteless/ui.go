package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/advise"
	"github.com/pasteless-dev/pasteless/internal/approval"
)

// runUI is `pasteless` with no subcommand: the approval UI (design 2.1).
func runUI(args []string) {
	fs := flag.NewFlagSet("pasteless", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory (default $PASTELESS_DATA_DIR, or ~/.local/share/pasteless)")
	modelURL := fs.String("url", "", "the chat completions URL of the model server for the key m (default: Ollama on this machine)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless [flags]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	if *modelURL != "" && !advise.IsLocal(*modelURL) {
		log.Fatalf("pasteless: %s is not on this machine. The reviews would go there. Invite an advisor that runs `pasteless advise --allow-remote` instead.", *modelURL)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := approval.Run(ctx, approval.Options{DataDir: *dataDir, Relays: relays(), StartRelay: true,
		ModelURL: *modelURL, In: os.Stdin, Out: os.Stdout})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runInvite is `pasteless invite`: it makes an invite, prints it, and waits
// until the new key joins (design 5.8, ADR 0011, ADR 0015).
func runInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	device := fs.Bool("device", false, "invite a new device of yours")
	runnerKind := fs.Bool("runner", false, "invite a runner: a new environment")
	advisor := fs.Bool("advisor", false, "invite an advisor (only an admin can)")
	env := fs.String("env", "", "requester: the ID or the name of the runner that it uses (default: the only runner of your keyring)")
	life := fs.Duration("lifetime", 0, "how long the invite lasts (default 10m, at most 24h)")
	dataDir := fs.String("data-dir", "", "the data directory")
	fs.Parse(args)
	if fs.NArg() > 0 || (*device && *runnerKind) || (*advisor && (*device || *runnerKind)) || (*runnerKind && *env != "") {
		fmt.Fprintln(os.Stderr, "usage: pasteless invite [--env ID] [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --device [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --runner [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --advisor [--lifetime D]")
		os.Exit(2)
	}
	kind := "requester"
	switch {
	case *device:
		kind = "device"
	case *runnerKind:
		kind = "runner"
	case *advisor:
		kind = "advisor"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := approval.Options{DataDir: *dataDir, Relays: relays(), StartRelay: true, In: os.Stdin, Out: os.Stdout}
	err := approval.RunInvite(ctx, o, approval.InviteOptions{Kind: kind, Env: *env, Life: *life})
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runName is `pasteless name ID [NAME]`: it sets the name of a runner of
// your keyring. With no NAME, it removes the name (ADR 0038).
func runName(args []string) {
	fs := flag.NewFlagSet("name", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory")
	fs.Parse(args)
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprintln(os.Stderr, "usage: pasteless name [--data-dir DIR] ID [NAME]")
		os.Exit(2)
	}
	name := ""
	if fs.NArg() == 2 {
		name = fs.Arg(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := approval.Options{DataDir: *dataDir, Relays: relays(), StartRelay: true, In: strings.NewReader(""), Out: os.Stdout}
	if err := approval.RunName(ctx, o, fs.Arg(0), name); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// runProposals is `pasteless proposals`: the signer reads what a relay suggests for the user keyring
// and the personal organization keyring, and decides on each item (ADR 0063).
func runProposals(args []string) {
	fs := flag.NewFlagSet("proposals", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: pasteless proposals [--data-dir DIR]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := approval.Options{DataDir: *dataDir, Relays: relays(), In: os.Stdin, Out: os.Stdout}
	if err := approval.RunProposals(ctx, o); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
