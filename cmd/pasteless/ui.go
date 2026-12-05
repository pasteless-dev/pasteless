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
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	model := fs.String("model", "", "the name of a model on this machine: the key m starts an advisor that asks it (organization of one user)")
	modelURL := fs.String("url", "", "with --model: the chat completions URL of the model server (default: Ollama on this machine)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless [flags]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	if *modelURL != "" && *model == "" {
		log.Fatal("pasteless: --url needs --model")
	}
	if *modelURL != "" && !advise.IsLocal(*modelURL) {
		log.Fatalf("pasteless: %s is not on this machine. The reviews would go there. Invite an advisor that runs `pasteless advise --allow-remote` instead.", *modelURL)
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
		Model: *model, ModelURL: *modelURL, In: os.Stdin, Out: os.Stdout})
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
	advisor := fs.Bool("advisor", false, "invite an advisor (only an admin can)")
	env := fs.String("env", "", "requester: the environment that it uses (default: the only runner of your keyring). runner: its ID")
	replace := fs.Bool("replace", false, "runner: it replaces the runner that has this ID")
	life := fs.Duration("lifetime", 0, "how long the invite lasts (default 10m, at most 24h)")
	dataDir := fs.String("data-dir", "", "the data directory")
	relayDir := fs.String("dir", "", "the directory of the sockets of the relay (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Parse(args)
	if fs.NArg() > 0 || (*device && *runnerKind) || (*advisor && (*device || *runnerKind)) || *replace && !*runnerKind {
		fmt.Fprintln(os.Stderr, "usage: pasteless invite [--env ID] [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --device [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --runner --env ID [--replace] [--lifetime D]")
		fmt.Fprintln(os.Stderr, "       pasteless invite --advisor [--lifetime D]")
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
	case *advisor:
		kind = "advisor"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := approval.Options{DataDir: *dataDir, RelayDir: *relayDir, StartRelay: true, In: os.Stdin, Out: os.Stdout}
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
