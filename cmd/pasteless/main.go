// Command pasteless is the approval UI, the runner and the relay of Pasteless.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/relay"
)

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "help", "-h", "-help", "--help":
			fmt.Print(usageText)
			return
		}
	}
	if len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-") {
		runUI(os.Args[1:])
		return
	}
	switch os.Args[1] {
	case "relay":
		runRelay(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "invite":
		runInvite(os.Args[2:])
	case "join":
		runJoin(os.Args[2:])
	case "login":
		runLogin(os.Args[2:])
	case "label":
		runLabel(os.Args[2:])
	case "advise":
		runAdvise(os.Args[2:])
	case "advisor":
		runAdvisor(os.Args[2:])
	default:
		usage()
	}
}

// usageText is what `pasteless --help` prints. Each command prints its own flags with
// `pasteless COMMAND --help`, so this text does not list them: a list would go stale.
const usageText = `usage: pasteless [--data-dir DIR] [--dir DIR]
       pasteless COMMAND [flags]

With no command, pasteless is the approval UI. Press ? in it for the keys.

Commands (pasteless COMMAND --help lists the flags of a command):
  invite   make an invite for a requester, a device, a runner or an advisor, and wait for the join
  join     join this machine to your keyring, with an invite string
  login    link this device to your account on the server
  serve    run a runner for an environment
  advisor  run an advisor: it gives advice on the requests of the runners of your organization
  advise   an advice command that asks a model through the OpenAI chat API, for pasteless advisor
  label    set the label of a runner, or remove it
  relay    run the relay that connects the programs of this machine
`

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

// defaultDir is $XDG_RUNTIME_DIR/pasteless (design 2.4).
func defaultDir() (string, error) {
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		return "", errors.New("XDG_RUNTIME_DIR is not set: use --dir")
	}
	return filepath.Join(rt, "pasteless"), nil
}

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	dir := fs.String("dir", "", "directory of the sockets (default $XDG_RUNTIME_DIR/pasteless)")
	fs.Parse(args)
	if *dir == "" {
		d, err := defaultDir()
		if err != nil {
			log.Fatalf("pasteless: %v", err)
		}
		*dir = d
	}
	r := relay.New(relay.Config{Dir: *dir, Logf: log.Printf})
	if err := r.Listen(); err != nil {
		if errors.Is(err, relay.ErrAlreadyRunning) {
			log.Fatalf("pasteless: the relay is already running in %s", *dir)
		}
		log.Fatalf("pasteless: %v", err)
	}
	p := r.Paths()
	log.Printf("relay: listening on %s, %s, %s and %s", p.Requesters, p.Runners, p.UI, p.Advisors)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := r.Serve(ctx); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
