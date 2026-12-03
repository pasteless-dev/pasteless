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
	case "label":
		runLabel(os.Args[2:])
	case "advise":
		runAdvise()
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pasteless [--no-serve] [--data-dir DIR] [--dir DIR]")
	fmt.Fprintln(os.Stderr, "       pasteless invite [--device | --runner --env ID [--replace]] [--lifetime DURATION]")
	fmt.Fprintln(os.Stderr, "       pasteless label [--data-dir DIR] [--dir DIR] ID [LABEL]   (no LABEL removes the label)")
	fmt.Fprintln(os.Stderr, "       pasteless join [--data-dir DIR] [--dir DIR] [--name TEXT] STRING")
	fmt.Fprintln(os.Stderr, "       pasteless relay [--dir DIRECTORY]")
	fmt.Fprintln(os.Stderr, "       pasteless serve [--data-dir DIR] [--dir DIR] [--policy FILE] [--run-timeout SECONDS]")
	fmt.Fprintln(os.Stderr, "                       [--advice-command CMD] [--advice-timeout SECONDS] [ID]")
	fmt.Fprintln(os.Stderr, "       pasteless advise   (the default advice command: the runner starts it)")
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
	log.Printf("relay: listening on %s, %s and %s", p.Requesters, p.Runners, p.UI)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := r.Serve(ctx); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}
