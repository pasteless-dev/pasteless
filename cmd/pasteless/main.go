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
	"strings"
	"syscall"

	"github.com/pasteless-dev/pasteless/internal/parent"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
	"github.com/pasteless-dev/pasteless/relay"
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
	case "pins":
		runPins(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "invite":
		runInvite(os.Args[2:])
	case "join":
		runJoin(os.Args[2:])
	case "login":
		runLogin(os.Args[2:])
	case "name":
		runName(os.Args[2:])
	case "proposals":
		runProposals(os.Args[2:])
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
const usageText = `usage: pasteless [--data-dir DIR]
       pasteless COMMAND [flags]

With no command, pasteless is the approval UI. Press ? in it for the keys.

Commands (pasteless COMMAND --help lists the flags of a command):
  invite    make an invite for a requester, a device, a runner or an advisor, and wait for the join
  join      join this machine to your keyring, with an invite string
  login     link this device to your account on the server
  proposals read what a server suggests for your keyrings, and accept, reject or skip each item
  serve     run a runner for an environment
  advisor   run an advisor: it gives advice on the requests of the runners of your organization
  advise    an advice command that asks a model through the OpenAI chat API, for pasteless advisor
  name      set the name of a runner, or remove it
  relay     run the relay that connects the programs of this machine
  pins      write the pins of your keyrings, for pasteless relay --allow-pin on another host
`

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	addr := fs.String("listen", relaynet.DefaultAddr, "the address to listen on")
	hosts := fs.String("host", "", "other host names that clients use for this relay, separated by commas")
	allow := fs.String("allow-pin", "", "keep only the keyrings with these pins, separated by commas")
	personal := fs.Bool("personal", false, "keep the keyrings of the user of the data directory: the user keyring and the personal organization (PASTELESS_DATA_DIR sets the directory)")
	fs.Parse(args)
	if *allow == "" && !*personal {
		log.Fatal("pasteless: relay: say which keyrings to keep, with --personal or --allow-pin PIN[,PIN]")
	}
	cfg := relay.Config{Logf: log.Printf}
	if *hosts != "" {
		cfg.Hosts = strings.Split(*hosts, ",")
	}
	pins := map[protocol.Hash]bool{}
	if *allow != "" {
		for _, p := range strings.Split(*allow, ",") {
			h := protocol.Hash(strings.TrimSpace(p))
			if !h.Valid() {
				log.Fatalf("pasteless: --allow-pin: %q is not a pin", p)
			}
			pins[h] = true
		}
	}
	if *personal {
		for _, h := range personalPins() {
			pins[h] = true
		}
	}
	cfg.AllowPin = func(pin protocol.Hash) bool { return pins[pin] } // pins has at least one pin here
	r, err := relaynet.Listen(*addr, cfg)
	if err != nil {
		if errors.Is(err, relaynet.ErrAlreadyRunning) {
			log.Fatalf("pasteless: the relay is already running: %v", err)
		}
		log.Fatalf("pasteless: %v", err)
	}
	log.Printf("relay: listening on %s", r.Addr())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := parent.Watch(stop); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
	if err := r.Serve(ctx); err != nil {
		log.Fatalf("pasteless: %v", err)
	}
}

// personalPins returns the pins of the user keyring and of the personal organization of
// the data directory. It stops the program when the directory has no keyring.
func personalPins() []protocol.Hash {
	dir, err := store.DataDir("")
	if err != nil {
		log.Fatalf("pasteless: --personal: %v", err)
	}
	st, err := store.Open(dir, false)
	if err != nil {
		log.Fatalf("pasteless: --personal: %v", err)
	}
	pins, err := st.PersonalPins()
	if err != nil {
		log.Fatalf("pasteless: --personal: %v", err)
	}
	if len(pins) == 0 {
		log.Fatalf("pasteless: --personal: no keyring in %s: run pasteless first", dir)
	}
	return pins
}

// oneRelay returns the relay of a runner and an advisor, which use one relay (ADR 0055). It stops
// the program when PASTELESS_RELAY is not one valid entry. command is "serve" or "advisor".
func oneRelay(command string) relaynet.Entry {
	e, err := relaynet.One(command)
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
	return e
}

// relays returns the relays of PASTELESS_RELAY. It stops the program when the list is not valid.
func relays() []relaynet.Entry {
	list, err := relaynet.List()
	if err != nil {
		log.Fatalf("pasteless: %v", err)
	}
	return list
}
