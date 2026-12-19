package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"unicode"

	"github.com/pasteless-dev/pasteless/internal/store"
)

// runPins writes the pins of the keyrings of this machine, so that a person can give them to
// `pasteless relay --allow-pin` on another host (ADR 0051, design 2.4).
func runPins(args []string) {
	fs := flag.NewFlagSet("pins", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "the data directory")
	long := fs.Bool("long", false, "write one line for each keyring: the pin, the kind and the name, with tabs between them")
	fs.Parse(args)
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: pasteless pins [--data-dir DIR] [--long]")
		os.Exit(2)
	}
	dir, err := store.DataDir(*dataDir)
	if err != nil {
		log.Fatalf("pasteless: pins: %v", err)
	}
	st, err := store.Open(dir, false)
	if err != nil {
		log.Fatalf("pasteless: pins: %v", err)
	}
	list, err := st.TrustedKeyrings()
	if err != nil {
		log.Fatalf("pasteless: pins: %v", err)
	}
	if len(list) == 0 {
		log.Fatalf("pasteless: pins: no keyring in %s: run pasteless first", dir)
	}
	printPins(os.Stdout, list, *long)
}

// printPins writes the pins on one line, separated by commas, as `--allow-pin` takes them. With
// long it writes one line for each keyring instead: the pin, the kind and the name, with tabs
// between them. The pin is the first column, so that `cut -f1` gives the pins.
func printPins(w io.Writer, list []store.KeyringInfo, long bool) {
	if long {
		for _, k := range list {
			fmt.Fprintf(w, "%s\t%s\t%s\n", k.Pin, k.Kind, plain(k.Name))
		}
		return
	}
	pins := make([]string, len(list))
	for i, k := range list {
		pins[i] = string(k.Pin)
	}
	fmt.Fprintln(w, strings.Join(pins, ","))
}

// plain makes a name that another person chose safe to write on a line of a table. It writes each
// control character (a newline and a tab too), each character that changes how text looks, and each
// byte that is not text as \u{XXXX}. Thus a name cannot add a line or a column.
func plain(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == unicode.ReplacementChar {
			fmt.Fprintf(&b, "\\u{%04X}", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
