package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

func pin(c string) protocol.Hash { return protocol.Hash("sha256:" + strings.Repeat(c, 64)) }

// The short form is one line with the pins, separated by commas: the form of `--allow-pin`.
// The long form is one line for each keyring, with the pin in the first column.
func TestPrintPins(t *testing.T) {
	list := []store.KeyringInfo{
		{Pin: pin("a"), Kind: "user", Name: "alice"},
		{Pin: pin("b"), Kind: "org", Name: "personal"},
		{Pin: pin("c"), Kind: "org", Name: ""},
	}
	var short bytes.Buffer
	printPins(&short, list, false)
	if want := string(pin("a")) + "," + string(pin("b")) + "," + string(pin("c")) + "\n"; short.String() != want {
		t.Errorf("short form:\n%q\nwant\n%q", short.String(), want)
	}
	var long bytes.Buffer
	printPins(&long, list, true)
	want := string(pin("a")) + "\tuser\talice\n" + string(pin("b")) + "\torg\tpersonal\n" + string(pin("c")) + "\torg\t\n"
	if long.String() != want {
		t.Errorf("long form:\n%q\nwant\n%q", long.String(), want)
	}
}

// A name comes from a keyring that another person wrote. It must not add a line or a column to the
// long form: a person who cuts the first column must get the pins of the keyrings, and no other.
func TestALongNameStaysInItsColumn(t *testing.T) {
	forged := "x\n" + string(pin("f")) + "\tuser\tmallory"
	list := []store.KeyringInfo{
		{Pin: pin("a"), Kind: "org", Name: forged},
		{Pin: pin("b"), Kind: "org", Name: "tab\there\u2028line\u202esep\x1b[31m\xff"},
		{Pin: pin("c"), Kind: "org", Name: "plain name, with spaces and é"},
	}
	var out bytes.Buffer
	printPins(&out, list, true)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(list) {
		t.Fatalf("%d lines for %d keyrings:\n%q", len(lines), len(list), out.String())
	}
	for i, l := range lines {
		cols := strings.Split(l, "\t")
		if len(cols) != 3 || cols[0] != string(list[i].Pin) {
			t.Errorf("line %d does not have the pin, the kind and the name: %q", i, l)
		}
	}
	for _, bad := range []string{"\u2028", "\u202e", "\x1b", "\xff"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("the output has the character %q", bad)
		}
	}
	if !strings.Contains(lines[0], `x\u{000A}`) || !strings.Contains(lines[1], `tab\u{0009}here\u{2028}line\u{202E}sep\u{001B}[31m\u{FFFD}`) {
		t.Errorf("the escapes are not there:\n%s", out.String())
	}
	if !strings.HasSuffix(lines[2], "\tplain name, with spaces and é") {
		t.Errorf("a plain name changed: %q", lines[2])
	}
}
