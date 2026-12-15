package relaynet

import (
	"errors"
	"strings"
	"testing"
)

func TestParseList(t *testing.T) {
	list, err := ParseList("localhost:7785,tls://Relay.Example:443,https://Pasteless.dev,[::1]:7785,https://pasteless.dev:8443")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range list {
		var kind string
		switch {
		case e.IsServer():
			kind = "server " + e.server.Host
		case e.useTLS:
			kind = "tls " + e.addr
		default:
			kind = "tcp " + e.addr
		}
		kinds = append(kinds, kind)
	}
	want := "tcp localhost:7785|tls relay.example:443|server pasteless.dev|tcp [::1]:7785|server pasteless.dev:8443"
	if got := strings.Join(kinds, "|"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if list[2].String() != "https://Pasteless.dev" {
		t.Fatalf("String must give the text of the user: %q", list[2])
	}
}

func TestParseListBad(t *testing.T) {
	for _, s := range []string{
		"", ",", "localhost:7785,", ",localhost:7785", "localhost:7785,,https://pasteless.dev",
		"localhost", "localhost:0", "localhost:65536", "localhost:x", ":7785", "tls://", "tls://localhost",
		"http://pasteless.dev", "ws://localhost:7785", "tcp://localhost:7785", "tls://tls://x:1",
		"https://", "https://x/path", "https://x/", "https://x?a=b", "https://u@x", "https://x:port",
		" localhost:7785", "localhost:7785 ", "localhost:7785, https://pasteless.dev",
	} {
		if list, err := ParseList(s); err == nil {
			t.Errorf("%q: no error, got %v", s, list)
		} else if !strings.Contains(err.Error(), "bad entry") {
			t.Errorf("%q: the error does not say which entry is bad: %v", s, err)
		}
	}
}

func TestList(t *testing.T) {
	t.Setenv("PASTELESS_RELAY", "")
	list, err := List()
	if err != nil || len(list) != 2 || list[0].String() != DefaultAddr || !list[1].IsServer() || list[1].String() != DefaultServer {
		t.Fatalf("default list: %v, %v", list, err)
	}
	t.Setenv("PASTELESS_RELAY", "localhost:1,nonsense")
	if _, err := List(); err == nil || !strings.Contains(err.Error(), "PASTELESS_RELAY") || !strings.Contains(err.Error(), "nonsense") {
		t.Fatalf("a bad list: %v", err)
	}
}

// A runner and an advisor use one relay (ADR 0055): the default is the local relay, and a list is an
// error.
func TestOne(t *testing.T) {
	t.Setenv("PASTELESS_RELAY", "")
	e, err := One("serve")
	if err != nil || e.String() != DefaultAddr {
		t.Fatalf("default: %v, %v", e, err)
	}
	t.Setenv("PASTELESS_RELAY", "https://pasteless.dev")
	if e, err = One("serve"); err != nil || !e.IsServer() {
		t.Fatalf("a server: %v, %v", e, err)
	}
	t.Setenv("PASTELESS_RELAY", DefaultList)
	if _, err = One("serve"); err == nil || err.Error() != "serve accepts one relay, and PASTELESS_RELAY has 2 entries" {
		t.Fatalf("a list: %v", err)
	}
	t.Setenv("PASTELESS_RELAY", "nonsense")
	if _, err = One("serve"); err == nil || !strings.Contains(err.Error(), "nonsense") {
		t.Fatalf("a bad entry: %v", err)
	}
}

func TestJoin(t *testing.T) {
	list := MustParseList("localhost:7785,tls://X.example:1,https://pasteless.dev")
	if got := Join(list); got != "localhost:7785,tls://X.example:1,https://pasteless.dev" {
		t.Fatal(got)
	}
	if again, err := ParseList(Join(list)); err != nil || len(again) != 3 {
		t.Fatal(again, err)
	}
}

func TestEach(t *testing.T) {
	list, err := ParseList("a:1,b:2,c:3")
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop")
	var seen []string
	err = Each(list, func(e Entry) error {
		seen = append(seen, e.String())
		if e.String() == "b:2" {
			return stop
		}
		return Refused(errors.New("no"))
	})
	if err != stop || strings.Join(seen, ",") != "a:1,b:2" {
		t.Fatalf("an error that is not a refusal stops: %v after %v", err, seen)
	}
	err = Each(list, func(e Entry) error { return Refused(errors.New("it said " + e.String())) })
	if !errors.Is(err, ErrNoRelay) || !strings.Contains(err.Error(), "a:1: it said a:1; b:2: it said b:2; c:3: it said c:3") {
		t.Fatalf("all refuse: %v", err)
	}
	one, _ := ParseList("a:1")
	err = Each(one, func(e Entry) error { return Refused(errors.New("it said no")) })
	if !errors.Is(err, ErrNoRelay) || err.Error() != "it said no" {
		t.Fatalf("one entry refuses: %v", err)
	}
	if err := Each(list, func(e Entry) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
