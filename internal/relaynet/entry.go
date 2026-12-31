package relaynet

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// DefaultServer is the server in the default list of relays (ADR 0054).
const DefaultServer = "https://pasteless.dev"

// DefaultList is the list of relays when PASTELESS_RELAY is not set. A user who wants
// no server sets PASTELESS_RELAY to DefaultAddr.
const DefaultList = DefaultAddr + "," + DefaultServer

// Entry is one relay of the list in PASTELESS_RELAY (ADR 0054). It is the
// address of a relay on a TCP port, or a server.
type Entry struct {
	raw    string   // as the user wrote it
	addr   string   // a relay on a TCP port: host:port, in lower case
	useTLS bool     // a relay on a TCP port: with TLS
	server *url.URL // a server: https://host[:port], with the host in lower case
}

// String returns the entry as the user wrote it.
func (e Entry) String() string { return e.raw }

// IsServer tells if the entry is a server. A connection to a server is for one
// organization, and it names the pin of that organization (ADR 0053).
func (e Entry) IsServer() bool { return e.server != nil }

// ServerHost gives the host of a server, with the port if there is one. It is "" for another
// entry.
func (e Entry) ServerHost() string {
	if e.server == nil {
		return ""
	}
	return e.server.Host
}

// ParseList reads a list of entries, separated by commas. An empty entry, an
// entry with a scheme that is not known and an entry that is not a host and a
// port are errors.
func ParseList(s string) ([]Entry, error) {
	var list []Entry
	for _, raw := range strings.Split(s, ",") {
		e, err := parseEntry(raw)
		if err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	return list, nil
}

// List returns the relays of PASTELESS_RELAY, or of DefaultList when it is not set.
func List() ([]Entry, error) { return fromEnv(DefaultList) }

// One returns the relay of PASTELESS_RELAY for a runner and an advisor, which use one relay
// (ADR 0055). It is DefaultAddr when the variable is not set. A list of more than one entry is
// an error that names the command, for example "serve".
func One(command string) (Entry, error) {
	list, err := fromEnv(DefaultAddr)
	if err != nil {
		return Entry{}, err
	}
	if len(list) != 1 {
		return Entry{}, fmt.Errorf("%s accepts one relay, and PASTELESS_RELAY has %d entries", command, len(list))
	}
	return list[0], nil
}

func fromEnv(def string) ([]Entry, error) {
	s := os.Getenv("PASTELESS_RELAY")
	if s == "" {
		s = def
	}
	list, err := ParseList(s)
	if err != nil {
		return nil, fmt.Errorf("PASTELESS_RELAY: %w", err)
	}
	return list, nil
}

func parseEntry(raw string) (Entry, error) {
	bad := func(why string) (Entry, error) {
		return Entry{}, fmt.Errorf("bad entry %q: %s (use host:port, tls://host:port or https://host[:port])", raw, why)
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return bad("it has a space")
	}
	if strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return bad("a server is a host and an optional port, with no path")
		}
		u.Host = strings.ToLower(u.Host)
		return Entry{raw: raw, server: u}, nil
	}
	addr, useTLS := strings.CutPrefix(raw, "tls://")
	if strings.Contains(addr, "://") {
		return bad("the scheme is not known")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return bad("it is not a host and a port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return bad("the port is not a number from 1 to 65535")
	}
	return Entry{raw: raw, addr: strings.ToLower(addr), useTLS: useTLS}, nil
}

// MustParseList is ParseList for a list that the caller wrote: it panics on an error. A test
// uses it for the address of a relay that it started.
func MustParseList(s string) []Entry {
	list, err := ParseList(s)
	if err != nil {
		panic(err)
	}
	return list
}
