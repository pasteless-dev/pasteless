# 0054. The transport to a server
Status: accepted
Date: 2026-12-15

## Context
A client reaches the local relay over TCP (ADR 0049). It reaches a server over
HTTPS, because proxies and load balancers route on the URL. A connection to a
server is for one organization, so it names its pin (ADR 0053). The runners, the
advisors and the requesters of a user can be on other machines than the approval
UI, so each program needs its own list of relays. The administrator of a machine
decides its network, for example a proxy or a port forward. The invite cannot
decide it.

## Decision
- **`PASTELESS_RELAY` is a list of relays**, separated by commas. The default is
  `localhost:7785,https://pasteless.dev`. An entry is `host:port` or
  `tls://host:port` (TCP, as ADR 0049), or `https://host[:port]` (a server). An
  empty entry or another scheme is an error. An administrator who wants no server
  sets `localhost:7785`.
- **The approval UI, the runner and the advisor connect to every entry.** They
  keep each connection and retry it alone. A server entry gets one connection for
  each organization that the program needs (ADR 0053).
- **A request or a job goes to one relay at a time.** The sender moves to
  another relay only after `rejected (environment offline)` for a request, or
  `no-advisor` or `busy` for a job. Another answer stops with an error. A
  decision goes back on the relay of its review. The UI shows a review once, by
  its ID.
- **A server entry is a WebSocket** at `<URL>/v1/orgs/<pin>/relay`. The pin has
  the form that the protocol gives it, `sha256:` and 64 hexadecimal digits.
  For an organization that the server does not know, it answers HTTP 404 before
  the upgrade. The program shows one line and does not retry that entry until it
  restarts.
- **Over the WebSocket, the protocol is the one of ADR 0049.** Each text message
  is one line. The server sends `challenge`, and then the client sends `auth` and
  `hello`. A client with no key skips `auth` and can only join. The `host` in
  `auth` is the host and the port of the URL in lower case, as the client dialed
  it.
- **`couldyou` uses the same WebSocket** for each call. There is no `auth` for
  each HTTPS request. HTTPS stays for the login only.
- **The client uses `golang.org/x/net/websocket`.**

## Consequences
- Cost: one module from `golang.org/x`. Its package has 1,313 lines and imports
  only the standard library, and the modules that it requires are in `go.mod`
  already (checked 2026-12-15). `relaynet` needs about 50 more lines to dial a URL
  and give `Start` a `net.Conn`. `Start` does not change. ADR 0053 says that a
  runner opens one connection: it now opens one for each entry.
- With the default list, every program of every user contacts pasteless.dev,
  including users who never logged in. The server refuses their organizations
  with a 404, and the program stops that entry. The server then learns the IP
  address of the host and that it runs pasteless. An administrator who does not
  want this sets `PASTELESS_RELAY`.
- A sandbox must reach the entries of its list, as it must reach the relay today.
- The invite carries no relay. An administrator can use a proxy or a port forward
  with no change to the invite.
- Tested on 2026-12-15 with the package `relay` behind a test server: the client
  reads the `challenge` line, sends `hello` and a question, and reads the answers.
  A line in two messages and a line of 200 KiB in one message arrive whole. The
  read time limit of the relay closes a silent client after 10 seconds. With
  `wss://`, the library refuses a certificate that the system roots do not trust.
  The write time limit works too: a write to a client that does not read fails
  with `i/o timeout` after the time that the relay sets.
- A server refuses an organization that it does not know. The protocol does not
  say yet how a server learns a new organization, so the first upload of an
  organization has no way.
- Rejected: a separate `PASTELESS_URL`. A user program needs both kinds of relay,
  so one list is simpler.
- Rejected: a relay address in the invite. A proxy or a port forward changes the
  address, so only the administrator of the machine knows it.
- Rejected: a search that caches the relay that worked. The local relay can
  accept any keyring, so "worked" does not find the right relay, and a cache
  changes the behavior with no sign.
- Rejected: `github.com/coder/websocket` (3,423 lines, and its extra
  feature is a need of the server), and our own WebSocket code (a parser of data
  from the network, about 400 lines).
- Rejected: one HTTPS request for each message of `couldyou`. It needs a new
  challenge for each request, new endpoints and new code on both sides.

Docs updated: `docs/design.md` sections 2.4, 4.9 and 4.11, the index of the ADRs
and `docs/todo.md`.

Note (2026-12-17): ADR 0060 (accepted) answers the consequence about a new
organization. A client claims it with `PUT /v1/orgs/<pin>`, and then the server
knows it.
