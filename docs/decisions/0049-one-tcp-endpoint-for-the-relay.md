# 0049. One TCP endpoint for the relay
Status: accepted
Date: 2026-12-08

## Context
The relay listens on four unix sockets, one for each role (design 3, ADR 0008,
ADR 0021). The socket decides the role, and the filesystem is the protection:
a sandbox mounts only `requesters.sock`. A sandbox must mount a directory and
the `couldyou` binary, and the relay cannot serve other hosts. A user who runs
pasteless at home on a LAN cannot use it.

ADR 0046 gives a proof for a link: a signature over a challenge, by a key that a
keyring contains. It needs no account and no token. The relay can use it with the
keyrings that it keeps (ADR 0008).

## Decision
The relay has one TCP listener. The unix sockets are removed. The relay listens
on `127.0.0.1` by default. Another address needs an explicit setting.

- **Each connection proves a key.** The relay sends a `challenge` frame first. The
  client answers with `auth`, as in ADR 0046, with the same bytes. The `host` in
  `auth` is the address that the client dials. If the key is in no keyring that
  the relay holds, the relay answers `unknown-key` and closes the connection. A
  client that gets no valid `challenge` stops with an error.
- **The role comes from the key.** The relay refuses a `hello` that does not
  agree with it. The `env` of a runner is the key ID of its key (ADR 0048).
- **The relay routes inside one group:** an organization with its members,
  runners and advisors, or a user keyring. One relay serves all the users of a
  host, and they do not see each other.
- **A connection with the same key replaces the old one.**
- **The relay accepts a new keyring from anyone.** It verifies the chain
  (design 5.3). A keyring of an outsider makes a group with no link to the
  groups of other users.
- **`join` needs no known key.** A client with no key skips `auth` and sends
  `hello`. It may send `join` and the question `keyring`, and nothing else. The
  relay forwards `join` to the approval UIs of the keyring that it names
  (ADR 0011).
- **The client has one setting**, `PASTELESS_RELAY`, which replaces
  `PASTELESS_SOCKET`. `host:port` is plain TCP. `tls://host:port` is TLS,
  verified with the system roots. The relay has no TLS and no certificate. The
  user can put a TLS terminator in front of it.
- **The relay does not fight a flood.** Later, an option can limit the keyrings
  that it accepts, for example with a list of allowed pins.

This supersedes the sockets of ADR 0008 and ADR 0021, the rule "the role in
`hello` must be the role of the socket", and the rule that the relay verifies no
signature. How a program starts the relay, and the default port, are in
design 2.5.

## Consequences
- The sockets, the mount of `requesters/`, the hiding of sockets in the sandbox
  of a command and `PASTELESS_SOCKET` are deleted. A sandbox of an agent needs
  network access to the relay and its address.
- The relay verifies `auth` and keyring chains and computes groups, with the
  keyring package that the client uses. The client adds `auth` and `tls://`.
- A host with no key in a keyring can connect, send `join` and make a keyring of
  its own. It cannot claim an environment, or send or read a frame of another
  group.
- A host that can sniff the network sees metadata: environment IDs, key IDs and
  sizes. Design 2.5 must say this.
- Rejected: TLS in the relay. It needs a certificate that the relay keeps and a
  pin or a CA for each client.
- Rejected: an optional unix socket. Loopback TCP serves the single-user case.
- Rejected: a relay that verifies nothing. A host could claim the environment of
  a connected runner, and the relay could not route inside a keyring.

Docs updated: design 2.5, the index of the ADRs and `docs/todo.md`. Design 3, 4.9
and 5.14 change when the user accepts this ADR.
