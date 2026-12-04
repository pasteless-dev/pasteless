# 0008. Relay behavior
Status: accepted
Date: 2026-11-27

## Context
Section 2.4 of the design says what the relay is. ADR 0007 defines the
frames. Some details of the relay are not in either document. A person who
writes a second relay, or reads the sandbox rules, must know them.

## Decision

### Sockets
- The relay directory is `$XDG_RUNTIME_DIR/pasteless/`. A flag can set
  another directory.
- It has the directory `couldyou/` with the socket `couldyou.sock`, and the
  sockets `runners.sock` and `ui.sock` next to it.
- The directories have the mode 0700 and the sockets have the mode 0600.
- A socket path must have at most 107 bytes. This is the limit of Linux. If
  a path is longer, the relay stops before it makes any directory, and it
  tells the user to use a shorter directory.
- When the relay stops, it removes its sockets.
- When the relay starts, it tries to connect to each socket that exists. If
  a relay answers, the new relay stops with the message "already running".
  If nobody answers, the socket is old, and the new relay removes it.

### First frame
- The first frame of each connection must be `hello`. It must arrive within
  10 seconds. Else the relay closes the connection.
- The role in `hello` must be the role of the socket. Else the relay answers
  `forbidden` and closes the connection.
- The relay does not answer a good `hello`. Version 1 is the only version,
  so the client does not need an answer. If the client and the relay have no
  common version, the relay answers `unsupported-version` and closes the
  connection. A later version of the protocol must add a reply.
- A runner must give an environment name that no other runner uses. Else the
  relay answers `name-taken` and closes the connection.

### Errors
- A line that is not a valid frame: the relay answers `bad-frame` and closes
  the connection.
- A line over 64 KiB: the relay answers `too-large` and closes the
  connection.
- A frame that the role must not send: the relay answers `forbidden`. The
  connection stays open.
- The answer to a frame with a `ref` has the same `ref`.

### Routing
- A request goes to the runner of its `env`. If there is none, the relay
  answers `offline`.
- A `decision`, `wait`, `get` and `watch` go to the runner of their `env` in
  the same way.
- A `sealed` review, record or blob that has no `conn` goes to each device
  that has a key in `to`. A `sealed` status that has no `conn` is dropped.
- A frame from a runner that has a `conn` goes to that connection only. The
  relay keeps `ref`.
- A `join` goes to all devices. If no device is connected, the relay
  answers `offline`.
- The relay removes `conn` from frames that a requester or a device sends.
  It keeps `conn` on frames from a runner.
- A frame that becomes larger than 64 KiB when the relay adds `conn` is not
  sent. The relay answers the sender with `too-large`.

### Copies of keyrings and policies
- The relay keeps the first chain that it gets for a pin. It never replaces
  or reorders versions. It adds the versions after the last one that it has.
- If a `keyrings` frame has `from` equal to 1, the relay checks that the
  hash of the first version is the pin. This is a hash check, not a
  signature check. The relay ignores the frame if the hash is wrong.
- If `from` is more than the length of the chain plus one, the relay ignores
  the frame, because it has a gap.
- For each organization and environment, the relay keeps the policy with the
  highest version.
- Limits: 1,000 chains, 100,000 versions in each chain, 10,000 policies.
  The relay ignores data over a limit.
- The answer to `keyring` has frames of at most 64 KiB. All frames but the
  last have `more` set to `true`.

### Load
- At most 256 connections on `couldyou.sock`, and 64 on each other socket.
  The relay closes the extra connections at once.
- Each connection has a queue of 64 frames to send, and a write time limit
  of 10 seconds. If a client does not read fast enough, the relay closes its
  connection. It never waits for a slow client.

## Consequences
- A client that sends a wrong first copy of a chain can block the right
  copy. The first frame must hash to the pin, so the client cannot use
  another pin. The client is a process of the same user, and a reader
  refuses a wrong chain, so the effect is a denial of service for that pin.
- A restart of the relay loses all state. Clients send their chains again
  when they connect (section 2.4 of the design).
- Runners are not readers of records in this relay. Records go to devices.
  Section 6.9 of the design says that runners can read records too.

## Open questions
- Can a runner be a reader of records? The runner has no key in `hello`.
  A later version can add keys to the `hello` of a runner.
- Is the limit of 256 connections right for sandboxes that run many agents?

Docs updated: none.

Note (2026-11-29): ADR 0015 renames `couldyou.sock` to `requesters.sock`, and the
directory `couldyou/` to `requesters/`.

Note (2026-12-01): ADR 0021 adds the socket `advisors.sock` (at most 64 connections) and the routing of jobs and advice. The relay keeps one flag, idle or busy, for each advisor.

Note (2026-12-04): ADR 0042 changes the limit of a line to 256 KiB. It adds a limit for the output queue of a connection: 1 MiB, besides the limit of 64 frames. A connection that goes over it is too slow, and the relay closes it.
