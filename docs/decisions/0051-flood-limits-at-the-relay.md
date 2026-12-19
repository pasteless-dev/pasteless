# 0051. Limits against a flood at the relay
Status: accepted
Date: 2026-12-10

## Context
ADR 0050 says that a relay on a public address needs limits first. The threat is
a client that the owner of the relay does not trust: a rogue agent on the same
host, or any machine that reaches a relay on a network. Such a client can make
its own keyring and key, so authentication does not stop it. It can open
connections, store chains and send frames until other clients cannot connect. It
cannot make the relay accept a false keyring or send a frame outside a group
(ADR 0049).

## Decision
**1. Bounds on memory and on work, always on.** These are constants of the
package `relay`. A flood makes the relay refuse clients. It cannot make the
relay run out of memory.

- A chain has at most `maxChainBytes` bytes in all its versions. Today the relay
  has no limit on the versions: a test gave it 2001 versions of one chain
  (7.7 MB) and it kept all of them (checked 2026-12-10).
- The relay keeps at most `maxStoreBytes` bytes of chains in all.
- A connection with no proven key sends at most `maxAnonFrames` frames, the
  frames before `hello` included. After that, the relay answers `forbidden` and
  closes the connection. Before this ADR, such a connection had no deadline
  after `hello`.
- At most `maxAnon` connections say `hello` with no proven key at one time. The
  next one gets `forbidden`. A client with a proven key is not in this count.
  A connection that has not said `hello` closes after `helloTimeout`.
- The values are `maxChainBytes` 8 MiB, `maxStoreBytes` 128 MiB,
  `maxAnonFrames` 128 and `maxAnon` 64. A keyring at its limits (64 devices,
  1024 requesters) is 7.5 MB, so 8 MiB is the least value that accepts every
  valid chain. 128 MiB is 1000 chains of 100 KB. The 128 frames are one user
  keyring and 64 organization keyrings (`keyring.MaxOrgs`), with room for
  `policy`.

A refused frame gets the error that exists today (`bad-request`, `forbidden`).

**2. A list of allowed keyrings, for a relay that is not on loopback.**
`Config` has one new field: `AllowPin func(pin protocol.Hash) bool`. The relay
calls it before it keeps version 1 of a new chain, user or organization. A
refused chain gets `forbidden`, and the relay forwards no `join` that names its
pin. With `nil`, the relay keeps every chain. This is the default, so the relay
on loopback does not change.

The command `pasteless relay` gets the flag `--allow-pin PIN[,PIN]`. The list
must hold the pins of the organization keyrings that the relay serves, and of
the user keyrings of their members. An organization chain needs these user
chains. A change of the list needs a restart.

## Consequences
- **Cost:** decision 1 is about 60 lines and 4 constants. Decision 2 is about 20
  lines, one `Config` field and one flag. Each limit has a test.
- **Behavior:** real clients are far below the limits. A version is about 10 KB,
  and a chain of three devices and ten requesters is 100 KB (measured
  2026-12-10).
- **`AllowPin` is the fifth public name** of `relay` (ADR 0050).
- **A relay on loopback is not safe from another user of the host.** Decision 1
  limits the damage. A relay for each user, with its address in `PASTELESS_RELAY`,
  solves it. This ADR does not add it.
- **The limits are constants, not options.** An option can come when a relay
  needs other values.
- Rejected: a limit by source address in the relay. On loopback all clients
  have one address, and behind a proxy they have the address of the proxy. The
  proxy or the code that calls `Accept` can set such a limit.
- Rejected: a rate limit for each connection. It needs a clock and a state for
  each connection. The count of frames before `auth` protects as well.
- Rejected: proof of work, or approval of each pin by a person. The allow-list
  does the job.
- Rejected: to forget old chains when the store is full. The client would fail
  later, at a time that nobody can predict.

## Open questions (not decided by this ADR)
- **A joiner waits for an admin.** `join` keeps an anonymous connection open.
  Is a limit of 64 enough for an organization that joins many runners at once?
- **How the owner finds a pin.** No command shows the pin of a keyring. The
  relay logs the pin that it refuses, and the owner can copy it from the log.
- **A relay for each user.** Do we want an address that depends on the user, by
  default? It changes the default address of ADR 0049.
- **A chain that only grows.** An organization version is about 5.6 KB, mostly
  the signature, and a removal is a new version. One change in each version can
  reach `maxChainBytes` for a large organization (10 members a month is 343 KB
  after five years). Do we need a signed checkpoint? It changes the keyring
  format, so it needs its own ADR.

Docs updated: the index of the ADRs, `docs/todo.md`, `docs/design.md` 2.4 and
the package comment of `relay`.

Note (2026-12-19): `pasteless relay` needs `--allow-pin` or `--personal`, and it has no mode that keeps every keyring. Decision 2 said that only a relay that is not on loopback needs the list. A proxy or a tunnel on the same host makes a relay on loopback reachable by others. A rogue agent on the host is a client on loopback. The package `relay` does not change: with `AllowPin` nil it keeps every chain.

Note (2026-12-19): `pasteless pins` writes the pins of the user keyring and of the organizations that it lists, in the form of `--allow-pin`. It does not list the members of a shared organization.
