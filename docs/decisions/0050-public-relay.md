# 0050. The relay is a public package
Status: accepted
Date: 2026-12-09

## Context
The packages `protocol` and `keyring` are public (`CLAUDE.md`, Layout). The
relay is in `internal/relay`. ADR 0049 is implemented, so the relay now does
these jobs:

- It sends a challenge frame, and it verifies `auth`.
- It verifies the chains of keyrings (`keys.go`), and it keeps the index of the
  keys that they contain.
- It checks `hello` against the key: the role, the encryption keys, and the
  environment ID of a runner.
- It routes a frame only inside one group of keyrings.

The package `internal/relay` has two parts:

| Part | Files | Lines | Used by |
|---|---|---|---|
| The relay: connections, `auth`, keyrings, groups, routing, and the TCP listener | `relay.go`, `keys.go` | 1041 | the command `pasteless relay` |
| The client of the relay and the start of a relay | `client.go`, `ensure.go` | 162 | every client, and `pasteless` |

The relay imports `protocol`, `keyring` and the standard library. It imports
`syscall` for the error of a port that is in use. Its tests import `store`.

Self-hosting is not planned, but it must stay possible (`CLAUDE.md`). A public
relay lets another program run the relay, or embed it in a test, with no copy
of the code.

## Decision
- **The relay becomes a public package:** `relay/`, at the root of the
  repository, next to `protocol/` and `keyring/`. The rules of `CLAUDE.md` for
  a public package apply. `test/public.sh` checks the relay too.
- **The public API is small:** `New`, `Config` with the fields `Hosts` and
  `Logf`, `Accept(net.Conn)` and `Close`. `Accept` is the current private
  `accept`, made public. It gives the relay a connection. Nothing else in the
  package is public.
- **The relay has no listener, no address and no port.** The code for these
  leaves the package: `Listen`, `Serve`, `Addr`, `Config.Addr`,
  `DefaultAddr`, `ErrAlreadyRunning` and the use of `syscall`.
  `MaxConns` becomes `maxConns`.
- **`Close` waits until the loops of the connections end.** `Serve` did this
  wait. The code that owns the listener cannot do it, so `Close` does.
- **`Accept` and `Close` can run at the same time.** `accept` today checks that
  the relay is open, releases the lock, and then adds the loops to the wait
  group. A connection that arrives while `Close` runs would then stay open after
  `Close` returns. `Accept` registers the connection and adds the loops under
  one lock. After `Close`, `Accept` closes the connection that it gets.
- **The code of the network moves to `internal/relaynet`:** `DefaultAddr`,
  `Address`, `Dial`, `Connect`, `Start`, `EnsureRunning`, `ErrAlreadyRunning`
  and the listener. The listener opens the port first, and then it calls
  `relay.New` with the address in `Config.Hosts`. It accepts connections and
  gives each one to `Accept`. It calls `Close` when its context ends. The test
  `ensure_test.go` moves with the code.
- **`Hosts` is required.** `auth` must name a host in `Hosts`. `New` returns
  an error when `Hosts` is empty, because a relay with no host refuses every
  client with `bad-signature`, and that looks like a wrong key. `New` has the
  signature `New(Config) (*Relay, error)`.
- **The package comment of `relay` says what the caller must know:**
  - Each connection proves a key that a verified keyring contains. The relay
    opens no sealed or signed message. `Accept` needs no check by the caller.
  - `Hosts` must hold the host names that clients dial.
  - The relay is for a loopback address or a trusted network. It limits
    neither the keyrings that a client sends nor the number of connections.
    A relay on a public address needs these limits first (`docs/todo.md`, "Fight
    the flood at the relay").
- **The move changes no behavior,** except the wait in `Close`, the race that
  it removes, and the error of `New`. It changes import paths and the place of
  files.
- **The tests:**
  - The tests of the relay are in `package relay`. `relaynet` imports `relay`,
    so these tests cannot import `relaynet`: it would be an import cycle. They
    use a helper in the test code, about 10 lines, that opens `127.0.0.1:0`
    and gives each connection to `Accept`.
  - The tests of the other packages use `relaynet`.
  - A new test: `Accept` and `Close` at the same time leave no open connection.
- **`CLAUDE.md` (Layout) and `test/public.sh` change in the same piece of
  work.** `docs/design.md` section 2.4 needs no change.

## Consequences
- The API of the relay is a commitment, as for the other public packages. It is
  not stable before version 1. It has four names, and the program that uses the
  relay needs all of them. A program that imports it needs Go 1.27, like the
  other public packages.
- The first likely addition is a limit on the keyrings that the relay accepts
  (`docs/todo.md`, "Fight the flood at the relay"). It is a new field of
  `Config`, and it gets its own ADR. A limit on the number of connections for
  each relay would be a field of `Config` too. Today `maxConns` is a constant.
- **Cost:** the change edits the imports of 22 lines in 15 files, for
  `relay.Connect`, `relay.EnsureRunning` and `relay.Address`. It also edits the
  code that calls `New`, `Listen`, `Serve` and `Addr`: 9 files. One is
  `cmd/pasteless/main.go`, and eight are tests (`relay`, `advisor`, `approval`,
  `couldyou`, `join`, `runner`). Each `New` gets an error to handle.
- The public code grows by about 1000 lines. About 200 lines stay internal: the
  162 lines of the client, and the listener that moves out of `relay.go`.
- The new code is `Accept`, which makes an existing function public, and the
  wait in `Close`. The listener is old code in a new place.
- The tests of the relay import `internal/store`. `test/public.sh` ignores
  tests, so this is allowed.
- Rejected: to keep the listener in the public package. It makes `Listen`,
  `Serve`, `Addr`, `DefaultAddr` and `ErrAlreadyRunning` a public API for
  the programs that call `Accept` and need none of them.
- Rejected: to keep the client part in the public package. It makes the
  variable `PASTELESS_RELAY` and the start of a child process a public API.
- Rejected: two internal packages, one for the client and one for the listener.
  Both are the code that reaches the relay on the network, and one package is
  less to read.
- Rejected: a new interface for a connection. `net.Conn` does the job.

## Open questions
- None.

Docs updated: the index of the ADRs, `CLAUDE.md` (Layout and the rule for a
public package) and `test/public.sh`. `docs/design.md` needs no change.
