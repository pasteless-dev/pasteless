# 0043. Network exposure: a command has no network by default
Status: accepted
Date: 2026-12-05

## Context
The sandbox of a command hides files, processes and devices (ADR 0012, ADR
0013). It does not hide the network. We checked on 2026-12-05, with bubblewrap
0.12.0: a command in the sandbox read a web server on `127.0.0.1` of the
host. With `--unshare-net` it could not connect.

So an approved command, also in mode `read`, reaches every service that the
machine of the runner reaches. It can also send what it reads to any host.
The check of the output (ADR 0029) looks only at the output that comes back.
The user who approves does not see this. A command that needs the network
must say so, as a command that needs a secret file or a device does.

## Decision
A command has no network, unless its request has the exposure `network`.

- `network` is a new exposure of ADR 0013. `couldyou --expose network curl ...`
  asks for it. It follows the rules of the other exposures: the review, the
  facts, the advisor and the history show it.
- Without it, the runner starts bwrap with `--unshare-net`. The loopback of the
  host is also out of reach.
- It holds for every mode.
- `network` does not stop auto-accept. The advisor judges, as for `processes`.
  Commands like `kubectl get pods` need the network every time.
- The rules of `request` in the policy (ADR 0009) get the kind `network` in
  the field `expose`. The default policy for personal use allows it.
- The runner checks at the start that bwrap can make a network namespace. If
  it cannot, the runner does not start and says why (design 6.3).

## Consequences
- A command that needs the network fails until the agent adds the exposure.
  `psql localhost` fails too. The help says it. The runner adds no text to
  the output, because it cannot tell a network error from another error.
- The protocol changes in small ways: a new value of `expose` and a new kind
  in the policy. The test vectors change. The default policy of an existing
  installation must list the new kind.
- The exposure does not limit the hosts. A filter by host needs a proxy or a
  firewall: much more code, so we reject it for now.
- We reject a default on the runner that gives the network to every command:
  the request must say what it needs (ADR 0013).

## Open questions
- **A failure that the agent does not understand.** If agents loop after a
  network error, the runner can write a line of its own on the standard error.
  Decide with real use.
- **A host that cannot make a network namespace** (some nested containers).
  The runner does not start there. Is this acceptable?

Docs updated: `docs/design.md` sections 4.7, 4.11, 6.3 and 6.6 (section 6.8
does not change: `network` does not stop auto-accept); a note in ADR 0013 and
ADR 0009; `couldyou --help`.
