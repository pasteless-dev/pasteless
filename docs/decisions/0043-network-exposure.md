# 0043. Network exposure: a command has no network by default
Status: proposed
Date: 2026-12-05

## Context
The sandbox of a command hides files, processes and devices (ADR 0012, ADR
0013). It does not hide the network. The runner starts bwrap with no
`--unshare-net`, so the command uses the network of the host.

We checked on 2026-12-05, on Linux 6.12 with bubblewrap 0.12.0:

- A command in the sandbox read a web server on `127.0.0.1` of the host.
  `ip` showed all the network interfaces of the host.
- With `--unshare-net`, the same command failed to connect (`curl` exit code
  7). The sandbox had only an empty loopback interface.

So an approved command, also in mode `read`, can do two things that the
review does not show:

- It reaches every service that the machine of the runner reaches: services
  on localhost, databases, internal hosts and cloud metadata endpoints.
- It sends what it reads to any host. The check of the output (ADR 0029)
  looks only at the output that comes back to the requester.

The user who approves sees the command, but not that it can use the network.
The runner is often on another machine than the user, so the user cannot
easily judge the reach of that machine. A command that needs the network must
say so, as a command that needs a secret file or a device does.

## Decision
A command has no network, unless its request has the exposure `network`.

- The exposures of ADR 0013 get a new entry: `network`. The command gets the
  network of the host. `couldyou --expose network curl ...` asks for it.
- The list of exposures keeps its rules: sorted, with no duplicate, at most
  8 entries. The runner refuses an unknown name as before.
- Without `network`, the runner starts bwrap with `--unshare-net`. The
  command sees an empty loopback interface and nothing else. The loopback
  of the host is also out of reach.
- The rule holds for every mode: `read`, `write` and `irreversible`. A
  `terraform apply` needs the exposure as much as a `curl`.
- The review shows the exposure with the secrets and the other exposures, in
  plain words: "exposes: network (the command can reach every service that
  the machine of the runner reaches, and can send data to any host)". The
  facts of the group `enforcement` say "Network: exposed" or "Network: none".
  The advisor and the history get the field `expose`, as ADR 0013 says.
- **Auto-accept.** `network` does not stop auto-accept. It follows the rule
  of `processes` and of secrets (ADR 0013): the advisor judges, and the review
  names the exposure. Commands like `kubectl get pods` need the network
  every time. If the exposure blocked auto-accept, the feature would not
  work for them.
- **The policy.** The rules of `request` in the policy (ADR 0009) get a new
  kind for the field `expose`: `network`. The default policy for personal use
  allows it. A request with `network` that no rule allows gets `rejected ID
  (exposure not allowed)`.
- **The start of the runner.** The runner checks at the start that bwrap can
  make a network namespace. If it cannot, the runner does not start and says
  why. This is the rule that already holds for bwrap (design 6.3).
- **Help.** `couldyou --help` and the paragraph for the instructions of the
  agent say that a command has no network, and that `--expose network` gives
  it. The runner does not add text to the output of a command.

## Consequences
- A command that needs the network fails until the agent adds `--expose
  network`. The error text comes from the program (for example `could not
  resolve host`). The agent must understand it from the help.
- `psql localhost`, `curl localhost` and the like also need the exposure: the
  loopback of the host is not in the sandbox.
- The protocol changes in small ways: a new value in `expose` (`request`,
  `review`, `record`) and a new kind in the policy. The test vectors change.
  The default policy of the existing installations must list the new kind.
- The runner adds one option to bwrap and one check at the start. The review
  gets one new text.
- The exposure shows a request that can send data out. It does not limit to
  which hosts. Filtering by host needs a proxy or a firewall, and this is
  much more code. We reject it for now.
- Unix sockets that are files stay reachable. The network namespace does not
  hide them. We checked on 2026-12-05 (bwrap 0.12.0, with `--unshare-net` and
  the read-only bind of the root): a command connected to a socket in a
  directory of the host and read what the server sent. So a command can
  still reach a service through a socket that its unix user can open, for
  example the socket of a container runtime. The sockets of the runner and of
  the approval UI are not affected: the sandbox hides them (design 6.3). We
  did not test a real runtime socket, because the host of the test had none.
  [unverified: a runtime socket such as `/var/run/docker.sock`, checked 2026-12-05]

### Alternatives that we reject
- **Network open, and the help says so.** It is the cheapest option. The
  danger stays quiet, and the user who approves cannot see it.
- **A line for the agent in the output when a network error happens.** The
  runner cannot tell a network error from another error in a reliable way.
  It would have to guess from the text of the output.
- **A default on the runner** that gives the network to every command. We
  rejected the same idea for the other exposures in ADR 0013: the request
  must say what it needs.

## Open questions
- **A failure that the agent does not understand.** If agents loop after a
  network error, the runner can write a line of its own on the standard
  error. Decide with real use.
- **Unix sockets that are files.** The sandbox does not hide them (see
  Consequences). Does it need to hide the sockets of container runtimes
  (`/var/run/docker.sock`, the socket of rootless podman)? Test with a real
  runtime, then decide.
- **A host that cannot make a network namespace.** The runner does not start
  there (some nested containers). Is this acceptable, or does the runner need
  an option to start with the network open and a fact that says so?

Docs updated: none yet. When the user accepts this ADR: `docs/design.md`
sections 4.7, 4.11, 6.3, 6.6 and 6.8; a note in ADR 0013 and ADR 0009;
`couldyou --help`.
