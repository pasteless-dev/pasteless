# 0061. The relay counts requests and can be blocked
Status: proposed
Date: 2026-12-18

## Context
We want to count the requests that a relay forwards for an organization, for each
environment. We also want to stop a relay from forwarding requests when the caller
says so. The uses are statistics, limits and an emergency stop.

## Decision
**1. `Config.OnRequest`.** The field is `func(env string)`. The relay calls it for
each request that it hands to the connection of a runner. A request is a `sealed`
frame from a requester. The argument is the environment ID of that runner (ADR
0048). The environment is in clear in the frame (design 4.3), so the hook learns
nothing new.

The relay does not call the hook for a refused request, for a runner that is offline
or too slow, or for any other frame. The relay holds no lock when it calls the hook.
Unlike the hooks of ADR 0059, the hook can run at the same time for many requests.
It must be fast and safe for concurrent use. It can call `Block` and `Unblock`, and
no other method of the relay. With a `nil` hook, the relay does nothing.

**2. `Relay.Block()` and `Relay.Unblock()`.** While the relay is blocked, it refuses
each request before it looks for a runner. It answers with an `error` frame. The
frame has the `ref` of the request, the code `forbidden` and the fixed text
`protocol.TextRequestsBlocked`, which is "requests are blocked on this relay".

A client can compare the text of a `forbidden` frame with the constant, to tell a
block from another refusal. The relay refuses requests only, so a person can still
decide a request that the relay forwarded before the block. The block holds for the
whole relay: a personal relay refuses the requests of all its organizations. The
caller can call both methods from any goroutine.

**3. The caller keeps the policy.** The relay does not know a limit or a warning. A
server counts with `OnRequest`, and calls `Block` when its own rule says so. It tells
the person why by its own means.

## Consequences
- **Cost:** about 15 lines in `relay`, one constant in `protocol`, and tests
  (estimates). Only the server that calls the new members needs an update. The
  personal relay sees no change.
- The wire protocol does not change: no new frame, no new error code and no new
  version. The requester gets the code `forbidden` and the fixed text. It gets no
  number and no reason. A client that does not know the constant sees only
  `forbidden`.
- A request counts when the relay hands it to the connection of the runner, whatever
  the person decides. A request that another connection sends while the hook runs can
  pass before a block takes effect.
- Later: `couldyou` keeps only the code of an error, so it cannot tell a block from
  another `forbidden` yet.
- Later: let the person who runs a personal relay read the count and block or
  unblock the relay, for example with a command.
- Later: `docs/design.md` 2.4 and the package comment of `relay` describe
  `OnRequest`, `Block` and `Unblock` when this ADR is built.
- Rejected: a limit in the relay, with a count, a maximum and a warning. It is the
  policy of a server, and the relay and its clients must not carry it.
- Rejected: a frame `notice` and protocol version 2, to warn the requester. The
  warning is a choice of the server, and a second version is a cost for every
  client and every relay.
- Rejected: the code `blocked`. It means that a key is blocked (design 5.12), and
  here the relay is blocked. Another new code would break old clients, because
  `Validate` lists the codes.
- Rejected: one hook `AllowRequest func() error` that counts and refuses. It joins
  two features, and the count has uses with no refusal.
- Rejected: the text of the caller in the refusal. It goes to a terminal and to the
  context of an agent.

Docs updated: the index of the ADRs and `docs/todo.md`.
