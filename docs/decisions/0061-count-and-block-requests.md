# 0061. The relay counts requests and can be blocked
Status: proposed
Date: 2026-12-18

## Context
The relay forwards each request from a requester to a runner. It cannot tell its
caller about a request, and it cannot refuse one. A server that runs a relay for an
organization needs both. It must know how many requests the organization sent to
each environment, and it must be able to stop them. A person can want the same: to
count the requests of an organization, or to stop them at once.

The personal relay needs neither. The relay must not know why a caller counts or
why it blocks. A limit, a plan or a warning is the policy of a server. A frame for
a policy would make every client carry it.

## Decision
**1. `Config.OnRequest`.** The field is `func(env string)`. The relay calls it for
each request that it forwards: a `sealed` frame from a requester, after the relay
found the runner of its group. The argument is the environment ID of that runner
(ADR 0048). It is never a name that a requester made up. The relay does not call the
hook for a request to a runner that is offline, nor for a request that a blocked
relay refuses (decision 2), nor for a decision, `wait`, `get` or `watch`.

A caller that serves many organizations makes one relay for each, so the hook needs
no organization. It returns nothing. With a `nil` hook, the relay does nothing. The
caller decides what to count and what to save. The hook runs while the relay holds
its lock. It must read memory only, must be fast, and must not call the relay (ADR
0059).

**2. `Relay.Block()` and `Relay.Unblock()`.** A new relay is not blocked. While the
relay is blocked, it refuses each request before it looks for a runner. It does not
forward the request. It answers the requester with an `error` frame. The frame has
the `ref` of the request, the code `forbidden` and the fixed text "requests are
blocked on this relay".

The relay refuses requests only. Everything else goes on, so a person can still
decide a request that the relay forwarded before the block. The relay closes no
connection. `Block` on a blocked relay changes nothing, and `Unblock` on a relay
that is not blocked changes nothing. The caller can call both from any goroutine,
but a hook must not call them.

**3. The caller keeps the policy.** The relay does not know a limit, a plan or a
warning. A server counts with `OnRequest` and compares the count with its own rule.
It calls `Block` outside the hook, for example from a goroutine that the hook wakes.
It tells the person why by its own means.

## Consequences
- **Cost:** about 15 lines in `relay`, and a test for each member (estimates). The
  change is to a public package. The server that calls the new members is the only
  repository that needs an update. A caller that does not use them, for example the
  personal relay, sees no change.
- The wire protocol does not change: no new frame, no new error code and no new
  protocol version. An old client and an old relay see no change. A refused
  requester gets the code `forbidden`, which every client knows.
- The requester learns that the relay refuses requests. It learns no number and no
  reason. The caller must tell the person in another way.
- A request counts when the relay forwards it, whatever the person decides.
- The hook gives the caller nothing that it does not see already. The environment
  is in clear in the sealed envelope (design 4.3).
- A caller that counts in the hook and blocks outside it lets some requests pass
  between the count and the block.
- Later: let the person who runs a personal relay read the count and block or
  unblock the relay, for example with a command. Today only the caller of the
  package can.
- Later: `docs/design.md` 2.4 and the package comment of `relay` describe
  `OnRequest`, `Block` and `Unblock` when this ADR is built.
- Rejected: a limit in the relay, with a count, a maximum and a warning for the
  requester. A limit is the policy of a server. The relay and its clients must not
  carry it.
- Rejected: a frame `notice` and protocol version 2, to warn the requester before
  the refusal. The warning is a choice of the server, which can tell the person in
  another way. A second protocol version is a cost for every client and every relay.
- Rejected: one hook `AllowRequest func() error` that counts and refuses. It joins
  two features, and the count has uses with no refusal.
- Rejected: the text of the caller in the refusal, as `AllowMembers` has (ADR
  0059). The text of a refused member goes to an admin. The text of a refused
  request goes to a terminal and to the context of an agent.

Docs updated: the index of the ADRs and `docs/todo.md`.
