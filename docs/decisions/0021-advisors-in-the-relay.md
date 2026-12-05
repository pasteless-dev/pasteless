# 0021. Advisors in the relay
Status: accepted
Date: 2026-11-30

## Context
ADR 0017 adds advisors: machines that give advice on a request. An advisor
connects to the relay, as a runner does. The relay must route a job to a
advisor, and the advice back to the runner.

Design 2.4 says that the relay keeps no queue, no status and no list of
requests in transit. This ADR keeps that rule. It adds a role, a socket, two
frames and one flag. It amends ADR 0007 and ADR 0008.

## Decision

### A new role: `advisor`
- The relay has a third socket for advisors: `advisors.sock`, next to
  `runners.sock` and `ui.sock`. It has the mode 0600, and the directory has
  the mode 0700 (ADR 0008).
- The role in the `hello` of an advisor is `advisor`. It must be the role of the
  socket. The `hello` has the X25519 key of the advisor in `keys`.
- The sandbox of a command never sees `advisors.sock`. A process that can
  connect as an advisor gets the content of reviews. The bwrap sandbox hides it
  as it hides `runners.sock` and `ui.sock` (design 5.14).
- The relay allows at most 64 connections on `advisors.sock`.

### The frames
| Frame | Carries | Sent by |
|---|---|---|
| `sealed` of type `advice_request` | The job (ADR 0017) | Runner |
| `sealed` of type `advice` | The advice (ADR 0017) | Advisor |
| `ready` | Nothing (`{}`) | Advisor |

The new limits for the roles (ADR 0007):
- An **advisor** can send only `hello`, `ready`, `sealed` of type `advice`, and
  `error`.
- A **runner** can also send `sealed` of type `advice_request`.
- A requester and a device cannot send these frames.

The relay reads, in clear, `type`, `env` and `to` of a job. `to` has the
X25519 keys of the advisors, as `to` of a review has the keys of the devices.

### Routing
1. A runner sends a job with a `ref`.
2. The relay looks for a connected advisor whose key is in `to`, and that is
   idle. If there are several, it takes the one that has been idle the
   longest.
3. The relay marks the advisor busy, adds `conn` (the connection of the
   runner), and sends the job to that advisor. It then keeps nothing about the
   job.
4. The advisor copies `ref` and `conn` into its `sealed` advice (ADR 0007).
5. The relay sends the advice to the connection that `conn` names, and removes
   `conn` first. It drops the advice if that connection is closed.
6. The advisor sends `ready` when it can take another job. The relay marks it
   idle. An advisor is idle after its `hello`.

The relay keeps one flag for each advisor: idle or busy. It keeps the time
since which the advisor was idle. It lives in the table of connections, so a
restart of the relay loses it, and the advisors connect again.

### What an advisor can do with `conn`
The relay keeps `conn` on a frame from an advisor (it removes `conn` on frames
from a requester and a device, ADR 0008). It sends such a frame only to a
connection that has the role runner, and only if the frame is a `sealed` of type
`advice`. Else it drops the frame. Thus an advisor cannot send anything else to
another connection.

An advisor that sends advice that nobody asked for, or advice with a wrong
`conn`, makes the runner drop it: the runner checks the signature and the hash
of the job (ADR 0017).

### When the relay cannot give the job
- If no connected advisor has a key in `to`, the relay answers the runner
  with `error` and the code `no-advisor`.
- If such advisors are connected and all are busy, the relay answers with
  `error` and the code `busy`.

The relay answers at once. It never waits for an advisor.

The two codes join the table of ADR 0007.

## Consequences
- The relay stays without a queue and without a list of jobs. It keeps what it
  kept, and one flag for each advisor connection.
- A busy pool gives no advice at once. The runner tries again (ADR 0017). Thus
  the load stays in the runner, as the other queues do.
- An advisor that dies in the middle of a job gives no answer, and the relay does
  not tell the runner. The runner waits for its timeout (ADR 0016).
- The code needs these changes: the role, the socket and the flag in
  `internal/relay`; the frames; the limits of the roles; the two error codes;
  the test of the relay with a fake advisor.
- Design 2.4 (the sockets, the table of connections, the routing), 3.3, 3.5, 4.4,
  4.6, 4.9, 5.14 and 8 follow this ADR. ADR 0007 and ADR 0008 have a note.

## Open questions
- **The size of a job.** Version 0 has no diff (ADR 0022), so a job is small.
  A later job holds the input of ADR 0016: the diff (up to
  30,000 characters) and the history. A line is at most 64 KiB (ADR 0008).
  Sealed for many advisors, and with base64, a job can be larger. Options: a
  lower limit for the diff and the history in the job; a job that is sent in
  parts; a blob that the advisor reads from the runner. The last one needs
  `get` for advisors, and the runner keeps the blobs (design 2.4).
- **An advisor lost in the middle of a job.** The relay could keep, for each busy
  advisor, the `conn` of the runner that waits, and send `error` when the advisor
  closes. This is one number for each advisor. It would save the runner the
  wait for its timeout.
- **More than one job for an advisor.** Each advisor takes one job at a time. A
  advisor with a model server that serves many requests at once, or an advisor
  that wants a short queue so that its model never waits, needs more. Possible
  solution: the advisor declares a `capacity` in its `hello`: the number of jobs
  that it accepts at once, running and waiting together. The relay then keeps
  one counter for each advisor, and not one flag. It gives a job to the advisor
  with the most free capacity. The default is 1, which means no queue. A
  queue that the relay holds is not an option (design 2.4).
- **Fairness between runners.** Two runners can ask at the same time. The relay
  serves them in the order of arrival. No runner can take all the advisors for
  long, because a job takes one advisor. Check this with more runners.

Docs updated: `docs/design.md` sections 2.4, 3.3, 3.5, 4.4, 4.6, 4.9, 5.14 and 8.

Note (2026-12-05): an advisor can also send the question `keyring`. It needs it to
refresh the organization keyring when a runner is new (ADR 0017: at most once in 30 seconds).
The relay answers it as it answers a runner.
