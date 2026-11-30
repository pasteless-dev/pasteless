# 0021. Workers in the relay
Status: proposed
Date: 2026-11-30

## Context
ADR 0017 adds advisor workers: machines that give advice on a request. A worker
connects to the relay, as a runner does. The relay must route a job to a
worker, and the advice back to the runner.

Design 2.4 says that the relay keeps no queue, no status and no list of
requests in transit. This ADR keeps that rule. It adds a role, a socket, two
frames and one flag. It amends ADR 0007 and ADR 0008.

## Decision

### A new role: `worker`
- The relay has a third socket for workers: `workers.sock`, next to
  `runners.sock` and `ui.sock`. It has the mode 0600, and the directory has
  the mode 0700 (ADR 0008).
- The role in the `hello` of a worker is `worker`. It must be the role of the
  socket. The `hello` has the X25519 key of the worker in `keys`.
- The sandbox of a command never sees `workers.sock`. A process that can
  connect as a worker gets the content of reviews. The bwrap sandbox hides it
  as it hides `runners.sock` and `ui.sock` (design 5.14).
- The relay allows at most 64 connections on `workers.sock`.

### The frames
| Frame | Carries | Sent by |
|---|---|---|
| `sealed` of type `advice_request` | The job (ADR 0017) | Runner |
| `sealed` of type `advice` | The advice (ADR 0017) | Worker |
| `ready` | Nothing (`{}`) | Worker |

The new limits for the roles (ADR 0007):
- A **worker** can send only `hello`, `ready`, `sealed` of type `advice`, and
  `error`.
- A **runner** can also send `sealed` of type `advice_request`.
- A requester and a device cannot send these frames.

The relay reads, in clear, `type`, `env` and `to` of a job. `to` has the
X25519 keys of the workers, as `to` of a review has the keys of the devices.

### Routing
1. A runner sends a job with a `ref`.
2. The relay looks for a connected worker whose key is in `to`, and that is
   idle. If there are several, it takes the one that has been idle the
   longest.
3. The relay marks the worker busy, adds `conn` (the connection of the
   runner), and sends the job to that worker. It then keeps nothing about the
   job.
4. The worker copies `ref` and `conn` into its `sealed` advice (ADR 0007).
5. The relay sends the advice to the connection that `conn` names, and removes
   `conn` first. It drops the advice if that connection is closed.
6. The worker sends `ready` when it can take another job. The relay marks it
   idle. A worker is idle after its `hello`.

The relay keeps one flag for each worker: idle or busy. It keeps the time
since which the worker was idle. It lives in the table of connections, so a
restart of the relay loses it, and the workers connect again.

### What a worker can do with `conn`
The relay keeps `conn` on a frame from a worker (it removes `conn` on frames
from a requester and a device, ADR 0008). It sends such a frame only to a
connection that has the role runner, and only if the frame is a `sealed` of type
`advice`. Else it drops the frame. Thus a worker cannot send anything else to
another connection.

A worker that sends advice that nobody asked for, or advice with a wrong
`conn`, makes the runner drop it: the runner checks the signature and the hash
of the job (ADR 0017).

### When the relay cannot give the job
- If no connected worker has a key in `to`, the relay answers the runner
  with `error` and the code `no-worker`.
- If such workers are connected and all are busy, the relay answers with
  `error` and the code `busy`.

The relay answers at once. It never waits for a worker.

The two codes join the table of ADR 0007.

## Consequences
- The relay stays without a queue and without a list of jobs. It keeps what it
  kept, and one flag for each worker connection.
- A busy pool gives no advice at once. The runner tries again (ADR 0017). Thus
  the load stays in the runner, as the other queues do.
- A worker that dies in the middle of a job gives no answer, and the relay does
  not tell the runner. The runner waits for its timeout (ADR 0016).
- The code needs these changes: the role, the socket and the flag in
  `internal/relay`; the frames; the limits of the roles; the two error codes;
  the test of the relay with a fake worker.
- Design 2.4 (the sockets, the table of connections, the routing) and 4.6 change
  when this ADR is accepted, and ADR 0007 and ADR 0008 get a note.

## Open questions
- **The size of a job.** Version 1 has no diff (ADR 0022), so a job is small.
  A later job holds the input of ADR 0016: the diff (up to
  30,000 characters) and the history. A line is at most 64 KiB (ADR 0008).
  Sealed for many workers, and with base64, a job can be larger. Options: a
  lower limit for the diff and the history in the job; a job that is sent in
  parts; a blob that the worker reads from the runner. The last one needs
  `get` for workers, and the runner keeps the blobs (design 2.4).
- **A worker lost in the middle of a job.** The relay could keep, for each busy
  worker, the `conn` of the runner that waits, and send `error` when the worker
  closes. This is one number for each worker. It would save the runner the
  wait for its timeout.
- **More than one job for a worker.** Each worker takes one job at a time. A
  worker with a model server that serves many requests at once, or a worker
  that wants a short queue so that its model never waits, needs more. Possible
  solution: the worker declares a `capacity` in its `hello`: the number of jobs
  that it accepts at once, running and waiting together. The relay then keeps
  one counter for each worker, and not one flag. It gives a job to the worker
  with the most free capacity. The default is 1, which means no queue. A
  queue that the relay holds is not an option (design 2.4).
- **Fairness between runners.** Two runners can ask at the same time. The relay
  serves them in the order of arrival. No runner can take all the workers for
  long, because a job takes one worker. Check this with more runners.

Docs updated: none yet.
