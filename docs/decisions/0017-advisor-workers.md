# 0017. Advisor workers
Status: proposed
Date: 2026-11-30

## Context
ADR 0016 defines the advisor command. A command can already call a model on
the same machine, or a model that the user reaches on another machine.
This ADR adds a way for a runner to use a model on another machine of the
organization. It is not needed to use an advisor. It adds three things:

- **The relay cannot read the review.** A review holds commands, diffs,
  secret names and history. This matters when the relay is not run by the
  user. With the local relay of version 0 it does not matter yet.
- **The worker needs no inbound port.** It connects out to the relay.
- **A pool.** Many machines can serve one organization, and the runner does
  not name them.

These parts are not decided: how a service that pasteless.dev runs fits the
model, and how a user brings a subscription.

The decision of this ADR changes what clients must trust, so it is recorded
here, even though pasteless.dev runs part of it. The internals of the
pasteless.dev workers are not in this repository.

## Terms
- **Job:** the message that asks a worker for advice on one request. It is
  the input. Its type is `advice_request`.
- **Advice:** the answer of the worker. It is the output. Its type is
  `advice`.

The word "request" always means the request of the agent to run a command
(design 1). A job is about a request. It is not a request.

## Decision

### A worker is a machine of the organization
An **advisor worker** (a **worker**) is a program that gets a job, runs a
model and answers with advice. It has its own keys, as a runner has:

- an X25519 key, to open the jobs;
- a signing key, to sign the advice.

A worker is a machine, not a member. A member is a person (design 5.5). The
organization keyring lists the workers in a list of their own, `workers`,
next to `runners`:

```json
{"add": "worker", "key": "ed25519:…", "x25519": "…", "name": "gpu-box"}
```

A worker has no roles. It cannot sign a keyring version, a policy or a
decision, and it cannot approve. It can only sign advice.

A worker joins with an invite and a `pasteless join`, as a runner does
(ADR 0011, ADR 0015). The invite has a new kind, `worker`. The UI signs the
new version of the keyring. A new version without the worker removes it.

The workers that an organization invites are the workers that can read its
reviews. This is the only privacy setting of version 0.

### One pool for the organization
All workers of an organization are equal. The runner has no setting for the
workers. The relay gives each job to one idle worker, the one that has been
idle the longest (ADR 0021). A worker is idle when it has no job. Then a slow
worker does not take a job that a fast worker could finish sooner.

The relay keeps no queue. If no worker is idle, it answers the runner at once
(see "When no worker is there"). The runner decides if it tries again.

### The job and the advice
The runner makes the job. It holds the input of ADR 0016, a job id and a
random value that the runner chose. The runner signs it with its key (ADR
0003), and seals it (ADR 0002) for all the workers of the keyring that it has
verified.

The runner signs the job so that a worker serves only the runners of its
organization. The keys of the workers are in the keyring, which a stranger can
read. Without a signature, a stranger, or a relay that nobody trusts, could
send jobs and use the model of a worker. A worker must check the signature,
and that the key is a runner in the keyring, before it opens the model.

The relay gives the sealed job to one idle worker. **Only that worker gets the
ciphertext.** The runner seals the job for all the workers because it does
not know which worker will take it. The other workers can open the job in
principle, but they never receive it, unless the relay sends it to them.

The worker answers with a sealed message of the type `advice`. The recipient
is the runner. The worker signs the advice (ADR 0003). The signature covers
the hash of the job. Thus nobody can use advice for another job, and advice
that the runner has already used is not valid for a new job.

The relay sees ciphertext, the job id, the sizes, the organization, and
whether a worker is connected and idle. It keeps no job: it forwards the job
and the advice, and routes the advice back to the runner by the number `conn`
(ADR 0007, ADR 0021). A job that nobody answers ends at the timeout of the
runner (ADR 0016).

The format of the job and of the advice is a public protocol. It has test
vectors in `testdata/vectors/`, as the other messages have.

### The advisor command asks the runner
ADR 0016 keeps the advisor command in isolation: an empty directory and no
secret. The command cannot read the keyring, the keys or the relay. The
runner holds them. So the runner does the work with the relay, and the command
only asks for it.

The default command is `pasteless advise` (ADR 0019). The runner gives a
command a connected unix socket as file descriptor 3, for one run. No other
process can connect to it, and it ends with the command. A custom command can
use the same socket.

The steps for one review:

1. The runner refreshes the organization chain, at most once in 30 seconds.
   A new worker is thus known after 30 seconds at most. The 30 seconds of a
   user keyring do not apply here: that figure belongs to the devices.
2. The runner starts the command with the input of ADR 0016 on stdin.
3. The command writes one line on descriptor 3: `{"ask": "workers"}`. It
   cannot say what to ask. The runner makes the job from the input that it
   gave, so the content of the job is always the content of the review.
4. The runner makes, signs and seals the job, and sends it to the relay. It
   waits for the advice, for at most the timeout of the runner. If the relay
   answers `busy`, the runner sends the job again after 1 second, at most 5
   times. If the relay answers `no-worker`, it does not send again.
5. The runner writes the advice, signed by the worker, on descriptor 3.
6. The command prints the output of ADR 0016 with two more fields: `worker`
   (the key) and `signature`. For `pasteless advise`, this is a copy of what
   it got.

The runner verifies the signature of the worker on the output of the command.
It checks the signature against the hash of the job that it sent, and that the
key is a worker in its keyring. If one check fails, the review has no advice.
A command that changes the advice breaks the signature, so it cannot change
what a worker said.

If the checks pass, the review has `origin: "worker"` and the key of the
worker. The approval UI shows the name of the worker from the keyring, not
the name that the advice gave. The history record has the key of the worker
(see ADR 0020).

A user can still use another command. A command that does not ask the
workers gives advice with no signature, and the review has `origin:
"command"` (ADR 0016). `pasteless advise` is then a thin client. Its value is
that the command contract stays the only interface of the runner, and that a
script can mix its own model with the workers.

### When no worker is there
- If the keyring has no worker, the runner answers on descriptor 3 at once:
  no worker. `pasteless advise` ends with an error, and the review has no
  advice.
- If no worker that the job names is connected, the relay answers
  `no-worker` at once. The runner does not wait for the timeout.
- If workers are connected but none is idle, the relay answers `busy` at
  once. The runner tries again as step 4 says. After the last try, the review
  has no advice.
- If a worker takes the job and does not answer, the timeout applies.
- The runner never sends the job to a party that is not in the keyring. A
  fallback to another service is a policy that the organization sets. There is
  none by default.

The history record gets two new reasons for the cases above: `no_worker` and
`busy`. They amend ADR 0020. The two reasons show later if the organization
needs more workers, or only a worker that stays connected.

### The worker connects out
A worker opens an outbound connection to the relay, and keeps it open. It
needs no inbound port, no public name and no certificate. The relay is the one
of the organization: the local relay in version 0, and pasteless.dev later.
ADR 0021 gives the role of the worker in the relay. The transport between
machines is the subject of ADR 0015 and later ADRs.

A tunnel to a model that the user hosts is not part of this design.

### What the user must know
The same company can run the relay and the worker. The encryption protects the
review from the relay. It does not protect it from the worker, which reads the
plaintext of the job. It must, to judge it. The documentation must name the
two roles apart.

### A worker that a service runs
A worker in the keyring is a key. What stands behind the key is the business
of the operator. A service can answer for one worker with many machines. The
organization invites one worker, and the machines can change without a new
keyring version.

pasteless.dev makes one worker key for each organization. A machine holds the
key of an organization only while it works for that organization. A leak of
one machine then exposes only the organizations that it served.

The organization trusts the operator, not the machines. The operator must
publish where the machines are, what it logs, how long it keeps a job and who
can access the machines. The runner cannot verify these claims.
`[unverified: practicality of attested GPU inference for these claims, checked 2026-11-29]`

The same pattern is open to a self-hosted organization. A worker program must
read its key from a file or a key store, and not only make its own.

### Advice is untrusted
A compromised worker can say "strong accept" for every request. The auto-accept
check of design 6.8 uses facts only, and it does not change. The advisor is
still one layer of the review, as design 6 says. A lying worker has this power
only: it can make a request that is auto-acceptable by the facts look safe, or
another request look unsafe.

A hostile relay can say `no-worker` or `busy` for every job. This is safe. The
review then has no advice, and it is not auto-acceptable. A hostile relay can delay or
stop advice, but it cannot make false advice, because the runner checks the
signature of the worker.

Removing a worker needs a new keyring version. A job that was sealed before
that version can still be opened by the removed worker, if the relay gives it
that job. The relay keeps no job, so this window is the time of transit.
A worker that stays connected after its removal can still receive jobs until
the runner reads the new keyring: the runner refreshes it before each advisor
run (see "The advisor command asks the runner").

## Consequences
- A runner needs no worker setting.
- A review waits for a worker and can show up to the timeout later (30
  seconds by default). When no worker is connected, it does not wait. When all
  are busy, it waits at most 5 seconds more.
- The relay keeps no queue and no job. It adds a role, a socket and two
  frames (ADR 0021).
- The policy has no item for the advisor (ADR 0019). The keyring decides who
  reads the reviews.
- The recipient limit of ADR 0002 (256) is the limit for the workers of an
  organization.
- The privacy choice of an organization is the list of workers that it
  invites. A user who wants total privacy does not invite a worker of
  pasteless.dev.
- The runner holds the keys and the connection to the relay. The command can
  use workers, and cannot read a key.
- Version 0 can have a worker for the personal organization with the programs
  of this repository. A worker on another machine, or that pasteless.dev
  runs, needs a transport between machines.
- The code needs these changes: the kind `worker` in the invite, the list
  `workers` and the change `add worker` in the keyring (ADR 0006), the new
  state hash; the types `advice_request` and `advice`; the socket on
  descriptor 3 and its two messages; `pasteless advise`; the refresh of the
  chain before the advisor; the worker program; the check of the advice in the
  runner; the field `worker` in the review and in the record, and the value
  `"worker"` of `origin` (design 4.7, ADR 0020); the reason `no_worker`;
  test vectors; a fake worker for tests.
- ADR 0015 does not have the kind `worker`. This ADR depends on it, on ADR
  0016, on ADR 0020 and on ADR 0021.

## Open questions
- **Retries when the pool is busy.** The numbers (1 second, 5 tries) are a
  first guess. They need real use. Every review waits for advice (ADR 0019),
  so a busy pool delays every review.
- **A deadline in the job.** A worker must not start a job after the time at
  which the runner gives up. Else a worker that holds jobs (see "More than one
  job for a worker" in ADR 0021) spends model time on advice that nobody uses.
  Possible solution: a signed field with the deadline, which is the timeout of
  the runner. A worker drops a job after it.
- **The rule for retries.** The runner sends again after a fixed 1 second. Two
  runners that get `busy` together would try together again. Possible
  solution: a random jitter of up to 20% on each wait. The retries must also
  stop at the timeout of ADR 0016, and not only after 5 tries. Exponential
  backoff is not needed: the window is 5 seconds, and a busy answer costs one
  frame.
- **The size of a job.** Version 0 has no diff (ADR 0022). A later job holds the diff (up to 30,000 characters) and the
  history. The sealed job can be larger than the frame limit of 64 KiB (ADR
  0008). ADR 0021 has the question.
- **Per-task trust.** An organization may want one worker for sensitive
  environments and another for the rest. Possible solution: a label on a
  worker, and a rule in the policy that matches environments or facts of the
  request. The rule names workers by key, not by name. It must use facts that
  the runner computes. It must not use text that the agent wrote. A fallback
  between workers must be a setting, and off by default.
- **Several workers for one job.** Ask more than one worker for a second
  opinion, or the first one only? Each worker that gets the job reads the
  content, so a second opinion costs privacy, time and compute.
- **Rotation of the key of a worker.** A new key needs a new keyring version,
  which needs a user key. For a service that serves many organizations this is
  manual work. Options: the old key signs its successor, or delegation (the
  keyring lists a service key, and the service signs the list of its machine
  keys).
- **Knowledge of the organization.** A worker may hold a brief (the threat
  model, what is sensitive, examples), and later an index of the code and the
  documents. The job then names a version of the brief. The brief must be a
  signed object of the organization, and its text must be reviewed by a person,
  because it steers the advice. This waits for a later ADR.
- **Subscriptions of the user (bring your own model).** Terms of service of
  some subscriptions may forbid automated or third-party use.
  `[unverified: terms of the subscription providers, checked 2026-11-29]`
- **Latency of a model.** A small model on an iGPU may need more than 30
  seconds. Does the worker report its latency, and does the timeout depend on
  it?

Docs updated: none yet. When this ADR is accepted, `docs/design.md` changes:
the glossary (the term job), section 5.8 (the invite of a worker), section 4.7
(the field `worker` and `origin`) and section 6.7. ADR 0021 changes section
2.4.
