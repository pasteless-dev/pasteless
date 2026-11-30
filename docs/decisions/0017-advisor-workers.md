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
  user. With the local relay of version 1 it does not matter yet.
- **The worker needs no inbound port.** It connects out to the relay.
- **A pool.** Many machines can serve one organization, and the runner does
  not name them.

These parts are not decided: how a service that pasteless.dev runs fits the
model, and how a user brings a subscription.

The decision of this ADR changes what clients must trust, so it is recorded
here, even though pasteless.dev runs part of it. The internals of the
pasteless.dev workers are not in this repository.

## Decision

### A worker is a machine of the organization
An **advisor worker** (a **worker**) is a program that gets a request for a
verdict, runs a model and answers. It has its own keys, as a runner has:

- an X25519 key, to open the jobs;
- a signing key, to sign the verdicts.

A worker is a machine, not a member. A member is a person (design 5.5). The
organization keyring lists the workers in a list of their own, `workers`,
next to `runners`:

```json
{"add": "worker", "key": "ed25519:…", "x25519": "…", "name": "gpu-box"}
```

A worker has no roles. It cannot sign a keyring version, a policy or a
decision, and it cannot approve. It can only sign verdicts.

A worker joins with an invite and a `pasteless join`, as a runner does
(ADR 0011, ADR 0015). The invite has a new kind, `worker`. The UI signs the
new version of the keyring. A new version without the worker removes it.

The workers that an organization invites are the workers that can read its
reviews. This is the only privacy setting of version 1.

### One pool for the organization
All workers of an organization are equal. The runner has no setting for the
workers. The relay gives each job to the first worker that asks for a job.

A worker asks for a job only when it is idle. Then a slow worker does not take
a job that a fast worker could finish sooner.

### The job and the verdict
The job is a sealed message (ADR 0002) with a new type, `advice`. The
recipients are all the workers in the keyring that the runner has verified.
Each worker can open it. The relay cannot. **The content of the job goes to
every worker of the keyring**, also though only one of them answers.

The job holds the input of ADR 0016, a job id and a random value that the
runner chose.

The worker answers with a sealed message of the type `verdict`. The recipient
is the runner. The worker signs the verdict (ADR 0003). The signature covers
the hash of the job. Thus nobody can use a verdict for another job, and a
verdict that the runner has already used is not valid for a new job.

The relay sees ciphertext, the job id, the sizes, the organization, and
whether a worker is connected. It removes a job when a worker has answered,
or when the job expires. A job expires at the timeout of the runner (ADR
0016).

The format of the job and of the verdict is a public protocol. It has test
vectors in `testdata/vectors/`, as the other messages have.

### The advisor command is the boundary
The runner does not speak with workers. It starts the advisor command of
ADR 0016. The default command, when the keyring has a worker, is
`pasteless advise`. The input and the output are those of ADR 0016. The
output has two more fields: the signature, and the key of the worker.

`pasteless advise` does these steps:

1. It reads the workers from the organization keyring of the runner.
2. It seals the job for all the workers, and sends it to the relay.
3. It waits for the verdict, for at most the timeout of the runner.
4. It prints the verdict, the signature and the key of the worker.

**The keyring must be fresh.** Before the runner starts the advisor, it
refreshes the organization chain, at most once in 30 seconds. A new worker is
thus known after 30 seconds at most. The 30 seconds of a user keyring do not
apply here: that figure belongs to the devices.

The runner verifies the signature and the hash of the job. It checks that the
key is a worker in its keyring. If one check fails, the review has no
verdict. The review has `origin: "worker"`, and the approval UI shows the
name of the worker from the keyring, not the name that the verdict gave.

A user can still replace the command. A verdict with no signature has
`origin: "command"` (ADR 0016).

### When no worker is there
- If the keyring has no worker, the default command is not `pasteless advise`.
  The runner uses the command of the flag, or has no advisor.
- If no worker is connected, the relay answers "no worker" at once. The runner
  does not wait for the timeout.
- If a worker takes the job and does not answer, the timeout applies.
- The runner never sends the job to a party that is not in the keyring. A
  fallback to another service is a policy that the organization sets. There is
  none by default.

### The worker connects out
A worker opens an outbound connection to the relay, and keeps it open. It
needs no inbound port, no public name and no certificate. The relay is the one
of the organization: the local relay in version 1, and pasteless.dev later.
The transport between machines is the subject of ADR 0015 and later ADRs.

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

### Verdicts are untrusted
A compromised worker can say "strong accept" for every request. The auto-accept
check of design 6.8 use facts only, and they do not change. The advisor is
still one layer of the review, as design 6 says. A lying worker has this power
only: it can make a request that is auto-acceptable by the facts look safe, or an
other request look unsafe.

Removing a worker needs a new keyring version. A job that was sealed before
that version can still be opened by the removed worker. The relay keeps the
job until a worker answers or the timeout ends, so this window is at most the
timeout.

### The policy names keys
The policy item "which model service the advisor may use" (design 6.10, and
ADR 0016) becomes "which workers". An entry is the key of a worker. The UI
shows the name that the keyring gives. A name can change its meaning. A key
cannot.

## Consequences
- A runner needs no worker setting.
- The default command changes with the keyring. A review waits for a worker
  and can show up to the timeout later (30 seconds by default). A user who
  does not want this removes the worker or sets the command.
- The recipient limit of ADR 0002 (256) is the limit for the workers of an
  organization.
- The privacy choice of an organization is the list of workers that it
  invites. A user who wants total privacy does not invite a worker of
  pasteless.dev.
- Version 1 can have a worker for the personal organization with the programs
  of this repository. A worker on another machine, or that pasteless.dev
  runs, needs a transport between machines.
- The code needs these changes: the kind `worker` in the invite, the list
  `workers` and the change `add worker` in the keyring (ADR 0006), the new
  state hash; the types `advice` and `verdict`; `pasteless advise`; the
  refresh of the chain before the advisor; the worker program; the check of
  the verdict in the runner; test vectors; a fake worker for tests.
- ADR 0015 does not have the kind `worker`. This ADR depends on it and on
  ADR 0016.

## Open questions
- **Per-task trust.** An organization may want one worker for sensitive
  environments and another for the rest. Possible solution: a label on a
  worker, and a rule in the policy that matches environments or facts of the
  request. The rule must use facts that the runner computes. It must not use
  text that the agent wrote. A fallback between workers must be a setting, and
  off by default.
- **Several workers for one job.** Ask all for a second opinion, or the first
  one only? The content already goes to every worker, so the privacy cost is
  small. The cost is time and compute.
- **Rotation of the key of a worker.** A new key needs a new keyring version,
  which needs a user key. For a service that serves many organizations this is
  manual work. Options: the old key signs its successor, or delegation (the
  keyring lists a service key, and the service signs the list of its machine
  keys).
- **Knowledge of the organization.** A worker may hold a brief (the threat
  model, what is sensitive, examples), and later an index of the code and the
  documents. The job then names a version of the brief. The brief must be a
  signed object of the organization, and its text must be reviewed by a person,
  because it steers the verdicts. This waits for a later ADR.
- **Subscriptions of the user (bring your own model).** Terms of service of
  some subscriptions may forbid automated or third-party use.
  `[unverified: terms of the subscription providers, checked 2026-11-29]`
- **Latency.** A small model on an iGPU may need more than 30 seconds. Does the
  worker report its latency, and does the timeout depend on it?

Docs updated: none yet. `docs/design.md` sections 5.8 (the invite of a worker)
and 6.10 change when this ADR is accepted.
