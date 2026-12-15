# 0017. Advisors
Status: accepted
Date: 2026-11-30

## Context
ADR 0016 defines the advice command. A command can already call a model on
the same machine, or a model that the user reaches on another machine.
This ADR adds a way for a runner to use a model on another machine of the
organization. It is not needed to get advice. It adds three things:

- **The relay cannot read the review.** A review holds commands, diffs,
  secret names and history. This matters when the relay is not run by the
  user. With the local relay of version 0 it does not matter yet.
- **The advisor needs no inbound port.** It connects out to the relay.
- **A pool.** Many machines can serve one organization, and the runner does
  not name them.

These parts are not decided: how a service that pasteless.dev runs fits the
model, and how a user brings a subscription.

The decision of this ADR changes what clients must trust, so it is recorded
here, even though pasteless.dev runs part of it. The internals of the
pasteless.dev advisors are not in this repository.

## Terms
- **Advisor:** a machine of the organization that gives advice. It is in the
  keyring. ADR 0024 fixes this word.
- **Advice command:** the program that the runner starts to get advice (ADR
  0016). It can ask the advisors of the organization. It runs on the machine
  of the runner. It is not an advisor.
- **Job:** the message that asks an advisor for advice on one request. It is
  the input. Its type is `advice_request`.
- **Advice:** the answer of the advisor. It is the output. Its type is
  `advice`.

The word "request" always means the request of the agent to run a command
(design 1). A job is about a request. It is not a request.

## Decision

### An advisor is a machine of the organization
An **advisor** is a program that gets a job, runs a
model and answers with advice. It has its own keys, as a runner has:

- an X25519 key, to open the jobs;
- a signing key, to sign the advice.

An advisor is a machine, not a member. A member is a person (design 5.5). The
organization keyring lists the advisors in a list of their own, `advisors`,
next to `runners`:

```json
{"add": "advisor", "key": "ed25519:…", "x25519": "…", "name": "gpu-box"}
```

An advisor has no roles. It cannot sign a keyring version, a policy or a
decision, and it cannot approve. It can only sign advice.

An advisor joins with an invite and a `pasteless join`, as a runner does
(ADR 0011, ADR 0015). The invite has a new kind, `advisor`. The UI signs the
new version of the keyring. A new version without the advisor removes it.

The advisors that an organization invites are the advisors that can read its
reviews. This is the only privacy setting of version 0.

### One pool for the organization
All advisors of an organization are equal. The runner has no setting for the
advisors. The relay gives each job to one idle advisor, the one that has been
idle the longest (ADR 0021). An advisor is idle when it has no job. Then a slow
advisor does not take a job that a fast advisor could finish sooner.

The relay keeps no queue. If no advisor is idle, it answers the runner at once
(see "When no advisor is there"). The runner decides if it tries again.

### The job and the advice
The runner makes the job. It holds the input of ADR 0016, a job id and a
random value that the runner chose. The runner signs it with its key (ADR
0003), and seals it (ADR 0002) for all the advisors of the keyring that it has
verified.

The runner signs the job so that an advisor serves only the runners of its
organization. The keys of the advisors are in the keyring, which a stranger can
read. Without a signature, a stranger, or a relay that nobody trusts, could
send jobs and use the model of an advisor. An advisor must check the signature,
and that the key is a runner in the keyring, before it opens the model.

The relay gives the sealed job to one idle advisor. **Only that advisor gets the
ciphertext.** The runner seals the job for all the advisors because it does
not know which advisor will take it. The other advisors can open the job in
principle, but they never receive it, unless the relay sends it to them.

The advisor answers with a sealed message of the type `advice`. The recipient
is the runner. The advisor signs the advice (ADR 0003). The signature covers
the hash of the job. Thus nobody can use advice for another job, and advice
that the runner has already used is not valid for a new job.

The relay sees ciphertext, the job id, the sizes, the organization, and
whether an advisor is connected and idle. It keeps no job: it forwards the job
and the advice, and routes the advice back to the runner by the number `conn`
(ADR 0007, ADR 0021). A job that nobody answers ends at the timeout of the
runner (ADR 0016).

The format of the job and of the advice is a public protocol. It has test
vectors in `testdata/vectors/`, as the other messages have.

### The advice command asks the runner
ADR 0016 keeps the advice command in isolation: an empty directory and no
secret. The command cannot read the keyring, the keys or the relay. The
runner holds them. So the runner does the work with the relay, and the command
only asks for it.

The default command is `pasteless advise` (ADR 0019). The runner gives a
command a connected unix socket as file descriptor 3, for one run. No other
process can connect to it, and it ends with the command. A custom command can
use the same socket.

The messages on descriptor 3 are lines of JSON. The command writes the line
`{"ask":"advisors"}`. The runner answers with one line: `{"error":"no-advisor"}`
when no advisor can give advice, or `{"output": …}` with the output that the
command must print.

The steps for one review:
1. The runner refreshes the organization chain, at most once in 30 seconds.
   A new advisor is thus known after 30 seconds at most. The 30 seconds of a
   user keyring do not apply here: that figure belongs to the devices.
2. The runner starts the command with the input of ADR 0016 on stdin.
3. The command writes one line on descriptor 3: `{"ask": "advisors"}`. It
   cannot say what to ask. The runner makes the job from the input that it
   gave, so the content of the job is always the content of the review.
4. The runner makes, signs and seals the job, and sends it to the relay. It
   waits for the advice, for at most the timeout of the runner. If the relay
   answers `busy`, the runner sends the job again after 1 second, at most 5
   times. If the relay answers `no-advisor`, it does not send again.
5. The runner writes the advice, signed by the advisor, on descriptor 3.
6. The command prints the output of ADR 0016 with two more fields: `advisor`
   (the key) and `signature`. For `pasteless advise`, this is a copy of what
   it got.

The runner verifies the signature of the advisor on the output of the command.
It checks the signature against the hash of the job that it sent, and that the
key is an advisor in its keyring. If one check fails, the review has no advice.
A command that changes the advice breaks the signature, so it cannot change
what an advisor said.

If the checks pass, the review has `origin: "advisor"` and the key of the
advisor. The approval UI shows the name of the advisor from the keyring, not
the name that the advice gave. The history record has the key of the advisor
(see ADR 0020).

A user can still use another command. A command that does not ask the
advisors gives advice with no signature, and the review has `origin:
"command"` (ADR 0016). `pasteless advise` is then a thin client. Its value is
that the command contract stays the only interface of the runner, and that a
script can mix its own model with the advisors.

### When no advisor is there
- If the keyring has no advisor, the runner answers `{"error":"no-advisor"}` on
  descriptor 3 at once. `pasteless advise` ends with an error, and the review
  has no advice. The record has the reason `no_advisor`, not `failed`.
- If no advisor that the job names is connected, the relay answers
  `no-advisor` at once. The runner does not wait for the timeout.
- If advisors are connected but none is idle, the relay answers `busy` at
  once. The runner tries again as step 4 says. After the last try, the review
  has no advice.
- If an advisor takes the job and does not answer, the timeout applies.
- The runner never sends the job to a party that is not in the keyring. A
  fallback to another service is a policy that the organization sets. There is
  none by default.

The history record gets two new reasons for the cases above: `no_advisor` and
`busy`. They amend ADR 0020. The two reasons show later if the organization
needs more advisors, or only an advisor that stays connected.

### The advisor connects out
An advisor opens an outbound connection to the relay, and keeps it open. It
needs no inbound port, no public name and no certificate. The relay is the one
of the organization: the local relay in version 0, and pasteless.dev later.
ADR 0021 gives the role of the advisor in the relay. The transport between
machines is the subject of ADR 0015 and later ADRs.

A tunnel to a model that the user hosts is not part of this design.

### What the user must know
The same company can run the relay and the advisor. The encryption protects the
review from the relay. It does not protect it from the advisor, which reads the
plaintext of the job. It must, to judge it. The documentation must name the
two roles apart.

### An advisor that a service runs
An advisor in the keyring is a key. What stands behind the key is the business
of the operator. A service can answer for one advisor with many machines. The
organization invites one advisor, and the machines can change without a new
keyring version.

pasteless.dev makes one advisor key for each organization. A machine holds the
key of an organization only while it works for that organization. A leak of
one machine then exposes only the organizations that it served.

The organization trusts the operator, not the machines. The operator must
publish where the machines are, what it logs, how long it keeps a job and who
can access the machines. The runner cannot verify these claims.
Attested GPU inference exists on NVIDIA H100 and later, with confidential virtual
machines on supported CPUs. The attestation runs when the workload starts, not for each
request. An independent test found confidential inference on an H100 workable. The check
depends on a service and manifests of the vendor, and we found no independent audit of
the chain (checked 2026-12-15).

The same pattern is open to a self-hosted organization. An advisor program must
read its key from a file or a key store, and not only make its own.

### Advice is untrusted
A compromised advisor can say "strong accept" for every request. The auto-accept
check of design 6.8 uses facts only, and it does not change. The advice is
still one layer of the review, as design 6 says. A lying advisor has this power
only: it can make a request that is auto-acceptable by the facts look safe, or
another request look unsafe.

A hostile relay can say `no-advisor` or `busy` for every job. This is safe. The
review then has no advice, and it is not auto-acceptable. A hostile relay can delay or
stop advice, but it cannot make false advice, because the runner checks the
signature of the advisor.

Removing an advisor needs a new keyring version. A job that was sealed before
that version can still be opened by the removed advisor, if the relay gives it
that job. The relay keeps no job, so this window is the time of transit.
An advisor that stays connected after its removal can still receive jobs until
the runner reads the new keyring: the runner refreshes it before each run of the
advice command (see "The advice command asks the runner").

## Consequences
- A runner needs no advisor setting.
- A review waits for an advisor and can show up to the timeout later (30
  seconds by default). When no advisor is connected, it does not wait. When all
  are busy, it waits at most 5 seconds more.
- The relay keeps no queue and no job. It adds a role, a socket and two
  frames (ADR 0021).
- The policy has no item for advice (ADR 0019). The keyring decides who
  reads the reviews.
- The recipient limit of ADR 0002 (256) is the limit for the advisors of an
  organization.
- The privacy choice of an organization is the list of advisors that it
  invites. A user who wants total privacy does not invite an advisor of
  pasteless.dev.
- The runner holds the keys and the connection to the relay. The command can
  use advisors, and cannot read a key.
- Version 0 can have an advisor for the personal organization with the programs
  of this repository. An advisor on another machine, or that pasteless.dev
  runs, needs a transport between machines.
- The code needs these changes: the kind `advisor` in the invite, the list
  `advisors` and the change `add advisor` in the keyring (ADR 0006), the new
  state hash; the types `advice_request` and `advice`; the socket on
  descriptor 3 and its two messages; `pasteless advise`; the refresh of the
  chain before the advice command; the advisor program; the check of the advice in the
  runner; the field `advisor` in the review and in the record, and the value
  `"advisor"` of `origin` (design 4.7, ADR 0020); the reason `no_advisor`;
  test vectors; a fake advisor for tests.
- ADR 0015 does not have the kind `advisor`. This ADR depends on it, on ADR
  0016, on ADR 0020 and on ADR 0021.

## Open questions
- **Retries when the pool is busy.** The numbers (1 second, 5 tries) are a
  first guess. They need real use. Every review waits for advice (ADR 0019),
  so a busy pool delays every review.
- **A deadline in the job.** An advisor must not start a job after the time at
  which the runner gives up. Else an advisor that holds jobs (see "More than one
  job for an advisor" in ADR 0021) spends model time on advice that nobody uses.
  Possible solution: a signed field with the deadline, which is the timeout of
  the runner. An advisor drops a job after it.
- **The rule for retries.** The runner sends again after a fixed 1 second. Two
  runners that get `busy` together would try together again. Possible
  solution: a random jitter of up to 20% on each wait. The retries must also
  stop at the timeout of ADR 0016, and not only after 5 tries. Exponential
  backoff is not needed: the window is 5 seconds, and a busy answer costs one
  frame.
- **The size of a job.** Version 0 has no diff (ADR 0022). A later job holds the diff (up to 30,000 characters) and the
  history. The sealed job can be larger than the frame limit of 64 KiB (ADR
  0008). ADR 0021 has the question.
- **Per-task trust.** An organization may want one advisor for sensitive
  environments and another for the rest. Possible solution: a label on a
  advisor, and a rule in the policy that matches environments or facts of the
  request. The rule names advisors by key, not by name. It must use facts that
  the runner computes. It must not use text that the agent wrote. A fallback
  between advisors must be a setting, and off by default.
- **Several advisors for one job.** Ask more than one advisor for a second
  opinion, or the first one only? Each advisor that gets the job reads the
  content, so a second opinion costs privacy, time and compute.
- **Rotation of the key of an advisor.** A new key needs a new keyring version,
  which needs a user key. For a service that serves many organizations this is
  manual work. Options: the old key signs its successor, or delegation (the
  keyring lists a service key, and the service signs the list of its machine
  keys).
- **Knowledge of the organization.** An advisor may hold a brief (the threat
  model, what is sensitive, examples), and later an index of the code and the
  documents. The job then names a version of the brief. The brief must be a
  signed object of the organization, and its text must be reviewed by a person,
  because it steers the advice. This waits for a later ADR.
- **Subscriptions of the user (bring your own model).** Terms of service of
  some subscriptions may forbid automated or third-party use.
  Anthropic forbids the use of the tokens of a Free, Pro or Max account in another
  product or tool. Its rules changed several times in 2026, so read them again before
  you rely on this (checked 2026-12-15). `[unverified: the terms of the other providers,
  checked 2026-12-15]`
- **Latency of a model.** A small model on an iGPU may need more than 30
  seconds. Does the advisor report its latency, and does the timeout depend on
  it?

Note (2026-12-01): The part of this ADR that needs no relay is built: the
default command `pasteless advise`, descriptor 3, and the answer `no-advisor`.
The keyring has no list of advisors yet, so the answer is always `no-advisor`.
The list, the invite, the job and the relay role (ADR 0021) are not built.

Docs updated: `docs/design.md` the glossary (the term job), sections 4.7,
5.5, 5.8 and 6.7. ADR 0021 (proposed) changes section 2.4.

Note (2026-12-05): ADR 0044 makes the advisors the only way to get advice. The section "The advice command asks the runner" (the socket on descriptor 3 and `pasteless advise`) no longer applies: the runner talks to the relay itself, and the advisor program runs the advice command.
