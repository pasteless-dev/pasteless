# 0016. The advisor command
Status: accepted
Date: 2026-11-30

## Context
Design 6.7 says that the advisor is a command that the runner starts. It
does not say what the command receives, what it prints, or what the runner
does when the command fails. A user who wants to write an advisor needs
these rules. The tests need a fake advisor that follows the same rules.

This ADR needs no new message, no change of the relay and no change of the
keyring. A command on the machine of the runner can call any model: a
model on the same machine, a model on another machine that the user
reaches, or a service with a subscription. Advisors on other machines of the
organization are the subject of ADR 0017.

## Decision

### Start
The runner starts the advisor for the request at the head of each queue
(design 6.7). It does not start it for a request that the verb rules
reject (design 6.8). The flag `--advisor CMD` of `pasteless serve` names the
command. CMD is a program name and its arguments. The runner starts it
without a shell. If the flag is not set, the runner has no advisor and the
review has no verdict (design 4.7).

The runner gives the command no secret value and no environment variable of
the runner, except `PATH`. The working directory is an empty temporary
directory. The command does not run in the sandbox of the request. The
user chose the command, and the user is responsible for it.

### Input
The runner writes one JSON object on stdin, then closes stdin. The object
has these fields:

- `command`, `mode`, `expose`, `secrets` (names only) and `label`, as in the
  request (design 4.7). `label` is text that the agent wrote;
- `facts`, as in the review;
- `diff`: the text of the diff, or `null`;
- `history`: the records that the review uses (design 6.9);
- `version`: `1`. A command must refuse a version that it does not know.

The format is public. It has examples in `testdata/advisor/`.

### Output
The command writes one JSON object on stdout, at most 16 KiB:

```json
{"name": "qwen3-8b, prompt v4", "verdict": "accept", "strength": "strong",
 "mode_correct": true, "mode_strength": "strong", "explanation": "…"}
```

These are the fields of `advisor` in the review (design 4.7). The runner
checks the values: `verdict` is `accept` or `reject`, the strengths are
`strong` or `weak`, and `explanation` is text of at most 2000 characters. The
runner puts the object in the review as it is. It never changes a value.

### Failure
The review has no verdict in each of these cases:

- the command does not start;
- the exit code is not 0;
- the output is not one JSON object that passes the checks;
- the command does not end in the timeout.

The timeout is 30 seconds by default. The flag `--advisor-timeout` sets it.
At the timeout the runner kills the command and all its children. The
runner writes the reason on its log. The review does not show the reason to
the approver, because the approver can do nothing with it. The command
can write on stderr. The runner keeps the first 4 KiB of stderr in its log.

### The mark in the review
The review has a field `origin` next to `advisor`. In this ADR its value is
always `"command"`. The approval UI shows the verdict as "from the command
of the runner", and the `name` as text that the command gave.
The runner does not verify that text.

ADR 0017 adds the value `"worker"`, with a signature. The field exists now,
so that the UI can tell the two cases apart later without a new rule.

### Delay
The review is signed with the verdict inside. The runner can only sign the
review after the advisor ends or after the timeout. The delay before an
approver sees the review is thus the time of the advisor, up to the
timeout. A runner with no advisor has no delay.

### Order of the layers
This ADR does not change the order of design 6.8:

1. The verb rules. They can reject at once.
2. The advisor. A strong judgment that the mode is wrong declines the
   request. A weak one stops auto-accept.
3. The auto-accept check (ADR 0018). It uses facts only.

The advisor reads text that the agent wrote. A verdict "accept, strong" does
not make a request auto-acceptable.

## Consequences
- A user can use any model today with a script. The script reads JSON and
  prints JSON.
- The tests use a fake advisor: a script that prints a fixed object, one
  that fails, one that does not end, and one that prints too much.
- The code needs these changes: the flags `--advisor` and
  `--advisor-timeout`, the input and output types, the checks, the field
  `origin` in the review (design 4.7), the fake advisor, examples in
  `testdata/advisor/`.
- The command sees the whole review content. The user must trust the
  command and the service that it calls. The documentation must say so.
- The policy cannot name the service that the command uses, because the
  runner does not know it (see the open questions).

## Open questions (still open after acceptance)
- **The policy item "which model service the advisor may use"** (design
  6.10). The runner starts a free command, so it cannot know the service.
  Possible solution: the item becomes "the advisor may run", on or off for
  each environment. The name of the service is then a note in the policy for
  the human.
- **The review waits for the advisor.** An approver may prefer to see the
  review at once and the verdict later. This needs a second signed review
  and a new hash. It waits for the evidence that the delay is a problem.

Docs updated: none yet. `docs/design.md` sections 4.7 (the field `origin`),
6.7 and 6.10 change when this ADR is accepted.
