# 0016. The advice command
Status: accepted
Date: 2026-11-30

## Context
Design 6.7 says that the runner starts a command to get advice. This ADR calls
it the **advice command**. The design does not say what the command receives,
what it prints, or what the runner does when the command fails. A user who
wants to write an advice command needs these rules. The tests need a fake
advice command that follows the same rules.

This ADR needs no new message, no change of the relay and no change of the
keyring. A command on the machine of the runner can call any model: a
model on the same machine, a model on another machine that the user
reaches, or a service with a subscription. A machine of the organization that
gives advice is an **advisor**. Advisors are the subject of ADR 0017.

## Decision

### Start
The runner starts the advice command for the request at the head of each queue
(design 6.7). It does not start it for a request that the verb rules
reject (design 6.8). The flag `--advice-command CMD` of `pasteless serve` names the
command. CMD is a program name and its arguments. The runner starts it
without a shell. If the flag is not set, the runner has no advice command and the
review has no advice (design 4.7).

ADR 0019 says that every runner runs an advice command, and that the default
command is `pasteless advise` (ADR 0017). Until that command exists, a runner
with no `--advice-command` has no advice command.

The runner gives the command no secret value and no environment variable of
the runner, except `PATH`. The working directory is an empty temporary
directory. The command does not run in the sandbox of the request. The
user chose the command, and the user is responsible for it.

### Input
The runner writes one JSON object on stdin, then closes stdin. The object
has these fields:

- `command`, `mode`, `expose`, `unhide` (names only) and `why`, as in the
  request (design 4.7). `why` is text that the agent wrote (ADR 0026);
- `facts`, as in the review;
- `diff`: the text of the diff, or `null`. It is always `null` in version 0
  (ADR 0022);
- `history`: the records that the advice command reads (design 6.9). It is always `[]`
  in version 0 (ADR 0023);
- `version`: `1`. A command must refuse a version that it does not know.

The format is public. It has examples in `testdata/advice-command/`.

### Output
The command writes one JSON object on stdout, at most 16 KiB:

```json
{"name": "qwen3-8b, prompt v4", "recommendation": "accept", "strength": "strong",
 "mode_correct": true, "mode_strength": "strong", "explanation": "…"}
```

These are the fields of `advice` in the review (design 4.7). The runner
checks the values: `recommendation` is `accept` or `reject`, the strengths are
`strong` or `weak`, and `explanation` is text of at most 2000 characters. The
runner puts the object in the review as it is. It never changes a value.

### Failure
The review has no advice in each of these cases:

- the command does not start;
- the exit code is not 0;
- the output is not one JSON object that passes the checks;
- the command does not end in the timeout.

The timeout is 30 seconds by default. The flag `--advice-timeout` sets it.
At the timeout the runner kills the command and all its children. The
runner writes the reason on its log. The review does not show the reason to
the approver, because the approver can do nothing with it. The command
can write on stderr. The runner keeps the first 4 KiB of stderr in its log.

### The mark in the review
The review has a field `origin` next to `advice`. In this ADR its value is
always `"command"`. The approval UI shows the advice as "from the command
of the runner", and the `name` as text that the command gave.
The runner does not verify that text.

ADR 0017 adds the value `"advisor"`, with a signature. The field exists now,
so that the UI can tell the two cases apart later without a new rule.

### Delay
The review is signed with the advice inside. The runner can only sign the
review after the advice command ends or after the timeout. The delay before an
approver sees the review is thus the time of the advice command, up to the
timeout. A runner with no advice command has no delay.

### Order of the layers
This ADR does not change the order of design 6.8:

1. The verb rules. They can reject at once.
2. The advice command. A strong judgment that the mode is wrong declines the
   request. A weak one stops auto-accept.
3. The auto-accept check (ADR 0018). It uses facts only.

The advice command reads text that the agent wrote. Advice "accept, strong" does
not make a request auto-acceptable.

## Consequences
- A user can use any model today with a script. The script reads JSON and
  prints JSON.
- The tests use a fake advice command: a script that prints a fixed object, one
  that fails, one that does not end, and one that prints too much.
- The code has: the flags `--advice-command` and
  `--advice-timeout`; the input and output types and the checks; the field
  `origin` in the review (design 4.7); the fake advice commands of the tests; the
  examples in `testdata/advice-command/`.
- The command sees the whole review content. The user must trust the
  command and the service that it calls. The documentation must say so.

## Open questions (still open after acceptance)
- **The review waits for the advice command.** An approver may prefer to see the
  review at once and the advice later. This needs a second signed review
  and a new hash. It waits for the evidence that the delay is a problem.

Docs updated: `docs/design.md` sections 4.7 (the field `origin`) and 6.7.

Note (2026-12-05): ADR 0044 replaces the way that the advice command runs. The runner does not start an advice command. The advisor program `pasteless advisor` runs it. The rules of this ADR for the input, the output and the failures hold for that program. The text on the flag `--advice-command` of `pasteless serve` and on the mark "from the command of the runner" no longer applies.
