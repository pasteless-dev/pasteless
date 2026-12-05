# 0044. Advisors are the only way to get advice
Status: proposed
Date: 2026-12-05

## Context
Today a review can get advice in two ways. The runner starts an advice command
(ADR 0016, ADR 0019). Or the default command, `pasteless advise`, asks the
advisors of the keyring (ADR 0017). The second way is not built. The two ways
overlap: `pasteless advise` is a thin client of the pool, and it needs a
socket protocol on descriptor 3 only to fit into the first way.

Nobody uses the advice command today. Two ways to do one thing are more code
and more to read. The unfinished code of the pool way is in the way of the
design.

## Decision
Advice comes only from the advisors of the keyring (ADR 0017, ADR 0021).

- **The runner does not start an advice command.** The flag `--advice-command`
  leaves `pasteless serve`. So do `pasteless advise`, the socket on descriptor
  3 and its two messages. The flag `--advice-timeout` stays: it is how long the
  runner waits for an advisor.
- **The runner talks to the relay itself.** It makes, signs and seals the job,
  sends it, retries on `busy`, and checks the signature of the advisor, as ADR
  0017 says. The steps that start the command and copy its output go.
- **The advisor program is `pasteless advisor`.** It holds the key of an
  advisor, connects out to the relay, and takes jobs. It checks the signature
  of the runner, runs its advice command on the input of ADR 0016, signs the
  advice, and sends it back. The flag `--advice-command CMD` belongs to this
  program only.
- **The rules of ADR 0016 move to the advisor program.** They are: no shell, no
  secret value, no environment variable except `PATH`, an empty working
  directory, the input, the output and the failures. The output has no
  `advisor` and no `signature`: the program adds them.
- **All advice has an advisor.** The review never shows advice that has no
  signature. The value `"command"` of `origin` goes.
- **No advisor, no advice.** The review has no advice, it is not
  auto-acceptable, and the record has the reason `no_advisor` (ADR 0017).

The organization chooses its advisors: it invites them. The operator of an
advisor chooses its advice command and its model. For a team, the operator is
an admin of the organization. The advisors of the keyring read the review, and
so does the model service behind an advisor (ADR 0017). On one host the user
runs their own advisor, with the key of an advisor in the personal keyring.

## Consequences
- The control over the advice moves from the owner of each host to the
  organization. Each piece of advice is signed, so the review and the record
  say which advisor gave it.
- The signature shows the key of the advisor, not what ran. An operator can
  change the command or the model, and the signature stays valid. The
  organization trusts the operator (ADR 0017).
- A user of a team keyring can no longer use their own advice command on
  their runner. An organization that needs this runs another advisor.
- The runner no longer starts a program that the user gave. It exchanges
  sealed messages only. The code of the runner is smaller.
- On one host the user needs an advisor in the keyring, and a running
  `pasteless advisor`. This is more work than one flag. Later the approval UI
  can start one.
- **Until the pool is built, a review has no advice.** The automatic advice
  mode of the UI then decides nothing. We accept this: nobody uses it now.
- The code to delete: `internal/runner/advice_command.go`, `advise.go`,
  `serve_advice.go` and their tests, `cmd/pasteless/advise.go`, and the flags
  of `serve`. The examples of `examples/advice-command` stay as examples of the
  command that the advisor program runs.
- The code to build is in ADR 0017 and ADR 0021: the role in the relay, the
  kind `advisor` of the invite, the list `advisors` in the keyring, the types
  `advice_request` and `advice`, the program, and a fake advisor for tests.

## Open questions
- **A simple start on one host.** A user must make an invite of the kind
  `advisor`, join, and run the program. Can the UI do it for the user, as the
  key `s` starts a runner?

Docs updated: when the user accepts this ADR: ADR 0019 is superseded; ADR 0016
and ADR 0017 get notes; `docs/design.md` sections 4.7, 6.7 and the text on the
default advice command; `examples/advice-command/README.md`.
