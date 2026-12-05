# 0019. Every runner runs an advice command
Status: accepted
Date: 2026-11-30

## Context
ADR 0009 puts a field `advisor` in the policy. It lists the names of model
services. The owner of the runner gives the name with a flag, and the runner
starts the advice command only when the policy lists the name.

The runner cannot check the name. A command can call any service. The check
catches an honest mistake only. ADR 0017 gives a check that the runner can
verify: the keyring lists the advisors, and an advisor signs each piece of advice.

## Decision
- Every runner runs an advice command for each review. No setting in the
  policy or in a flag turns it off.
- The policy has no field `advisor`. The rules, the local policy file, the
  narrowing and the default policy lose it. The runner refuses a policy that
  has it.
- The flag `--advisor-service` does not exist. The runner has no name for a
  service.
- The default advice command is `pasteless advise` (ADR 0017). The flag
  `--advice-command CMD` replaces the command (ADR 0016). It does not change the
  rule that a command runs.
- If the command gives no advice, the review has no advice (ADR 0016). This
  includes the case where `pasteless advise` finds no advisor. The review is then
  not auto-acceptable.

Which party reads the review depends on the command:

- With `pasteless advise`, the advisors of the keyring read it. The
  organization chooses them by inviting them (ADR 0017).
- With `--advice-command CMD`, the command and the service that it calls read it. The
  owner of the host chooses them. The owner can already read everything on the
  host, so this adds no new party.

An organization that does not want advisors does not invite one. The runner
then has no advice on any review, unless its own advice command gives it.

## Consequences
- The policy is simpler. It has no unverifiable promise.
- An admin cannot forbid `--advice-command CMD` on a host. The admin can only trust
  the owner of the host, as for the other flags of the runner (design 2.1).
- ADR 0009 changes: the field `advisor`, its narrowing, its limit of 64 and its
  default are removed. ADR 0009 has a note that points here. The test vectors of
  the policy are made again.
- ADR 0016 changes: the paragraph on the policy and `--advisor-service` is
  removed.
- ADR 0017 changes: the default command does not depend on the keyring, and the
  policy has no item for advisors. A later rule that limits the advisors for an
  environment is the open question "per-task trust" of ADR 0017.
- Until ADR 0017 is built, `pasteless advise` does not exist. A runner with no
  `--advice-command` has no advice command, and its reviews have no advice. `docs/todo.md`
  has a row for this.

Docs updated: `docs/design.md` sections 6.7 and 6.10; ADR 0009 (a note),
ADR 0016 and ADR 0017.

Note (2026-12-01): The rule is built. A runner started by `pasteless serve` always
has an advice command: `pasteless advise` by default (ADR 0017), or the command
of `--advice-command`. A runner that the approval UI starts has the default. With
no advisor in the keyring, `pasteless advise` ends with an error, and the review
has no advice. The record has the reason `no_advisor`.

Note (2026-12-05): ADR 0044 replaces the rule that every runner runs an advice command, and the default command `pasteless advise`. The policy still has no field `advisor`.
