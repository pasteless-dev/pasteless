# 0022. No diff in version 0
Status: accepted
Date: 2026-11-30

## Context
Design 6.5 gives each review a diff: the change of the working directory since
the last approval. It needs a snapshot store for each environment, rules for
ignored files and links, a size limit, a blob for the text, and a check just
before the run. It is a large part of the runner.

The diff has two uses. It shows the approver what a command will run, for
example a script that the agent just wrote. It gives the advice command the same
view. It is also the way to notice that the directory changed after the review.

The decision is: version 0 does not build the diff. Design 6.5 stays as the plan for version 1 or later.

## Decision
- **The review has no diff.** The field `diff` stays in the review and is
  always `null` (design 4.7). There is no snapshot store, no diff base, no blob
  of a diff and no rejection `diff too large`.
- **The input of the advice command has no diff.** The field `diff` stays and is always
  `null` (ADR 0016). A command must accept a later value. Thus a later diff
  needs no new `version` of the input.
- **The check on the directory is only the check on commands.** Before the run,
  the runner makes a new review if a command ran after the review (design 6.2).
  It does not compare the files of the directory, because it has no snapshot.
- The design of the diff (design 6.5) stays as the plan for version 1 or later.

## Consequences
- **The approver does not see the files that a command runs.** This is the
  main cost. An agent can write a script, and a later command can run it. The
  approver sees the command only. This is the threat of design 3.4 item 10,
  and in version 0 it applies to every directory, not only to a directory that
  is not a git repository.
- **What still holds.** The verb rules never classify a script file: such a
  command is "unclassified", and it is never auto-acceptable (ADR 0014). A
  person decides on it, with the history as help. The advice command sees the command,
  the facts and the history (design 6.9).
- **What does not hold.** The text of design 3.3 item 6 says that a runner
  makes a new review when the directory changed. In version 0 it does so only
  when a command ran.
- A job for an advisor (ADR 0017) is smaller. It holds the history and not the
  diff. The question "the size of a job" in ADR 0021 stays, for a later diff.

## Open questions
- **When the diff comes back.** The order is: the snapshot store, the input of
  the advice command, then the review. The size of a job (ADR 0021) must be decided first.

Docs updated: `docs/design.md` sections 3.3, 3.4 and 6.5.

Note (2026-11-30): Version 0 offers auto-accept of `write` requests (design
6.11), also without a diff. Version 0 was a demonstration, and its users were
testers. They were told not to switch the approval UI to `write`.

Note (2026-12-06): The warning is gone. The diff shows the change since the last approval, so
it never showed what a write changes. A script is never auto-acceptable, with or without a
diff (ADR 0014). The advisor judges a write from the command alone, and a person can stop each
approval during the pause of 3 seconds.
