# 0023. No history for the advice command in version 0
Status: accepted
Date: 2026-11-30

## Context
Design 6.9 says that the advice command gets the last records of its environment and
of the other environments that the runner can read. The design does not say
how many records, how long each is, or whether the records of other
environments go to the model. These choices decide what a model reads, and
what an advisor (ADR 0017) can see of the past of a user. They also need the
size limit of a job (ADR 0021).

The decision is: do it right later, and not half now.

## Decision
- **In version 0 the advice command gets no history.** The field `history` of the
  input of the advice command is always `[]` (ADR 0016). A command must accept a later
  value. A later history needs no new `version` of the input.
- **The field `history` of the review stays `null`** (design 4.7).
- **The runner still writes the history records.** Nothing changes for the
  audit, for the check before a run (design 6.2), or for the freshness of
  keyrings (design 5.13). Only the use by the advice command waits.
- Design 6.9 stays as the plan for a later version.

## Consequences
- **In version 0 the advice command sees the command, the mode, the secret names, the
  exposures, the facts and the reason (`why`).** It has no diff (ADR 0022) and no
  history. It cannot see a pattern across requests.
- **Two threats lose their only help.** Design 3.4 item 6 (an oracle attack
  on a secret, one character for each request) said that only an advice command,
  with the history, can see the pattern. Item 10 (plant now, run later) said
  that only the history helps. In version 0 nothing helps. A person decides on
  these cases, and the auto-accept check never approves an unclassified
  command (ADR 0014).
- The input to an advisor (ADR 0017) is small. The size of a job (ADR 0021) is a
  question for a later version only.

## Open questions
- **What the history must be.** Which records, how many, in which form (the full
  record or one short line), and whether the records of other environments
  go to the advice command. A model that reads the records of `prod` is a privacy
  choice. This needs its own ADR, with the size of a job.

Docs updated: `docs/design.md` sections 3.4 and 6.9.
