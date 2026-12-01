# 0020. Advice, and what the history record keeps about it
Status: accepted
Date: 2026-11-30

## Context
Every runner runs an advice command (ADR 0019), and the advice command runs in the
runner, not in an approval UI. The reason is the log. The runner signs the
review with the advice inside, and the runner writes the history record. Thus
the log of the runner can show, for each request, if the advice was followed
or ignored. The log can then be used later to find out how good the advice is.

Two things are not good enough today:

- **The word "verdict".** A verdict ends a case. The advice command decides nothing:
  a person or the auto-accept rule follows its opinion, or ignores it.
- **The record.** It has a field `verdict`, and the runner writes `"none"` in
  it every time. The record does not say what the advice was, or why there is
  none.

## Decision

### The word
- What the advice command or an advisor says is the **advice**. The glossary of design 1 says so.
- The advice has a **recommendation**: `accept` or `reject`. This is the value
  that the output of the advice command had in the field `verdict` (ADR 0016).
  The field is now `recommendation`.
- The field `advisor` of the review is now `advice`. It is `null` when there is
  no advice. The field `origin` stays next to it (ADR 0016).
- In ADR 0017, the job message has the type `advice_request`, and the answer of
  an advisor has the type `advice`.
- The command is still `pasteless advise`, and the flag is `--advice-command`
  An advisor is a machine of the organization that gives advice (ADR 0017).

ADR 0016 and ADR 0019 use the new word now. They are changed, because ADR 0016
defines the public format of the advice command, and no release has this
format.

### The record
The field `verdict` of the history record is replaced by two fields:

- `advice`: the advice of the review that the decision used, or `null`. It has
  `name`, `recommendation`, `strength`, `mode_correct`, `mode_strength` and
  `origin`. It does not have the explanation. The review that the record names
  has it.
- `no_advice`: `""` when `advice` is not `null`. Else it is the reason:
  - `no_advisor`: the advice command asked the advisors, and no advisor can give
    advice (ADR 0017);
  - `failed`: the command did not start, or ended with an error;
  - `timeout`: the command did not end in time (ADR 0016);
  - `bad_output`: the output is not valid advice, or is more than 16 KiB;
  - `no_review`: the request ended with no review. Example: the verb rules
    rejected it, or no approver exists, or a user declined it while the
    advice command ran.

Every record has exactly one of the two. A record that has both, or neither, is
not valid. The runner writes a line in its log for each case where there is no
advice, with the error of the command.

### What the log shows and does not show
- A person who approves a review with a strong `reject`, or declines one with a
  strong `accept`, ignored the advice. The record has the advice and the status,
  so the comparison needs nothing else.
- The auto-accept rule follows the advice by definition: it approves only a
  strong `accept` (design 6.11). The record cannot tell an automatic approval
  from an approval of a person, because the decision looks the same. A study of
  the advice must not count automatic approvals as proof that the advice is
  good. The advice caused those decisions.
- Agreement is not quality. The record has the exit code. Whether a command
  later turned out to be wrong is not in the record.

## Consequences
- This is a change of the format of the record and of the review. No release
  has the old format, so there is no compatibility rule.
- The code, the tests, `testdata/advice-command/` and `docs/design.md` use the new
  words. pasteless.dev does not see the advice: the runner seals reviews and
  records for their readers (design 4.10).
- The history that the advice command reads (design 6.9) gets the advice of earlier
  requests. This can help it, and it can also let a wrong advice steer a later
  one. ADR 0016 does not decide this.

## Open questions
- **A renewed review.** A request can have several reviews, for example after
  an expiry. The record has the advice of the last one. Earlier advice is not
  in the log. Do we need it?
- **Outcome.** Which later facts show that a command was good or bad, for
  example an undo, or a second command that reverts the first? The log needs
  such a fact to measure quality, and not only agreement.

Docs updated: `docs/design.md` (the glossary, section 4.7 with the record,
and every place that said "verdict"); ADR 0016; ADR 0017; ADR 0018; ADR 0019.

Note (2026-12-01): The reason `no_command` does not exist. Every runner has an
advice command (ADR 0019), so the case cannot happen. The reason `no_advisor` is
the case where the advice command asks the advisors and none can answer (ADR
0017).

Note (2026-12-01): ADR 0026 adds the field `why` to the record: what the agent said about why it needed the command.
