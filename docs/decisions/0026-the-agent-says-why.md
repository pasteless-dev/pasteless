# 0026. The agent says why: `--why`
Status: accepted
Date: 2026-12-01

## Context
The request has an optional field `label`: a short text of the agent about the
request, at most 64 characters (design 4.7). The review did not carry it, so
the approval UI could not show it. The name "label" is also general: it does not
say what the text is for.

An approver sees a command. The command says what runs. It does not say why the
agent wants it. The agent knows, and a person who decides can use it. The advice
command can use it too: it can check that the command fits the reason.

## Decision
- The field `label` is now `why`. It says why the agent needs the command, in the
  words of the agent. It is optional, and it has at most 128 characters, with no
  control characters.
- `couldyou` has the option `--why TEXT`. `--label` is removed, with no alias.
  `--why` is for a command, as `--read` is.
- The instructions for the agent (`couldyou --help`, and the paragraph that
  `couldyou --join` prints) tell it to say why, in one short sentence. They say
  that a command with a reason is easier to approve. They do not force it: an agent
  that has nothing to say can send the command alone.
- The review carries `why`, an empty text when the agent gave none. The runner
  copies it from the request and signs it with the rest of the review.
- The approval UI shows it under the requester, in quotes, after the words
  `Agent says:`. The words and the quotes say whose text it is. Pasteless does not
  check it. When the agent gave no reason, the UI says `Agent gave no reason.`
- The history record keeps `why` (design 4.7). After an incident, a reader needs to
  see what led to the command, and the reason that the agent gave is part of it.
- The advice command gets it in the field `why` of its input (ADR 0016), an empty
  text when there is none. An advice command is expected to compare the command with
  the reason. When they do not match, for example when the command does more than
  the reason needs, it lowers its advice, for example to `reject`, and says what does
  not match in the explanation. The reason is text of the agent, like the command, so
  the advice command can be steered by it. A good reason must never make a risky
  command look safe.

## Consequences
- A command with no reason still runs, after the person decides. The missing line
  is a small signal for the person, and it costs the agent nothing to give a
  reason.
- Pasteless itself does not read the text. The advice command does: it compares
  the command with the stated intent, and it changes its advice when they do not
  match. A reason that is empty or vague, such as "needed", gives it little to
  compare.
- The reason is part of the review, so it is encrypted for the devices, as the
  command is. pasteless.dev and the relay do not see it.
- A runner that gets a request from an old client accepts it. No release has the
  old format.
- The record gets up to 128 more characters of text of the agent. The record is
  sealed for its readers (design 6.9), so the text is not more exposed than the
  command is.
- The reason is not required, and this is decided. A command that needs no
  justification, such as `ls`, would get noise: an agent would write a reason that
  says nothing, only to pass the rule. The advice command and the missing line
  `Agent gave no reason.` are the answer to a missing reason.

Docs updated: `docs/design.md` sections 3.3, 4.7 (also the record), 4.11, 6.1, 6.7
and 6.9; ADR 0005 and ADR 0020 (a note), ADR 0016 and ADR 0023 (the name of the
field), ADR 0025.
