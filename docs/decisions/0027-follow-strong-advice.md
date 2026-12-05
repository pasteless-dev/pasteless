# 0027. Follow strong advice
Status: accepted
Date: 2026-12-01

## Context
Design 6.11 has auto-accept as a setting of the approval UI, and an automatic decline
of a request whose declaration the advice judges wrong. The user asked for two things:
to change the setting without a settings screen, and to see the setting at all times.
A cycle of levels has a problem: to go from "accept reads" to "never", the user would
pass through a level with more rights.

## Decision

### Four levels, for each runner
The approval UI follows a **strong** advice, and only a strong one. The level is a
setting of each runner. Each level has its own key:

| Key | Level | The UI does this |
|---|---|---|
| `0` | off | Nothing. Every review waits for the user. |
| `1` | deny | It declines a review when the advice is a strong `reject`, or when the advice judges the declared mode wrong with a strong judgment. Any mode. |
| `2` | deny, accept read-only | Also, it approves a `read` review when the advice is a strong `accept`. |
| `3` | deny, accept read and write | Also, it approves a `write` review in the same way. |

Each level includes the ones before it. There is no level that accepts and does not deny.
Going to a lower level is one key, from any level. `0` is always safe, also with Caps
Lock.

### The start level is `1`
When the UI starts, each runner is at level 1: deny. A level stays for the whole run of the
UI, for every request. It is not kept when the UI stops: a UI that starts again starts at 1
again. A decline never makes a command run, so this level
cannot do harm that a person did not already accept by running the UI. Raising the level
is something that the user does in the session.

### What an approval needs
An approval needs all of these: the advice is `accept` and strong, the mode is judged
correct with no doubt (a strong judgment), the review says `Auto-accept: possible` (the
facts of the runner allow it, design 6.8), the review has not expired, and the level
allows the mode. A request declared `irreversible` is never approved by the UI. A weak
advice, or no advice, always waits for the user.

### The pause before an approval
The UI does not approve at once. It waits 3 seconds, and it says so on the line under the
header: `Approving demo:7 in 3 s — press space to decide yourself (any key works)`. Any
key stops the approval, and the review stays on the screen for the user. The key is
shown as "space" because the user should not have to choose a key to stop it. A key
that has its own work (`a`, `d`) also does it. `0` also turns the level off.

A decline has no pause: it cannot make a command run.

### Each level is one key press
Level 3 approves writes, and this version has no diff (ADR 0022): the advice cannot see
what a write changes. The key `3` still turns it on with one press. It shows a warning on
the notice line, and the pause before each approval is the second chance: a key stops it.
The line under the header is in reverse video at this level, so the setting is easy to see.

Note (2026-12-06): The warning is gone (ADR 0022, Note). The rest of this section stays.

### What the screen shows
- The header says which runner is on the screen, and where it is among the others:
  `runner demo, 1 of 2 · tab: next`. When another review waits, it says so: `· n: prod has
  a review`. When another runner is at level 2 or 3, the end of the header says so, in a
  different color: `prod accepts reads`. Nothing is shown about the runners that are at 0
  or 1.
- The line under the header always shows the level of the runner on the screen, and only
  that one: `Follow strong advice: deny always, accept read-only   [0 off  1 deny  2 +read
  3 +write]`. It does not repeat the name of the runner: the header and the banner say it.
  A level that accepts is in reverse video. Off is dim.
- A review that the UI does not decide has a line `Auto: waits for you — REASON`: the
  advice is weak, there is no advice, the request is irreversible, a fact blocks it, or
  the level does not allow the mode.
- A decision by the UI shows on the notice line for 8 seconds. `l` shows the log of the
  decisions by advice in this session, with the time, the command, the advice and the
  name of the model.
- `tab` and `shift+tab` go through the runners that are online or that have a review. `n`
  and `p` go through the reviews that wait, of any runner. A review of another runner does
  not take the screen when it arrives. The keys 0 to 3 always change the runner on the
  screen.
- A runner that has no review shows `Nothing is waiting on demo.` and the last decision:
  `Last: demo:2 approved by advice, 4 s ago`.

### Where it works
Only the TUI follows advice. The plain text UI does not, and it need not: it is for
debugging, for tests and for pipes. The UI must run: nothing is automatic when it is closed.

### The record does not say how a decision was taken
A decision of the UI looks the same as a decision of a person, and the record does not
claim anything about how a decision was taken. This is on purpose. The keys of the UI are
in the direct control of the user, so the user can lie about the settings. A program of a
third party can read the screen of a genuine UI and press the keys of the user, and it can
decide without the hints of the runner (`auto_acceptable`, design 7.20). A mark in the
decision would be a claim that nobody can verify, and a reader could trust it by mistake.

## Consequences
- Design 6.11 changes. The two settings of the old text, auto-accept and auto-decline,
  are one scale. The decline of a strong wrong mode is now part of level 1, and it is off
  at level 0. The old text declined it always.
- The runner cannot tell a decision by the UI from a decision of a person (design 6.11).
  The history record shows the advice and the status, but not how the decision was taken.
  The log of the UI is the only trace of an automatic decision, and it is in memory.
- A study of the advice (ADR 0020) must not count an approval that follows a strong
  `accept` as proof that the advice is good: the advice can have caused the approval.
  The record cannot separate the two, and it will not.
- A person who is away while the UI runs at level 2 or 3 lets the advice approve
  commands. The reverse-video line is the protection. The UI cannot know if a person is
  there.
- The level is per runner, so a runner that is on `prod` does not follow a model because
  `demo` does.

## Open questions
- **A kept level.** The levels are not kept between two runs of the UI. A user may want
  level 2 for `demo` always. This waits until users ask for it.
- **The length of the pause.** 3 seconds is a first guess. It should probably be a setting
  of the user.
- **The place of the line "Auto:".** It is at the end of the review, and a long review
  scrolls it out of view. The line under the header has the countdown, so the
  approval itself is visible.

Docs updated: `docs/design.md` section 6.11 and section 6.1 (the keys); ADR 0025 has a note.

Note (2026-12-04): The start level is `off`, not `1`. This is a choice about how the UI works, and it is not an ADR (`CLAUDE.md`, section Rules): design 6.11 decides it, and the section "The start level is `1`" above does not apply.

Note (2026-12-04): The keys `+` and `-` replace the keys `0` to `3`. They move the level one step. The line of the level is above the line of the keys, and its text is `RUNNER · Auto-follow advice: LEVEL   cycle with +/-`. Design 6.11 has the levels and the text.
