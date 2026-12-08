# 0037. A new environment gets a generated name, not the directory
Status: superseded by 0048
Date: 2026-12-03

## Context
When the user gives no name, `pasteless` and `pasteless serve` made the name from the
user, the host and the directory, for example `chmd@laptop:code/b`. The name looked
like a place. But the name is the identity of the environment: the keyrings, the
policies and the reviews use it. The directory is only where the runner runs now, and
an admin can start the same name in another directory (design 2.1). A name that shows a
directory makes the user believe that the name always matches where the runner runs.
It also makes a new environment, with a new key, for each new directory. This is wrong
for a directory that is new at each start, for example `/tmp/tmp.dfljhu2u`.

## Decision
- When the user gives no name, the runner that starts in a directory is:
  1. the runner that started last in this directory, if there is one (ADR 0036); or
  2. a new environment with a generated name.
- The generated name is the user, the host and 6 random hexadecimal digits, for
  example `chmd@laptop-3f9a1c`. It has no directory.
- The first rule keeps a person who starts `pasteless` in the same directory in the
  same environment. Without it, each start would make a new environment.
- `pasteless` shows the name before it starts the runner, and asks the user (design
  2.1, rule 2). The question has no default.
- The working directory of each start stays a fact of the review (design 6.6). A name
  that the user gives is not changed.

## Consequences
- A name no longer says where the runner runs. The approver sees the directory in the
  review, as a fact.
- The first rule can reuse a name that the user gave. If `prod` started last in the
  current directory, `pasteless` offers `prod`. The question shows the name, so the
  user sees it.
- If two runners started last in the same directory, the first one in the order of the
  names is offered. The user can decline and pick another.
- The cost is a random name that is harder to read than a path. We reject two other
  options:
  - Keep the directory in the name. This is the problem that this ADR removes.
  - Ask the user for a name at each first start. This adds a question that most users
    cannot answer well.
- Later: a name with 6 hexadecimal digits may be hard to recognize in a review. A short
  word list could replace the digits.

Docs updated: `docs/design.md` (section 1 and sections 2.1, 5.9).

Note (2026-12-03): the UI no longer asks a question before it starts a runner. It shows `No runner is online. Press s to start one in DIR.` and starts the runner on the key `s`. The name is generated as this ADR says. Design 2.1 has the text.
