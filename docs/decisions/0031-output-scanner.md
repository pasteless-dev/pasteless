# 0031. The output scanner: a copy of the engine of gitleaks
Status: accepted
Date: 2026-12-01

## Context
A command can print a secret that no secret file holds: a token in the environment, a key in a
log. Design 6.4 needs a scanner that knows the formats of many tokens. Gitleaks is a good one,
and it is MIT licensed. We tried three ways to use it:

- **Run the program.** It is another program to install on each runner, on macOS and Windows too.
- **Import the library.** It works, and it builds static. It adds 204 modules (a config library, a
  CLI, decoders for archives) and doubles the binary. Three of these modules had a vulnerability
  that our code could reach.
- **Copy the engine.** About 250 lines of Go, and no new module.

This repository follows the suckless view: little code, few options, no dependency that the
runner does not need.

## Decision
- The runner always scans `stdout` and `stderr`. There is no flag and no setting. A change of
  the rules is a change of the source.
- `internal/redact` copies the logic of `detectRule` of gitleaks. It has the default rules of
  gitleaks (`rules_gen.go`, generated) and the rules of Pasteless (`rules.go`). It leaves out what
  needs a file name or a commit, because the output of a command has none.
- The engine also decodes percent encoding, Unicode escapes, hex and base64, in place, up to 5
  passes, as gitleaks does, and runs the rules again on the result. A secret that a rule finds
  there is not in the text as it is, so the runner replaces the text that it comes from: the whole
  encoded part, and the plain text next to it that belongs to the secret.
- The runner replaces each secret that a rule finds with `[REDACTED]`, everywhere in the text,
  and sets the flag `redacted`. When the engine cannot check a stream, the runner withholds the
  output (design 6.4). The check of the values of the exposed files (ADR 0029) comes first.

### Keeping up with gitleaks
The copy is a snapshot of one version. This is how we know when it is old:
- `internal/redact/update.sh VERSION` makes `rules_gen.go` from that version. It stops with an
  error when the rules use a feature that the engine does not have, and a person decides what to do.
- A test compares the engine with gitleaks on a corpus. They must find the same secrets.
- The CI runs that test with gitleaks at the version of the copy. It also makes the copy again,
  and fails when the file differs.
- A weekly workflow does the same with the newest release. It fails when upstream has changed, or
  when the engine and gitleaks do not agree. The failure tells a person to run `update.sh`.

## Consequences
- A secret with a known format does not leave the runner, also when the command read it from the
  environment.
- The engine is our code, so its bugs are ours. The test against gitleaks limits the risk. The
  rules are always a little older than upstream.
- A scanner finds what looks like a secret. A password in a sentence is not found.
- A harmless value can get `[REDACTED]` (for example `PASS: test_login`). The agent sees the
  flag. The only fix is a change of the rules.
- The binary grows by 0.5 MiB. A scan of 16 KiB takes about 7 ms.

## Open questions
- **Rules that need a file name** (4 of 222): a later version can read the file name from the
  command.
- **False positives.** A file of allowed values waits until users ask.

Docs updated: `docs/design.md` sections 6.4 and 6.12; the todo.
