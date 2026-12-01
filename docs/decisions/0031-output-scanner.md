# 0031. The output scanner: gitleaks
Status: proposed
Date: 2026-12-01

## Context
Design 6.4 has two checks of the output. The first looks for the values of the secret files that
the request showed (ADR 0029). The second was a "redaction tool" that was not built. A command
can print a secret that no file of the list holds: a token in the process environment, a key in
a log, a password in the configuration of a tool. A scanner that knows the formats of many
tokens finds such values.

The sandbox project `ai-sandbox` has a filter that does this with gitleaks or betterleaks. It
runs the scanner, replaces the values that the scanner reports, and fails when it cannot check.
This ADR takes the same method.

## Decision
- After a command, the runner runs a **scanner** on the output. The scanner is `betterleaks`
  or else `gitleaks`, found in `PATH` when the runner starts. `--output-scanner PROGRAM` names
  another program that has the same options. `--output-scanner off` turns the check off.
  A name that does not exist is an error at the start.
- The runner scans `stdout` and `stderr` one after the other. It runs the scanner twice for
  each stream: with the rules of the scanner, and with the rules of Pasteless alone. Some
  versions hide the matches of a config that extends the default.
- The rules of Pasteless are in `internal/redact/rules.toml`. They find a value after a key
  such as `password` or `token`, a `Bearer` token, `IDENTIFIED BY '…'` and `user:password@` in
  a URL. A value of the key rule that is a boolean, a number or a path is not a secret.
- The scanner runs in an empty directory, with the environment `PATH` and `HOME` only. A
  `.gitleaks.toml` of the project, or the variable `GITLEAKS_CONFIG`, cannot turn the check off.
  The time limit of one run is 30 seconds.
- The runner **replaces** each value that the scanner reports, in every place where it is in the
  text, with `[REDACTED]`. It replaces the longest value first. The status gets the flag
  `redacted`, and `couldyou` prints `output redacted`.
- The runner **withholds** the output (status `withheld`, reason `the output could not be
  checked for secrets`) when the scanner cannot say that the output is clean: it fails, it
  does not finish in time, its report is not valid, or it reports a value that is not in the
  text as it is (a decoded one). The runner does not guess the place of such a value.
- The check of the values of the exposed files comes first. A value that it finds withholds the
  output with its own reason (ADR 0029). The scanner does not replace it.
- The review has a fact `enforcement / output scanner`. It names the scanner, or says `none`.
  The log of the runner has the names of the rules that found a value, and never a value.
- When there is no scanner, the runner starts, and says so in its log. The check of the values
  of the exposed files still works.

## Consequences
- A secret that has a known format does not leave the runner in the output of a command. This
  includes a token that the command read from the environment.
- A scanner finds what looks like a secret. A password in a sentence, or a value under a name
  that nobody thought of, is not found. The agent can also ask for the output again in an
  encoded form that the scanner does not decode. The design does not claim more than it does.
- A command that prints a harmless value that looks like a secret gets the text `[REDACTED]`.
  The agent sees the flag, and can ask for a command that prints less.
- A scanner that is slow, or that fails, makes the output of each command wait for the time
  limit, and then withholds it. The time limit is a constant.
- The runner needs no network for the scanner. The scanner is another program on the machine of
  the runner, and it is not part of this repository.
- The repository does not have gitleaks. A test with the real scanner runs where it is in `PATH`.
  The tests that use a script as a scanner always run.

## Open questions
- **A scanner in the CI.** The CI does not install gitleaks, so the test with the real scanner is
  skipped there. This needs a pinned version and a checked hash.
- **A scanner that is not in `PATH`.** A binary of the scanner can come with the release of
  Pasteless. This needs a decision on the license and on updates.
- **A value that is only in the text in an encoded form.** The runner withholds the output. A
  later version can look for the encoded form in the text.
- **The time limit and the size.** The limit of 30 seconds, and the lack of a limit on the size
  of the text that goes to the scanner, are first guesses.

Docs updated: `docs/design.md` sections 6.4 and 6.12 (the status table); the todo.
