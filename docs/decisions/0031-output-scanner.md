# 0031. The output scanner: a copy of the engine of gitleaks
Status: proposed
Date: 2026-12-01

## Context
Design 6.4 has two checks of the output. The first looks for the values of the secret files that
the request showed (ADR 0029). The second finds other secrets: a token in the process
environment, a key in a log, a password in the configuration of a tool. A scanner that knows the
formats of many tokens finds such values.

Gitleaks is a good scanner, and its rules are MIT licensed. We looked at three ways to use it:

| Way | Result |
|---|---|
| Run the program `gitleaks` | Another program to install on each runner. It is a barrier on macOS and Windows. |
| Import the library | It works and it builds static for all targets. It adds 204 modules to the graph (a config library, a CLI, and decoders for archives that we never use) and doubles the binary (12 MiB for the library alone, against 9 MiB for Pasteless). Three modules had a vulnerability that our code could reach. |
| Copy the engine | A few hundred lines of Go. No new module in the runner. |

This repository follows the suckless view: little code, few options, no dependency that
the runner does not need. So it copies the engine.

## Decision
- The runner always scans the output. There is no flag and no setting that turns it off or names
  another program. A change of the rules is a change of the source.
- The package `internal/redact` is the engine. A rule has a regular expression, a capture group
  that holds the secret, keywords, a minimum entropy and allowlists, as in gitleaks. The engine
  follows the function that checks a rule in gitleaks: a rule with keywords runs only on a text
  that has one of them; the group is taken when the expression runs again on the match; a secret
  that has less entropy than the rule asks is not a finding; an allowlist can allow it by a regular
  expression (on the secret, on the match or on the line) or by a stop word, with `OR` or `AND`.
- The rules are two lists:
  - `rules_gen.go` is the default rules of gitleaks. It is generated, and a person does not edit it.
    The file says which version of gitleaks it copies. The license of gitleaks is in
    `internal/redact/LICENSE-gitleaks`.
  - `rules.go` is the rules of Pasteless: a value after a key such as `password` or `token`
    (not a boolean, a number, a path or a variable), a `Bearer` token, `IDENTIFIED BY '…'` and
    `user:password@` in a URL.
- The engine leaves out what needs a file name or a commit: the rules that have a `path` (4 of 222),
  the rules for a path only (1), and the allowlists by path or by commit. The output of a command
  has no file name.
- The runner scans `stdout` and `stderr` one after the other. It replaces each value that a rule
  finds with `[REDACTED]`, in every place where the value is in the text, the longest first. The
  status gets the flag `redacted`, and `couldyou` prints `output redacted`.
- The runner **withholds** the output (status `withheld`, reason `the output could not be checked
  for secrets`) when the engine cannot say that the output is clean. This is the case when a
  stream is longer than 1 MiB. The sandbox keeps 16 KiB for each stream, so a command cannot
  reach this limit. A rule that does not compile is a mistake of the source, and a test finds it.
- The check of the values of the exposed files comes first. A value that it finds withholds the
  output with its own reason (ADR 0029).
- The log of the runner has the names of the rules that found a value, and never a value.

### Keeping up with gitleaks
The copy is a snapshot of one version of gitleaks. Gitleaks adds and changes rules often, so the
copy must follow it. This part says how.

- **Update the copy.** `internal/redact/update.sh VERSION` downloads the file `gitleaks.toml` and
  the license of that version. It runs the generator, and it writes `rules_gen.go`. The generator is
  the Go program in `internal/redact/gen`. It is a separate Go module, so that the runner has no
  TOML parser. A person runs `update.sh` and reads the diff.
- **The generator never skips a rule silently.** It stops with an error when the file of gitleaks
  uses a feature that the engine does not have: a composite rule (`required`), a global allowlist
  of another form, or an unknown condition. `update.sh` then stops too. The maintainer must
  choose: add the feature to the engine, leave the rule out on purpose (and write this in the
  generator), or stay on the old version.
- **The engine and gitleaks must agree.** A test runs the engine, with the rules of gitleaks alone,
  and gitleaks itself, on a corpus of fake outputs of tools. They must find the same secrets. The
  test runs where `REDACT_ORACLE=1` is set.
- **The CI checks the copy that the repository has.** It installs gitleaks at the version of
  `rules_gen.go` and runs that test. It also runs `update.sh` for the same version, and it fails when
  the result differs from the file in the repository.
- **A weekly workflow checks the newest gitleaks.** It runs `update.sh` for the newest release of
  gitleaks, and it runs the test with that release. It fails in three cases: upstream has new or
  changed rules, the generator meets a feature that the engine does not have, or the engine and
  gitleaks do not agree any more. The failure is the signal to update the copy.

## Consequences
- A secret that has a known format does not leave the runner in the output of a command. This
  includes a token that the command read from the environment.
- The engine is code of this repository. A bug in it is our bug. The oracle test limits the risk.
- The rules are a snapshot. Between two updates, the rules of the newest gitleaks are missing.
- A scanner finds what looks like a secret. A password in a sentence, or a value under a name that
  nobody thought of, is not found. A test lists the known miss. The design does not claim more.
- A command that prints a harmless value that looks like a secret gets the text `[REDACTED]`. The
  agent sees the flag, and can ask for a command that prints less. A user who gets many false
  positives has no setting: the fix is a change of the rules.
- The runner needs no other program and no network. The binary grows by 0.5 MiB, from 9.1 to 9.6 MiB.
  A scan of 16 KiB takes about 7 ms.

## Open questions
- **Decoded text.** Gitleaks decodes base64, hex and percent-encoded text, and scans the result.
  The engine does not. An agent can ask for the output in an encoded form. The check of the exposed
  files (ADR 0029) decodes base64, and it works for those values only.
- **A rule that the engine skips.** The 4 rules with a `path` need a file name. A later version
  can read the name of a file from the command, for example `cat id_rsa`.
- **False positives.** `PASS: test_login` matches the rule for a key and a value. A file of
  allowed values, or a rule change, is a later decision, when users ask.

Docs updated: `docs/design.md` sections 6.4 and 6.12 (the status table); the todo.
