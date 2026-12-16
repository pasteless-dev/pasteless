# 0056. The output check replaces the values of exposed files
Status: accepted
Date: 2026-12-16

## Context
ADR 0029 withholds the whole output when it has a value of an exposed file.
This failed in practice. A request that showed
`~/.password-store/code/ansible-vault.gpg` showed the whole directory, because
the sandbox cannot show one file of a directory (ADR 0029). The check read the
first 100 files, and these were files of `.git`: sample hooks, the
configuration and the logs. Words of 8 characters or more from these files,
such as `directory`, are values. They appear in the output of an ordinary
command, and the runner withheld the output of a dry run of `ansible`. The
agent got no output, and a second request without one of the three names
changed nothing.

Two things are wrong. The check reads files that hold no secret. And it drops
the whole output for one value, when the scanner of ADR 0031 already replaces a
single secret and keeps the rest.

## Decision
- **The check does not read the noise of `.git`.** When it reads an exposed
  directory, it skips `objects`, `hooks`, `logs` and the files `index` and
  `description` of each directory `.git`. It reads the other files of `.git`,
  such as `config`, because a remote URL can hold a credential. A request that
  names a skipped path is read as before.
- **The runner replaces the value, and does not withhold the output.** For each
  value of an exposed file that it finds in `stdout` or `stderr`, the runner
  writes `[REDACTED]` in its place, everywhere in the text. The status is
  `done` and has the flag `redacted`. The runner finds the value in the same
  forms as before: as it is, URL-encoded, and inside base64 text. For a base64
  text that holds a value, the runner replaces the whole text. When two values
  overlap, the runner replaces the longer one first.
- **The status `withheld` stays for one case.** The runner still withholds the
  output when the engine cannot say that a stream is clean (ADR 0031). The
  reason of `withheld` is then always that the output could not be checked.
- **The order and the limits do not change.** The check of the exposed values
  runs first, and the scanner of ADR 0031 runs on the result. The limits on the
  files, the size and the number of values stay as they are.

This supersedes the part of ADR 0029 that says the status is `withheld` when
the output has a value of an exposed file. The rest of ADR 0029 stays.

## Consequences
- A value that is not secret costs one word in the output, and no longer the
  whole output. The agent sees `[REDACTED]` and the flag `redacted`, and it can
  use the rest.
- The check detects the same values as before. The output is not less safe than
  with `withheld`. The agent still learns that the value exists, and it did
  before.
- A value that sits inside a longer word makes `[REDACTED]` appear inside that
  word.
- A command can still send a value over the network, write it to a file, or
  encode it in a way that the check does not know (ADR 0029). This does not
  change.
- The check of a directory such as `~/.password-store` finds the values of the
  files that are text, and not the plain text that `gpg` makes from an
  encrypted file. The approver decides with the command, the reason and the
  advice in front of them.
- The output check does not look for a secret that is in `objects`, `hooks`,
  `logs`, `index` or `description`. The objects are compressed, so the check
  never found a secret there. The scanner of ADR 0031 still looks at the
  output.
- The code changes by about 40 lines: a function that replaces, and a branch in
  the runner that no longer withholds.

Docs updated: `docs/design.md` sections 4.7 (threat 6), 6.4 (item 4) and the
table of the statuses. ADR 0012 and ADR 0029 are not rewritten: this ADR
supersedes the part of them that says that a value of an exposed file gives the
status `withheld`.
