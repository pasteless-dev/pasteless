# 0029. Secret files: what the request shows, and the check of the output
Status: proposed
Date: 2026-12-01

## Context
Design 6.4 hides the files that hold credentials from every command, and lets a request show
the ones that it needs (`couldyou --secret FILE`). It also says that the runner looks in the
output for the values of the files that it showed. Until now, the runner rejected each request
that had `--secret`, hid the default list, and did not scan the project. The names of the
project files (`.env`, `*.tfvars`) were known, and no code looked for them.

## Decision

### The request shows a hidden path by name
- A request names a path with `--secret`. `~` is the home directory of the runner, a relative
  path starts in the working directory of the runner, and `ssh-agent` is the socket of the
  agent of the SSH keys.
- A name shows a hidden path when it is that path, or inside it. A name inside a hidden
  directory shows the whole directory: the sandbox cannot show one file of a directory that
  it hides. `--secret ~/.kube/config` shows `~/.kube`.
- A name that matches no hidden path changes nothing. The review says so.
- The state of Pasteless (the data directory, the directory of the sockets, the directory of
  the requester) is never shown. A name that matches it is refused, and the review says so.
- The runner no longer rejects a request that has secrets.

### The runner scans the project
At each review and at each run, the runner looks in the working directory and below it for
the files of design 6.4 (`.env`, `.env.*` except the examples, `.envrc`, `*.tfvars`,
`*.tfvars.json`, `terraform.tfstate*`). It goes at most 6 directories deep, looks at at most
20,000 entries, skips `.git` and `node_modules`, and does not follow a link. It hides the files
that it finds. When a limit stops the scan, the review has the fact `secret scan`: a file that
the scan did not see is not hidden.

### The review says which secrets the command sees
The fact `secret files` says `exposed: .env, ~/.kube. The others are hidden`, or `none
exposed; the files of the list and of the project are hidden`. It also lists the names that
matched no hidden path and the names that were refused. The advice command gets the names in
`secrets`, as before. A request that exposes a secret can be auto-accepted (design 6.4): the
advice judges if the command fits the reason.

### The runner checks the output
Before the command runs, the runner reads the files that it will show: each file, and the
files of a shown directory (at most 100 files, 1 MiB each). It takes these values from them:
each line, the text after the first `=` or `:`, and each word of that text. A word is a text
between spaces and the signs `= : , ; " ' < > ( ) { } [ ] @ / ? &`. The name of a variable is
not a value. A value has at least 8 characters, and the runner keeps at most 2000 of them.
A comment line is not read.

After the run, it looks in the standard output and in the standard error for each value:

- as it is;
- URL-encoded (`QueryEscape` and `PathEscape`);
- inside base64 text. The runner finds the base64 texts of the output (16 characters or more),
  decodes them with the standard and the URL alphabets, and with the four starting points of a
  group, and looks for the value in the result.

If it finds a value, the status is `withheld`, with the reason `the output has a value of a
secret file`. The command ran, so the status has the exit code, and it has no output. The
reason does not say which value or which file. The history record has the status and the size
of the output.

## Consequences
- The check protects the output of the command, and only that. A command that can see a secret
  can still send it over the network (the network is not closed), write it to a file, or
  encode it in a way that the check does not know. The approver decides with the command, the
  reason and the advice in front of them.
- The check can withhold an output that is not secret. A value such as `localhost` in a `.env`
  file is a value, and the output of `grep HOST .env` has it. This is the safe error, and the
  agent can ask again with a command that does not print the file.
- A command that reads a secret but prints nothing of it works, as `grep -c '^DB_PASSWORD='
  .env` does.
- The scan costs a walk of at most 20,000 entries at each review and each run.
- Gitleaks, as a second tool that removes other secrets from the output (design 6.4, step 5),
  is not part of this ADR.

## Open questions
- **Which secrets are not in a file.** Variables of the process environment are not hidden
  (design 6.4). The values of the environment are not in the check.
- **Hex and other encodings.** The check knows URL encoding and base64.
- **A file that changes during the run.** The check uses the values from before the run.
- **The limits** (6 directories, 20,000 entries, 100 files, 8 characters, 2000 values) are a
  first choice.

Docs updated: `docs/design.md` section 6.4; the todo.
