# 0029. Secret files: what the request shows, and the check of the output
Status: accepted
Date: 2026-12-01

## Context
Design 6.4 hides the files that hold credentials from every command. A command sometimes needs
one of them, for example `kubectl` needs `~/.kube`. The request must be able to ask for it, the
approver must see what it asks for, and the runner must not send the value back to the agent.

## Decision
- **The request shows a hidden path by name.** `couldyou --unhide FILE` names it. The flag names
  the action. `--secret` was too easy to read as "this file is secret", which is the opposite. A
  name shows a hidden path when it is that path or inside it. A name inside a hidden directory
  shows the whole directory, because the sandbox cannot show one file of a directory that it
  hides.
- **The state of Pasteless is never shown.** A name that matches it is refused. A name that matches
  no hidden path changes nothing. In both cases the review says so.
- **The runner scans the project.** It looks in the working directory for the files of design 6.4
  (`.env`, `*.tfvars`, `terraform.tfstate*`, and others), with fixed limits on depth and on the
  number of entries, and it hides what it finds. When a limit stops the scan, the review says so.
- **The review says which secrets the command sees.** The advice command gets the names. A request
  that shows a secret can be auto-accepted: the advice judges if the command fits the reason.
- **The runner checks the output.** Before the command runs, it reads the values of the files that
  it will show, and it keeps those of 8 characters or more. After the run, it looks for each value in
  `stdout` and `stderr`: as it is, URL-encoded, and inside base64. When it finds one, the status is
  `withheld`. The status has the exit code and no output. The reason does not say which value or
  which file.

## Consequences
- The check protects the output of the command, and only that. A command that sees a secret can
  still send it over the network, write it to a file, or encode it in a way that the check does not
  know. The approver decides with the command, the reason and the advice in front of them.
- The check can withhold an output that is not secret. A value such as `localhost` in a `.env`
  file is a value, and the output of `grep HOST .env` has it. The agent can ask again with a command
  that does not print the file.
- A command that reads a secret but prints nothing of it works, as `grep -c '^DB_PASSWORD=' .env`
  does.
- The scan of the project costs a walk of the working directory at each review and each run.
- The scanner that finds other secrets in the output is ADR 0031.

## Open questions
- **Secrets that are not in a file.** The variables of the process environment are not hidden
  (design 6.4), and the check does not know their values.
- **A file that changes during the run.** The check uses the values from before the run.
- **Other encodings.** The check knows URL encoding and base64, and not hex.
- **The limits** of the scan and of the check are a first choice.

Docs updated: `docs/design.md` sections 4.7, 6.1 and 6.4 (the flag and the field `unhide`); ADR
0005, 0012 and 0016 (the name of the field and of the flag); the todo.
