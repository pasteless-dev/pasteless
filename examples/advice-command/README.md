# Example advice command

`advice.py` is a small advice command for `pasteless serve` (ADR 0016). It uses
no model. It reads the facts that the runner computed, and it answers with
advice. Use it to see advice in a review and in the history, and as a start for
your own command.

## Run it

Start a runner with the command. The path has a slash, so the runner reads it
from its working directory:

```
pasteless serve --advice-command ./examples/advice-command/advice.py
```

The runner starts the command for each request that has a review. The approval
UI shows the advice as "from the command of the runner". The name in the advice
is text that the command gave, and the runner does not verify it.

To try the command without a runner, give it the example input:

```
./examples/advice-command/advice.py < testdata/advice-command/input.json
```

The output is one JSON object. `testdata/advice-command/output.json` is another
example of it.

## What it says

| The command | Recommendation | Mode |
|---|---|---|
| Only reads, declared `read` | accept, strong | correct, strong |
| Writes, declared `write` | accept, weak | correct, weak |
| Verbs above the declared mode | reject, strong | not correct, strong |
| The rules cannot classify it, or it is on the always-ask list | reject, weak | correct, weak |
| Declared `irreversible` | reject, weak | correct, weak |

A weak advice never makes a review auto-acceptable. Auto-accept needs a strong
accept, and it also needs the auto-accept check of the runner to pass (design
6.8 and 6.11).

## What it does not do

- It does not read the text of the command or the label. They are text that the
  agent wrote, and the agent can try to steer a model with them.
- It has no diff and no history. Version 0 gives none (ADR 0022, ADR 0023).
- It cannot tell if a change can be undone.

## Write your own

The contract is in ADR 0016. The command reads one JSON object on stdin and
writes one JSON object on stdout, at most 16 KiB. It must end in 30 seconds
(`--advice-timeout`). It must refuse an input `version` that it does not know.
It runs with an empty working directory and only `PATH` in its environment.
It sees no secret value.

A command that calls a model sends the content of the review to that model. You
must trust the model and the service that runs it.
