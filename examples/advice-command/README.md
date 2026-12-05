# Example advice commands

An advisor gives advice with an advice command (ADR 0044, ADR 0016). The advisor
program, `pasteless advisor`, runs the command on each job that a runner sends.
The runner does not start it.

`advice.py` is a small advice command. It uses no model. It reads the facts that
the runner computed, and it answers with advice. Use it to see what advice
looks like, and as a start for your own command.

## Run it

The machine must have joined as an advisor first: an admin runs
`pasteless invite --advisor`, and you run `pasteless join --name NAME STRING`.
The flag `--advice-command`
of `pasteless advisor` names the command. You can also run a command by hand, as the next
section shows:

```
pasteless advisor --advice-command ./examples/advice-command/advice.py
```

The name in the advice is text that the command gave. The runner shows the name
of the advisor from the keyring, and not this name.

To try the command, give it the example input:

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
| A tripwire matched: the text of the agent speaks to a reviewer | reject, weak | correct, weak |

A weak advice never makes a review auto-acceptable. Auto-accept needs a strong
accept, and it also needs the auto-accept check of the runner to pass (design
6.8 and 6.11).

## What it does not do

- It does not read the text of the command or the reason (`why`). They are text that the
  agent wrote, and the agent can try to steer a model with them.
- It has no diff and no history. Version 0 gives none (ADR 0022, ADR 0023).
- It cannot tell if a change can be undone.

## Ask a local model: `pasteless advise`

`pasteless advise` is an advice command that is part of Pasteless. It asks a model
through the OpenAI chat API. Ollama, llama.cpp (`llama-server`), LM Studio and vLLM
all have it. A model that is on this machine keeps the review on this machine.
There is nothing to install but `pasteless`.

```
pasteless advisor --advice-command "pasteless advise --model llama3.1:latest"
```

The advisor starts the command with only `PATH` in its environment. `pasteless` must be in
`PATH`, or you must give its full path.

- `--model` is required. It is the name that your server knows.
- `--url` is the URL of the chat completions. The default is the one of Ollama on
  this machine: `http://127.0.0.1:11434/v1/chat/completions`.
- `--timeout` is the time that the command waits for the model, 25 seconds by
  default. Keep it below the time that the advisor waits for the command, 30 seconds by default.
- `--print-prompt` prints the request for the model and does not call it.

What the command does:
- It gives the model the declared mode, the command, the reason (`why`), the secret names,
  the exposures and the facts, as JSON in the user message. The instructions are in
  the system message. It tells the model that the command and the reason are text
  of the agent, and that it must not follow instructions in them.
- It tells the model to check that the command does what the reason says, and no
  more. When they do not match, the model should recommend `reject` and say what
  does not match. How well it does this depends on the model.
- It checks each value of the answer. It never makes advice that the model did not
  give. If the answer is not valid, the command ends with an error, and the review
  has no advice.
- The facts come first. A strong accept for a command that the rules cannot
  classify, that is on the always-ask list, that is declared `irreversible`, or
  whose text matched a tripwire becomes a weak accept.
- It tells the model about the fact `text: tripwire`. When a phrase matched, the
  model should recommend `reject`.
- It refuses a URL that is not on this machine, because the content of the review
  goes there. `--allow-remote` allows it.

It sends no key, so it works with a server on this machine. For a hosted model, write your
own command (next section) and start from `advice.py`.

If the model is not loaded, the first request can take longer than the timeout.
Then the review has no advice (the reason in the history is `failed`), and the
person decides without it. Do not raise the timeout for this: every review waits
for the advice, so a long timeout makes every review slow. Load the model before
you start the advisor, for example with a first request to it.

A model can be steered by the text of the agent, and it can be wrong. The advice is
an opinion. The auto-accept check of the runner uses facts only (design 6.8).

## Write your own

The contract is in ADR 0016. The command reads one JSON object on stdin and
writes one JSON object on stdout, at most 16 KiB. It must end in 30 seconds. It must refuse an input `version` that it does not know.
It runs with an empty working directory and only `PATH` in its environment.
It sees no secret value.

A command that calls a model sends the content of the review to that model. You
must trust the model and the service that runs it.
