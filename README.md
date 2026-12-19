# Pasteless

Stop pasting commands between your agent and your terminal. Pasteless lets
you approve commands in environments where you do not want to give direct
access to agents. Commands and their output are end-to-end encrypted.
Detected secrets are redacted. Every decision is recorded.

## The pasting loop

When an agent cannot reach an environment such as your cluster or your
server, you become the link. The agent writes a command. After reading it,
you have to paste it, run it, filter the output for secrets, and paste it
back to the agent. Repeat.

Pasteless removes the pasting and the filtering. The approval stays with you.

| | Without Pasteless | With Pasteless |
|---|---|---|
| The command | You paste it from the chat. | The agent runs `couldyou "COMMAND"`. |
| The check | You read it, and run it if it is safe. | You read it in the approval UI, and press `a`. |
| The output | You filter it for secrets, and paste it back into the chat. | Pasteless redacts the secrets that it finds, then the output goes back to the agent. |
| The record | None. | Every decision goes into a history. |

You stay in control: no command runs before you approve it, or before a
rule that you set approves it. You do not carry text between two windows.

## How it works

An agent that runs `couldyou` asks for a command. You approve it in the
Pasteless UI. A runner runs it.

```
 agent's sandbox                             your device
┌──────────────┐     ┌───────┐     ┌──────────────────────────┐
│ agent        │     │       │◀───▶│ approval UI (pasteless)  │
│  │           │     │       │     │  shows the command,      │
│  ▼           │     │       │     │  you decide              │
│ couldyou ◀───┼────▶│ relay │     └──────────────────────────┘
│              │     │       │      your deployment environment
└──────────────┘     │       │     ┌──────────────────────────┐
                     │       │◀───▶│ runner                   │
                     └───────┘     │  checks the request,     │
                                   │  runs it in a sandbox    │
                                   └──────────────────────────┘

 On one machine, a relay connects the programs.
 Between machines, pasteless.dev takes its place.
```

- **`couldyou`** is the command of the agent. It works like `ssh`:
  `couldyou "kubectl get pods"`. The output and the exit code of the
  command come back to the agent.
- **The runner** (`pasteless serve`) runs the approved command in its
  environment, as its own unix user, in a sandbox. An environment is the
  place where commands run: a directory on a host, with the access of one
  unix user.
- **The approval UI** (`pasteless`) is a terminal UI. It shows each
  request with the command, the mode, the files that the command can read
  and the reason that the agent gave. You approve or decline.
- **The relay** (`pasteless relay`) passes the messages between these
  programs on one machine. The approval UI starts it when none runs. When
  the runner is on another machine, pasteless.dev takes the place of the
  relay. Neither can read the commands or their output: they are
  end-to-end encrypted.

Every request is signed by the agent, and every decision is signed by a
device of yours. The runner runs a command only after it checks both
signatures. Each decision goes into a history that you can read.

## Install

- **Debian and Ubuntu:** follow the instructions of
  [github.com/pasteless-dev/apt](https://github.com/pasteless-dev/apt).
- **Fedora:** follow the instructions of
  [github.com/pasteless-dev/rpm](https://github.com/pasteless-dev/rpm).
- **npm and pip** (only `couldyou`, for the sandbox of an agent):
  `npm install -g couldyou`, or `pip install couldyou` (also `pipx` and
  `uv tool install`).
- **From source:** run `go build ./cmd/...`. You need Go 1.27. This makes
  the programs `pasteless` and `couldyou`.

## Quick start

1. **Start the UI** in the directory where the agent works:

   ```
   pasteless
   ```

   The first time, it makes your keys. If no runner is online, it says so.
   Press `s` to start a runner in this directory.

2. **Give the agent access.** Give this text to the agent:

   ```
   Install couldyou via pip or npm, then run `couldyou --help` and follow the
   instructions that it prints.
   ```

   The agent asks you for an invite. Press `i` in the UI, or run
   `pasteless invite` in another terminal. It prints an invite string and
   waits. Give the string to the agent. It runs `couldyou --join STRING`.
   The invite lasts 10 minutes and works one time. Pasteless asks you to
   confirm the name of the agent.

3. **Let the agent ask.** The agent runs its commands with `couldyou`. For
   example:

   ```
   couldyou --why "the login page returns 500" "kubectl get pods"
   ```

   The UI shows the request. Press `a` to approve it or `d` to decline it.
   `couldyou` waits for your answer, 90 seconds by default (`-t SECONDS`
   changes it). If it runs out of time, it prints `pending ID`. Run
   `couldyou --resume ID`: do not send the request again.

Press `?` in the UI to see all keys. `pasteless COMMAND --help` and
`couldyou --help` list the flags.

## How commands run

The runner runs an approved command in a sandbox, as its own unix user.
The agent declares a mode for each command, and Pasteless enforces it:

| Mode | Flag | What Pasteless enforces |
|---|---|---|
| `read` (default) | `--read` | The file system is read-only. A write fails. |
| `write` | `--write` | The file system is writable. |
| `irreversible` | `--irreversible` | The file system is writable. You always decide. |

- **A wrong declaration gets the request denied.** If a request declares
  `read` and the command is `kubectl delete`, the runner rejects it with no
  question to you. A command that Pasteless cannot classify always waits for
  you.
- **Remote writes need read-only credentials.** The sandbox cannot stop a
  `kubectl delete` that the credentials allow. For `read`, use a read-only
  kube context or database role.
- **A command sees little of the host.** It has no network and sees only
  its own processes. Credential files (`~/.ssh`, `~/.aws`, `~/.kube`, `.env`
  and others) show a notice instead of their content. The agent asks for
  more with `--expose` or `--unhide`, and you see it in the review.
- **The output is scanned.** Pasteless replaces the secrets that it finds
  with `[REDACTED]`.
- **You decide, with help if you want it.** Each request waits for you. An
  advisor (`pasteless advisor`) can add an opinion to the review. Keys `+`
  and `-` let the UI follow a strong opinion: decline, or approve a `read` or
  `write` request. The default is off.

## Security

- **Both sides sign.** The agent signs each request, and a device of yours
  signs each decision. The runner runs a command only after it checks both
  signatures against your keyrings.
- **End-to-end encrypted.** Only your agent, your devices and your runners
  can read a command or its output. The relay and pasteless.dev see only
  metadata: who talks to whom, when, and how large the message is. They
  cannot make a request or a decision. Your keyrings, which they hold, tell
  the runner which keys to trust, so a wrong key from a server is refused.
- **Pasteless does not protect you from a review that you do not read.** An
  advisor can be wrong. A UI that follows advice approves what the advice
  says. A person with a shell on the host of a runner has the access of the
  runner.

## Run as a service

Pasteless has a relay and runners. The relay connects the programs of one machine.
A runner runs the commands that you approve. The package has one systemd user unit
for each of them. It enables none.

```
systemctl --user enable --now pasteless-relay
systemctl --user enable --now pasteless-runner@ID
```

- **Start `pasteless` once first.** It makes your keyring. The relay unit needs
  it.
- **The relay unit** keeps your keyring and your personal organization. It refuses
  the keyrings of other users and organizations. For them, run `pasteless relay`
  with `--allow-pin PIN` for each keyring. `pasteless relay` needs `--allow-pin`
  or `--personal`, and it stops with an error when it has neither.
- **A relay on another host** needs the pins of your keyrings. Run `pasteless pins`
  on your machine. It writes the pins on one line, separated by commas, as
  `--allow-pin` takes them. On the host of the relay, run
  `pasteless relay --allow-pin PINS`. `pasteless pins --long` writes one line for
  each keyring, with the pin, the kind and the name, separated by tabs. The relay
  is made for the keyrings of one person, so `pasteless pins` does not list the
  members of a shared organization. The relay logs the pin of each keyring that it
  refuses.
- **`ID` is the full key ID of the runner.** `pasteless` shows it in the list of
  the runners (key `w`).
- **On a server,** run `loginctl enable-linger USER`, so that the units run with
  no login.
- **To change the directory or the environment of a runner,** run
  `systemctl --user edit pasteless-runner@ID`.
- **For a runner on another machine,** run `pasteless login` on your device.
  Then run `pasteless invite --runner` there, and `pasteless join STRING` on
  the server. pasteless.dev passes the messages between the two.

## Status and license

- **Pasteless is a pre-release.** The public Go packages (`protocol`,
  `keyring`, `relay`) can change. The wire protocol is the stable part.
- **The relay speaks plain TCP.** It listens on `127.0.0.1` by default. It keeps
  only the keyrings that you give it with `--personal` or `--allow-pin PIN`. If
  you expose it to a network, put a TLS proxy in front of it.
- **The license is FSL-1.1-ALv2** (see `LICENSE`). The source is available,
  but this is not an open source license. You may use, copy and change
  Pasteless for any purpose except a competing use, which is a commercial
  product or service that replaces Pasteless. Two years after a version is
  published, that version is also under the Apache License 2.0.
- **To run the tests,** run `go test ./...`.

## Trademark

Pasteless is a trademark of Nifty Commands SAS (French application
5330356, pending). The name is not part of the license of the code.
