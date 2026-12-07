# 0012. `couldyou`, the runner and the plain text approval UI
Status: accepted
Date: 2026-11-28

## Context
The protocol, the keyrings, the policy, the relay, the storage and the invite
code exist. The next step is the first end-to-end path (the walking
skeleton): an agent in a sandbox runs `couldyou ls`, a user approves, and the
output comes back.

Sections 2.3, 4.8, 4.11, 5.6, 5.7, 6.2, 6.3 and 6.10 of the design describe
this path. They leave these questions open:

- How does `couldyou` know the ID of a request, so that it can print
  `pending ID` after 90 seconds?
- What does the runner answer when a request has no ID (`unknown key`)?
- Which lines go to stdout, which go to stderr, and what is the exit code
  for each status? We follow `ssh`.
- How does an output of any size fit in a frame of 64 KiB?
- What does the runner keep on disk, so that a restart loses nothing it
  must not lose?
- What does version 1 of the skeleton do, and what does it leave for the
  hardening step?

We decide these before we write the code.

## Decision

### Programs and packages
| Program | Package | Imports |
|---|---|---|
| `couldyou` | `cmd/couldyou`, `internal/couldyou` | `protocol`, `keyring`, `invite`, and the key code of `store` |
| `pasteless serve` | `internal/runner`, `internal/sandbox` | all of the above, and `policy` |
| `pasteless` (plain text approval UI) | `internal/approval` | all of the above |

`couldyou` is a small, separate binary. It must not import `runner`,
`sandbox` or `approval`: a sandbox that has `couldyou` must not get the code
of the runner.

### The requester directory
The requester directory (ADR 0010) has these files. `PASTELESS_REQUESTER_DIR`
names another directory.

```
requester.key             the requester key (ADR 0010 format)
requester.json            {"format": "couldyou-v1", "pin": "sha256:…",
                           "env": "prod", "name": "laptop sandbox"}
chains/user-<pin>.json    cached chains, public (same format as ADR 0010)
chains/org-<pin>.json
```

- `pin` is the pin of the user keyring. It is the root of trust of the
  requester. `env` is the environment of the invite (section 5.8).
- The files in `chains/` are public. `couldyou` verifies a chain from its pin
  each time it loads the chain.
- A process in the sandbox can change these files. This gives it no
  authority: the runner verifies every request. The agent can only send its
  own requests to another runner, and it can do that anyway.

### The path of a request
`couldyou [options] COMMAND...` does these steps:

1. **Load the state.** It loads `requester.json`, and the key. If the key is
   not in the latest user keyring that `couldyou` knows, or is expired, it
   stops with `couldyou: the key of this requester is not valid (expired
   key)` and the exit code 125.
2. **Connect.** The socket path is, in this order: `PASTELESS_SOCKET`,
   `/run/pasteless/couldyou.sock`, `$XDG_RUNTIME_DIR/pasteless/couldyou/
   couldyou.sock`. The last path is for a command that runs outside a
   sandbox. `couldyou` sends `hello` with the role `requester`.
3. **Update the chains.** For the user pin, and for each organization of the
   user keyring, it sends `keyring` with `after` = the version that it has,
   and verifies each new version. It asks again, with the pin of a user
   keyring, when an organization version names a signer that it does not
   have. At most 16 questions in one run.
4. **Find the runner.** It looks for a runner of the environment (`--on`, or
   `env` of `requester.json`) in the organizations of the user keyring. If
   there is none: `unknown environment`. If two organizations have one:
   `ambiguous environment`. Both stop `couldyou` with the exit code 125.
5. **Make the request.** It signs a request (`to` = the runner key, `user` =
   the latest version of the user keyring, a random nonce) and seals it for
   the X25519 key of the runner. It keeps the exact bytes of the signed
   envelope. It sends the `sealed` frame with `ref` 1.
6. **Read the answers.** The runner sends `sealed` frames of type `status`,
   or an `error` frame, with the same `ref`. `couldyou` opens each status
   and verifies: the signature of the runner key from the organization
   keyring (section 5.7), `to` = its own key, and `request` = the hash of
   the request that it sent. It ignores a frame that fails.
   - A status `queued` gives the ID. `couldyou` keeps waiting.
   - Another status ends the wait.
7. **Wait.** It waits at most `-t SECONDS` (default 90, from 1 to 3600).
   When the time ends and it has an ID, it prints `pending ID`. If it has no
   ID, it prints `couldyou: no answer from the runner` and exits.
8. **Get the output.** For `stdout` and for `stderr`, if the status has
   one, it sends `get` with the hash (`ref` 2 and 3). It opens the sealed
   blob and checks the blob hash (below) and the length. A failure is
   `couldyou: the output is not valid`.
9. **Print and exit** (below).

If the connection closes before `couldyou` has an ID, it connects again and
sends the same request bytes, at most 3 times. The runner gives the same ID
to the same bytes (section 4.7), so the request does not run twice. Ed25519
signatures are deterministic, but `couldyou` keeps the bytes anyway.

`couldyou --resume ID [-t SECONDS]` does steps 1 to 3 and 8 to 9. It takes
`env` from the ID (the text before the last `:`), and sends `wait` with
`seconds` = `-t`. The answer is the status, or `error` with the code
`pending` (it prints `pending ID` again), or `unknown-id`.

### What `couldyou` prints
`couldyou` works like `ssh`:

- The standard output of the remote command goes to the standard output of
  `couldyou`. The standard error of the remote command goes to the standard
  error of `couldyou`.
- The exit code of `couldyou` is the exit code of the remote command when
  it ran. It is 125 when there is no result (as 255 is for `ssh`).
- When the command ran and nothing is special, `couldyou` prints nothing of
  its own. This is the usual case.
- `couldyou` writes its own lines to stderr, after the output of the
  command. Each of them starts with `couldyou: `. Thus a reader knows
  which lines come from `couldyou`, also when a tool merges the two streams.

| Result | Lines of `couldyou` | Exit |
|---|---|---|
| `done` | none | CODE |
| `done`, flag `truncated` | `couldyou: output truncated` | CODE |
| `done`, flag `redacted` | `couldyou: output redacted` | CODE |
| `done`, flag `timeout` | `couldyou: stopped after the time limit` | 124 |
| `withheld` | `couldyou: withheld ID exit=CODE (WHY)` and `couldyou: the output is not shown; do not try to read it another way` | 125 |
| `declined` | `couldyou: declined ID` or `couldyou: declined ID (REASON)` | 125 |
| `rejected` | `couldyou: rejected ID (REASON)` | 125 |
| `ignored` | `couldyou: ignored ID (runner stopped)` and `couldyou: nothing ran; you can send the request again` | 125 |
| no final status | `couldyou: pending ID` and `couldyou: run couldyou --resume ID; do not send the request again` | 125 |
| `error` frame | `couldyou: rejected (REASON)` | 125 |
| an error of `couldyou` | `couldyou: TEXT` (no socket, bad file, bad option) | 125 |

- Flags can come together. Each one gives its own line.
- A command can exit with 125. The agent then reads stderr to know which
  case it is. `ssh` has the same problem with 255.
- `withheld` has the exit code 125 because the agent gets no output. The
  exit code of the command is in the line.
- `couldyou` does not print the mode or the ID of a `done` request. The agent
  does not need them.

### New things in the protocol
This ADR adds three things. The protocol package changes with it.

- **The status value `queued`.** The runner sends it, sealed, at once after
  it accepts a request. It carries the ID. It is never stored and `wait`
  never returns it. Reason: the agent needs the ID, and nothing else
  authentic carries it. `queued` has `exit`, `stdout` and `stderr` = null.
- **The error codes** that a runner sends when a request has no ID. `couldyou`
  shows `rejected (REASON)`:

  | Code | `couldyou` shows |
  |---|---|
  | `bad-request` | `rejected (bad request)`: the runner cannot open or read it |
  | `bad-signature` | `rejected (bad signature)` |
  | `unknown-key` | `rejected (unknown key)` |
  | `expired-key` | `rejected (expired key)` |
  | `not-member` | `rejected (not a member)` |
  | `unknown-id` | The answer to `wait` or `resume` for an ID that the runner does not know |

  The code `unknown-environment` is made by `couldyou` itself. It is not on
  the wire.
- **The hash of a blob** is `sha256:` and the hex of the SHA-256 hash of the
  bytes that the `sealed` field has after base64 decoding. Thus the hash
  names the exact ciphertext. A blob that nobody else can make has a hash
  that nobody else can name, and two requests that have the same output have
  two different blobs. `bytes` in a blob reference is the length of the
  stream in clear.
- **Two output fields in the status.** `output` becomes `stdout` and
  `stderr`. Each is a reference to a blob, or `null` when the stream is
  empty. The values `redacted`, `truncated` and `timeout` of `flags` are
  free text already.

A request is rejected with an ID when the runner knows the requester and the
request is not valid for another reason. The reason is the text in `reason`
of the status `rejected`: `too long`, `control characters`, `mode not
allowed`, `secrets not supported`, `too many approvers`.

### The output
- The runner keeps the standard output and the standard error of the command
  apart, in two pipes. The relative order of lines of the two streams is lost.
  `ssh` loses it too.
- The runner keeps at most 16 KiB for each stream. If a stream is larger, it
  keeps the first 8 KiB and the last 8 KiB, with this line between them:
  `[... N bytes omitted ...]`. The status has the flag `truncated`.
  - The reason for the limit is the frame: with the sealed envelope and
    base64, 16 KiB of output fits in a frame of 64 KiB with a large margin.
    A later decision can raise it.
- Each stream is one `blob`, sealed for the requester alone.

### The runner (`pasteless serve [NAME]`)
Flags in the skeleton: `--data-dir`, `--policy FILE` (a local policy that can
only narrow, ADR 0009), `--run-timeout SECONDS` (default 600).

**Start.**
1. The runner checks that bwrap works: it runs `bwrap --ro-bind / / true`.
   If this fails, it prints why and stops (section 5.14).
2. It takes the lock, loads or makes its key, and writes
   `runners/<name>/public.json` with its two public keys and its exact name.
3. It finds its organization. In version 1 a runner serves one organization.
   It takes the pin from `runners/<name>/org.json` (`{"format":
   "runner-org-v1", "pin": "sha256:…"}`). If that file does not exist, it
   takes the pin of the personal organization from `self.json`.
4. It loads the organization chain. If its key is not in the chain, it
   prints `the key of this runner is in no keyring; waiting` and waits,
   about once a second, for a version that has its key. It does not connect
   to the relay before this.
5. It connects to `runners.sock` with `hello`, sends its chains and its
   policy (`keyrings`, `policy`), and starts to serve.
6. Each file in `requests/` that has no status gets the status `ignored
   (runner stopped)` (below).

**A request.**
1. Open the sealed frame with the X25519 key. Verify the envelope with
   the key in the request. Else: `error` `bad-request` or `bad-signature`.
2. Verify the requester as section 5.6 says. Else: `error` `not-member`,
   `unknown-key` or `expired-key`. If the user keyring version in the
   request is newer than the runner knows, the runner sends `keyring` once
   and waits at most 5 seconds for the answer.
3. The request names the runner key in `to` and the environment of the
   runner. Else: `error` `bad-request`.
4. If the runner has the same request bytes, it answers with `queued`, or
   with the final status when there is one. It does nothing else.
5. The runner gives the next ID, writes `requests/N.json` (below), and sends
   `queued`.
6. It validates the request (ADR 0005 limits). A request with `secrets` that
   is not empty is `rejected ID (secrets not supported)`. A request that
   the policy does not allow for the roles of the user is `rejected ID (mode
   not allowed)`. With no policy for the environment, the runner rejects
   all requests as ADR 0009 says.
7. The request goes to the end of the queue of its user (section 6.2).

**A review.** A request at the head of a queue gets a review. In the
skeleton, the review has:

- `facts`: group `location`, names `host`, `user` and `directory`; group
  `enforcement`, name `file system`, value `read-only` or `writable`, and
  name `remote writes`, value `not enforced`;
- `eligible` = false, `reasons` = `["no advisor"]`; `diff`, `advisor` and
  `history` = null;
- `to`: the X25519 keys of the devices of the users that the policy lets
  approve this mode. If there are more than 256, the runner rejects the
  request with `too many approvers`;
- `expires`: 60 minutes after the review (ADR 0004), by the clock of the
  runner;
- `policy`, `org` and `after_record` as section 4.7 says.

The runner signs the review, seals it for `to`, and sends it to the devices
that watch it. A new device gets the pending reviews when it asks `watch`.

**A decision.** The runner verifies it as section 6.10 says, with these
details:

- The decision must name the hash of the review that is current for the
  head of a queue, and the review must not be expired. An approval of an
  expired review is ignored, and the runner makes a new review.
- A decline of a request is valid from the user of the requester, or from a
  user whose roles may approve the mode.
- The roles of an approver are the roles in the organization keyring. The
  count uses the function `Complete` of the policy package. Two devices of
  one user count once.
- When the approvals are complete, the runner checks the rule of section 6.2
  (`after_record`). The skeleton counts every command that ran, because it
  cannot show that a `read` command is fully enforced. If a command ran after
  the review, the runner makes a new review.
- A decision that arrives when the request has its final status is ignored.

**A run.** One command at a time for the whole runner. The runner reads the
two pipes at the same time, so that a full pipe never blocks the command. The runner runs
`bwrap` (`internal/sandbox`) with these arguments in all modes:

- `--die-with-parent --new-session --unshare-pid --proc /proc --dev /dev`;
- `--bind / /`, and for `read` mode `--ro-bind / /` and a writable `--tmpfs`
  on `/tmp` and `/var/tmp`;
- `--tmpfs PATH` over each path that ADR 0010 says to hide, and over the
  default secret files of section 6.4 that exist;
- the working directory and the process environment of the runner, and no
  terminal: stdin is closed;
- `bash -c COMMAND`, in a new process group. After `--run-timeout`, the
  runner kills the group and the status is `done` with `exit=124` and the
  flag `timeout`.

The network is not closed. A command that the user approves can use it.
When a signal ends the command, the exit code is 128 + the signal number.

In `read` mode the skeleton does not make the layer that the runner
discards (section 6.3). A write to the working directory fails. The fact
`file system` says `read-only`. The layer is for the hardening step.

**The result.** The runner makes the status (`done`, `withheld`, or `declined`,
`rejected`, `ignored`), seals it for the requester, writes it to
`status/N.json`, and sends it to the waiting askers. It writes a history
record as a signed envelope, one line in `history.jsonl`, with the next
`seq`. It does not send records yet. The runner then starts the next review.

**A question.**
- `wait`: the runner sends the final status when it has one. If not, it
  holds the question for `seconds` and then sends `error` `pending`. An ID
  that it does not know gets `unknown-id`.
- `get`: the runner sends the sealed blob, or `unknown-blob`.

### What the runner keeps
In `runners/<name>/` (ADR 0010):

```
public.json       public keys and exact name
org.json          the pin of the organization (optional)
requests/N.json   {"id": "prod:N", "request": "sha256:…",
                   "envelope": <the signed request>,
                   "requester": "x25519:…"}
status/N.json     the sealed status frame, as sent
blobs/<hex>       a sealed blob (stdout or stderr), named by the hash
                  without `sha256:`
history.jsonl     the signed records, one for each line
```

- `N` starts at 1 and goes up. The next ID is the highest `N` + 1, so an ID
  is never used twice.
- The runner finds a duplicate request by the hash. It builds this index
  when it starts.
- The queues are in memory. A restart gives each request with no status
  the status `ignored (runner stopped)`. The agent can send it again.
- Nothing is removed. Cleaning old files is a later decision.

### The plain text approval UI (`pasteless`)
In the skeleton, `pasteless` (no arguments) is a plain text program. It
replaces the TUI of a later step. It does these steps:

1. It loads the identity (`store.LoadIdentity`) and the device key. On the
   first start it does the first start of section 5.9.
2. For each directory `runners/*/` that has a `public.json` whose key is not
   in the personal organization, it asks: `add runner NAME to your
   environments? [y/N]`. If the answer is `y`, it signs the new version
   (`AddLocalRunner`) and publishes it to the relay.
3. It starts the relay if no relay runs, and starts a runner child as
   section 2.1 says, unless `--no-serve` is set.
4. It connects to `ui.sock`, sends `hello` with its X25519 keys and its
   chains, and sends `watch` for each online runner.
5. For each review that it receives, it opens it, and verifies the signature
   with the runner key from the organization keyring, and that its own
   key is in `to`. It prints the review in the order of section 6.1, and
   asks `[a]pprove, [d]ecline, [s]kip`. It sends nothing for `skip`.
6. A choice makes a signed decision with the user keyring version and the
   organization version of the review, and the current time. It sends it as
   a `decision` frame.

There is no auto-accept and no advisor in this step. There is no unsigned
path: the runner accepts only a signed decision, even on one machine.

### `couldyou --join`, `--environments` and the paragraph
- `--join STRING [--name TEXT]` parses and checks the invite (ADR 0011), makes
  the requester key if it has none, sends the `join` frame, and sends
  `keyring` for the pin each second until the chain has the key (at most
  `-t` seconds, default 120). Then it writes `requester.json` and prints the
  paragraph below. `--name` defaults to `couldyou@HOST`. A new `--join`
  replaces `requester.json` and keeps the key.
- `--environments` prints one line for each runner of the organizations of
  the user keyring: `NAME online` or `NAME offline`, with `online` from the
  `environments` question. Exit code 0.
- The paragraph for the instructions of the agent:

  > You can run commands on other machines with `couldyou COMMAND`. A user
  > approves each command before it runs. Say what the command does: use
  > `--write` for a change that you can undo and `--irreversible` for one
  > that you cannot undo. The default is `--read`. If `couldyou` prints
  > `pending ID`, run `couldyou --resume ID`. Do not send the request again.
  > A command that uses credentials fails until you name the files with
  > `--unhide`. `couldyou --help` has the details.

### Tests
- Unit tests for each package, with the vectors of the earlier ADRs.
- A test of the sandbox that skips when bwrap does not work. All other tests
  use a fake executor.
- One integration test: a relay, a runner, a scripted approval UI and
  `couldyou`, in one process, with temporary directories and sockets. It
  covers: the normal path, a decline, a wrong signature, an expired
  requester, an unknown requester, a repeated request, a repeated request
  after a runner restart, a request that no approver answers (`pending` and
  `--resume`), an expired review, a stale decision after another command
  ran, an output of more than 16 KiB in one stream, and a command that
  writes to both streams.
- A fuzz target for the reader of `requester.json`.

## Consequences
- The agent gets its ID at once, and `--resume` works after `couldyou`
  stops, after the relay restarts, and after the runner restarts.
- `couldyou` has a small set of imports, so a small binary for the sandbox.
- The protocol package changes: the status value `queued`, the flag
  `truncated` and `timeout` (the flag names are free text already), and
  six error codes. ADR 0007 gets a note that points here. The design changes
  in sections 4.8 and 4.11.
- Output over 16 KiB in one stream is cut in the middle. An agent that needs more must
  write a command that prints less. A later step can use several blobs.
- A runner that starts with no keyring waits. A `pasteless` on the same
  machine adds it after one answer from the user.
- The approval UI reads `public.json` from the data directory, not the key
  through the relay (section 5.9). This works only for a runner of the same
  user on the same machine, which is the case for a local runner.

## Open questions
- **`hello` has no answer.** `couldyou` cannot learn the protocol version.
  Version 1 is the only version, so this has no effect now. We need an
  answer before version 2 (ADR 0008 lists it).
- **The runner key through the relay.** Section 5.9 says the approval UI gets
  the runner key through the relay. This ADR uses `public.json`. We should
  add a frame, or use the relay path.
- **Large outputs.** Several blobs, or a limit that the policy sets?
- **The discarded layer for `read` mode.** Decided in ADR 0032: the runner
  probes `bwrap` at start, and there is no minimum version. The options came
  in bubblewrap 0.11.0.
- **Old files.** The runner never removes requests, statuses and blobs.
- **Exit code 125 for `withheld`.** Do we want the exit code of the
  command with a flag instead?
- **Requester key expiry.** A key lasts 7 days (ADR 0011). With no rotation
  (section 7.13), the user must make a new invite each week.
- **Records.** A record is written but not sent, so no device can read the
  history yet.
- **One organization for each runner.** Section 5.6 suggests it. We should
  say so in the design.

Docs updated: `docs/design.md` sections 4.8 and 4.11 (the mode word, the
`queued` status, the two streams like `ssh`, `--name`) and `docs/decisions/README.md`.

Notes after acceptance (2026-11-28), from the code of the requester side:

- The first start (design 5.9) now signs version 2 of the user keyring, which
  adds the personal organization to `orgs`. Without it, `couldyou` cannot find
  the personal runners (design 5.7).
- If the connection closes after `couldyou` has the ID, `couldyou` prints
  `pending ID`. This includes a loss while it gets the output. `--resume` gets
  the status and the output again.
- `internal/couldyou` imports `store`, which imports `policy`. The ADR table
  names fewer packages. It still imports no code of the runner, the sandbox or
  the approval UI.
- The sandbox (`internal/sandbox`) differs from the ADR text in two places.
  The start check runs a command with the same arguments as a real command,
  not only `bwrap --ro-bind / / true`, so that it finds a host where
  `--unshare-pid` or `--proc` fail. A timeout kills the bwrap process, not a
  process group: `--new-session` applies to the process inside bwrap, and
  `--die-with-parent` with `--unshare-pid` ends everything in the sandbox.
- A path to hide that is under `/tmp` works in mode `read`: bwrap makes the
  parent directories in the new `/tmp`.
- A hidden file or socket shows a notice (`NoticeText` in `internal/sandbox`)
  in place of `/dev/null`, and a hidden directory is an empty file system
  that holds the file `PASTELESS-HIDDEN.txt`. The default list is longer
  (design 6.4). The runner finds the files of a project (`.env` and others)
  with a scan of the working directory, which the runner step writes.
  `IsProjectSecret` in `internal/sandbox` decides which names count.
- The runner (`internal/runner`) follows the steps of this ADR. Three details
  differ from the text. The runner waits for its key by reading the data
  directory, where the approval UI writes the keyring, and not through the
  relay. It asks the relay for newer keyring versions with the `keyring`
  question when a request or a decision names a version that it does not know,
  and waits 5 seconds for the answer. It answers `watch` once with the reviews
  at the head of the queues: new reviews reach the devices by the routing of the
  relay.
- The plain text approval UI (`internal/approval`) differs from the steps above
  in four places. It adds a runner that it started itself with no question,
  and asks "Add the runner NAME to your environments? [y/N]" for another
  runner that has a `public.json` and is in no keyring. It ignores a review
  that fails its checks, with a warning on the terminal. The answer `s` puts a
  review aside, and `r` brings the skipped reviews back. It does not show the
  result of a request after the user decided.
- A hidden directory shows the names of its first 64 entries, each with the
  notice, and not only the file `PASTELESS-HIDDEN.txt`. Without this, a command
  that reads `~/.ssh/id_ed25519` got "No such file", and the agent did not learn
  that Pasteless hid the file. A working directory under `/tmp` stays visible,
  read-only, in mode `read`: the new `/tmp` is empty, and bwrap could not enter it.

Note (2026-11-29): ADR 0015 renames `couldyou.sock` to `requesters.sock`, and the
directory `couldyou/` to `requesters/`.

Note (2026-12-01): ADR 0025 adds the TUI. `pasteless` runs it when the input and the output are a terminal. The plain text UI of this ADR runs in each other case, and with `--plain`.

Note (2026-12-03): the plain text approval UI is gone, and so is the option `--plain`. `pasteless` needs a terminal, and it stops with the error `pasteless needs a terminal` in each other case. The commands `pasteless invite`, `join` and `label` need no terminal. `--no-serve` and the config file are gone too. Design 2.1 and 6.1 say how the UI works now.

Note (2026-12-04): ADR 0042 changes the limits: a review for more than 64 devices is rejected with `too many approvers`, and a frame has at most 256 KiB. The limit of 16 KiB for each output stream does not change.

Note (2026-12-07): ADR 0045 removes the 7-day expiry of a requester key. The error code `expired-key`, the row `rejected (expired key)` and the message about an expired key of `couldyou` do not exist. The open question "Requester key expiry" does not apply.
