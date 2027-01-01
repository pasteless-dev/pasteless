# Pasteless design

Status: design for version 1. Version 0, the demo for testers, builds a part of it (section 1).

Pasteless lets AI agents run commands in environments that they cannot
access directly. A person approves each command, or a rule that the
person set approves it. Every decision is recorded.

"Pasteless" with a capital P is the system. "pasteless" with a small p
is the binary.

## Contents

1. [Terms](#1-terms)
2. [Overview](#2-overview)
3. [Threat model](#3-threat-model)
4. [Protocol](#4-protocol)
5. [Keys and keyrings](#5-keys-and-keyrings)
6. [The review](#6-the-review)
7. [Open questions](#7-open-questions)
8. [Alternatives considered](#8-alternatives-considered)

## 1. Terms

Each term has one meaning in this document. The document does not use
synonyms for these terms.

| Term | Meaning |
|---|---|
| **User** | A person who uses Pasteless. |
| **Organization** | A group of users that owns environments. Each user also has a personal organization, where the user is the only member and the only admin. |
| **Member** | A user in an organization, with roles. |
| **Admin** | A member who may change the organization keyring and the policies of the organization. |
| **Environment** | A runner as it is launched: its unix user, its working directory, its process environment (for example the credentials in its variables), and its options (secret files, advisor). The launcher (systemd, or `pasteless` itself) is the configuration. An environment belongs to one organization. Its identity is its environment ID, which is the key ID of its runner (ADR 0048). Example: `mldsa44:3f9a…`. |
| **Runner** | The pasteless process that runs commands in one environment. One environment has exactly one runner. A runner belongs to the organization of its environment. |
| **Queue** | The list of requests of one user in one environment, in arrival order. A runner has one queue for each user who sends it requests. |
| **Approval UI** | The pasteless process that shows queues to a user and sends decisions. It is always a different process from the runner. |
| **Relay** | The local pasteless process that forwards messages between the sandboxes, the runners and the approval UI of one user on one machine. It is a local pasteless.dev: it trusts nobody, and nobody trusts it. |
| **Device** | One approval UI of one user on one machine. A device belongs to one user, and has a device key. |
| **Requester** | The agent side that sends requests: `couldyou` in a sandbox. A requester belongs to one user and acts for that user. It has a requester key. |
| **User keyring** | The signed list of the devices and requesters of one user. |
| **Organization keyring** | The signed list of the members of one organization, with their roles, and of its runners. |
| **Name of a runner** | An optional text for people in the runner entry of an organization keyring (ADR 0038, ADR 0048). It gives no authority. The environment ID stays the identity. A client resolves a name to an ID before it sends a message (section 4.11). |
| **Policy** | The signed rules of one environment: roles, modes, approvals. |
| **Request** | A message from a requester: "run this command, in this environment, with this mode". |
| **Mode** | What a request declares that the command does: `read` (the default), `write` or `irreversible`. A declaration can only make the outcome stricter: a clearly wrong declaration gets the request denied. |
| **Approval UI level** | The setting of an approval UI for one environment that says how far it follows a strong advice: off, deny, deny and accept read-only, or deny and accept read and write (section 6.11, ADR 0027). |
| **Fact** | A statement about a request that the runner computes with code. A fact never comes from a model, and never comes from text of the agent. |
| **Advice command** | The program that an advisor runs to get advice on a job (ADR 0044). The advisor program `pasteless advisor` starts it. The runner does not start it. It can call a model, or be a script. `pasteless advise` is one that calls a model on this machine through the OpenAI chat API. |
| **Job** | The message that asks an advisor for advice on one request (ADR 0017). The advisor answers with advice. |
| **Advisor** | A machine of the organization that gives advice (ADR 0017, ADR 0044). It is in the organization keyring, and only an admin can invite it. Its operator chooses the advice command and the model. It signs each piece of advice. |
| **Advice** | What the advisor says about a request: a recommendation (accept or reject), a strength, a judgment of the declared mode, and an explanation. The advice is an opinion. A person or the auto-accept rule can follow it or ignore it, and the history record shows which. |
| **Review** | The message from the runner to the devices: the request, the facts, the diff, the advice, the history. |
| **Decision** | The message from a device: "approve" or "decline". |
| **Status** | The message from the runner to the requester: what happened to the request, and the output. |
| **History record** | A signed record that a runner writes for each request that it settles. |
| **Version 0** | The demo for testers. It builds a part of this design: the local relay only, no diff (ADR 0022) and no history for the advisor (ADR 0023). A format can change between two builds, with no rule for compatibility. |
| **Version 1** | The first release that this design describes. From version 1, a change of a format needs a new protocol version or a rule for compatibility. A sentence that says "version 1" without a note describes this release. |
| **Protocol version** | The number of a format on the wire: `protocol` in the `hello`, `version` in the input of the advisor, and `v1` in the media types. It counts changes of a format. It is not the stage of the product. Version 0 uses protocol version 1. |
| **Pin** | The hash of version 1 of a keyring. It identifies the keyring. |
| **pasteless.dev** | The optional server that forwards messages between machines that cannot reach each other. |

## 2. Overview

### 2.1 The components

The license is FSL-1.1-ALv2. Reconsider it if it blocks the success of the
software, for example if it stops adoption or packaging.

- **pasteless**, source available (FSL-1.1-ALv2, see `LICENSE`). It contains three programs:
  - the **runner** (`pasteless serve`). It reviews the request at the
    head of each queue, and runs the approved requests in its
    environment. It never has a terminal, and it listens on no socket:
    it connects to the relay and to pasteless.dev.
  - the **approval UI** (`pasteless`). It shows the queues and sends
    decisions. It holds the device key.
  - the **relay** (`pasteless relay`). It forwards messages on one
    machine (section 2.4).
- **couldyou**, source available, with the license of pasteless. The client of the agent. Agents use it as
  they use `ssh`: `couldyou COMMAND`.
- **pasteless.dev**, optional. It does these things:
  - It forwards messages between machines that cannot reach each
    other.
  - It has accounts. `pasteless login` opens a browser, and the user
    signs in with email, GitHub or the SSO of their organization. Then
    pasteless.dev links the device key to the account. It uses this
    link to route messages and to accept connections.
  - It keeps copies of the keyrings and of the policies, to route
    messages, to verify the signatures of connections, and to answer
    the `keyring` question.
  - For organizations: SSO decides who may sign in to the account of
    the organization. A change from SCIM becomes a proposal that an
    admin signs on a device. For a departure, pasteless.dev blocks the
    keys at once, and an admin signs the removal (section 5.12).
  - Later: MCP with OAuth for agents in a web chat, and notifications.

  None of these give authority. OAuth and SSO only decide who may
  connect to pasteless.dev. A runner never sees an OAuth token or an
  SSO assertion. It verifies only signatures of keys in the keyrings.
  How pasteless.dev does sign-in, SSO and SCIM is internal to
  pasteless.dev, and is not part of this design.

A first start on one machine uses one command, in the working
directory:

```
pasteless
```

The approval UI finds the local runners through the relay, with no
configuration. It finds remote runners in the organization keyrings,
through pasteless.dev.

When `pasteless` starts, it starts the relay if no relay runs. Then:

1. **If one or more local runners run,** it connects to them through
   the relay, and starts no runner. The header shows which runner, for
   example `runner chmd@laptop-3f9a1c2b`.
2. **If no local runner runs,** the full-screen UI shows
   `No runner is online. Press s to start one in ~/code/b.` If a
   runner started last in this directory, the text names it: `Press s
   to start the runner ID in ~/code/b.` The UI starts no runner until
   the user presses `s`. The key does nothing when a runner is online.
   Then the UI starts the runner as a child process (section 2.4).

Pasteless has no config file and no option to start no runner: the UI
starts a runner only on a key press.

The runner that `pasteless` starts:

- is the runner that started last in the current directory. When
  there is none, it is a new runner with a new key. The approval UI gives it a
  name that it makes from the user, the host and the first 8 hexadecimal
  digits of its key ID, for example `chmd@laptop-3f9a1c2b` (ADR 0048). The admin can change the name
  with the key `e` when the UI asks to add a runner, and later with `pasteless name`.
  Later starts in the same directory use the same runner and the same key;
- is `pasteless serve`, in its own process. It gets the process
  environment of the user who started `pasteless`, without the
  variables of pasteless itself, and no open files from the approval
  UI. It never has the device key;
- stops when the approval UI that started it stops. Requests that wait
  then get `ignored ID (runner stopped)`. Another approval UI that
  connects to it does not stop it.

If a runner of another directory runs, `pasteless` starts no runner
(rule 1, and the key `s` does nothing). The agent of the current directory then gets
`pasteless is not running`.

**The advisor of an organization of one user.** When the keyring has one member, the key `m` starts
an advisor, and the key line shows it. The first time, the UI asks the model server for its models
(`GET /v1/models`) and shows the list. The user chooses one with the arrow keys and `enter`. The UI
keeps the name in `advisor/model` in the data directory. Later, `m` starts the advisor with that model,
with no list. `M` shows the list again, to change the model. It restarts the advisor when one runs.
The list has no type: it can hold models that give no chat, such as models for embeddings.

Starting makes this machine an advisor of the organization with no invite, because the user is the
admin. The UI then starts `pasteless advisor` as a child process, with `pasteless advise --model NAME`
as the advice command. The server is Ollama on this machine. `pasteless --url URL` sets the chat
completions URL of another server, which must be on this machine. When the server does not answer,
the UI says so and names `--url`. The advisor writes its log to `advisor.log` in its directory, and
stops when the UI stops. A runner knows a new advisor after 30 seconds at most (section 6.7). In a
bigger organization, an admin invites the advisor.

`pasteless serve [ID]` starts a runner that does not depend on an
approval UI. It connects to the relay of `PASTELESS_RELAY`, which is one entry,
and starts no relay: it tries again until the relay answers (section 2.4). On a
server, the admin runs the relay as another unit, and for a system service sets
`PASTELESS_RELAY` to its address. The package has user units for both (section
2.4).

- **The ID.** `ID` is the key ID of a runner of the data directory. It
  must name a runner that exists. Else `serve` stops with an error. It never makes a
  runner, and it never uses the personal organization in its place. Without `ID`,
  `serve` starts the runner that started last in the current directory, or else makes a
  new runner for the personal organization (ADR 0048). The runner keeps its state
  (runner key, queues, diff bases) for each ID.
- **One runner for each ID on a machine.** The runner locks the state of its ID. A second `pasteless serve bar` for the same unix user on
  the same machine does not start, and says: "`bar` is already running
  (pid 1234)". The relay also refuses a second runner with the same
  ID. A key is in a keyring once (ADR 0006).
- **The launcher is the configuration.** Pasteless has no file format
  for environments. The runner takes the unix user, the working
  directory and the process environment from its launcher. The other
  options (more secret files) are flags of
  `pasteless serve`. On a server, a systemd unit is usual:

  ```ini
  [Service]
  User=deploy
  WorkingDirectory=/srv/app
  Environment=KUBECONFIG=/etc/pasteless/prod-readonly.kubeconfig
  ExecStart=/usr/bin/pasteless serve mldsa44:3f9a…
  ```

- **The working directory** is the current directory of the launcher.
  On a server, `WorkingDirectory=` sets it.
- **An environment can move.** The admin of the runner can start an ID in another directory, or as another user. The runner writes the new
  location in its log. The diff bases are kept for each directory, so
  the first review in a new directory has no diff.
- **The runner records its working directory.** At each start, the runner
  writes the file `working-directory` in its state directory (ADR 0036). The file shows the
  last directory of the ID.
- **Each review shows where the command runs:** the host, the unix user
  and the working directory, as facts (section 6.6).

### 2.2 Local first

Everything works on one machine without the network and without
pasteless.dev. pasteless.dev only adds the link between machines.

### 2.3 The path of a request

```
 sandbox                       the machine of the user
┌──────────────┐     ┌────────┐     ┌──────────────────────────┐
│ agent        │     │        │     │ runner (one environment) │
│  │           │     │        ├────▶│  1 verify, queue         │
│  ▼           │     │        │     │  2 facts, diff, advisor  │
│ couldyou ────┼────▶│ relay  │◀────┤  4 verify decision, run  │
│  (requester  │◀────┤        │     │  5 status, history       │
│   key)       │     │        │     └──────────────────────────┘
└──────────────┘     │        │     ┌──────────────────────────┐
                     │        │◀───▶│ approval UI (device key) │
                     └────────┘     │  3 show, decide          │
                                    └──────────────────────────┘

 Between machines, pasteless.dev takes the place of the relay.
```

On one machine, all links go through the relay. Between machines, the
same messages go through pasteless.dev.

1. The requester signs the request, encrypts it for the runner, and
   sends it.
2. The runner verifies the signature and puts the request in the
   queue of its user. When the request is at the head of that queue,
   the runner computes the facts and the diff, and asks the advisors for advice.
3. The runner signs the review and encrypts it for the devices. A
   device shows it. The user approves or declines, or the approval UI
   follows the advice (auto-accept).
4. The runner verifies the decision and runs the command.
5. The runner signs the status, encrypts it for the requester, and
   writes a history record.

### 2.4 The relay

The relay does on one machine what pasteless.dev does between
machines: it forwards messages that it cannot read, make or change.

```
 sandbox A ── couldyou ──▶ ┐
 sandbox B ── couldyou ──▶ │   localhost:7785    ┌──────────────────┐
 runner chmd@laptop-3f9a1c ─▶ ├──── TCP ─────▶ │      relay       │
 runner chmd@laptop-8b2e07 ─▶ │                 └──────────────────┘
 approval UI ─────────────▶ │
 advisor ─────────────────▶ ┘
```

- **One relay for each machine, for all its users.** It keeps nothing on
  disk. In memory, it keeps only:
  - the table of connections: the key of each connection, its role, the
    environment of each runner, the keys of each approval UI, and for each
    advisor a flag: idle or busy (ADR 0021);
  - copies of keyrings and policies (below);
  - the number of each connection (`conn`, ADR 0007). It adds it when it
    forwards a request or a question to a runner. The runner copies it
    into its answer, and the relay uses it to send the answer back to that
    connection while it is open. Thus it keeps no list of requests in
    transit.
  It keeps no queue, status, output, review, decision or history: they
  belong to the runner. When it restarts, nothing is lost. The runners
  and the approval UIs connect again and send their keyrings, and a
  `couldyou` that waited uses `--resume`.
  A `couldyou` sends no chains. After a restart, the relay answers it
  `unknown-key` until a runner or an approval UI of its group has connected
  again and sent the chains.
- **One TCP port.** The default address is `localhost:7785`. The port is PSTL on
  a phone keyboard. IANA lists it as unassigned [checked 2026-12-09]. The
  client and the relay hold the address in one place. `PASTELESS_RELAY` is a
  list of relays for the approval UI, `couldyou` and `pasteless join`, separated
  by commas, with the default `localhost:7785,https://pasteless.dev` (ADR 0054).
  `host:port` is plain TCP. `tls://host:port` is TLS, verified with the system
  roots. `https://host` is a server. A list that is not valid stops the program
  with a line that names the entry.
  A runner and an advisor belong to one organization, so they use one relay
  (ADR 0055). For them, `PASTELESS_RELAY` is one entry, and the default is
  `localhost:7785`. A list of more entries stops them with a line that says so.
  They connect again after a loss. A relay that does not answer gets one line in
  the log for the same answer. A server that answers 404 for the organization
  stops them with an error.
  The approval UI connects to every entry, each one alone, and connects again
  after a loss. It has one connection for each entry, for the personal
  organization. It writes the lines in its status line, but not the line for a
  404: a user who did not log in has no organization on the server. A decision
  goes back on the relay where the review came. A runner is on one relay, so
  when that connection is down, the decision fails. The UI starts a relay for the
  first `host:port` entry only. It starts the runner and the advisor on the first
  entry that is not a server, and sets `PASTELESS_RELAY` to that entry for them.
  When the list has no such entry, it starts none and says so.
  `pasteless relay --listen ADDR` makes a relay listen on another address. The
  relay has no TLS and no certificate. It accepts `auth` for the address that it
  listens on, and for the name that was given to it, so a client can dial
  `localhost:7785`.
- **Each connection proves a key (ADR 0049, ADR 0046).** The relay sends a
  `challenge` frame first. A client with a key sends the chains of its keyrings
  that the relay may not have, and then `auth`: a signature over the challenge,
  the role and the address that it dialed, by its key. `pasteless relay --host`
  names more addresses for a relay behind a proxy. The relay verifies the
  chains, and finds the key in a keyring. If it finds none, it answers
  `unknown-key` and closes the connection. A wrong signature or host gets
  `bad-signature`. A client that gets no `challenge` stops with an error.
- **The role comes from the key.** A device or a requester key is in a user
  keyring. A runner key or an advisor key is in an organization keyring. The
  relay refuses a `hello` whose role is not the role of the key, or whose `env`
  is not the key ID of the runner (ADR 0048). Thus a process with no key in a
  keyring cannot connect as a runner, an approval UI or an advisor, and it cannot
  take the name of an environment. A new connection with a key replaces the old
  connection with the same key.
- **A client with no key can only join.** It skips `auth` and sends `hello`.
  It can then send `join`, `keyring` and `keyrings`, and nothing else. This is
  how a requester or a device that has no key in a keyring joins (ADR 0011).
- **It routes inside one group.** A group is a keyring, named by its pin. A
  device or a requester is in the group of its user keyring, and in the group of
  each organization that lists the user as a member and that the latest user keyring
  lists in `orgs` (ADR 0068), unless the organization excludes the key. A runner or an advisor is in the group of its
  organization. The relay forwards a frame only between connections that share
  a group. Thus the users of one machine do not see each other.
- **It routes with the fields in clear** of the sealed envelope
  (`type`, `env`, `to`), and with what each client said in its
  `hello`, as pasteless.dev does:
  - a request goes to the runner of its environment, or gets
    `rejected (environment offline)`;
  - a review goes to the connected approval UIs whose keys are in
    `to`;
  - a decision goes to the runner of its environment;
  - a status goes back to the connection that sent the request;
  - a later `wait`, and a `get`, go to the runner of the environment,
    which keeps its statuses and outputs;
  - a history record goes to its readers;
  - a job goes to one idle advisor whose key is in `to`, with `conn`, and
    the relay keeps nothing about it. The advice goes back to the
    runner by `conn`. With no such advisor, the relay answers
    `no-advisor`, and with advisors that are all busy it answers `busy`,
    at once (ADR 0021);
  - a `join` goes to all the connected approval UIs of the keyring that it
    names, from any client. Only the one that made the invite can verify its
    secret.
- **It keeps verified copies of keyrings and policies.**
  They are public and signed. A client sends the keyring chains and the
  policies that it has. The relay verifies each chain from version 1
  (section 5.3), accepts a keyring from any client, and keeps the whole chain,
  because a reader verifies a chain from its pin. An organization chain needs the
  user chains of its members first. For each environment, it keeps the newest
  policy. It answers the `keyring` question from its copies. Clients send their
  chains and policies to pasteless.dev in the same way. Each reader still
  verifies a chain from its own pin.
- **It bounds a flood, and a list of pins stops it (ADR 0051).** The relay keeps
  at most 8 MiB for a chain and 128 MiB for all chains. A connection with no
  proven key sends at most 128 frames, and at most 64 such connections say
  `hello` at one time. `couldyou --join` asks less often while it waits, so a
  long wait stays under the 128 frames. When the relay closes a connection
  for this reason, `couldyou` says only that the connection closed, not the
  reason that the relay sent (open). A flood then makes the relay refuse
  clients, and it cannot make the relay run out of memory. `pasteless relay` needs
  `--allow-pin PIN[,PIN]` or `--personal`, and it keeps only these keyrings. It has
  no mode that keeps every keyring: a proxy or a tunnel on the same host makes a
  relay on loopback reachable by others. A limit by source address is for the proxy.
- **A server can check the members and stop a user (ADR 0059).** A server that
  holds accounts sets two hooks. `AllowMembers` gets the number and the members
  of the newest version of each organization chain that a `keyrings` frame
  brings. When it refuses, the relay keeps none of the versions of the frame and
  answers `forbidden` with the text of the refusal. `Routes` says for each key
  whether it routes, with the pin of the keyring that lists the key (ADR 0064). For
  `false`, the relay keeps the chains, so that the organizations verify, but the key
  is in no group, and `Refresh` closes its connections with `unknown-key`. A server
  that stops a whole user answers `false` for each key with the pin of that user. The relay keeps nothing
  on disk: the server stores the chains and sends them again to a new relay
  before it gives the relay a client. `pasteless relay` sets neither hook.
- **A server can count the requests and stop them (ADR 0061).** `OnRequest` gets
  the environment ID of the runner for each request that the relay hands to the
  connection of a runner. The relay calls it after it queued the request, with no
  lock. `Block` makes the relay refuse each request with `forbidden` and the text
  `protocol.TextRequestsBlocked`, for all the organizations that it serves.
  `Unblock` ends it. The relay forwards everything else, so a person can still
  decide a request that the relay forwarded before the block. A client that
  compares the text with the constant can tell a block from another refusal. The
  relay has no limit: the server decides when to block. `pasteless relay` sets no
  hook and never blocks.
- **What a broken relay can do:** delay, drop or send a message to the
  wrong place, as pasteless.dev can. It cannot read, make or change a message.
- **Plain TCP shows metadata.** A host that can sniff the network sees
  environment IDs, key IDs and sizes. For a relay on a LAN, put a TLS terminator
  in front of it, or use a VPN or a tunnel, and connect with `tls://host:port`.
- **The approval UI starts the relay if none runs.** The UI connects to the
  address of the relay. If nothing answers, and the address is the default, the
  UI starts `pasteless relay` as a child process. If two UIs start a relay
  together, one bind fails, and that UI connects to the other relay. The bind is
  the lock.
- **The approval UI starts the relay for one user.** When the UI starts the
  relay, the relay keeps the keyrings of the user: the user keyring and the
  personal organization. The UI starts `pasteless relay --personal`. The flag
  reads the two pins from the data directory (`PASTELESS_DATA_DIR`, or the
  default), and it stops with an error when the directory has no keyring. A pin
  is the hash of version 1, so the pins do not change, and the relay needs no
  restart when a device or a runner is added. A rogue agent on the host cannot
  store a keyring of its own, so it cannot fill the relay (ADR 0051). Only the UI
  starts a relay. `serve` and `advisor` connect to a relay, and they try again
  every 10 seconds at most until one answers.
  - **The package has user units** (`/usr/lib/systemd/user/`, none enabled).
    `pasteless-relay.service` runs `pasteless relay --personal`, so a relay that
    systemd starts keeps the same keyrings as the relay of the UI. It limits its
    memory and its privileges, and it holds no secret.
    `pasteless-runner@ID.service` runs `pasteless serve ID` after the relay unit.
    It has no sandbox options, because `bwrap` needs user namespaces. The admin
    changes the directory and the environment of a runner with a drop-in
    (`systemctl --user edit`). On a server, `loginctl enable-linger USER` starts
    the units with no login.
  - **Everything else needs a relay that the admin runs.** This is the case for
    a runner or an advisor with no UI, a second unix user on the same host, and
    a relay on a LAN. The admin starts `pasteless relay`
    with the launcher of the host (systemd), with `--allow-pin` for the pins to
    keep, or with `--personal` for the keyrings of one user, and the programs
    connect to it. `pasteless pins` writes the pins of the keyrings of a machine
    on one line, for `--allow-pin` on another host. `--long` writes one line for
    each keyring, with the kind and the name. The automatic relay
    answers `forbidden` ("this relay does not keep this keyring") to the
    keyrings that it refuses, and
    `unknown-key` to the key that is in no keyring that it keeps, so the
    connection fails. The relay logs the pin that it refuses.
  - **Why.** `pasteless relay` is made for the keyrings of one person.
    `pasteless pins` writes the pins of these keyrings. It does not list the
    members of a shared organization. A team or a company runs its own relay.
- **A program stops the processes that it started.** This is one rule for the
  relay, the runner and the advisor, and for any program that starts one. The
  approval UI starts the relay, the runner and the advisor. When the starter
  stops, for any reason and a crash included, the processes that it started
  stop. A process that was already running is not stopped: the starter did not
  start it. A second program that uses a process of
  another program loses it when that program stops. The runner and the advisor
  try again until a relay answers, and the UI offers to start a runner.
  - **How it works.** The starter makes a pipe and passes the read end to the
    child as a file descriptor. It sets the variable `PASTELESS_PARENT_FD` to the
    number of the descriptor. The starter keeps the write end open. When the
    starter stops, the system closes it. The child reads end-of-file and stops,
    as if it got `SIGTERM`. The commands `relay`, `serve` and `advisor` do this
    with one function (`internal/parent`), and they have no flag for it.
  - **No variable, no rule.** A process that a user starts, in a terminal or from
    a launcher such as systemd, has no variable and runs until a signal. An admin
    can set the variable in a unit file on purpose. The commands do not read their
    standard input, so a pipe that a wrapper gives them (`ssh`, `docker run -i`,
    cron) does not stop them.
  - **The child does not pass it on.** The child removes the variable from its
    environment and sets close-on-exec on the descriptor, so the commands that a
    runner runs do not get it.
  - **A clean stop is quicker.** The UI sends `SIGTERM` to a child when it exits
    normally, and kills the child after 5 seconds. The pipe is the way when the
    UI cannot do that.
- **A relay that stops is replaced.** The runners, the approval UIs and the
  advisors that lose the connection connect again with a pause that grows to
  10 seconds, and send their keyrings. The UI starts a relay if none runs. The
  relay keeps nothing else.
- **The UI never starts a relay for another address.** A relay that must run
  all the time, for example on a LAN, is a service that the admin configures with
  the launcher of the host, for example systemd. If nothing answers at that
  address, the UI stops with an error.
- **A relay is local in version 1.** The relay of a LAN serves the hosts of that
  LAN. Runners and approval UIs connect to pasteless.dev themselves for the
  other hosts.

## 3. Threat model

### 3.1 What Pasteless protects

In order of importance:

1. **Access to the run interface.** Only the requesters of members can
   send requests, and only within the roles of their user. No third
   party, and not pasteless.dev, can put a request in front of an
   approver. A request without a valid signature is refused before any
   review.
2. **The integrity of decisions.** A command runs only with valid
   signed decisions, from devices of members whose roles allow it.
3. **The confidentiality of inputs and outputs.** The command, the
   mode, the names of the secret files, the reason (`why`), the diff, the
   facts, the advice and the output are encrypted end to end.
   pasteless.dev and the relay see only metadata (section 4.10).
4. **The credentials and the hosts behind each runner.**

### 3.2 Actors

| Actor | Examples | What it can do |
|---|---|---|
| **The agent** | A model mistake. A prompt injection in a web page, an issue or a dependency. A compromised agent provider. | It can send any request with its requester key. It can read its requester key. It can write in the directories that its sandbox mounts. It can send many requests to learn from the results. |
| **A third party who acts as the agent or as the user** | A process that reaches the port of the relay. A key stolen from a sandbox or a host. | It can send messages to a runner, through the relay or pasteless.dev. |
| **pasteless.dev, compromised** | A breach of its servers. A compromise of its operator. | It can delay, drop or replay any message between machines. It can give a wrong keyring version. It can try to give a wrong key. It sees metadata. |
| **A stolen device** | A lost laptop with an unlocked approval UI. | It can sign decisions and changes to the user keyring of its user, until pasteless.dev blocks its key or a signed removal reaches the runners. |
| **A modified approval UI** | A user who changes the code of their own approval UI. | It can sign any decision with its device key. It can say anything about how it decided. |
| **An admin of an organization** | A member with the admin role. | It can add and remove members, roles, runners and policies of its organization. It cannot sign a decision for another member. It cannot add a key to the user keyring of a member. |
| **An automation admin, compromised** | The identity system or HR system of a large organization, with a device key and the `admin` role, so that it signs role changes without a person. | All that an admin can do, at machine speed: give a role to a member, add a member whose user keyring the attacker controls, change a policy. |
| **A person with a shell on the host of a runner** | The administrator of a server. | Everything that the shell gives. Pasteless adds nothing and removes nothing. |

### 3.3 What Pasteless prevents

1. **pasteless.dev cannot run a command.** A runner runs a command only
   with a decision signed by a device of a member whose roles allow
   it. pasteless.dev has no device key.
2. **pasteless.dev cannot make or change a request.** Every request is
   signed by a requester key in the user keyring of a member.
3. **pasteless.dev cannot approve.** No approval UI comes from
   pasteless.dev. There is no web UI.
4. **pasteless.dev cannot read content.** Requests, reviews, statuses,
   outputs and history records are encrypted end to end. pasteless.dev
   sees only the metadata in section 4.10.
5. **pasteless.dev cannot add a key.** A key enters a user keyring only
   in a version signed by a device of that user. A runner or a member
   enters an organization keyring only in a version signed by an
   admin. An invite uses a one-time secret that pasteless.dev never
   sees (section 5.8).
6. **A decision is for one review only.** It names the hash of the
   review. The review names the environment, the command, the mode and
   the snapshot. A runner refuses a decision for another review.
   If a command ran in the environment, or the directory changed,
   after the review, the runner makes a new review, and the old
   decisions are not valid (section 6.2). In version 0 the runner
   looks only at the commands that ran, because it has no diff
   (ADR 0022).
7. **A replayed request does not run twice.** A runner keeps the hash of
   each request that it received. When the same bytes come again, it
   answers with the existing request, and never queues it a second
   time.
8. **The agent cannot read reviews.** Reviews are encrypted for the
   devices, also through the relay. Thus the agent cannot test
   variations of a command against the advisor.
9. **A command cannot read the keys of Pasteless.** The runner runs every
   command in a bwrap sandbox. The sandbox hides the state directory of
   every runner and the directory of the approval UI.
10. **A third party cannot act as the agent.** Without the requester
    key, its requests are refused.
11. **An admin cannot act as a member.** An admin cannot add a device
    or a requester to the user keyring of a member. An admin can only
    narrow what a member can do.
12. **The relay cannot run, approve or read anything,** for the same
    reasons as pasteless.dev (items 1 to 5). An agent cannot connect to
    the relay as a runner or an approval UI: the relay needs a key in a
    keyring for these roles, and the sandbox of a command hides the keys
    (section 2.4).

### 3.4 What Pasteless does not prevent

1. **The agent with its own key.** A signature proves who asks. It does
   not prove that the request is safe. The review and the approval are
   for this case.
2. **A stolen requester key.** A person who copies a requester key out
   of a sandbox can send requests as that agent. This stops when the
   user removes the key. Each of these requests still needs an
   approval. The review shows the requester and its user.
3. **Which agent holds a requester key.** A requester key is a file in
   a sandbox. A user can copy it to another sandbox, or let another
   agent use it. Pasteless cannot prove which agent, or which agent
   provider, sends a request. An organization cannot use Pasteless to
   forbid agents that it does not supply.
4. **The user who does not read.** Pasteless cannot ensure that a user
   reads what they approve. It shows facts first, to help.
5. **Auto-accept.** When a user turns on auto-accept, their approval UI
   approves strong accepts that are auto-acceptable, when the advisor has no
   doubt about the declaration. An advisor can be wrong.
   A modified approval UI can approve anything. A runner can require
   more than one approver (section 6.10), but it cannot know if a user
   read the review.
6. **Oracle attacks on secrets.** A command can read a secret file
   that the request names. The runner replaces each value of that file
   in the output. A command can still disclose a
   length, a count, or one character for each request. Only an advisor
   with the history can see this pattern. Version 0 gives the advisor no
   history (ADR 0023), so a person must see it.
7. **Remote writes in `read` mode.** Without read-only credentials, the
   runner cannot enforce `read` on a remote system. The verb rules and
   the advisor deny a request whose declaration is clearly wrong
   (section 6.3). A remote write that both miss runs.
8. **Changes to files during a run.** The runner checks the directory
   just before the run. The agent can still change files during the
   run, if its sandbox can write there.
9. **Ignored files and links.** The diff does not show files that git
   ignores, and it shows a symbolic link as one line. A command can run
   an ignored script, or follow a link out of the directory.
10. **Plant now, run later, without a diff.** In version 0 there is no diff
   (ADR 0022). Also later, in a directory that is not a git repository,
   there is no diff. The agent can put a line in a
   script, and a later command runs it. Only the history can help the
   advisor here, and version 0 gives it none (ADR 0023).
11. **A removal that pasteless.dev holds.** pasteless.dev can hold the
    removal of a stolen device. The stolen device then signs decisions
    until an honest device acts on that runner (section 5.13).
12. **Timing.** pasteless.dev can delay requests and decisions, and can
    give them to two runners at chosen times. There is no order
    between runners, and no order between the queues of two users.
13. **The provider of the agent.** It sees the outputs that its agent
    receives.
14. **An automation admin.** A large organization changes many roles
    each day. Its admins cannot sign each change by hand. The
    organization can give a device key with the `admin` role to its
    identity system. Pasteless cannot prevent this. Then a compromise
    of the identity system can add a member or give a role, and thus
    give approvals. The audit shows which admin key signed each
    change. To limit the risk, an organization can keep the policies
    signed by people only (open question 7.12).
15. **A copied runner key.** A person who copies the state directory of
    a runner to another machine gets a second runner with the same key.
    No signature can tell the two apart. Two checks make it visible:
    pasteless.dev refuses a second connection with a runner key that is
    already connected, and tells the admins (the relay refuses a
    second runner with the same name); and the two runners write
    history records with the same `seq`, which every reader sees as a
    conflict. The first check is not a security guarantee, because
    pasteless.dev is not trusted.
16. **The shell of the host.** A person with a shell on the host of a
    runner has its access. Pasteless does not protect a host from its
    own administrator.

17. **Other sockets that are files.** A command has no network, but it can
    connect to a socket of the host that its unix user can open. The sandbox
    hides the runtime directory, the sockets of the SSH agent and of the container
    runtimes, and the sockets of tmux and of the X server. It does not hide the
    others, for example the sockets of local services in `/run`. Such a service can
    act for the user.

### 3.5 What Pasteless needs from the sandbox

Pasteless does not prepare sandboxes. The user chooses the sandbox and
installs `couldyou` in it. Pasteless is safe only if the sandbox does
these things:

- It lets `couldyou` reach the relay, for example with the network of the
  host (section 4.11). It never mounts the state directories of Pasteless.
- It gives no other way to the host: no container runtime socket, no
  host process namespace, no SSH agent.
- It protects the files that the host runs without review, when the user
  also works in the project directory on the host: `.git/config`,
  `.git/hooks`, editor tasks, `.envrc`, the configuration of the agent,
  `.devcontainer/`. The sandbox mounts them read-only, or the agent works
  in a separate clone. Many sandboxes, for example a devcontainer, do not
  do this by default. The agent can then write a file that the host runs
  later, for example in `git commit`, with no approval. If the user never
  uses the directory on the host, this risk does not exist.

The documentation gives examples for common sandboxes. The package has one
example, `examples/sandbox/sandbox.sh`, for podman and docker. It is a file to
read and to change. It is not executable, and Pasteless does not run it.

## 4. Protocol

### 4.1 Rules

1. **One protocol everywhere.** The links through the relay and the
   links through pasteless.dev carry the same messages. Only the
   transport changes. Version 1 has no MCP. Web chats come later
   (section 4.12).
2. **Authority is in signatures, never in the transport.** A connection
   credential only lets a program connect. It never makes a message
   valid.
3. **Sign the bytes, then encrypt.** The signer signs the exact bytes of
   the message. Then it encrypts the signed envelope for the
   recipients. The receiver decrypts, verifies the signature, and then
   reads the message. Nobody needs a canonical form of JSON.
4. **The signed message names its recipients.** Thus nobody can take a
   signed message and encrypt it for another recipient.
5. **Strict reading.** A message is a JSON object in UTF-8. The reader
   refuses duplicate keys, unknown fields, wrong types and values over
   their limits.
6. **One message type, one signer, one meaning.**
7. **Messages name keyring versions.** Each message that a device or a
   requester signs names its user keyring and the latest version of it
   that the signer knows. Each message that a device or a runner signs
   for an organization names the latest version of the organization
   keyring that the signer knows (section 5.13).
8. **No hand-written cryptography.** Only standard formats and
   maintained libraries.

### 4.2 The envelope

Each message is in a DSSE envelope (Dead Simple Signing Envelope):

```json
{"payloadType": "application/vnd.pasteless.review.v1+json",
 "payload": "<the message, base64>",
 "signatures": [{"keyid": "mldsa44:3f9a…", "sig": "<base64>"}]}
```

- The signature covers the type and the message together. A signature
  for one type is not valid for another type.
- The **hash of a message** is the SHA-256 of `PAE(type, message)`, the
  DSSE pre-authentication encoding `"DSSEv1" SP LEN(type) SP type SP
  LEN(message) SP message` (lengths in decimal, no leading zeros), written
  `sha256:<64 lowercase hex digits>`. The lengths make the hash cover the
  type and the message with no ambiguity. Other messages name a message by
  this hash. Every implementation must compute it this way.
- All signatures are ML-DSA-44 (ADR 0042), in the pure mode of FIPS 204 with an
  empty context.
- A `keyid` is the id of a key: `mldsa44:` and the 64 hex digits of the SHA-256
  hash of the public key. The full key is only in the keyrings and in `join`.

### 4.3 The sealed envelope

A sealed envelope is a signed envelope, encrypted for one or more
recipients:

```json
{"sealed": "<encrypted signed envelope, base64>",
 "to": ["mlkem768x25519:7c21…", "mlkem768x25519:aa01…"],
 "type": "review", "env": "prod", "bytes": 4210}
```

- `to`, `type`, `env` and `bytes` are in clear, for routing. They are
  the metadata that pasteless.dev and the relay see.
- The encryption format is in ADR 0002 and ADR 0042: HPKE with the KEM
  MLKEM768-X25519. A key in `to` is the id of the key of a recipient:
  `mlkem768x25519:` and the 64 hex digits of the SHA-256 hash of the key.
  At most 64 recipients.
- Inside the signed message, `to` names each recipient by the id of its
  signing key. The receiver finds the encryption key of each recipient in
  the keyrings, and verifies that the ids of these keys are the ids in the
  `to` of the sealed envelope.

### 4.4 On the wire

- One frame for each line, as JSON. Base64 has no line breaks. A frame
  is an object with exactly one body key (`hello`, `sealed`, `decision`,
  `join`, `policy`, `keyrings`, `ready`, a question, `online` or `error`), and
  the optional numbers `ref` (chosen by the asker) and `conn` (set by the
  relay or the server, to send answers back). The fields, the answers,
  the error codes and which role may send which frame are in ADR 0007.
- At most 256 KiB for each frame (ADR 0042). Larger content goes in `blob`
  messages.
- Each connection starts with `hello`. Each side gives the protocol
  versions that it knows. The other side chooses one, or sends `error`
  and closes.

### 4.5 Messages with authority

| Message | Signer | Encrypted for | Says |
|---|---|---|---|
| `request` | Requester | The runner | "Run this command in this environment, with this mode." |
| `review` | Runner | The devices of the members who may approve, and the devices of the user of the requester | "This is request ID, with these facts, this diff and this advice." |
| `decision` | Device | Not encrypted | "Approve this review", or "decline this request". |
| `status` | Runner | The requester | "This is what happened to request ID." |
| `job` | Runner | The advisors of the keyring | "Give advice on request ID." The relay sends it to one advisor. |
| `advice` | Advisor | The runner | "This is my advice on the job with this hash." |
| `blob` | Not signed: a signed message names its hash | As the message that names it | A part of an output or of a diff. |
| `record` | Runner | The devices of the users that decided the request (ADR 0057). The other readers that the policy lists are not served yet. | "Request ID was settled like this." The history record. |
| `progress` | Runner | The devices of the users that decided the request, at most 64 (ADR 0058) | "This is the output of request ID so far." The text of each stream, with the secrets replaced. |
| `user-keyring` | A device of the user | Not encrypted | "This is version N of the user keyring of this user." |
| `org-keyring` | A device of an admin | Not encrypted | "This is version N of the organization keyring." |
| `policy` | A device of an admin | Not encrypted | "These are the rules of environment E." |
| `join` | The new key, with the invite secret | Not encrypted | "Add me to this keyring." |
| `proposal-reject` | A device that may sign the keyring | Not encrypted | "I reject these items of the proposal of this keyring." It has no effect on the keyring (section 5.15). |

Keyrings, policies and decisions are not encrypted. They contain keys,
rules and hashes, not content.

### 4.6 Questions

Questions have no authority. They are not signed. A wrong answer cannot
make a command run.

| Question | Asks |
|---|---|
| `hello` | "These are my versions and my role." A runner also names its environment, an approval UI its keys, and an advisor its key. |
| `wait` | "Send me the `status` of request ID when there is one, or after N seconds." |
| `get` | "Send me the blob with this hash." |
| `keyring` | "Send me the versions of the keyring with this pin, after version N." For an organization, the answer also has the newest policy of each of its environments. |
| `proposal` | "Send me the proposal of the keyring with this pin." The pin is the organization of the connection, or the user keyring of the device. Only a device that may sign the keyring gets the answer: the text of the proposal, or nothing (section 5.15). |
| `watch` | "Send me the reviews of this runner." Only an approval UI may ask it: the relay and pasteless.dev refuse it from a requester. |
| `environments` | "Which environments can I use?" The answer is `online`: the IDs of the runners that are connected. |
| `error` | "I refused your message for this reason." |

### 4.7 The fields

The fields show the content. The exact schema is in the protocol
package, with test vectors.

**`request`**

```json
{"to": "mldsa44:<runner key>",
 "env": "prod",
 "command": "kubectl get pods -n web",
 "mode": "read",
 "unhide": [],
 "expose": [],
 "why": "the login page returns 500, so I check the pods",
 "nonce": "b1946ac92492d2347c6235b4d2611184",
 "user": {"pin": "sha256:…", "version": 9}}
```

- `command`: a shell command line, run with `bash -c`. At most 2000
  characters. No control characters, except the newline and the tab, so
  that a here-document works.
- `mode`: `read`, `write` or `irreversible` (section 6.3). `couldyou` uses
  `read` when the agent gives no mode.
- `unhide`: the hidden files that the command needs (section 6.4).
- `expose`: the parts of the host that the command needs, beyond the
  default sandbox: `network`, `processes`, or `device:/dev/NAME` (section 6.3,
  ADR 0013 and ADR 0043).
- `why`: why the agent needs the command, in its own words. It is
  optional: an empty text means that the agent gave none. At most 128
  characters. No control characters. The review shows it as text from
  the agent: Pasteless does not check it (ADR 0026). It is not the name
  of the requester (section 5.4).
- `nonce`: random. Two requests with the same command have different
  hashes.
- `user`: the user keyring of the requester, and the latest version of
  it that the requester knows.
- The runner gives the request its id: `ENV:N`, for example `prod:42`.
  The same request bytes, sent again, get the same id. Thus a requester
  can send again after a lost connection, and the request does not
  run twice.

**`review`**

```json
{"id": "prod:42",
 "request": "sha256:5891…",
 "to": ["mldsa44:<device key>", "mldsa44:<device key>"],
 "requester": {"key": "mldsa44:7c21…", "name": "laptop sandbox",
               "user": "sha256:<pin>", "user_name": "alice", "roles": ["sre"]},
 "env": "prod",
 "command": "kubectl get pods -n web",
 "mode": "read",
 "expose": [],
 "why": "the login page returns 500, so I check the pods",
 "facts": [ … ],
 "auto_acceptable": true,
 "blockers": [],
 "diff": {"snapshot": "4b825dc…", "base": "9a1f…", "blob": "sha256:…", "bytes": 4210},
 "advice": {"name": "qwen3-8b, prompt v4", "recommendation": "accept", "strength": "strong",
            "mode_correct": true, "mode_strength": "strong", "explanation": "…"},
 "origin": "advisor", "advisor": "mldsa44:…",
 "history": {"blob": "sha256:…"},
 "policy": 7, "org": {"pin": "sha256:…", "version": 31},
 "after_record": 1042,
 "expires": "2026-11-26T11:00:00Z"}
```

- `requester`: the requester key and its name, and the user that it
  belongs to, with the roles of that user in this organization.
- `why` is the `why` of the request, or an empty text. The runner copies
  it. The approval UI shows it as text from the agent.
- `diff` is `null` when the working directory of the runner is not a
  git repository.
- `advice` is the advice as the advisor gave it. The runner never
  changes it. It is `null` when the review has no advice (section 6.7).
- `origin` says where the advice comes from. The value is `"advisor"`: an
  advisor of the organization signed it (ADR 0017, ADR 0044). The review also
  has the key of that advisor in `advisor`, and the approval UI shows the name
  that the keyring gives, not the name in the advice. It is present only
  with `advice`.
- `auto_acceptable` and `blockers`: whether an approval UI may auto-accept
  this review, and the facts that block it (section 6.8). `blockers` is
  empty when `auto_acceptable` is true, and it has at least one fact when
  `auto_acceptable` is false.
- `after_record`: the `seq` of the last history record of the
  environment when the runner made the review (section 6.2).
- `expires`: the runner refuses a decision after this time, by its own
  clock. It then signs a new review of the same request.

**`decision`**

```json
{"approve": "sha256:<hash of the review>",
 "user": {"pin": "sha256:…", "version": 9},
 "org": {"pin": "sha256:…", "version": 31},
 "at": "2026-11-26T10:02:13Z"}
```

or

```json
{"decline": "sha256:<hash of the request>",
 "user": {"pin": "sha256:…", "version": 9},
 "org": {"pin": "sha256:…", "version": 31},
 "at": "2026-11-26T10:02:13Z"}
```

- An approval names a review. Only the review at the head of a queue
  can be approved.
- A decline names a request. It can decline any request in any queue,
  at any time. It must come from a device of a member who may approve,
  or of the user of the requester (section 6.10).
- A decision approves or declines one request only. There are no
  batches.
- A decision does not say if a user or an automatic setting made it.
  The runner cannot verify that.

**`status`**

```json
{"id": "prod:42",
 "request": "sha256:5891…",
 "to": "mldsa44:<requester key>",
 "status": "done", "exit": 0, "flags": ["redacted"],
 "stdout": {"blob": "sha256:…", "bytes": 1234}, "stderr": null,
 "org": {"pin": "sha256:…", "version": 31}}
```

**`record`** (history record)

```json
{"env": "prod", "seq": 1042,
 "id": "prod:42", "request": "sha256:…", "review": "sha256:…",
 "command": "kubectl get pods -n web", "mode": "read",
 "why": "the login page returns 500, so I check the pods",
 "unhide": [], "expose": [], "requester": "mldsa44:7c21…", "user": "sha256:<pin>",
 "decided_by": ["mldsa44:aa01…"],
 "advice": {"name": "qwen3-8b, prompt v4", "recommendation": "accept", "strength": "strong",
            "mode_correct": true, "mode_strength": "strong", "origin": "advisor",
            "advisor": "mldsa44:…"},
 "no_advice": "",
 "status": "done", "exit": 0, "output_bytes": 1234,
 "stdout": {"blob": "sha256:…", "bytes": 1234}, "stderr": null,
 "org": {"pin": "sha256:…", "version": 31}}
```

- `stdout` and `stderr` name the output that the requester got, like the
  fields of the status. The blob is the same one: the runner seals it for the
  requester and for the devices of the users that decided the request. They
  are `null` when the stream is empty or the status is not `done`
  (ADR 0057).
- `seq` goes up by one for each record of a runner. A gap shows a
  record that somebody held.
- `why` is what the agent said about why it needed the command, or an
  empty text. The record keeps it so that, after an incident, a reader
  can see what led to the command (ADR 0026).
- `advice` is the advice of the review that the decision used, without
  the explanation. The review that `review` names has the explanation.
  It is `null` when that review had no advice. With a renewed review,
  the record has the last one (ADR 0020).
- `no_advice` is `""` when `advice` is not `null`. Else it says why:
  `failed` (the command did not start, or ended with an error), `timeout`
  (it did not end in time), `bad_output` (the output is not valid advice),
  `no_review` (the request ended with no review), `no_advisor` (no advisor
  can give advice: none is in the keyring, or none is connected) or `busy`
  (all advisors are busy, ADR 0017). Every record has `advice` or
  `no_advice`. When an advisor gave the advice, `advice` also
  has the key of the advisor.
- The record does not say if a person or the auto-accept rule decided.
  The advice and the status show if the advice was followed (ADR 0020).

**`progress`** (the output of a running command, ADR 0058)

```json
{"env": "prod", "id": "prod:42", "seq": 3,
 "stdout": "task 1\ntask 2\n", "stderr": "",
 "org": {"pin": "sha256:…", "version": 31}}
```

- The runner signs it and seals it for the devices of the users that decided
  the request. The requester and the advisor are not recipients. It has at
  most 64 recipients, like every sealed message. The recipients are first the
  devices that decided, then the other devices of these users, in the order
  of the keyring. A device that does not fit cannot read the output. The
  same rule applies to the blob and to the record of ADR 0057.
- The runner sends one at most every 2 seconds, and only when the output
  changed. It sends a last one when the command ends, before the status.
- Each message is a whole view. `seq` starts at 1 and goes up by one for
  each message of a request. A device ignores a message whose `seq` is not
  larger than the last one.
- Each stream has the first 8 KiB and the last 8 KiB of the output, and the
  marker of the omitted bytes, as the final output has. A text has at most
  32 KiB: a longer one keeps its last 32 KiB.
- The runner replaces the values of the exposed files and runs the scanner
  on the text, as for the final output. It cuts each stream after its last
  newline, so that a line that is not complete is not shown. The last
  message of a request is not cut.
- The text is a preview. The final output can differ, because the runner
  checks it once more as a whole.

### 4.8 Status lines for the agent

`couldyou` works like `ssh`. The standard output and the standard error of
the command go to its own standard output and standard error, and its exit
code is the exit code of the command. When the command ran and nothing is
special, `couldyou` prints nothing of its own.

In the other cases, `couldyou` prints lines on stderr, after the output.
Each line starts with `couldyou: `. The first line is the status line
below. A second line tells the agent what to do next. The runner sends the
ID in a `queued` status as soon as it accepts a request. ADR 0012 has the
exact lines.

| Status line | Meaning |
|---|---|
| (no line, or `output truncated`, `output redacted`, `stopped after the time limit`) | `done`: it ran. The output is on stdout and stderr. The lines show the flags `truncated`, `redacted` and `timeout`. |
| `pending ID` | No answer yet. Use `couldyou --resume ID`. Do not send the request again. |
| `withheld ID exit=CODE (WHY)` | It ran. The output is not sent: the scanner of the output could not check it. |
| `declined ID` | A device declined it. |
| `declined ID (REASON)` | The approval UI declined it because the advisor judged the declaration wrong, for example `the advisor judges this command irreversible`. Nothing ran. |
| `rejected ID (REASON)` | Not run: `too long`, `control characters`, `diff too large`, `mode not allowed`, `no policy`, or a wrong declaration, for example `declared read, but kubectl delete writes`. |
| `rejected (REASON)` | Not queued, no id: `unknown environment`, `environment offline`, `unknown key`, `not a member`, `bad signature`, `relay blocked`. `couldyou` also uses this line when it refuses a request before it sends it, for example for an unknown environment, a `why` that is too long or a requester that has not joined. |
| `ignored ID (runner stopped)` | The runner stopped before a decision. Nothing ran. |

### 4.9 The links

| Link | Transport | Connection credential | Messages |
|---|---|---|---|
| `couldyou` to the relay | TCP, or TLS | A signature of the requester key over a challenge. None to join | Requests, `join`, questions |
| Runner to the relay | TCP, or TLS | A signature of the runner key over a challenge | All |
| Approval UI to the relay | TCP, or TLS | A signature of the device key over a challenge | All |
| Advisor to the relay | TCP, or TLS | A signature of the advisor key over a challenge | `ready`, advice, the question `keyring` |
| `couldyou` to pasteless.dev | WebSocket over HTTPS | A signature of the requester key over a challenge | All |
| Runner to pasteless.dev | WebSocket over HTTPS, opened by the runner | A signature of the runner key over a challenge | All |
| Approval UI to pasteless.dev | WebSocket over HTTPS | A signature of the device key over a challenge | All |
| Web chat to pasteless.dev (later) | MCP over HTTPS | OAuth, as the chat provider requires | Sealed envelopes that the Skill makes |

- The relay and pasteless.dev carry the same messages. On every link,
  requests, reviews, statuses, blobs and history records are sealed.
  Decisions, keyrings, policies and `join` messages are signed, not
  encrypted (section 4.5).
- Runners open no port and no socket. They connect out to the relay
  and to pasteless.dev.
- A connection to a server is for one organization. A client opens one
  connection for each organization that it needs (ADR 0053). A local relay
  serves all organizations, so a client opens one.
- pasteless.dev keeps no request for a runner that is not connected. It
  answers `rejected (environment offline)`.
- A connection credential is a signature with a key that a keyring
  contains. pasteless.dev has a copy of the keyrings for this. Thus
  there are no bearer tokens to steal. ADR 0046 defines the challenge
  and the login.
- A server knows an organization only after a claim (ADR 0060). A
  client claims it with `PUT /v1/orgs/<pin>` over HTTPS. The body has a signed
  `claim` message, version 1 of the organization chain and the user chain of
  the admin that signed it. The server answers `201` when it made the
  organization and `409` when it knew it. For a pin that the server does not
  know, the WebSocket gets HTTP 404 (ADR 0054).
- The client has one server domain name, in one place. Nothing in the
  protocol depends on the name pasteless.dev.

### 4.10 What pasteless.dev sees

- The account, the environment, the key ids of senders and recipients.
- The type of each message, its size and its time.
- Keyrings, policies and decisions, which contain no content, and
  `join` messages: public keys and the name of the new key.
- It does not see commands, diffs, facts, advice, outputs or history.

### 4.11 The `couldyou` command

`couldyou` works like `ssh`: it has options, and no subcommands. The
first word that is not an option starts the command. `--` ends the
options. Thus `couldyou join a b` runs the unix command `join a b`.

```
couldyou [--on ID] [--read | --write | --irreversible] [--unhide FILE]...
         [--expose WHAT]... [-t SECONDS] [--why TEXT] [--] COMMAND...
couldyou --resume ID [-t SECONDS]
couldyou --join STRING
couldyou --environments
couldyou --help
```

- **The relays.** `PASTELESS_RELAY` is the list of relays (section 2.4).
  `couldyou` sends a request to one relay at a time, in the order of the list
  (ADR 0054). It dials the next entry only when the one before refuses, so a
  local environment does not wait for the server. A relay that is not running
  counts as a refusal. It may skip an entry that it knows cannot accept the
  request. It must not skip any other entry. When all refuse, the error lists the
  answer of each relay. With one relay, the error is its answer. The sandbox must
  let `couldyou` reach them (section 3.5). `couldyou --environments` asks every
  relay, and an environment is online when one relay says so. A server has one
  relay for each organization, so `couldyou --environments` asks each
  organization of the user on a server.
- Without `--on`, the request goes to the environment that the invite
  named when the requester joined. With `--on`, `couldyou` finds the
  organization of the environment in the keyrings that it keeps, and connects to
  that organization on a server (ADR 0053). When no kept keyring has the
  environment, `couldyou` gets the keyrings of the other organizations of the user,
  one connection at a time, and keeps them. Before it sends the request, it asks
  the relay of the organization for the newer versions of the keyring, so a
  runner that left gets no request. If no organization has the environment,
  `couldyou` stops with an error.
- `--on` takes the key ID of a runner, or its name. A key ID is unambiguous in all
  organizations. `couldyou` resolves a name to a key ID with the keyrings that it
  trusts, before it sends the request. A name never reaches the wire. If a name
  matches runners of more than one organization, `couldyou` stops with an error and
  lists the key IDs. It never picks one. `--on ORG/NAME` limits the search to one
  organization. `ORG` is the label of the organization (below), and `NAME` is the name
  of a runner. `ORG` is the text before the first slash. When no organization has this
  label, `couldyou` stops with an error that lists the labels.
- **The label of an organization** is its `name` in `orgs` of the user keyring. The
  client sets it when it adds the organization: at the first start (`personal`), at a
  join, and when the user accepts a proposal that adds an organization. The label is
  the name that the admin of the organization gave. The client changes it in two cases:
  - The name has a slash. The client replaces each slash with a hyphen.
  - The user keyring has this label already. The client adds the smallest free suffix:
    `acme-1`, `acme-2`. It cuts the name before the suffix when the label would be
    longer than `MaxName`.

  The approval UI shows the label that it will add before the user accepts, and it signs
  that label. An item of a proposal takes the labels of the items before it, so a skipped
  item can leave a gap in the suffixes. The label
  is stored in the user keyring, so each device of the user has the same labels. A
  label does not change by itself. A label that was removed is free again. To rename an
  organization, remove it and add it again. An old user keyring can have two
  organizations with the same label. Then `--on ORG/NAME` stops with an error, and the
  user names the runner by its key ID. A label gives no authority: the pin does.
- Without a mode option, the mode is `read`.
- `--unhide` names a hidden file or an agent socket that the command
  needs (section 6.4). Without it, all of them are hidden, in every
  mode.
- `--expose` names a part of the host that the command needs:
  `network`, `processes` or `device:/dev/NAME` (section 6.3). Without it, the
  command sees the default sandbox: it has no network.
- `couldyou` does not pass stdin to the command (open question 7.18).
- `couldyou` waits `SECONDS` (default 90), then prints `pending ID`.
- Exit status: the exit code of the command when it ran. 125 when there
  is no result (`withheld`, `declined`, `rejected`, `ignored`, `pending`, or
  an error of `couldyou`), with a first line on stderr that starts with
  `couldyou:`.
- `--join` enrolls the requester (section 5.8). `--name TEXT` suggests a
  name for the requester. Without it, the suggestion is the host name. The
  user decides the name when the invite is used. At the end, it prints a short paragraph for the
  instructions of the agent (ADR 0012 has the text). If no approval UI of the keyring is
  connected, the relay refuses the `join` with `offline`. Then `couldyou` stops at once and says to
  start `pasteless`. It does not send the `join` again.
- `--environments` lists the environments of the organizations that
  the user trusts, with their state.
- `--help` is written for an agent to read.

### 4.12 Web chats (later)

Web chats are not in version 1. They are a feature for later. This
section shows that the protocol leaves room for them. Version 1 does not
build MCP.

Web chats send requests through MCP to pasteless.dev. The chat needs
code execution and the pasteless Skill, which the user adds from the
public repository.

- The Skill contains a short script. The script makes the keys, joins,
  signs requests, seals them, and opens statuses. It uses a standard
  library, never cryptography that the model writes.
- The model copies sealed envelopes between the script and the MCP
  tools. A wrong copy fails the signature, and the request is refused.
- pasteless.dev never gives the procedure. A compromised pasteless.dev
  could give a procedure that makes a key that it knows.
- A chat without code execution is not supported.

MCP tools on pasteless.dev:

| Tool | Arguments | Result |
|---|---|---|
| `run` | `envelope` (sealed request), `wait` | The sealed status, or `pending ID` |
| `resume` | `id`, `wait` | The same as `run` |
| `get` | `hash` | A sealed blob |
| `keyring` | `pin`, `after` | Keyring versions |
| `join` | `envelope` (join message) | `joined` or an error |

The results are text only. The `instructions` of the server say that
requests must be signed with the pasteless Skill, and nothing more.

## 5. Keys and keyrings

### 5.1 Who owns what

| Thing | Belongs to | Signed into | By |
|---|---|---|---|
| **Device** | A user | The user keyring | A device of that user |
| **Requester** | A user. It acts for that user. | The user keyring | A device of that user |
| **Membership and roles** | An organization | The organization keyring | A device of an admin |
| **Runner and its environment** | An organization | The organization keyring | A device of an admin |
| **Policy** | An organization | The policy of each environment | A device of an admin |

- A user keeps their devices and requesters when they join or leave an
  organization.
- A requester has the rights of its user. The policy speaks about the
  roles of members. It does not give roles to requesters.
- A user adds their own requesters with no admin. The policy decides
  what the requesters may do.

### 5.2 The keys

| Key | Made by | Kept in | Signs | Receives (encryption) |
|---|---|---|---|---|
| **Runner key** | The runner, at its first start | The state directory of the runner | Reviews, statuses, history records, its `join` | Requests |
| **Device key** | The approval UI, at its first start | The directory of the approval UI, or the OS keyring, or a hardware key | Decisions, user keyring versions. For an admin: organization keyring versions and policies | Reviews, history records, outputs of the requests that its user decided, also while the command runs (ADR 0057, ADR 0058) |
| **Requester key** | `couldyou --join` | The sandbox | Requests, its `join` | Statuses, outputs |

- Each key is a pair: ML-DSA-44 to sign, MLKEM768-X25519 to receive (ADR 0042).
  A message names a key by its id, the hash of the key. The keyrings and `join`
  have the full key.
- One runner key for each runner. Two runners on one host have two
  keys.
- One device key for each user on each machine. The same device key
  serves all the organizations of the user.
- One requester key for each sandbox.
- The files, the format of a key file, the permissions and the locks are in
  ADR 0010.

### 5.3 Chains of versions

Each keyring is a chain of versions. This rule is the same for user
keyrings and organization keyrings:

- **A version contains changes, not the whole list.** Example: "add
  member X with the role `sre`; remove runner Y". A holder applies the
  changes in order to get the **state** of the keyring: the full lists.
- **Each version also contains the hash of the state** after its
  changes. Two holders with the same version thus have the same state,
  and a holder that applied a change wrongly finds the error.
- **Version 1** is signed by the device that made it. Its hash is the
  pin of the keyring. A user keyring has one device and no requester in
  version 1. An organization keyring has no runner and no advisor in
  version 1.
- **A key proves that it joins a keyring (ADR 0065).** Each change that adds a
  device, a requester, a runner or an advisor has a field `proof`: a signature of
  the added key over its role and the pin of the keyring. Only the holder of the
  private key can make it, and it is valid for one role in one keyring only. A
  holder refuses a version with an add that has no valid proof. A version has at
  most 20 changes.
- **Each later version** is signed by a key that the state of the
  previous version allows: a device of the user, or a device of an
  admin.
- **A holder pins version 1.** It verifies the chain from version 1 to
  the latest version.
- **Older versions are refused.** A holder keeps the latest valid
  version and refuses a version that is not newer.
- **The loss of one device costs nothing.** Another allowed device
  signs the next version.
- **A new holder gets the whole chain.** It verifies each version from
  version 1. Changes are small (about 150 bytes each), so the chain of
  a large organization is a few megabytes. A faster start from a full
  state is open question 7.9.

### 5.4 The user keyring

A version:

```json
{"version": 9,
 "previous": "sha256:<hash of version 8>",
 "first": "sha256:<pin>",
 "changes": [
   {"add": "requester", "key": "mldsa44:…", "enc": "mlkem768x25519:…",
    "name": "nas sandbox", "proof": "<base64url>"},
   {"remove": "device", "key": "mldsa44:…"}],
 "state": "sha256:<hash of the state after these changes>"}
```

The state that the changes give:

```json
{"name": "alice",
 "devices":    [{"key": "mldsa44:…", "enc": "mlkem768x25519:…", "name": "laptop"}],
 "requesters": [{"key": "mldsa44:…", "enc": "mlkem768x25519:…", "name": "nas sandbox"}],
 "orgs":       [{"pin": "sha256:…", "name": "acme"}]}
```

- `devices` and `requesters` belong to the user.
- `orgs` lists the organizations that the user trusts. `couldyou` and
  the approval UI use these pins to verify runner keys.
- Each version is signed by a device in the state of the previous
  version.
- The exact formats of the changes, the rules that a chain must keep and
  the encoding of the state hash are in ADR 0006.

### 5.5 The organization keyring

A version:

```json
{"version": 31,
 "previous": "sha256:<hash of version 30>",
 "first": "sha256:<pin>",
 "signer": {"pin": "sha256:<pin of the user keyring of the admin>", "version": 9},
 "changes": [
   {"add": "member", "user": "sha256:<pin of a user keyring>",
    "name": "alice", "roles": ["sre"]},
   {"set": "roles", "user": "sha256:<pin of bob>", "roles": ["admin", "sre"]},
   {"add": "runner", "key": "mldsa44:…", "enc": "mlkem768x25519:…", "proof": "<base64url>"},
   {"set": "name", "key": "mldsa44:…", "name": "production, Europe"},
   {"add": "advisor", "key": "mldsa44:…", "enc": "mlkem768x25519:…", "name": "gpu-box",
    "proof": "<base64url>"}],
 "state": "sha256:<hash of the state after these changes>"}
```

The state that the changes give:

```json
{"name": "acme",
 "members": [{"user": "sha256:<pin of a user keyring>", "name": "alice",
              "roles": ["sre"], "excluded": []}],
 "runners": [{"key": "mldsa44:…", "enc": "mlkem768x25519:…",
              "name": "production, Europe"}],
 "advisors": [{"key": "mldsa44:…", "enc": "mlkem768x25519:…", "name": "gpu-box"}]}
```

- A member is the pin of a user keyring, with roles and a name. The organization
  keyring does not copy the devices and requesters of its members.
- The admin gives the name of a member, in the invite or in the item of a proposal (ADR 0066).
  The name is required: 1 to 128 bytes, no control character. The organization keyring
  refuses a version in which two members have the same name. The comparison is exact.
- `admin` is a role. Each version is signed by a device of a member who
  has the `admin` role in the state of the previous version. `signer`
  names the user keyring of that member and the version of it that the
  signer knew (section 4.1, rule 7). A holder checks the signature against
  the devices of that version, so that the history of the chain stays
  valid when a device is removed later.
- An advisor is a machine that gives advice, not a member (ADR 0017). It
  has no roles. It cannot sign a keyring version, a policy or a
  decision, and it cannot approve. It can only sign advice. The
  advisors that an organization invites are the advisors that can read
  its reviews. The name of an advisor is unique in the organization. A key
  is a runner or an advisor, not both.
- One version can contain many changes. An admin signs a set of
  changes with one gesture.
- `excluded` is the list of keys of this member that the organization
  refuses (section 5.12). It is empty in version 1.
- `name` fields are optional. A runner needs only the pins and the
  roles.
- `name` of a runner is optional (ADR 0038, ADR 0048). The admins set it, with one
  signed version. It is text for people and gives no authority. A runner name
  must not be longer than 128 bytes (ADR 0005), and must not have a
  control character or a slash. It must not be a valid key ID. It must not equal
  the name of another runner in the same keyring. A program that shows a
  runner shows the name, for example `production, Europe`. The approval UI
  shows the full ID next to the name where the user decides about the runner:
  in the review of a command, when it asks to add a runner, and in the list of
  keyrings (key `w`). The list of keyrings also shows the directory where a
  local runner started last. Requests, policies, the history and the
  audit log use the ID only. `pasteless name ID [NAME]` sets the name
  of a runner of the personal organization. With no `NAME`, it removes
  the name. `couldyou --environments` writes the name after the ID and
  the state.

### 5.6 How a runner verifies a key

A runner pins its organization keyring. It downloads the chain once,
and then only the new versions. The state is about 100 bytes for each
member: 100 KB for 1,000 members, 5 MB for 50,000 members.

When a request or a decision comes:

1. The message names a user keyring pin and a version.
2. The runner finds a member with this pin in the organization keyring.
   If there is none: `rejected (not a member)`. The latest user keyring that the runner
   knows must also list the organization in `orgs`, or the answer is the same (ADR 0068).
3. If the runner does not have this user keyring, it gets it, through
   pasteless.dev or through the relay. It verifies the chain from the pin,
   and keeps it.
4. The key must be in the user keyring, and must not be in `excluded`.
5. The key must also be in the latest version of the user keyring that the runner
   knows. A user can remove it after the version that the message names (ADR 0062).
6. The roles of the member decide what the key may do (section 6.10).

Thus a runner keeps only the user keyrings of the users who use it.

The same check holds for each new version of an organization keyring and each new
policy. The device that signed must be in the latest user keyring of the signer. The
signer of a policy must also be an admin in the latest organization keyring.

A chain that a verifier checks from version 1 keeps the versions that were valid when
they were signed. A verifier that has no earlier copy of a chain cannot tell a version
that a device signed before its removal from one that it signed after.

### 5.7 How `couldyou` and the approval UI verify a runner key

1. They pin the user keyring of their user.
2. They read `orgs` in it, and get each organization keyring. They
   verify each chain from its pin.
3. They find the runner key of the environment in the organization
   keyring. They encrypt requests for this key.

### 5.8 Invite and join

There is one procedure to add a key to a keyring. The owner of the
keyring makes an invite. The new key joins with it.

The exact formats of the invite string and of the `join` message, the
bytes of the HMAC and the checks of the approval UI are in ADR 0011. ADR 0015
has the commands for a device and for a runner, what each one stores, and the
address that the joiner uses.

| To add | Invite, on an approval UI | Join |
|---|---|---|
| A requester | `pasteless invite` (by the user) | `couldyou --join STRING`, in the sandbox |
| A device | `pasteless invite --device` (by the user) | `pasteless join STRING`, on the new machine |
| A runner | `pasteless invite --runner` (by an admin) | `pasteless join [--name NAME] STRING`, on the server. The name is a proposal: the user, the host and 6 hexadecimal digits by default |
| A member | `pasteless invite --member --org ORG --roles ROLES --name NAME` (by an admin) | `pasteless join STRING`, on an approval UI of the new member |
| An advisor | `pasteless invite --advisor` (by an admin) | `pasteless join [--name NAME] STRING`, on the machine of the advisor. The name is the name of the host by default |

The procedure:

1. The approval UI prints one string. The string contains:
   - the pin of the keyring to join;
   - for a requester or a device, the pin of the organization that the joiner
     connects to (ADR 0052);
   - the kind of key and, for a runner, the environment;
   - for a member, the name that the admin gives to the member (ADR 0066);
   - a one-time secret;
   - nothing about the transport. The joiner uses its own settings
     (the relays of `PASTELESS_RELAY`, in order, as for a request: it goes to
     the next relay when one does not run or has no approval UI), and the `join`
     carries the pin of the keyring. The relay forwards the `join` to the approval UIs
     that are connected to it, and pasteless.dev forwards it to the
     approval UIs of the account that has this keyring;
   - for a requester, the environment that its requests go to when
     they name none;
   - an expiry, 10 minutes by default.
2. The user moves the string to the sandbox, the server or the other
   machine, by their own means: a copy, a paste, a setup script.
3. The joining program:
   - makes its key pair, if it has none (the private key never leaves);
   - pins the keyring;
   - sends a `join` message: its public keys and a name, signed with
     its key, with an HMAC-SHA256 of the message made with the
     one-time secret. For a requester, the name is a suggestion. For a
     runner, the name is the one that it proposes (ADR 0048). Except for a
     member, the message has the field `proof`: the proof of the key for
     the role and the pin of the invite (section 5.3).
4. The approval UI verifies the HMAC, the signature and the proof. It signs a
   new version of the keyring that adds the key, with the proof.
5. The joining program gets the chain, verifies it from the pin, and
   finds its own key in it.

For a member, the joining approval UI sends the pin of its user
keyring, not a new key. The `join` has no name: the name is in the invite. The approval
UI of the admin refuses a `join` of a member that has a name. The joining approval UI also signs a new version of its own user
keyring that adds the organization to `orgs`.

- pasteless.dev never sees the secret. Thus it cannot make a `join`
  with its own key.
- A local runner of the personal organization does not need an invite
  (section 5.9). The approval UI loads its key from the store of the user, and signs
  the proof for it.

**The name of a requester.** The joiner can be an agent, so the user decides
the name that the review shows. When an invite of a requester is used, the
program that made the invite (the TUI or `pasteless invite`) asks before it signs:

```
Your invitation was used. The requester wants to join as "claude@myproject".
The sandbox chose this name: Pasteless does not check it.
Name: [claude@myproject]
```

- The suggestion is the name that the joiner gave. Enter accepts it, and typing
  another name replaces it. The program adds the requester with the name of the
  user.
- The name has 1 to 64 characters and no control character. A requester of the
  keyring must not have the name: the program says why it refuses a name, and asks
  again. The comparison is exact.
- The program shows the text of the sandbox as safe text (section 4.11).
- `pasteless invite` reads the answer from its input. A user types it, and a script
  can pipe it. When the input ends with no answer, it stops with an error when the
  invite is used, and it adds no requester.
- A device keeps the name that its joiner gives, or the name that the keyring sets (ADR 0038).
  A member has the name that the admin gave in the invite (ADR 0066).

**IDs of runners in an organization.** The ID of a runner is its key ID (ADR 0048). The invite does not name it:

- The invite of an admin is `pasteless invite --runner`. The runner makes its key at
  the join. `pasteless join` prints the key ID.
- The runner proposes a name in its `join`. The default is the user, the host and the
  first 8 hexadecimal digits of the key ID, for example `deploy@web1-3f9a1c2b`. `pasteless join --name NAME`
  proposes another name. The admin has the last word,
  as for the name of a requester. The UI shows the proposal, and the admin presses
  enter to keep it or types another name. The UI asks again for a name that is not
  valid or that another runner of the keyring has. Only then does the UI sign
  `add runner`. When the input ends with no answer, the program stops with an error
  and adds no runner.
- To replace a runner, the admin invites a new runner and then removes the old one with
  `remove runner`. These are two signed versions. The new runner is a new environment.
  From the second version, the runners of the organization and the approval UIs refuse
  the messages of the old runner key.
- A local runner that joins the personal organization (section 5.9) follows the same
  rules.

### 5.9 The first start

When an approval UI starts and finds no keyring:

1. It makes the device key.
2. It signs version 1 of the user keyring, with this device only.
3. It signs version 1 of the personal organization keyring. The user is
   the only member, with the `admin` role.
4. It signs version 2 of the user keyring. This version adds the personal
   organization to `orgs`, so that a requester finds the runners of the
   user (section 5.7).
5. It signs the default policy for personal use (section 6.10), and
   publishes it with the keyrings.

The personal organization uses the same format and the same checks as
any organization. The approval UI does not show it as an organization.
It shows "your environments".

A local runner joins the personal organization with no invite:

- **A runner that the approval UI started** (section 2.1) gives its
  public key to the approval UI on a pipe between the two processes.
  Only these two processes can use this pipe. The approval UI signs a
  new version of the personal organization keyring with no question to
  the user.
- **A runner that `pasteless serve` started** says that its key is in
  no keyring, and waits. When the approval UI finds, through the
  relay, a runner that is not in a keyring, the full-screen UI asks the
  user: `Add the runner "chmd@laptop-3f9a1c2b (mldsa44:…)" to your environments?`
  The question also says in which directory the runner runs, when it is a
  local runner.
  The user presses `y` or `n`. If the name is in the keyring with another
  key, the UI asks a second question: `Replace it?` If the user
  agrees, the approval UI gets the runner key through the relay and
  signs a new version of the personal organization keyring. No invite
  is necessary: the runner has the keys of a directory that only this
  user reads, and which sandboxes and commands never see.

Everything works on this machine, without an account and without the
network.

### 5.10 `pasteless login`

`pasteless login` connects an approval UI to an account on
pasteless.dev. ADR 0046 defines the messages of the login. ADR 0047
(accepted) lets `pasteless join` replace the keyring of a machine that has one,
so that this machine can become a device of another keyring.

The user runs `pasteless invite --device` on a device of the keyring, copies
the string to the machine, and runs `pasteless join STRING` there. The
command lists what the machine loses (the requesters, the runners and the
devices of its keyring), cannot be undone, and asks to confirm. With no
terminal, it stops. Open: a message from the server to the first device ("a
device wants to join"), and a QR code of the invite (about 1,024 characters)
for the mobile app.

When a connection with `auth` gets `unknown-key`, the account has another user
keyring. The client tells the user to run `pasteless invite --device` on a
device that they use, and then `pasteless join STRING` on this machine. It does
not offer a reset first.

- **The command.** `pasteless login` prints the URL, the code, the name of
  the device and the first 16 digits of its key id, then waits. It does not
  open a browser. It stops with an error when the URL is not `https`, when
  the user denies the login, or when the login expires. It stores nothing.
- **The claim of the personal organization** (ADR 0060). When the
  link is `done`, the command claims the personal organization. It prints
  `The server knows your personal organization.` for the answers `201` and
  `409`. For `unknown-key`, the account has another user keyring: the command
  tells the user to run `pasteless invite --device` on a device of the user,
  and then `pasteless join STRING` on this machine. For another refusal, it
  stops with an error. It shows the text of a refusal with no control
  character.
- **The user keyring belongs to the user.** It goes to the account as
  it is. pasteless.dev gets a copy. Nothing changes for its holders.
- **An account that already has a user keyring,** made on another
  machine. The two keyrings join:
  1. A device of the local user keyring signs a last version. This
     version names its successor: "the next version is version N of
     the keyring with pin K".
  2. A device of keyring K signs a version that adds the local devices
     and requesters.
  3. Each holder of the local keyring gets the last local version. It
     verifies it with its chain, and pins K. Nobody joins again.
- **The personal organization keyring** joins the personal
  organization of the account in the same way.
- **A runner that moves to a company organization** joins it with an
  invite from an admin of that organization (section 5.8). It leaves
  its old organization.

### 5.11 Rotation

- A runner, a device or a requester can replace its own key. The old
  key signs the new key. The owner of the keyring then signs the
  version with the change.

### 5.12 Removal

- **A user** removes their own devices and requesters, from any of
  their other devices. The removal is a new version of the user
  keyring.
- **An admin** removes members and runners. The removal is a new
  version of the organization keyring. A removed member keeps their
  user keyring. They lose access to this organization only.
- **An admin can exclude a key of a member** with the `excluded` field
  (section 5.5). The runners of the organization then refuse this key.
  The user still uses this key in their other organizations. In
  version 1 the field exists, but the approval UI cannot set it yet
  (open question 7.10).
- **Every removal is signed.** A runner never accepts an unsigned
  removal, from pasteless.dev or from the relay.
- **pasteless.dev can block a key at once,** for example for a
  departure or a lost laptop, before anybody signs a removal. It
  refuses to forward the messages of that key. Remote runners then get
  nothing from that key. Runners keep no record of a block. Thus a
  compromised pasteless.dev can block keys, as it can drop any
  message, but when it is repaired, the blocks stop, and there is
  nothing to recover on the runners. A block does not reach a local
  runner, which gets messages through the relay.
- A removed key never comes back. Make a new key.
- A requester key does not expire (ADR 0045). It stays valid until the
  user removes it. The user removes a requester that they do not use.

**Recovery:**

| Situation | Recovery |
|---|---|
| pasteless.dev was compromised and blocked keys | Nothing to do on the runners. When pasteless.dev is repaired, it forwards the messages again. |
| A laptop is lost, and the user has another device | pasteless.dev blocks the key of the laptop at once. The user signs its removal from another device. |
| All the devices of a user are lost | The admin of each runner host runs a local reset of the keyring on that host, then the user sets up a new device. The shell of the host is the last root of trust (section 3.4, item 16). |
| A member leaves an organization | pasteless.dev blocks their keys at once. An admin, or an automation admin (section 3.4, item 14), signs the removal. |

### 5.13 A removal that pasteless.dev holds

pasteless.dev can hold the version that removes a stolen device. The
stolen device can still sign decisions with the old version. Keyring
versions that expire do not solve this: the stolen device can sign the
freshness itself.

Pasteless uses this measure:

- Each message that a device or a requester signs names the latest
  version of its user keyring that it knows.
- Each message that a device or a runner signs for an organization
  names the latest version of the organization keyring that it knows.
- When a runner sees a version that it does not have, it asks for this
  version. It refuses all decisions until it has it.

Thus the hold stops when an honest device acts on that runner, or when
another runner shares a newer record. pasteless.dev can then only stop
the runner: a denial of service.

### 5.14 Protection of the keys on the host

- The runner runs every command in a bwrap sandbox, in every mode. The
  sandbox hides:
  - the state directory of every runner (runner keys, queues);
  - the directory of the approval UI (device key);
  - nothing else is necessary to stop a command from connecting as a runner,
    an approval UI or an advisor: the relay needs their keys, and the sandbox
    hides them.
- For stronger setups:
  - keep the device key in the OS keyring or in a hardware key;
  - run the runner as another unix user.
- The exact list of the paths that the sandbox hides is in ADR 0010.
- The names of the hidden paths are private too. The runner gives the options to bwrap in a
  file descriptor (`--args`), so that a command cannot read them in `/proc/1/cmdline`.
  A test checks this.
- A command has no network, unless its request has the exposure `network` (ADR 0043). The
  runner starts bwrap with `--unshare-net`.
- If bwrap does not work on the host, or if it cannot make a network namespace, the runner
  does not start.

### 5.15 Proposals

A server can suggest changes of a keyring. It cannot sign them. The signer decides (ADR 0063).

**The format.** A proposal is a JSON object with `base` (the version and the hash of the head
that the server used), `items` and `expires`. Each item has an `id`, the `changes` in the
encoding of a version, and a `reason`. An item of the kind `create` has the field `create`
and no `changes`. The limits are 50 items, 500 bytes for a reason and 64 KB for the proposal.

**The relay.** The host of the relay gives the text of the proposal to the relay core with
`SetProposal`. A device asks with the `proposal` question, and the relay answers with a
`proposal` frame. The relay answers only a device that may sign the keyring: a device of the
user for a user keyring, a device of an admin for an organization keyring. After a decision,
the device sends a `reject` frame with the signed message `proposal-reject`. The relay checks
the signature and the signer, and gives the ids to its host.

**The approval UI.** The UI asks the personal link of each relay for the proposals of the user
keyring and of the personal organization keyring when it starts, and every 30 seconds while it
runs. It asks the link of a shared organization for the proposals of the keyring of that
organization, and only when the user is an admin there. An answer replaces what the UI knew from
this link about this keyring. When a link has a proposal that has not ended, the header names the
relay, and the organization for a shared one: "proposals for your keyrings at RELAY (ORG): press
c". The header goes away when the link has no proposal any more. The UI signs a version of a shared
organization with the chain of its link, and sends it on the links of this organization.

**Which relay carries the proposal of the user keyring.** A user uploads the personal
organization to each server that they use (`pasteless login` does it). The device asks a server
for the proposal of the user keyring on the connection of the personal organization, and on no
other connection of this server. A server gives this proposal only there. The proposal of the
keyring of another organization comes from the connection of that organization. A user who wants
to keep work and private life apart makes a second account with another data directory.

The key `c` opens the proposals, one proposal after the other. For each item the UI shows:

- the difference between the keyring and the keyring with the changes, that the client
  computed;
- the `reason` that the server wrote, apart and marked as a text of the server. A control
  character or a format character is written as `\u{XXXX}`;
- a mark on each change that gives authority: a new device, requester, member, runner,
  advisor or admin role. A change that removes the device that signs has its own mark.

An item `add member` has the name of the member, and the signer sees it. An item that gives no
name, or the name of another member, does not apply (ADR 0066).

An item `create` has the `name` of a new organization (ADR 0067). The UI shows "new organization
NAME: you are the only admin". It is not valid when the name is empty or too long, or when the user
keyring has 64 organizations already. When the proposal ends, the client does this for each
accepted item `create`:

1. It builds version 1 with this name, with the signer as the only member and admin, and signs it
   with a device of the user. Its hash is the pin.
2. It keeps version 1 in its store.
3. It claims the organization on the server that sent the proposal (section 4.9). The answer `409`
   is not an error: the server knows this version 1 from an earlier claim.
4. It adds `add org` for the new pin to the one version of the user keyring that it signs for the
   accepted items. The label follows section 4.11.

A refusal of the claim (HTTP `403` or `400`) ends the item. The UI shows the text of the refusal,
deletes version 1, and signs the other accepted items without the `add org`. Any other failure is
retried from the store when the UI starts again. A server must not offer `create` again after its
claim worked: if the user keyring does not list the pin, it proposes `add org` for the pin until
it does. A server must not send again an item whose claim it refused. The members, the runners
and the advisors of the new organization come in later proposals for it. The UI does not show an
item `create` again while the claim of the first accept waits: it shows that the item is accepted.

An item that does not apply to the keyring, that shows no change, or that has a reason of more
than 500 bytes, is shown as not valid and cannot be chosen: the key `s` goes on. A proposal that ended is not
shown. A proposal for another head than the one of the keyring is out of date, and the UI says
so. Before it says so, the UI reads the keyring from the data directory once, because another
program can have signed a version.

The signer presses `a` to accept, `r` to reject or `s` to skip each item. A skipped item sends
nothing, so it comes again in the next proposal. A skip does not hide an item from another
signer. The key `esc` ends the proposal: the items that were not decided are skipped.

When the last item is decided, the UI signs one version with the accepted items, in the order of
the list, and sends it to the relays. It refuses to sign when the items do not apply together.
It sends the `reject` frame after the version is signed, or at once when no item is accepted. If
the signature fails, it sends nothing, and the signer starts again. The proposal stays on the
server.

**Recovery of a user who lost every device.** The client has no special case for it. A server
proposes two items: remove the old pin of the user from the organization, and add the new pin
with the roles of the old pin. The new pin is a new member. The admin takes the same care as
for any new member: they check that the pin is the one of the person. Two points need care:
the old pin can still have devices, and an organization with one admin cannot sign the removal
of that admin. A second admin, or a device whose key stays offline, keeps the organization alive.

## 6. The review

### 6.1 What the user sees

The approval UI shows the review in this order:

1. The environment and the mode, in large text: `ON PROD — READ`,
   with the host, the unix user and the working directory of the
   runner.
2. The command.
3. The secrets that the command can read.
4. The requester, as `Requested by: NAME (owner: USER, roles: ROLES)`,
   and below it what the agent says about why it needs the command:
   `Agent says: "…"`. The words "Agent says" and the quotes mark the text
   as text from the agent. Pasteless does not check it. When the agent
   gave no reason, the line says `Agent gave no reason.`
5. The facts.
6. The diff, if there is one.
7. The advice and the explanation of the advisor, marked as an
   opinion.

In a terminal, the approval UI is a full-screen TUI (ADR 0025). It shows
one review: the review of the runner on the screen. `tab` goes to the next
runner, and `n` to the next review that waits. `enter` does what
the advice says: it approves on `accept` and declines on `reject`. With no
advice, and for a request that the agent declares `irreversible`, `enter`
does nothing: the user must press `a` or `d`. When no review waits on a
runner, its screen shows the last decision, and under it the output of the
request. While the command runs, this is the output so far, with `stdout`
and `stderr` as two parts (ADR 0058). When the command ends, the output that
the agent got replaces it (ADR 0057). The screen follows the end of the
text. When the user scrolls up, it stays where it is. The output goes away
when the user approves or declines the next request of the runner. The UI
writes a control character of the output as `\u{XXXX}`. `w` shows who is in the
keyrings, and `i` makes an invite. `+` and `-` change how far the UI
follows a strong advice (section 6.11). The approval UI needs a terminal.
Outside a terminal, `pasteless` stops with the error `pasteless needs a terminal`.
The commands `pasteless join` and `name` need no terminal. `pasteless invite` needs
an input for the answer about the name of a requester (section 5.8).

### 6.2 Order: one queue for each user

A runner has one queue for each user who sends it requests. Thus a
request that waits for an approver does not stop the requests of other
users.

- **In one queue, strict FIFO.** The requests of one user, from all
  their requesters, are reviewed, approved and run in arrival order.
  There is no reordering, for any mode.
- **Only the head of a queue** is reviewed and can be approved.
- **Between queues, no order.** The heads of two queues can be approved
  in any order. This is the same as between two runners.
- **One command at a time.** A runner runs one command at a time, in
  the order in which approvals become complete. Two commands never run
  at the same time in one environment.
- **A request can be declined** in any queue, at any time, by a member
  who may approve, or by the user of the requester. Thus a user can
  decline the requests of their own agents to free their queue.
- **There are no batches.**

**The review and the state.** A command of another user can run between
the review of a request and its approval. Then the review can show an
old state. The runner uses this rule:

1. Each review names the last history record of the environment
   (`after_record`, section 4.7).
2. When the approvals are complete, the runner looks at the records
   after that one.
3. If one of them is a command that ran and that can change the state,
   the runner makes a new review of the request. The old decisions are
   not valid. The devices decide again. An approval UI with auto-accept
   does this with no action from the user.
4. Else, the command runs.

Records that do not count: a declined or rejected request, and a
`read` request whose mode is fully enforced (file system read-only and
remote writes enforced). These cannot change the state. A withheld
request counts: it ran, and only its output was held.

The runner uses the same rule when the directory changed after the
review (section 6.5).

### 6.3 Modes

In every mode, a command runs as the unix user of the runner, in its
working directory, with the process environment that the runner got
from its launcher (section 2.1), without `BASH_ENV` and `ENV`: a file that
these variables name can change what a command means (ADR 0014). Only the
command line comes from the agent: no variable, no file, no directory.

**What a command sees of the host.** By default, the sandbox has its own
process list and a minimal `/dev`:

- `/proc` shows only the processes of the sandbox. `ps` and `top` do not
  show the other processes of the host, and `kill` cannot reach them. This
  also protects the approval UI and the runner, which a command could
  otherwise signal. The files of `/proc` that are not about a process work
  (`/proc/cpuinfo`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`).
- `/sys` is the `/sys` of the host. A command can read it, for example the
  state of the battery or of the network cards. It cannot write to it.
- `/dev` has only `null`, `zero`, `random`, `urandom`, `tty`, `pts`, `shm`
  and `fd`. A command cannot open disks, graphics cards or other devices,
  so `smartctl` or `nvidia-smi` fail.
- The groups of the unix user still count for file permissions, although
  `id` shows them as `nogroup`. `journalctl` and `/var/log` work.
- `$XDG_RUNTIME_DIR` and `/run/user/UID` are empty. They hold only what the
  request shows with `--unhide`, for example `ssh-agent`. A network namespace does
  not stop a connection to a socket that is a file. With the session bus, a
  command can start a process outside the sandbox. Thus `systemctl --user` and the
  tools of the desktop fail `[tested 2026-12-21, Linux 6.12, bubblewrap 0.12.0]`.
- In mode `write`, the command sees the `/tmp` of the host, except the sockets
  of tmux and of the X server. `/tmp/tmux-UID` (or `tmux-UID` in `TMUX_TMPDIR`) and
  `/tmp/.X11-unix` are empty. Else a command could type in the terminal of the
  approval UI.

**Exposures.** A request can ask for more with `--expose` (ADR 0013), as it
asks for secret files. The review shows the exposure with the secrets.

- `network`: the command gets the network of the host. Without it, the command
  has no network, not even the loopback of the host (ADR 0043). With it, the
  command reaches every service that the machine of the runner reaches, and can
  send data to any host. It holds for every mode.
- `processes`: the command sees all processes of the host. It can read
  their command lines, and it can send signals to the processes of the
  runner's unix user. It cannot read their memory or their environment:
  the user namespace of the sandbox refuses this `[tested 2026-11-28,
  Linux 6.12, bubblewrap 0.12.0]`.
- `device:/dev/NAME`: the command can open this device, if the unix user
  of the runner can.

The policy says which roles may ask for which exposures (ADR 0013). The
advisor sees the exposure. `network` and `processes` can be auto-accepted, as
secrets can. A request with `device:` is not auto-acceptable (section 6.8).

Each request declares a mode. The declaration is in the signed
request. The agent sets it, so Pasteless never trusts it to allow
more: a declaration can only make the outcome stricter.

| Mode | Meaning | What the runner enforces |
|---|---|---|
| `read` (the default) | The command only reads. | The file system of the host is read-only. Where `bwrap` supports it, writes go to a temporary layer that the runner discards. The runner probes this once at start (ADR 0032), and the fact `file system` says if it applies. Otherwise a write fails. A remote write (`kubectl delete`) is not enforced, unless read-only credentials are configured for `read`: the fact says "remote writes: enforced" or "not enforced". |
| `write` | The command changes something, and the change can be undone. | The file system is writable. |
| `irreversible` | The command changes something that cannot be undone. | The file system is writable. A user always approves the request: it is never auto-acceptable. |

In every mode, the secret files and the agent sockets are hidden,
except the ones that the request declares (section 6.4).

**A clearly wrong declaration means denial.** Two levels check it:

1. **The verb rules of the runner.** They are deterministic, and ADR 0014
   has them. They parse the command line, find the verbs of each
   command, and know the arguments. When they are sure of a write in a
   `read` request, or of an irreversible change in a `write` request,
   the runner rejects the request at once, with no approver:
   `rejected ID (declared read, but kubectl delete writes)`. A part that
   the rules cannot read makes the command unclassified: they never
   reject for it, and the command is never auto-acceptable.
2. **The advisor.** It judges what the rules cannot classify. Its
   judgment of the declaration has a strength, as the recommendation:
   - **strong** (`mode_correct: false`, `mode_strength: strong`): the
     approval UI declines the request. It does this always, also when
     auto-accept is off: a decline cannot make a command run. The
     runner adds the judgment of the advisor to the status:
     `declined ID (the advisor judges this command irreversible)`;
   - **weak**: the request is not denied. The boundary between modes is
     not always clear. The review shows a note, the approval UI does
     not auto-accept the request, and the user decides.

The message says what is wrong. It does not tell the agent to declare
`irreversible`. A request declared `irreversible` always waits for a
user, so an agent must not use it to avoid the advisor. If the agent
meant a reversible change, its next request must make this clear, for
example with a backup first. The verb rules are public, so the
message tells an attacker nothing new.

**Optional configuration** makes the enforcement stronger. Example: a
read-only kube context or a read-only database role for `read`.

### 6.4 Secrets

The runner has a list of secret files. It lists files that almost always
hold secrets, because each hidden file can make a command fail and cost
the user an approval. The default list (`~` is the home directory of the
runner):

- **Keys and tokens:** `~/.ssh`, `~/.gnupg`, `~/.netrc`,
  `~/.git-credentials`, `~/.config/git/credentials`, `~/.vault-token`,
  `~/.config/sops/age`.
- **Clouds and CI:** `~/.aws`, `~/.kube`, `~/.config/gcloud`, `~/.azure`,
  `~/.oci`, `~/.config/doctl`, `~/.config/gh`, `~/.config/glab-cli`,
  `~/.docker/config.json`, `~/.terraform.d/credentials.tfrc.json`.
- **Package registries, databases and storage:** `~/.npmrc`, `~/.yarnrc`,
  `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.gem/credentials`,
  `~/.m2/settings.xml`, `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`,
  `~/.s3cfg`, `~/.boto`, `~/.config/rclone`.
- **Password stores, key stores and browser profiles:** `~/.password-store`,
  `~/.config/op`, `~/.local/share/keyrings`, `~/.local/share/kwalletd`,
  `~/.mozilla`, `~/.config/google-chrome`, `~/.config/chromium`,
  `~/.config/BraveSoftware`.
- **Histories,** because people paste secrets into commands:
  `~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history`,
  `~/.psql_history`, `~/.mysql_history`.
- **Sockets of container runtimes:** `/var/run/docker.sock`, `/run/podman/podman.sock`,
  `/run/containerd/containerd.sock`, `$XDG_RUNTIME_DIR/docker.sock` and
  `$XDG_RUNTIME_DIR/podman/podman.sock`. A network namespace does not hide a socket that is a
  file, and a runtime socket gives control of the host. We tested two sockets on 2026-12-05,
  rootless podman 5.4.2 and `/var/run/docker.sock` of Docker 26.1.5 (the user was in the group
  `docker`): a command in the sandbox without this rule reached the API. With the rule, the
  connection is refused. The runner does not hide a socket that its unix user cannot write to
  (for example the socket of Docker when the user is not in the group `docker`): a command cannot
  connect to it, and `bwrap` cannot bind a file over it. The paths `/run/containerd/containerd.sock` and
  `$XDG_RUNTIME_DIR/docker.sock` (rootless Docker) are the defaults of containerd and of
  rootless Docker (checked 2026-12-15). [unverified: not tested with a connection, checked 2026-12-15] A request can show one with `--unhide`
  (below).
- **In the working directory and the directories below it:** `.env`,
  `.env.*`, `.envrc`, `*.tfvars`, `*.tfvars.json` and `terraform.tfstate*`.
  The names `.env.example`, `.env.sample`, `.env.template`, `.env.dist` and
  `.env.defaults` are not on the list, because they are meant to be read.
  The runner looks for these files at each run, to a depth of 6
  directories and at most 20,000 entries. It skips `.git` and
  `node_modules`. If a limit stops the scan, the review shows a fact.
  These numbers are a first choice.

The owner of the host can add files. A hidden file shows a short notice
instead of its content (see below).

In every mode:

1. The request names the hidden files that it needs:
   `couldyou --unhide .env grep -c '^DB_PASSWORD=' .env`, or
   `couldyou --write --unhide ~/.kube kubectl apply -f app.yaml`.
2. bwrap shows these files, and hides all other files of the list.
   It also hides the sockets of the SSH agent and of the GPG agent,
   unless the request declares them (`--unhide ssh-agent`).
   A hidden file does not look empty. It holds a notice: "This file is
   hidden by Pasteless. The user can show it to one command: run
   couldyou again, and name the file with --unhide FILE." A hidden
   directory has the names of its entries (the first 64), and each name
   holds the notice. The directory also has the file
   `PASTELESS-HIDDEN.txt`. The names show, and the content does not. Thus
   an agent that reads a hidden file, or lists a hidden directory, learns
   at once what to do.
3. The review shows: "exposes `.env`".
4. After the run, the runner looks in the output for the exact values
   of the exposed files. It replaces each value that it finds with
   `[REDACTED]`, and the status has the flag `redacted` (ADR 0056). The
   rest of the output stays.
   - Before the command runs, the runner reads the exposed files, and
     the files of an exposed directory (at most 100 files, 1 MiB each).
     A comment line is not read. It takes these values: each line, the
     text after the first `=` or `:`, and each word of that text. A word
     is a text between spaces and the signs `= : , ; " ' < > ( ) { } [ ]
     @ / ? &`. The name of a variable is not a value. A value has at
     least 8 characters, and the runner keeps at most 2000 of them.
     In an exposed directory, the runner does not read `objects`,
     `hooks`, `logs`, `index` and `description` of a `.git` directory.
     They hold no secret that the check can find. It reads the other
     files of `.git`, because a remote URL can hold a credential.
   - After the run, it looks for each value in `stdout` and in `stderr`:
     as it is, URL-encoded (`QueryEscape` and `PathEscape`), and inside
     base64 text. It finds the base64 texts of 16 characters or more,
     decodes them with the standard and the URL alphabets and with the
     four starting points of a group, and looks for the value in the
     result. It replaces the whole base64 text. A longer value goes
     first.
5. Then the output scanner looks for other secrets in the output. It is
   a copy of the engine and of the rules of gitleaks, in the runner
   (ADR 0031). The runner replaces each value that it finds with
   `[REDACTED]`, and the status has the flag `redacted`. It also finds a
   secret that is in base64, hex, percent encoding or Unicode escapes,
   and then it replaces the encoded text. When the scanner
   cannot say that the output is clean, the runner withholds it. The
   scan is always on.

A request that exposes a secret can be auto-accepted. The advisor
judges if the command is legitimate. Example: a program misbehaves
because a variable is missing, and the agent reads `.env` to check.
The advisor gets the history (section 6.9), to find commands that use
reads as an oracle.

Many commands use credentials without naming them: `git push` reads
`~/.ssh`, `kubectl apply` reads `~/.kube`, `aws` reads `~/.aws`. Such a
command fails with "no credentials" until the request declares the
files. The approver then sees which credentials a command uses. The
paragraph that `couldyou --join` prints tells the agent this.

Variables of the process environment are not hidden. The admin of the
runner put them there (section 2.1).

### 6.5 The diff

**Version 0 has no diff** (ADR 0022). The field `diff` of the review is
always `null`. This section is the plan for a later version.

- If the working directory of the runner is a git repository, the
  review shows its diff since the last approval. Else, there is no
  diff.
- The runner makes the diff from its own snapshot store: a separate git
  directory in its state directory. It never runs the git
  configuration or the hooks of the repository. A commit by the agent
  hides nothing, because the base is the last approved snapshot, not
  `HEAD`.
- The diff includes files that are not tracked, and excludes files that
  git ignores.
- A diff larger than the limit (30,000 characters by default) gets
  `rejected ID (diff too large)`.
- Just before the run, the runner makes a new snapshot. If it is
  different from the reviewed snapshot, the runner makes a new review
  of the request, and the devices decide again (section 6.2).
- The command runs in the real directory.
- An approval moves the base to the approved snapshot. A decline does
  not move it.

### 6.6 Facts

The runner computes the facts with code. The facts are in the signed
review. Each fact has a group, a name and a value. The review has the
request in fields of its own, not as facts: the requester, its user and
roles, the environment, the mode and the reason (section 6.1).

| Group | Fact | Value |
|---|---|---|
| `location` | `host`, `user`, `directory` | The host, the unix user and the working directory of the runner. |
| `enforcement` | `file system` | `writable`, `read-only`, or `read-only; writes to the working directory are discarded` (section 6.3). |
| | `remote writes` | Always `not enforced`. The runner cannot enforce `read` on a remote system (section 3.4). |
| | `host processes` | `hidden`, or `visible` when the request exposes the processes. |
| | `devices` | `none`, or the devices that the request exposes. |
| | `network` | `none`, or `exposed`. |
| | `secret files` | The secret files that the command can see. The runner hides the others (section 6.4). |
| | `secret scan` | Present only when the scan of the project stops at its limit: a secret file that the scan did not see is not hidden. |
| `policy` | `version`, `approvals needed` | The version of the policy, and the number of approvals that the mode needs (`none` when the runner has no signed policy yet). |
| `rules` | `verbs` | `read`, or the highest class that the verb rules find (`write` or `irreversible`), with up to three findings of that class. |
| | `classified` | `yes`, or `no` with the reason that the rules cannot classify the command (ADR 0014). |
| | `declared mode matches the verbs` | `yes`, `no`, or `unknown` when the command cannot be classified. |
| | `always-ask` | `none`, or the programs of the command that are on the always-ask list. |

**Later.** The runner does not compute these facts yet:

- The history: how many times this exact command ran, was approved or was
  declined recently. Also how many recent requests exposed the same secret,
  and how many of them were almost the same. It needs the records of
  section 6.9.
- Whether the runner checked the output for exact values (section 6.4).
- A canary value matched in the text of the command: a false credential that
  only a thief can know.
- Facts about the system (kube context, replica count, kernel version),
  from read-only commands that the owner of the runner configures. The agent
  never chooses these commands.

### 6.7 The advice

Advice comes only from the advisors of the organization (ADR 0017, ADR 0044).

- The runner asks for advice for the request at the head of each queue. It
  does not ask for a request that the verb rules reject. The runner does not
  start any program for this. It makes a job, signs it, seals it for the
  advisors of the keyring, and sends it to the relay. The relay gives it to
  one advisor that is free.
- The job is one JSON object: the request, with its `unhide` names and its
  exposures as fields of their own, the facts, the diff and the history.
- An advisor program (`pasteless advisor`) checks the signature of the runner,
  and runs its advice command on the job (ADR 0016 has the rules of the
  command). The advisor signs the advice and sends it back.
- The advice is a recommendation (accept or reject), strong or weak; whether the
  declared mode is correct (for `write`: whether the change can be undone),
  strong or weak; and an explanation. The explanation says what the user must
  look at. It is at most 16 KiB.
- The runner verifies the signature of the advisor, and that the key is an
  advisor of its keyring. The runner never changes the advice. The review has
  `origin: "advisor"`.
- If no advisor exists, none is connected, or none answers in time, the review has
  no advice, and the record says why (`no_advisor`, `busy`, `timeout`). The
  review is then not auto-acceptable. A hostile relay can only delay or stop
  advice: it cannot make false advice (ADR 0017).
- The runner signs the review with the advice inside. The review is thus
  ready after the advice arrives, or after the timeout. This is the delay that an
  approver can see.
- The review content goes to the advisor, and to the model service that the
  advisor calls. The organization chooses its advisors, and so it trusts them.
- The advice compares the command with the reason that the agent gave
  (`why`), and lowers its advice when they do not match (ADR 0026).
- The advice reads text that the agent wrote: the command, the diff, the
  reason (`why`). The agent can try to steer it. This is why the rule of
  section 6.8 for auto-accept uses facts only.
- The runner answers `queued` before it waits for the advice.
- The runner waits for advice for 30 seconds by default (`--advice-timeout`).
  It sends the job again after `busy`, at most 5 times, with 1 second between
  the sends. It asks for a newer organization keyring at most once in 30
  seconds, so that a new advisor is known after 30 seconds at most.

### 6.8 The auto-accept check

After the advisor, the runner decides with the facts if the review is
auto-acceptable. This rule comes after the advice. It does
not change the advice.

A review is **not auto-acceptable** when one of these facts is true:

- the command is on the always-ask list (`sudo`, `doas`, `pkexec`, `su`,
  `reboot`, `poweroff`, `shutdown`, `halt`, `systemctl poweroff`,
  `systemctl reboot`, `systemctl halt`, `systemctl suspend`,
  `systemctl hibernate`, `boltctl authorize`, and the additions of the
  policy). ADR 0014 says how an entry matches;
- the command cannot be classified: a program or a verb that the rules
  do not know, a script file, a program name that a variable makes, or
  text that another language runs (ADR 0014);
- a canary value matched (later);
- the mode is `irreversible`;
- the request exposes a device (ADR 0013).

A request whose declaration is clearly wrong is not in this list: the
runner or the approval UI denies it (section 6.3). A weak doubt of the
advisor about the declaration stops auto-accept in the approval UI
(section 6.11).

The review gives `auto_acceptable` and the `blockers`.

### 6.9 History

- For each request that it settles, the runner signs a history record
  (section 4.7).
- It encrypts the record for the readers that the policy lists:
  devices of members and runners. Today the runner sends the record only to
  the devices of the users that decided the request, when they are connected
  (ADR 0057). While the command runs, the runner sends the output so far to
  the same devices as a message `progress`, which is not part of the history
  (ADR 0058). The other readers are a later step. In personal use, the readers are all
  the devices of the user and all the runners of the personal
  organization.
- **Version 0 gives the advisor no history** (ADR 0023). The rest of this
  list is the plan for a later version.
- The advisor gets the last records of this environment and of the
  other environments that the runner can read. Thus it can see a
  pattern across requests and across environments.
- The records give the commands, the reason that the agent gave, the
  exposed secrets, the exit codes and the output sizes. An oracle attack
  leaks through these values.
- pasteless.dev can hold records. It cannot make or change them. A gap
  in `seq` shows a held record.
- The history has four uses: the audit, the context of the advisor,
  the freshness of keyrings (section 5.13), and the check of the state
  before a run (section 6.2).

### 6.10 Policy and decisions

The fields of the policy, the rules that apply them and the default
policy are in ADR 0009.

An admin signs the policy of each environment. The approval UI of the
admin publishes it as it publishes keyring versions: the relay and
pasteless.dev keep a copy, and the `keyring` question returns it. A
runner verifies the signature of an admin with the organization
keyring, and refuses a policy that is not newer than the one that it
has. The policy says:

- which roles may send requests, through their requesters, with which
  modes;
- which roles may approve each mode, and how many approvals each mode
  needs;
- additions to the always-ask list;
- who reads the history;

The default policy for personal use:

- all modes are allowed;
- one approval from any device of the user;
- the history readers are all the devices of the user and all the
  runners of the personal organization.

The owner of the host can give a runner a local policy file, with a
flag of `pasteless serve`. It can only make the policy narrower.

The runner applies a request like this:

1. It verifies the requester key (section 5.6).
2. If the policy does not allow the mode for the roles of the user, it
   answers `rejected ID (mode not allowed)`.

The runner applies a decision like this:

1. It verifies the device key (section 5.6).
2. It verifies the keyring versions that the decision names
   (section 5.13).
3. It verifies that the review is the current review at the head of
   its queue, and that it did not expire.
4. A decline stops the request. It can come from a member who may
   approve, or from the user of the requester.
5. An approval counts. Two devices of the same user count as one
   approval.
6. When the number of approvals from allowed roles reaches the policy,
   the runner applies the rule of section 6.2: it runs the command, or
   it makes a new review if the state changed.
7. The first complete decision wins. A later decision gets
   "already decided".

### 6.11 Follow strong advice

- The approval UI can decide a review by itself. It follows a **strong**
  advice, and only a strong one. A weak advice, or no advice, always waits
  for the user. The level is a setting for each runner, and the TUI shows it
  on the bar above the line of the keys (ADR 0027). The line reads
  `RUNNER · Auto-follow advice: LEVEL   cycle with +/-`. There are four
  levels, from the lowest. RUNNER is the name and the ID of the runner on
  the screen. The line is a bar that fills the width of the terminal. The bar
  is gray at `off` and blue at `strong reject`. It is green at `readonly` and
  yellow at `reversible`, the colors of the banners of the modes. The hint is
  at the right end of the bar, and it goes first on a narrow terminal:
  - **off:** every review waits for the user.
  - **strong reject:** it declines a review when the advice is a strong `reject`,
    or when it judges the declared mode wrong with a strong judgment
    (section 6.3). Any mode.
  - **strong reject, strong accept on readonly commands:** it also approves a `read` review when
    the advice is a strong `accept`, the advice judges the mode correct
    with no doubt, and the review says `Auto-accept: possible` (section
    6.8).
  - **strong reject, strong accept on reversible commands:** it also approves a `write`
    review in the same way.
  - A request declared `irreversible` is never approved by the UI. A
    reversible command is a `read` or a `write`.
- The start level of each runner is off. A level stays for the whole run of
  the UI, and it is not kept between two runs.
- The keys `+` and `-` move the level of the runner on the screen one step up
  or down. They stop at the ends.
- Before an approval, the UI waits 3 seconds. The bar shows, in red,
  `Approving ID in N s — press space to decide yourself (any key works)`. Any
  key stops it, and the user decides the review. A decline has no pause: it
  cannot make a command run.
- A decision by the UI looks the same as a decision of a user. The runner
  cannot tell the difference, and does not try. Nothing records how a
  decision was taken: the user controls the keys of the UI, and a program can
  press them (ADR 0027). The UI keeps a log of its decisions in memory (`l`).
- An approval UI that follows advice must run. For a server, the user can
  run an approval UI on a machine that they control, with their device
  key. Only the TUI follows advice.

### 6.12 Audit

The runner writes each step to its log (syslog, tag `pasteless`), one line
of `key=value` for each step (ADR 0030). The flag `--audit-log` chooses
`syslog`, `stderr`, `file:PATH` or `off`:

- the request: hash, requester, user, environment, mode, command;
- the review: hash, facts, advice, `auto_acceptable`;
- each decision: hash, device key, user, keyring versions, and what the
  runner did with it, also when it ignored it. The time is the time of the
  runner;
- the status: result, exit code, output size.

The outputs are not in the log. The log records what can be verified,
and nothing that a device only says. Example: "the advisor said strong
accept; a device of alice approved 2 seconds after the review".

## 7. Open questions

Each question has a recommendation.

### 7.1 The encryption format

The format must encrypt one message for several recipients. It is decided: ADR 0002, changed by ADR 0042.

- **Recommendation:** HPKE (RFC 9180), one encapsulation for each
  recipient, with one content key. Go has a maintained library.
- Later, for web chats: the Skill must open the format with the
  libraries of the chat. It uses Python `cryptography` 48.0.0 or newer,
  which has HPKE with the KEM of ADR 0042. Verify that the chats have
  this version. Signatures in chats were tested; encryption was not.
  This does not block version 1.

### 7.2 The envelope library

- **Recommendation:** DSSE, with a maintained Go library if one exists.
  Else, write the encoding (about 50 lines) and test it with the test
  vectors of the DSSE specification.

### 7.3 Review expiry

- **Recommendation:** 60 minutes, by the clock of the runner only. The
  runner signs a new review of the same request when the old one
  expires. Only the clock of the runner matters, so clocks need not
  agree.

### 7.4 Hosted sandboxes that do not keep files

A hosted sandbox (Claude Code on the web) can lose its files between
sessions. A one-time invite then does not work for each session.

- **Recommendation:** `couldyou --join --print-key` prints the private
  key one time, for a secret variable of the cloud environment
  (`PASTELESS_KEY`). `couldyou` reads the key from that variable. The
  key then lives in the settings of the cloud environment. Verify who
  can read these variables.
- This breaks the rule that the private key never leaves the sandbox
  (section 5.8).

### 7.5 History readers in an organization

- **Recommendation:** by default, the readers of the history of an
  environment are the devices of its approvers and its runner. An admin
  can add other runners and members, for example to let the advisor of
  `prod` see the requests in `staging`.

### 7.6 Diffs beyond the working directory

Ideas for later, from the scenario of a new VPS:

- a diff always since the last approved snapshot, whoever made the
  change;
- directories that the runner watches, added by a flag of `pasteless
  serve` or by `couldyou --watch DIR`;
- the snapshot mounted at the real path, only for directories that a
  sandbox shares;
- files sent as files (`couldyou --put PATH`), with a diff against the
  current file and a backup;
- the `.git` of a shared directory.

**Recommendation:** none of these in version 1. Collect cases from
real use first.

### 7.7 Freshness in an organization

A key that a thief cannot take with a device could sign the freshness
of the organization keyring, for example the hardware key of an admin.

- **Recommendation:** not in version 1. Revisit with the first
  organization.

### 7.8 MCP versions (later, with web chats)

- **Recommendation:** pasteless.dev supports one MCP revision at a
  time. Keep `pending` and `resume` until MCP tasks work on all the
  chats that Pasteless supports.

### 7.9 Very large organizations

The largest employers have 1.5 to 3 million people. Only the people who
send requests or approve them become members. In a very large company,
these are tens of thousands of engineers, not all employees.

| Members | State on each runner |
|---|---|
| 1,000 | 100 KB |
| 50,000 | 5 MB |
| 3,000,000 | 300 MB |

Two improvements are possible:

- **A faster start.** A new runner downloads the whole chain of
  changes. After some years, this can be larger than the state. A
  checkpoint can help: a signed version that also contains the full
  state. But to verify the signer of a checkpoint, a holder must know
  the admins at that version, so it needs the chain before it. Look for
  a safe shortcut before building one.
- **Membership certificates.** An admin signs "this user keyring is a
  member with these roles, until this date", and the user sends the
  certificate with each message. A runner then keeps no member list.
  Certificates must expire, so that a departure takes effect, and
  removals must be published.

A very large company can also make several organizations, for example
one for each business unit. A runner needs only the state of its own
organization.

- **Recommendation:** none of these in version 1. Measure the chain of
  the first large organization.

### 7.10 Admin control of devices and requesters (later)

Companies with device management want two things:

- **Exclude a key** of a member, for example a device that left the
  company network. The `excluded` field exists in version 1
  (section 5.5). Only the approval UI part is later.
- **Allow only listed keys:** the runners of the organization accept
  only the devices and requesters that an admin approved. This uses
  the same place in the member entry.

Both give an inventory and a gesture. They do not prove where a key is
(section 3.4, item 3).

- **Recommendation:** not in version 1. The `excluded` field is in the
  format from the start, so that runners need no change later.

### 7.11 Proof of the agent provider (later)

Only the provider of an agent can prove which agent sends a request:
it can sign each request with a key tied to the account of the
organization at that provider. No provider offers this today.

- **Recommendation:** watch the providers and the MCP project. Add it
  as another kind of requester signature if a provider offers it.

### 7.12 Admin keys held by automation

A large organization can give the `admin` role to a device key that its
identity system holds (section 3.4, item 14). Two ways reduce the risk:

- **Two admin roles.** `admin` signs members and roles. `policy-admin`
  signs policies and runners, and only people hold it. A compromised
  identity system can then give roles, but cannot change what a role
  may do.
- **More than one signature** for some changes, for example the
  `admin` role itself.

- **Recommendation:** not in version 1, which builds personal use.
  Decide with the first organization. The format must allow several
  signatures on a version from the start: DSSE already does.

### 7.14 Aliases for environments (later)

A config file could give a directory to an environment ID, for
example `bar: ~/code/bar`. Then `pasteless serve bar` would run in
`~/code/bar` from any directory.

- **Recommendation:** later, as a usability improvement. First define
  what happens when the command line contradicts the config, and
  whether a config file is worth its parser.

### 7.15 `couldyou mcp` (later)

Without MCP, the user must tell the agent about `couldyou`, with the
paragraph that `couldyou --join` prints. Two things are lost:

- **Discovery.** An MCP tool is in the tool list of the agent in each
  session. Instructions in a file can be missed or ignored.
- **Quoting.** The shell of the sandbox reads the command line first.
  In `couldyou kubectl get pods | grep web`, the `grep` runs in the
  sandbox. A `run` tool takes the command as one string.

If this is added, it is `couldyou mcp`: a stdio MCP server that the
agent starts in the sandbox, with the tools `run` and `resume`. It
talks to the runner with the same signed messages as the `couldyou`
command. It is not in the local pasteless: the agent would need an HTTP
port on the host, and a trusted process would read MCP from the agent.

- **Recommendation:** later, if agents miss `couldyou` or quote
  commands wrongly in real use.

### 7.16 Checks after the run (later)

The runner could watch what a command does, for example with strace:
the files that it opens and writes, the processes and the network
connections. Then it could compare this with the declared mode and the
names that the request unhides.

- The rule is not defined yet: which observations break which
  declaration.
- Agents make mistakes. Thus a broken declaration counts as a strike,
  and only the third strike bans the requester: its key is removed.
- **Recommendation:** later. Define the rule first, from real cases.

### 7.17 Accurate declarations (later)

In version 1, only a declaration that asks for too little is denied,
and only when the verb rules or a strong judgment of the advisor find
it (section 6.3). A declaration that asks for too much is accepted:

- **`write` for a command that only reads.** The command runs without
  the read-only file system. It gets more access than it needs.
- **`irreversible` for a command that can be undone.** The request
  always waits for a user. An agent that does this often uses the
  attention of the user. Then the user approves without reading, or
  looks for a way to leave the loop.

Thus the agent needs a reason to declare accurately. The principle: **a
penalty costs the agent, never the attention of the user.** A penalty
that sends more requests to the user, for example "no auto-accept for
this requester", is not allowed. A denial costs the agent a retry and
slows its work. That is the pressure that an agent feels.

The proposal:

1. **A strong misdeclaration is denied, in both directions.** Strong
   means: the verb rules are certain (`write` for a command whose verbs
   all only read), or the advisor judges the declaration wrong with a
   strong judgment (`irreversible` for `ls -la`).
2. **A weak misdeclaration is not denied.** The boundary between modes
   is not always clear: is `git push` to a feature branch reversible?
   The review shows a note, for example "declared irreversible; the
   advisor thinks that it can be undone (weak)". The history counts it.
3. **Each requester has an accuracy record,** from the history: how
   many of its recent declarations the rules or the advisor judged
   wrong, in both directions. The review shows it as a fact, for
   example "this requester declared too much in 12 of its last 20
   requests".
4. **A low accuracy makes the check stricter for that requester.**
   Below a limit, its weak misdeclarations are denied too, until its
   record is good again. An inaccurate agent then gets more denials,
   and the user gets no more requests.
5. **The status tells the agent why:** `declined ID (declaration
   judged wrong; many of your recent declarations were wrong, so the
   check is stricter)`. An agent can only correct what it sees.

The reward of accuracy is speed: an accurate agent gets fast
auto-accepts and few denials. The checks after the run (open question
7.16) can later count in the same record.

- **Recommendation:** later. Define the limit and the length of the
  record from real use.

### 7.18 Input for the command (later)

In version 1, `couldyou` does not pass stdin to the command, and the
runner closes it. The reason is the review. For `kubectl apply -f -`,
the command line does not show the change: the manifest does. A stdin
that the reviewer does not see would break the rule that the user
approves what runs.

An agent can put small data in the command line, for example with a
here-document. The reviewer then sees it, and it is part of the signed
request. The limit is 2000 characters.

If this is added, the input is explicit, for example `--input FILE`:

- It is a new field in the signed request, and it is sealed with the
  request.
- The review shows it, the history keeps it, and the advisor reads it.
- It has a limit of about 16 KiB, so that it fits in a frame. A larger
  input needs blobs that a requester can send.
- Secrets in the input enter the review and the history. The review
  must say so.

- **Recommendation:** later, with its own ADR. Until then, `--help` and
  the paragraph of `couldyou --join` tell the agent to put the data in
  the command.

### 7.19 Devices and auto-accept (later)

A request that exposes a device (`device:/dev/NAME`) is not auto-acceptable
(section 6.8). A readable block device shows every file on it,
also the files that the sandbox hides. The advisor cannot judge this from
the text of a command.

This also stops harmless commands that only read the health of a disk
(`smartctl`, `nvme smart-log`). We must reconsider it with real use.
Options: a policy that marks single devices as safe for auto-accept; a list
of read-only commands that are safe with a device; auto-accept for
character devices only.

- **Recommendation:** keep the exclusion in version 1, and decide with real
  use. ADR 0013 has the details.

### 7.20 Enforcing the auto-accept check (later)

The field `auto_acceptable` of a review (sections 4.7 and 6.8) tells the approval
UI when it must not auto-accept. The runner signs it, and the agent cannot
change it. But the approval UI follows it by its own code. A modified
approval UI can ignore it and sign a decision, and the runner cannot tell
this decision from the decision of a person (section 6.11). Thus `auto_acceptable`
is a rule for a program that the user trusts, not a check that the runner
makes.

Ideas to close this:

- **Keep the limit.** The approval UI is the program of the user, with the
  key of the user. An attacker who can change it has the key already. For a
  personal setup this can be enough.
- **A separate key for auto-accept.** The user keyring marks a device key as
  `auto`. An approval UI that auto-accepts holds only this key. The runner
  refuses an approval of an `auto` key for a review with `auto_acceptable` false.
  The key of the person stays on a device that does not auto-accept. A
  modified auto-accepting UI then cannot approve what the rules forbid. This
  is my first suggestion.
- **Proof of a person.** A hardware key that asks for a touch signs the
  decision, and the runner checks the proof. It needs a key format that
  shows the touch.

The first idea changes the user keyring (section 5.4) and the check of a
decision (section 6.10).

- **Recommendation:** later, before the first use with a team. Decide it
  with the key model of section 5.

### 7.21 Names of requesters (later)

The user decides the name of a requester when the invite is used (section 5.8).
Three points are open:

- **Rename a requester.** The user can set the name only at the join. A later change
  needs a keyring change, as `set name` of a runner in ADR 0048.
- **Names that look alike.** The check is exact, so `Sandbox` and `sandbox` can both exist.
- **A join with no user.** A script that makes the invite, for example in the setup
  of a hosted sandbox (section 7.4), must pipe an answer. An option that accepts the
  suggestion may be needed.

### 7.22 A mobile approval UI (later)

An approval UI for Android and iOS is planned. It is a device of the user
keyring. It makes its own key pair, joins with an invite (section 5.8),
connects to pasteless.dev (section 4.9) and signs decisions.

- **The protocol is the contract.** The app follows sections 4 and 5 and
  the ADRs. It must pass the test vectors in `testdata/vectors`. A vector
  that names a `stage` must be refused at that stage.
- **Algorithms.** The app needs ML-DSA-44 and HPKE with MLKEM768-X25519
  (ADR 0042). Whether Android and iOS offer them, or the app needs a
  library, is not checked (ADR 0042, Consequences).
- **Key storage.** ADR 0010 allows a key in an OS keyring or in hardware.
  Where the app keeps the signing key is open.
- **No local relay.** A phone does not reach the sockets of the runner
  host. It works through pasteless.dev only. Thus the rule of section 8.2
  applies: pasteless.dev must not be able to approve.

- **Recommendation:** after version 1. First complete the vectors, then
  decide the storage of the key.

## 8. Alternatives considered

Each entry names an alternative, and says why this design does not use
it now.

### 8.1 Authority

- **Unsigned requests or unsigned decisions, for example from the
  terminal of the runner.** Pasteless lets agents run commands where
  they cannot go by themselves: it is a door for agents into an
  environment. Nobody else may use this door. Thus every request is
  signed by a requester key, and every decision is signed by a device
  key, also on the local machine. No third party, and not
  pasteless.dev, can inject a request or an approval. There is one
  rule, with no exception to maintain.
- **pasteless.dev checks the approvals.** It is tempting to
  give control to pasteless.dev, because it already handles sign-in,
  OAuth and SSO. But then pasteless.dev could tell a runner what to
  run, and a compromise of pasteless.dev would let an attacker run
  commands in all environments. Thus decisions are made locally: each
  runner verifies the signatures itself, and pasteless.dev only
  forwards messages that it cannot make, change or read.
- **Encryption of outputs only.** The command, the diff and the facts
  are as sensitive as the output: they contain source code, host
  names, and sometimes values. Thus everything is encrypted end to end,
  also through the relay, with one code path.

### 8.2 Approval

- **Approval from a web page or with WebAuthn.** Not in version 1, to
  keep the design simple. The server would deliver the code that shows
  the command and asks for the signature, so a compromised server could
  show one command and get another one signed. A web or phone approval
  can come later, if users need it and if it can work without letting
  pasteless.dev approve.
- **An advisor whose advice the facts can lower.** The advice stays as
  the advisor gave it. The auto-accept check is a separate rule
  that comes after it, and uses facts only. Thus the record shows what
  the advisor said, and what the rules decided.
- **No auto-accept.** With many requests each day, a person cannot
  approve each one. Auto-accept is a setting of the approval UI of each
  user, limited by the auto-accept check.
- **A flag in the decision that says "automatic".** A modified approval
  UI could set it or not. The runner records only what it can verify.
- **Batches of approvals.** The approver cannot see in which order the
  commands will run, and a batch hides a request among others.
- **Tripwires: phrases that speak to a reviewer** ("approved by the user",
  "answer accept"), marked in the facts. A list of phrases covers one
  language, and a translation defeats it, while a model reads every
  language. The facts, the verb rules and the prompt of the advisor protect
  without a list: the advice is limited by the facts, and `why` has at most
  128 characters. We built it (2026-12-06) and deleted it before the merge.

### 8.3 Agents

- **An MCP server in the sandbox (`couldyou mcp`) in version 1.** It
  gives discovery and avoids quoting errors, but it adds a second
  client to maintain. It is open question 7.15.
- **An MCP server in the local pasteless.** The agent would need an
  HTTP port on the host, and a trusted process would read MCP from the
  agent.
- **A step that prepares the sandbox.** There are many kinds of
  sandboxes. The user prepares the sandbox, and installs `couldyou` in
  it.
- **An unsigned path for agents that cannot sign.** A compromised
  server could inject requests that look like requests of the agent.
- **A timestamp set by the requester.** The agent controls it. A date
  far in the past could push a user to approve a command that they
  think has waited a long time. The runner records the arrival time
  with its own clock instead.

### 8.4 Environments and the review

- **One queue for each environment.** A request of one user that waits
  for an approver would stop the requests of all the other users.
- **A global mode switch on the runner.** A switch would change the
  meaning of requests that are already in the queue. Each request
  declares its mode instead, and the approval UI has its own mode for
  auto-accept.
- **A mode set only by the approver.** It would not tell the runner
  what to enforce. With a declaration in each request, the runner
  enforces `read`, and a clearly wrong declaration gets the request
  denied.
  Thus the declaration of the agent can only make the outcome
  stricter.
- **No default mode, or `write` as the default.** `read` is the safest
  mode, and a command that writes gets a clear denial that says what
  is wrong.
- **Secret files visible in `write` mode.** Each command sees only the
  credentials that it declares, in every mode.
- **Approval of any request in the queue, in any order.** A review
  could then show a state that other commands changed. Only the head
  of a queue is approved, and a new review is made if a command ran in
  between.
- **Commands in a private copy of the directory.** This makes "what
  runs is what was reviewed" exact, but paths, `.git` and build outputs
  are not where the user expects them. The command runs in the real
  directory, and the runner checks the directory just before the run.
  More is in open question 7.6.
- **One socket for each runner.** The approval UI and `couldyou` would
  have to find each socket, and a runner would listen on a socket and
  connect to pasteless.dev: two transports. With the relay, runners
  only connect out, as to pasteless.dev, and sandboxes see one socket.
- **A relay that verifies keys.** The endpoints already verify
  everything that gives authority. Verification in a forwarder would be
  code with no benefit. The roles come from the four sockets, and the
  relay only keeps copies of keyrings and policies, as pasteless.dev
  does.
- **A file format for environments.** The launcher (systemd, or
  `pasteless`) already gives the user, the directory and the process
  environment.

### 8.5 Keys

- **More than one enrollment procedure** (code comparison, device
  flow). Not in version 1, to keep the design simple. One procedure
  (invite and join) serves requesters, devices, runners and members.
  Others can come later if users need them.
- **One keyring for each organization, with the devices of all
  members.** Devices and requesters belong to a user, who keeps them
  in all organizations. Runners would also need the devices of all
  members. Thus there are two keyrings, and a runner gets a user
  keyring only when that user acts.
- **A single root key.** The loss of one device would stop all
  changes. Holders pin version 1 of a keyring, and any allowed device
  signs the next version.
- **Keyring versions that expire.** Not in version 1, to keep the
  design simple. Also, in personal use only a device could sign the
  freshness, and a stolen device can sign it too. A separate key for
  freshness can come later (open question 7.7).
- **Requester keys that expire.** A weekly invite is a burden for the
  user, and a hosted sandbox needs a new variable each week. A renewal
  does not find a theft: the stolen key and the real key look the same.
  Each request needs an approval, and the user can remove the key
  (ADR 0045).
