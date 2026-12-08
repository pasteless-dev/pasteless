# 0015. Join a device or a runner: `pasteless join`
Status: accepted
Date: 2026-11-29
Note (ADR 0048): a runner invite has no environment ID and no `replace`. The ID of the runner is the ID of its key.

## Context
ADR 0011 gives the invite string, the `join` message and the checks of the
approval UI. The plain text approval UI can already make an invite for a
requester, and `couldyou --join` uses it. Section 5.8 of the design also lists
the invites for a device and a runner. These parts are not decided:

- The commands to make these invites, and the command of the joiner.
- Which socket the joiner uses. A runner cannot send `join` on `runners.sock`
  (ADR 0007). The only other socket that has the right frames is named after
  `couldyou`, and a joiner is not `couldyou`.
- What the new machine stores, so that `pasteless` or `pasteless serve` works
  after the join.
- How a machine that is not the one of the user reaches the relay. Version 1
  has no pasteless.dev, and the sockets of the relay are local. This ADR does
  not decide it.

The use case that drives this ADR: a runner on a server (a VPS), and the
approval UI on the laptop of the user.

## Decision

### Scope
This ADR covers the join of a **device** (to the user keyring) and of a
**runner** (to the personal organization keyring, the one of the first start,
section 5.9). Nothing in it depends on how an organization is made or managed.
The keyring format and the invites are the same for every organization.

### The commands
On the machine of the user (the approval UI):

```
pasteless invite --device
pasteless invite --runner --env NAME [--replace]
```

`pasteless invite` with no kind still makes the invite of a requester
(`--env NAME` names its environment). The plain text approval UI has the same
forms as commands: `invite`, `invite device`, `invite runner NAME [replace]`.

- `--runner --env NAME`: the organization is the personal organization. If the
  keyring has a runner with this name, the UI refuses, unless `--replace` is
  given. With `--replace`, the version that adds the new runner removes the old
  one (section 5.8 of the design).
- The UI keeps `--replace` in memory with the invite. The invite string does
  not carry it, because the joiner must not choose it.

On the new machine:

```
pasteless join [--data-dir DIR] [--dir DIR] [--name TEXT] STRING
```

`--name` is for a device only (see "Names" below).

`pasteless join` reads the kind from the invite:
- `device`: it makes this machine a device of the user.
- `runner`: it makes a runner key for the environment of the invite. With
  `--name` it stops: "a runner has no nickname".
- `requester`: it stops with "use `couldyou --join`".
- any other kind: it stops, and says that it does not handle this kind.

### The transport
The joiner connects to the socket of the **requesters** as a requester (the
socket is renamed below). A requester can send `request`, `join`, `wait`,
`get`, `keyring` and `environments`, and nothing else (ADR 0007). The joiner
sends only `join` and `keyring`, so it has the least power that it needs. The
path is `PASTELESS_SOCKET`, or the socket of the relay directory (`--dir`,
default `$XDG_RUNTIME_DIR/pasteless`).

The joiner then asks `keyring` for the pin every second, for at most 60
seconds (ADR 0011). It sends no secret to the relay: the HMAC is a proof, not
the secret.

### The name of the socket
Today the socket of the requesters is named `couldyou.sock`, in the directory
`couldyou/`. The name says that only `couldyou` uses it. This is not true any
more: `pasteless join` uses it too, and each program that has no key yet will.
This ADR renames it:

| Now | New |
|---|---|
| `$XDG_RUNTIME_DIR/pasteless/couldyou/couldyou.sock` | `$XDG_RUNTIME_DIR/pasteless/requesters/requesters.sock` |
| `/run/pasteless/couldyou.sock`, in a sandbox | `/run/pasteless/requesters.sock` |

- The name follows the role of ADR 0007 and the name of `runners.sock`. A
  requester is a party that asks, and has no authority of its own. It asks the
  runner to run a command, or asks the approval UI to add its key to a keyring.
  Both are requests.
- The socket keeps its own directory. Sandboxes mount that directory, and it is
  the only socket that they see (design 2.4).
- `PASTELESS_SOCKET` keeps its name and its meaning.
- Nothing is released, so the old name does not stay as an alias. `couldyou`
  looks for the new path only.
- **Names that we considered.** `client.sock`: all three sockets serve clients
  (design 2.4: "one for each kind of client"), so the name does not tell them
  apart. `guest.sock`: it says that the party has no key, but it introduces a
  new word. We choose `requesters.sock`.
- This changes the text of ADR 0007 (none), ADR 0008, ADR 0010, ADR 0011 and
  ADR 0012, which say `couldyou.sock`. They are not rewritten: the index of the
  ADRs shows the change, as it does for ADR 0007.

### What a device stores
The join of a device makes a data directory, as a first start does, except that
the keyrings come from the user:

1. It makes the device key in `device/key.json` (mode 0600), if this directory
   has no identity. If the directory has `self.json`, the command stops: "this
   machine has a keyring already".
2. After the join, it verifies the user keyring from the pin, and checks that
   its key is a device in the latest version. It stores the chain.
3. It reads `orgs` in the user keyring. For the organization that is named
   `personal`, it asks `keyring`, verifies the chain from its pin (with the user
   chains of the signers), and stores it, with the policies that the answer has.
4. It writes `self.json` with the pin of the user keyring and the pin of the
   personal organization.
5. It says: "This machine is a device of NAME. Run `pasteless`."

The runners of the user find the new device in the user keyring. A runner asks
for the latest version of a user keyring every 30 seconds at most (`UserLatest`),
so a new device gets reviews after up to 30 seconds.

### What a runner stores
1. It makes the runner key in the runner directory of the environment (the name
   is the `env` of the invite), as `pasteless serve` does. The lock of the
   runner directory is taken during the join.
2. It sends `join` with the runner key, the X25519 key, and `env` from the
   invite. The `name` of the message is the environment, and a runner has no
   other name.
3. The UI signs a new version of the organization keyring (ADR 0011, step 7). If
   the environment has no policy, the UI also signs the default policy for it,
   as for a local runner (section 5.9), and sends it to the relay.
4. After the join, the joiner asks `keyring` for the organization pin, and for
   the user keyrings that the versions name as signers. It verifies the chain
   from its pin, checks that its key is the runner of the environment, and
   stores the chains and the policy in its data directory.
5. It writes `runners/NAME/org.json` with the pin of the organization
   (ADR 0012). `pasteless serve NAME` uses it.
6. It says: "Start the runner with: pasteless serve NAME".

The data directory of a runner that joined has no device key and no
`self.json`.

### Names
- **A runner has one name: its environment.** The inviter chooses it
  (`--env NAME`, design 5.8). The joiner cannot change it.
- **A device has a name** that the joiner chooses with `--name`. The default is
  the name of the host, cut to 64 characters. This is the rule that ADR 0011 has
  for a requester.
- **Nicknames of runners are postponed.** A nickname is a name for a runner
  other than its environment. It is not clear who has the authority to give it:
  the inviter, the owner of the host, or an admin of the organization. Until
  this is clear, there is no option, no field and no command for it.

### Reaching the relay
The programs connect to the sockets that `--dir` or `PASTELESS_SOCKET` name.
How a socket reaches a machine other than the one of the user is **not part of
this ADR**. The transport of pasteless.dev will do it. Until then, a user can
make the sockets appear on the other machine by any means that they have. The
programs do not depend on it, and do not check how it is done. The sockets of
the relay only have the access control of the files of a unix user (design 2.4):
a user who makes them reachable by others makes this control weaker.

## Consequences
- A user can put a runner on a server, and a second device on another machine,
  with the commands of design 5.8, once the machine reaches the sockets of the
  relay. The first one is what the use case needs.
- A joiner never gets more power than a requester has on the relay.
- The rename of the socket touches `internal/relay` (the paths),
  `internal/couldyou` (the default path), their tests, the design (2.4, 3.5, 4.9,
  4.11, 5.8 and 5.14), and the `PASTELESS_SOCKET` text. A sandbox that mounts the
  old path must change it.
- The approval UI of the laptop must run while the join happens, because the
  invite is in its memory (ADR 0011).
- The code needs these changes: the kinds `device` and `runner` in the invite
  commands and in `RunInvite`; the `replace` flag of an invite; the join of a
  device and of a runner (`internal/approval`, `internal/join`); the command
  `pasteless join`; the default policy for a runner that joined; tests with two
  data directories and a relay in one process.

## Open questions
- **Names of devices.** Two devices can have the same name. Should the UI add a
  number, as for requesters (ADR 0011 asks the same)?
- **Nicknames of runners.** Who has the authority to give them? See "Names".
- **The 30 seconds.** Should the UI tell the runners about a new device, so that
  reviews reach it at once?
- **A runner of another unix user.** It cannot reach the relay of this user
  (design 2.4). The transport of pasteless.dev must serve it.

Docs updated: none yet. `docs/design.md` sections 2.4, 3.5, 4.9, 4.11, 5.8 and
5.14 change when this ADR is accepted (the commands, and the name of the
socket).

Notes after acceptance (2026-11-29), from the code:
- The plain text approval UI has these forms: `invite` (a requester, for the only
  runner of the keyring), `invite ENV`, `invite requester [ENV]`, `invite device`
  and `invite runner NAME [replace]`. The separate command `pasteless invite`
  has the options `--device`, `--runner --env NAME [--replace]` and `--env NAME`.
- The UI reads the keyrings again from the data directory before it makes an
  invite and before it handles a join. Another program, such as `pasteless
  invite`, can have signed a new version.
- A runner that joined has a `device/` directory in its data directory, with a
  lock and no key: the store takes the lock when it writes a chain. It has no
  device key and no `self.json`, as the ADR says.
- The joiner verifies an organization chain with the user chains of the signers,
  which it asks from the relay. The device join does this for the personal
  organization only.
- `--dir` and `PASTELESS_SOCKET` name the socket of the requesters. `--dir`
  defaults to `$XDG_RUNTIME_DIR/pasteless`.
