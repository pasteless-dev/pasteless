# 0015. Join a device or a runner: `pasteless join`
Status: proposed
Date: 2026-11-29

## Context
ADR 0011 gives the invite string, the `join` message and the checks of the
approval UI. The plain text approval UI can already make an invite for a
requester, and `couldyou --join` uses it. Section 5.8 of the design also lists
the invites for a device, a runner and a member. These parts are not decided:

- The commands to make these invites, and the command of the joiner.
- Which socket the joiner uses. A runner cannot send `join` on `runners.sock`
  (ADR 0007).
- What the new machine stores, so that `pasteless` or `pasteless serve` works
  after the join.
- How a machine that is not the one of the user reaches the relay. Version 1
  has no pasteless.dev, and the sockets of the relay are local. This ADR does
  not decide it.
- Members. A member joins an organization. Organizations other than the
  personal one of the first start (section 5.9) are a feature of pasteless.dev,
  not of the programs of this repository.

The use case that drives this ADR: a runner on a server (a VPS), and the
approval UI on the laptop of the user.

## Decision

### Scope
This ADR covers the join of a **device** (to the user keyring) and of a
**runner** (to the personal organization keyring). It does not cover a
**member**. Organizations with several members are a feature of pasteless.dev:
the open-source programs know the personal organization only. A member joins
through pasteless.dev, so the join of a member waits for its transport. The kind
`member` stays in the invite code of ADR 0011, and the commands below refuse it.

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

`pasteless join` reads the kind from the invite:
- `device`: it makes this machine a device of the user.
- `runner`: it makes a runner key for the environment of the invite.
- `requester`: it stops with "use `couldyou --join`".
- `member`: it stops with "not supported yet".

### The transport
The joiner connects to **`couldyou.sock`** as a requester. A requester can send
`join` and `keyring` and nothing else (ADR 0007), so the joiner has the least
power that it needs. The path is `PASTELESS_SOCKET`, or the `couldyou.sock` of
the relay directory (`--dir`, default `$XDG_RUNTIME_DIR/pasteless`).

The joiner then asks `keyring` for the pin every second, for at most 60
seconds (ADR 0011). It sends no secret to the relay: the HMAC is a proof, not
the secret.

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
   invite. The `name` is the environment.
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
- **The 30 seconds.** Should the UI tell the runners about a new device, so that
  reviews reach it at once?
- **Members and teams.** They need pasteless.dev. The open-source programs only
  verify the organization keyrings that they get (a runner does), and the
  protocol and the keyring format stay in this repository. Which commands of
  section 5.8 (`pasteless invite --member`) belong to the programs here, and
  which to the connection with pasteless.dev, is a question for the transport
  ADR.
- **A runner of another unix user.** It cannot reach the relay of this user
  (design 2.4). The transport of pasteless.dev must serve it.

Docs updated: none yet. `docs/design.md` section 5.8 changes when this ADR is
accepted (the commands).
