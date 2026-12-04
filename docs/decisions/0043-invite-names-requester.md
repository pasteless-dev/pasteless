# 0043. The invite names a requester
Status: proposed
Date: 2026-12-04

## Context
The review shows the name of the requester: `Requested by: NAME (owner: USER, roles: ROLES)`.
Today the joiner chooses this name with `couldyou --join --name TEXT`. Without the option, the name is
`couldyou@HOST`. The joiner runs in the sandbox, so the agent can choose the name. In a container,
the host name is a random ID, so the default name tells the user nothing.
ADR 0038 gives the user the label of a runner. A requester must follow the same rule: the user
names what the user approves.

## Decision
- **The user names a requester when the user makes the invite.** `pasteless invite --name TEXT` takes the
  name. It has 1 to 64 characters and no control character, as every name of a keyring.
  `pasteless invite` for a requester with no `--name` stops with an error.
- **The name stays in the program that makes the invite.** That program receives the `join` and signs
  the keyring. It adds the requester with its own name. The invite string and the `join` message have no
  name for a requester, so the joiner cannot choose one. The approval UI refuses a `join` of a
  requester that has a name.
- **`couldyou --join` has no `--name`.**
- **The same name twice is refused.** `pasteless invite` stops with an error when a requester of the
  keyring has the name. The check repeats when the `join` arrives, because the keyring can change and
  two programs can make invites at the same time. A `join` that fails the check gets no answer, as
  every failed `join` does (ADR 0011). The comparison is exact: it does not ignore case.
- **The other kinds do not change.** A device, a runner and a member keep their names: the user is at
  the machine of the joiner, or the keyring sets the name (ADR 0038).
- **No compatibility.** The tester makes new invites.

## Consequences
- The user always chooses what the review shows. An agent in a sandbox cannot give itself a name.
- The invite string does not change, and it does not get longer.
- The user types a name for each invite of a requester.
- The `join` of a requester has no name, and the vectors of the `join` change.
- The file `requester.json` has a field `name`. I found no code that reads it. The joiner does not know
  its name, so the field goes.
- The example `examples/sandbox/sandbox.sh` has no `--name`. The user gives the name to the invite.

Rejected:
- **The invite string carries the name, and the joiner copies it into the `join`.** The inviter has the
  name already, so the copy needs a check and gives nothing.
- **The UI asks the user to confirm the name when the join arrives.** The user must be at the UI when
  the sandbox joins, and the invite already is the consent (ADR 0011).
- **The review shows the name of the joiner as "not verified".** The user must notice a bad name.
  A bad name stays possible.
- **A generated name.** A name that means nothing to the user is not easy to check in a review.

## Open questions
- **Rename a requester.** The user can set the name only at the invite. A later change needs a keyring
  change, as `set label` of ADR 0038.
- **Names that look alike.** The check is exact, so `Sandbox` and `sandbox` can both exist.

Docs updated: none yet. When the user accepts this ADR: `docs/design.md` sections 4.11 (the options of
`couldyou`) and 5.8 (invite and join), and a note in ADR 0011.
