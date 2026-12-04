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
- **The user names a requester in the invite.** `pasteless invite --name TEXT` puts the name in the
  invite string. The name has 1 to 64 characters and no control character, as every name of a keyring.
  `pasteless invite` for a requester with no `--name` stops with an error.
- **The joiner cannot choose.** `couldyou --join` has no `--name`. It takes the name of the invite, and
  it puts the name in the `join` message.
- **The approval UI checks the name.** It compares the name of a requester `join` with the name of its
  own invite. When they differ, it does not add the requester. The UI adds the requester with the name
  of its invite.
- **The other kinds do not change.** A device, a runner and a member keep their names: the user is at
  the machine of the joiner, or the keyring sets the name (ADR 0038).
- **No compatibility.** An invite string made before this ADR has no name. A joiner refuses it, and the
  user makes a new invite.

## Consequences
- The user always chooses what the review shows. An agent in a sandbox cannot give itself a name.
- The invite string is up to 64 characters longer. The limit of the string is 1,024 characters (ADR 0011).
- The user types a name for each invite of a requester.
- The format of the invite changes. The test vectors of the invite change.
- The example `examples/sandbox/sandbox.sh` has no `--name`. The user gives the name to the invite.

Rejected:
- **The UI asks the user to confirm the name when the join arrives.** The user must be at the UI when
  the sandbox joins, and the invite already is the consent (ADR 0011).
- **The review shows the name of the joiner as "not verified".** The user must notice a bad name.
  A bad name stays possible.
- **A generated name.** A name that means nothing to the user is not easy to check in a review.

## Open questions
- **The same name twice.** Must the UI refuse an invite with the name of a requester that the keyring
  already has? Two requesters with the same name make a review ambiguous (ADR 0011, open question
  "Names").
- **Rename a requester.** The user can set the name only at the invite. A later change needs a keyring
  change, as `set label` of ADR 0038.

Docs updated: none yet. When the user accepts this ADR: `docs/design.md` sections 4.11 (the options of
`couldyou`) and 5.8 (invite and join), and a note in ADR 0011.
