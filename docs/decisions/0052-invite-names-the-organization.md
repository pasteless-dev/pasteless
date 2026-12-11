# 0052. The invite names the organization to connect to
Status: accepted
Date: 2026-12-11

## Context
A server can keep one relay for each organization. A client then names the pin
of an organization keyring when it connects. A local relay serves all
organizations, so a client connects to it by address only.

A joiner cannot do this today. The invite of a requester or a device has the
pin of a user keyring (ADR 0011). The joiner has no key and no chain yet, so it
cannot read the list `orgs` of that keyring to find an organization.

The invite of a runner, a member or an advisor has the pin of an organization
keyring already.

## Decision
- **The invite of a requester or a device has a new field `connect`.** It is the
  pin of an organization keyring. The joiner connects to the relay of this
  organization and sends `join` there.
- **The approval UI sets it:**
  - for a device: the personal organization;
  - for a requester: the organization that has its environment, found as in
    design 4.11. A requester with no environment gets the personal organization.
- **`connect` is `null` for the other kinds.** Their `pin` is already the pin of
  an organization keyring, and the joiner connects to it. A field that does not
  belong to the kind makes the invite invalid, as for `env`, `org` and `roles`.
- **`connect` names a group. It is not an address.** The invite still says
  nothing about the transport (ADR 0011). A transport that needs the pin uses
  it. A local relay ignores it.
- **The `join` message, its HMAC and the `join` frame do not change.**
- **The prefix stays `pasteless-invite-v1.`.** The new field is part of version
  1 of the string. No program reads the old format, so a new prefix would add a
  compatibility layer for no user.
- **A requester keeps `connect` in `requester.json`.** `couldyou` connects to
  this organization for a request that names no environment. `couldyou` is a
  short command, and without `connect` it would connect to every organization
  of the user (up to 65) to find one relay. A request that names an environment
  of another organization is for the ADR about the connections.

## Consequences
- Cost: one field in the invite, one check for each kind, about 120 more
  characters in the string (the limit of 1,024 stays), and one more field in
  `requester.json`. The change is in `internal/invite`, `pasteless invite`,
  `pasteless join`, `couldyou --join`, and `testdata/vectors/invite.json`.
- Other repositories that read invites must read the new field. The vectors are
  the contract.
- The join works only when the approval UIs of the user are connected to the
  relay of `connect`. This needs the ADR for the client that opens one
  connection for each organization.
- A pin is not a secret. The invite already carries a pin.
- A `connect` that the server does not know makes the joiner stop with the error
  of the server.
- Rejected: a field in the `join` message. The joiner must connect before it can
  send it.
- Rejected: the joiner connects to every organization of the user. It has no
  chain, so it does not know them.
- Rejected: the server finds the organization from the pin of the user keyring.
  This ties the protocol to a server that keeps accounts.

Docs updated: `docs/design.md` section 5.8, the index of the ADRs and
`docs/todo.md`. ADR 0011 has a note.
