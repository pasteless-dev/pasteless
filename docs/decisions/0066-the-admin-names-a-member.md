# 0066. The admin names a member
Status: accepted
Date: 2026-12-30

## Context
A company wants a normalized name for each member of its organization, with no third-party tool.

The organization keyring has a `name` for each member, and it is optional. Two paths add a
member. With an invite (ADR 0011), the joiner gives the name, so the member chooses it. With a
proposal (ADR 0063), the server writes the name in an item `add member`, and the admin signs
it. No program offers the invite of a member to a user today.

## Decision
- **The admin names the member.** `pasteless invite --member` takes the option `--name NAME`,
  and the invite carries the name. The `join` of a member has no name, and the approval UI
  refuses a `join` of a member that has one. The `add member` of an invite takes the name
  from the invite. The `add member` of a proposal has the name of its item.
- **The name of a member is required, and unique in the organization keyring.** It has 1 to
  `MaxName` bytes and no control character. The keyring refuses an `add member` with no name,
  and an `add member` with the name of another member. The comparison is exact (ADR 0038).
- **The pin stays the identity.** The name gives no authority.

## Consequences
- Cost: a field `name` in the invite of a member, a check in `Validate` of the join, a check
  in the keyring, new vectors, and tests for a join with a name, a missing name, a used name
  and a proposal that repeats a name. The relay does not change. This ADR says what the command
  `invite --member` takes. It does not build the command.
- An invite is a secret. Whoever holds it joins as a member with its roles, until it expires,
  and the admin sees only a user pin. How the invite reaches a person is not a rule of the
  protocol. A server that sends it by email, and the mail provider, can read it.
- Two names that look the same, for example a Cyrillic `а` for a Latin `a`, are two names. The
  admin who signs the name carries this risk.
- An old chain with an `add member` that has no name is refused. Version 0 does not keep old
  chains.
- The audit log of the runner (ADR 0030) names a person by the pin. The name is in the signed
  chain, so a later change can add it to the log.
- Rejected: a `set member name` change. An admin removes the member and adds them again.
- Rejected: the name from the identity of the user. The user chooses it, and any other source
  needs a third party.

Docs updated: `docs/design.md` sections 5.5, 5.8 and 5.15, a note in ADR 0011, the index of the ADRs and
`docs/todo.md`.
