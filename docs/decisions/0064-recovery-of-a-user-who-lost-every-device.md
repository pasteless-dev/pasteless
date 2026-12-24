# 0064. Recovery of a user who lost every device
Status: proposed
Date: 2026-12-22

## Context
A user who lost every device cannot sign a version of the user keyring. The user makes a
new user keyring with a new pin. The organizations still list the old pin as a member.

A server can help with proposals of keyring changes (ADR 0063): it knows the organizations that it holds,
and it can tell an admin to remove the old pin and to add the new one. But the server knows
only one fact: the same account uploaded the new pin. An attacker who takes over the account,
for example through its email, can make the same upload. Thus a proposal that adds the new
pin asks an admin to trust a pin that the admin cannot check alone.

## Decision

### What the user loses
The user loses the personal organization. The user was its only admin, and nobody can sign its
next version. The runners of the personal organization must join a new one. Until their owners
stop them, they obey the old keys. The server has no authority to change that.

### What the server proposes
For each organization that it holds, and where the old pin is a member, the server proposes two
items. Each applies alone.
1. **Remove the old pin.** It only reduces authority. An admin can accept it at once.
2. **Add the new pin** with the name that the account gave and the single role `recovered`.
   The pin does not get the roles of the old pin. A role gives authority only when a policy
   names it. No policy of pasteless names `recovered`, so the new pin can do nothing until an
   admin signs a separate version that sets its roles. A server must not propose that version
   in the same proposal.

A server proposes nothing for an organization where the old pin was the only admin. No device is
left to sign, so the organization cannot continue.

### What the client shows
For an item that adds a pin, the client must show the new pin, the name that the server gave
and a short fingerprint of the pin. It offers **accept** only after the signer says that
they compared the fingerprint with the person, through another channel than the server: a
call, or a meeting. The default is skip. The format of the fingerprint and the text of the
question are in `docs/design.md`.

This check defends against an attacker who controls the account but not the other channel. It
does not defend against a signer who does not make the check. The client cannot verify that
the signer made it.

### How to prevent the loss
A user who keeps a device whose key stays offline, for example on paper, does not lose the user
keyring. An organization that has a second admin of this kind does not lose its last admin.
The client and the server can warn when an organization has one admin.

## Consequences
- The cost in the client is the display of the fingerprint and one question. The cost in a
  server is the two items. No frame and no format changes.
- A recovered member needs one more version from an admin before it can act. This is the price
  of the check.
- Rejected: to give the new pin the roles of the old pin. A takeover of the account would give
  an attacker the authority of the user, including the right to approve commands.
- Rejected: to let a server restore the control of an organization that has no admin, with or
  without a delay. It would give authority to the server, and an account that an attacker takes
  over would be a way to take over the organization.
- Rejected: one item that adds the new pin and removes the old one. An admin who is not sure
  about the new pin could not remove the old pin, which may be in the hands of a thief.
- Rejected: a role with less authority than the roles of the old pin, but with some. The
  policy decides what a role may do, so the client cannot say which role is weaker.

Docs updated: the index of the ADRs and `docs/todo.md`. The text of the fingerprint check
follows in `docs/design.md` when this ADR is accepted.
