# 0068. A member counts when the user lists the organization
Status: accepted
Date: 2026-12-30

## Context
An organization keyring lists a user pin as a member, and the user signs nothing for it (ADR
0065, "not covered"). The agreement of the user is in the user keyring, which lists the
organization in `orgs`. A holder ignores `orgs` today. So an organization can list a user that
never joined it, and an agent in the sandbox of that user can send requests to its runners. A
user that removes the organization from `orgs` does not leave it.

## Decision
**A user counts as a member for a holder only when both keyrings agree.** The organization
keyring lists the pin as a member, and the latest user keyring that the holder knows lists the
organization in `orgs`.

- **The relay** puts the keys of a member in the group of the organization only if both agree.
- **The runner** applies the same rule to a request, a decision and the choice of the devices
  that get a review. A user that does not agree gets `not a member`.
- **The advisor** has no check. It advises on a review that a runner signed.
- `AllowMembers` (ADR 0059) counts the pins that the organization lists. A server counts what it
  must pay for.

`keyring` has one function for the rule. The formats, the vectors and the protocol do not change.

## Consequences
- A user leaves with `remove org` in their own keyring. The listing stays until an admin removes
  it, and has no effect.
- A holder with an old user keyring can still route a user that left, until it gets the new
  version (ADR 0062).
- A member that an admin adds has no effect until the user accepts the `add org` item. The
  creator is the exception: its user keyring lists the organization (ADR 0067).
- Rejected: a signature of the user in `add member`. It needs a device of the user online, so a
  company cannot list its people before they log in.

Docs updated: design 2.4 and 5.6, a note in ADR 0065, and the index of the ADRs.
