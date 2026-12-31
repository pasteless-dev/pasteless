# 0067. A proposal creates an organization
Status: accepted
Date: 2026-12-30

## Context
A server can suggest changes of a keyring (ADR 0063), but not a new organization: a proposal needs
the pin of a keyring, and the pin of a new organization is the hash of its version 1, which the
signer makes. ADR 0060 lets a client claim an organization of which it signed version 1. It does
not say what asks the signer to make one. A user wants to start a shared organization on a
server, and to decide in the approval UI when they log in.

## Decision
**A proposal of a user keyring can hold an item of the kind `create`.** The item has an `id`, a
`reason` and a field `create` with the `name` of the organization. It has no changes and needs no
pin. It is not valid when the name is empty or too long, or when the user keyring has 64
organizations already (ADR 0006). The members, the runners and the advisors come in later
proposals for the organization.

**What the client does at the end of the proposal, for an accepted item.**
1. It builds version 1 with this `name`. The only member is the signer, with the role admin
   (ADR 0060, check 4). It signs it with a device of the user (ADR 0062). Its hash is the pin.
2. It keeps version 1 in its store, before any call to the server.
3. It claims the organization on the server that sent the proposal (ADR 0060). A `409` is not
   an error: the pin is the hash of version 1, so the server knows this version 1 from an
   earlier claim.
4. It adds `add org` for the new pin to the one version of the user keyring that the UI signs
   for the accepted items (ADR 0063). The label follows design 4.11.

A server must not offer an item `create` again after its claim worked. If the user keyring does
not list the pin, for example because the device stopped before step 4 or lost its store, the
server proposes `add org` for the pin (ADR 0063), until the user keyring lists it. Any device of
the user can sign it. A second device then cannot build a second version 1 for the same item.
The server decides this, and the client does not check it.

A refusal of the claim (HTTP `403` or `400`) ends the item. The client deletes version 1 and signs
the other accepted items without the `add org`. A server must not send again an item whose claim
it refused, because the same item would end in the same refusal. Any other failure is retried
from the store when the signer starts again.

## Consequences
- Cost: a new kind of item, a store for version 1, and tests for a retry after each step. The
  relay, the claim and the format of the keyrings do not change.
- The server never signs and never holds a key. A false item can only ask.
- The signer is the only member until a later proposal adds the others. A proof of a runner or an
  advisor needs the pin (ADR 0065), so it comes in a proposal for the organization. This needs the
  approval UI to ask for the proposals of the organizations where the user is an admin. Today it
  asks only for the user keyring and the personal organization (design 5.15). The rows of
  `docs/todo.md` about ADR 0053 in the approval UI and about proposals for other organizations
  cover this work.
- Rejected: a founder key of the server in version 1. The owner has no user pin before the
  login, so version 1 cannot name them.
- Rejected: version 1 signed by the server with a temporary device. The server would be an admin
  until the signer removes it.
- Rejected: members in the item `create`. The signer cannot decide for each one.

Docs updated: `docs/design.md` section 5.15, a note in ADR 0060 and in ADR 0063, and the index of the ADRs.
