# 0063. Proposals: a server suggests changes of a keyring
Status: proposed
Date: 2026-12-22

## Context
A change of a keyring is a signed version. A device of the signer makes it: an admin for an
organization keyring, a device of the user for a user keyring. A server cannot sign. But a
server learns facts that matter to keyrings: an account was reset or deleted, an identity
provider removed a person, an organization offers an advisor. Today a person must notice
such a fact and sign the change by hand.

A server must not hold a key that the runners trust. A server can still write down what it
wants, and let the signer decide. This ADR defines that mechanism for any change of a keyring.

## Terms
- **Intent:** a record of a server: "this change should happen to that keyring". The protocol
  does not define it. A server keeps it until it is settled.
- **Proposal:** the intents of one keyring, applied to its current head, as a list of items.
- **Item:** one or more changes of the keyring that must go together. For example, "replace
  pin A with pin B" is one item with two changes: remove A and add B.

## Decision

### The proposal
A server that supports proposals answers `GET` on the proposal of a keyring. For an
organization, the address is below `/v1/orgs/<pin>` (ADR 0060). The answer is one JSON object:
- `target`: the kind (`org` or `user`) and the pin;
- `base`: the version and the hash of the head that the server used;
- `items`: a list. Each item has an `id` that the server chose, the `changes` (the changes of
  the keyring, ADR 0006), and a `reason` in text;
- `expires`: the time when the proposal ends.

A server with no proposals for this keyring answers 404 or an empty list. A client treats a
missing route as "no proposals". A local relay and a private relay have none.

The request is signed by a device key, as the claim of ADR 0060 is. The server answers only a
device that may sign the keyring in its head: an admin of the organization, or a device of the
user. It refuses any other request.

### What the client does
The text of a proposal is not trusted. The client uses only the changes.
1. The client holds a chain that it verified. If `base` is not its head, it refreshes the
   chain once. If `base` still differs, it stops and says that the proposal is out of date.
2. For each item, the client applies the changes to its own state, with no signature. This
   needs a function `Preview` in `keyring`. An item that does not apply is shown as invalid
   and cannot be chosen.
3. The client shows the difference between the state and the new state, computed by itself.
   It shows the `reason` apart, in safe text, as a text that the server wrote. It marks each
   change that gives authority: a new admin, a runner, an advisor, a device.
4. The signer chooses for each item: **accept**, **reject** or **skip**. The default is skip.
5. The client builds one version with the changes of the accepted items, in the order of the
   list, and signs it with a device of the signer. It uploads it as it uploads any version,
   and the rules of ADR 0062 apply. The client refuses to sign when the accepted items do not
   apply together.
6. After the upload succeeds, the client sends one signed message that names the rejected
   items by `id`, and the `base`. A device of the signer signs it. If the upload fails, the
   client sends nothing.

One decision settles the whole proposal: each item is accepted, rejected or skipped. A skipped
item sends nothing, so it stays an intent on the server and comes again in the next proposal.
A skip does not hide an item from another signer.

### What a server does
- It keeps one open proposal for each keyring, with the items of all its intents.
- It makes each item so that it applies alone on `base`. If an item depends on another, they
  are one item.
- It closes the intent of an accepted item when the head satisfies it. It closes the intent of
  a rejected item, and does not propose the same change again for the same cause. A new event
  can make a new intent.
- It derives a new proposal when the head moves, and drops an intent that the head already
  satisfies.
- It limits the number of open items for each keyring.

### What a proposal does not do
- It gives no authority. A server that sends a false proposal can only ask. The signer signs
  what the client computed.
- A server can hide proposals or send many. The signer can always sign a version directly.
- The reset of a user keyring is not a proposal: no device is left to sign it.
- The protocol says nothing about which events make intents. That is the choice of the server.

## Consequences
- **Cost in the client:** a function `Preview` in `keyring` (organization and user), a client
  of the proposal route, one command for the signer, and tests with vectors for the format.
- **Cost in a server:** a store of intents, the derivation of a proposal, and the check of the
  signer. Each new kind of event adds a few lines.
- The route to accept is the route that exists. Accepting needs no new frame and no new message.
- A server can only ask for changes that the keyring rules allow, and the client checks them.
- Rejected: an automation key that a server holds. The server would then have authority.
- Rejected: a version that a server signs, or a proposal that carries a signed version. A server
  cannot sign.
- Rejected: to accept with an edit. A signer who wants another change signs it directly.
- Rejected: to push a proposal only through a frame of the relay. It needs a change of the relay,
  and a signer who is not connected misses it. A route that the client asks works for a client
  that starts later.
- Rejected: a flag that tells a decision of a person from a decision of a rule. It is not needed
  here.

## Open questions
- **The route of a user keyring.** This ADR names no address for it
  [unverified: the routes of a server for a user keyring were not read for this point, checked
  2026-12-22].
- **The signed message of a rejection, and of the request.** The shape is the one of the claim in
  ADR 0060, with its own type. The exact type is for the implementation.
- **When the client asks.** At the start of the UI, and how often after. The numbers need use.
- **The limits.** The number of items, the size of a reason, and the time to live of an intent.
- **A version that is signed and not uploaded.** The client keeps nothing, so the signer signs
  again. Is this enough?

Docs updated: the index of the ADRs and `docs/todo.md`. The section of the design on keyring
changes follows when this ADR is accepted.
