# 0063. Proposals: a server suggests changes of a keyring
Status: accepted
Date: 2026-12-22

## Context
A change of a keyring is a signed version. A device of the signer makes it: an admin for an
organization keyring, a device of the user for a user keyring. A server cannot sign. But a
server learns facts that matter to keyrings: a requester or a device is compromised or no
longer used, an identity provider removed a person, an organization offers an advisor. Today
a person must notice such a fact and sign the change by hand.

A server must not hold a key that the runners trust. A server can still write down what it
wants, and let the signer decide. This ADR defines that mechanism for any change of a keyring,
for example the removal of a requester or of a device from a user keyring. It uses the relay
protocol, so that it works the same on every relay.

## Terms
- **Intent:** a record of a server: "this change should happen to that keyring". The protocol
  does not define it. A server keeps it until it is settled.
- **Proposal:** the intents of one keyring, applied to its current head, as a list of items.
- **Item:** one or more changes of the keyring that must go together.

## Decision

### The proposal
A proposal is one JSON object:
- `base`: the version and the hash of the head that the server used;
- `items`: a list of at most 50 items. Each item has an `id`, the `changes` (the changes of the
  keyring, ADR 0006), and a `reason` of at most 500 bytes. Each item applies alone on `base`;
- `expires`: the time when the proposal ends.

The server never uses the `id` of an item for another intent. The proposal is at most 64 KB.
A client refuses a larger proposal. It shows an item with a longer reason as invalid.

### The frames
A device asks with a `proposal` question that names a pin. The relay answers with a `proposal`
frame. The frame holds the pin and the proposal, or `null` when the relay has none. The pattern
is the one of the `keyring` question and the `keyrings` frame (ADR 0053).

- The pin is the organization of the connection or the user pin of the device that asks. The
  device uploads its user chain when it connects, so the relay holds the chain. The relay
  refuses any other pin.
- The relay answers only a device that may sign the keyring in its head: a device of an admin
  for an organization keyring, a device of the user for a user keyring.
- A relay that does not know the question answers with an `error` frame. The client treats it
  as "no proposals". A local relay and a private relay have none.
- The host of the relay core gives the proposal to the core with `SetProposal(pin, text)`. The
  core refuses a pin whose chain it does not hold. It keeps the text, at most 64 KB for each
  pin, and does not read it.

### What the client verifies
The text of a proposal is not trusted. The client ignores a proposal after `expires`, by its own
clock. It uses only the changes, and applies them to its own verified chain with a function
`Preview` in `keyring`, with no signature. It shows the difference that it computed, and the
`reason` apart. An item that does not apply to the head is invalid. If `base` is not the head,
the client refreshes the chain once, and then drops the proposal as out of date.

The signer accepts, rejects or skips each item. The client builds one version with the
accepted items and signs it with a device of the signer. For an organization keyring, the
device must be in the latest user keyring (ADR 0062). The client uploads the version as it
uploads any version. The text of the interface is in `docs/design.md`.

### The rejection
The client sends a `reject` frame for the rejected items, after the upload succeeds, or at once
when no item is accepted. The frame holds a message that a device of the signer signed. The
message has the type `application/vnd.pasteless.proposal-reject.v1+json` and the fields `pin`
and the `id` of each rejected item.

The relay checks the signature and the signer, and gives the message to the host with
`Config.OnReject` (as ADR 0059 does for its hooks). The message has no effect on the keyring.
It is advice to the host. A copy that somebody sends again can reject only an intent that the
signer rejected already, because an `id` is not used again. The host ignores an `id` that it
does not know.

### What a proposal does not do
- It gives no authority. A server that sends a false proposal can only ask. The signer signs
  what the client computed.
- A server can hide proposals or send many. The signer can always sign a version directly.
- It does not tell the signer that two pins are the same person. Only the signer checks that.
- The protocol says nothing about which events make intents. That is the choice of the server.

## Consequences
- **Cost in the client:** `Preview` in `keyring`, one question and two frames, one command for
  the signer, and tests with vectors for the frames and the message.
- **Cost in the relay core:** the question, the check of the asker, the `reject` frame,
  `SetProposal` and `Config.OnReject`.
- **Cost in a server:** a store of intents, the derivation of a proposal, and the call to
  `SetProposal`.
- Accepting needs no new frame. It is the upload of a version. The connection of the device is
  already authenticated, so the proposal needs no other authentication.
- Rejected: a key that a server holds, and a version that a server signs. The server would
  have authority.
- Rejected: a route of HTTP in the server. It is specific to one server, and a relay over
  `ssh -R` never has it.
- Rejected: to push a proposal to a connected device. A signer who is not connected misses it.
- The limits (50 items, 500 bytes, 64 KB) are a choice that a later ADR can raise.
- A proposal can ask for the recovery of a user who lost every device. That policy is the
  subject of its own ADR.

Docs updated: the index of the ADRs, `docs/todo.md` and `docs/design.md` section 5.15.

Note (2026-12-24): four statements above are out of date.
- A relay that does not know the `proposal` question closes the connection. It does not answer with
  an `error` frame. The test users of the older versions update, so the client does not handle this.
- If `base` is not the head, the client reloads its chain from its store once. It does not ask the
  relay.
- The repository has vectors for the signed message only. It has no vector file for frames.
- The signer decides in the approval UI with the key `c`, and not with a command. The UI asks the
  relays when it starts and every 30 seconds (design 5.15).

Note (2026-12-26): the last item of Consequences is out of date. The recovery of a user who lost every device needs no ADR in this repository. A server proposes two items of this ADR: the removal of the old pin, and the addition of the new pin as a member. Design 5.15 has the text for the admin.

Note (2026-12-30): ADR 0067 (accepted) adds the item `create` to the proposal of a user keyring. It has the name of a new organization and no changes. Design 5.15 has the rules.

Note (2027-01-01): a device asks a server for the proposal of the user keyring on the connection of the personal organization only. Design 5.15 has the rule.
