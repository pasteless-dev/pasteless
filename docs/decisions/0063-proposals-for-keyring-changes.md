# 0063. Proposals: a server suggests changes of a keyring
Status: proposed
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
- **Item:** one or more changes of the keyring that must go together. A server makes an item
  only when the changes cannot apply alone.

## Decision

### The proposal
A proposal is one JSON object:
- `base`: the version and the hash of the head that the server used;
- `items`: a list of at most 50 items. Each item has an `id`, the `changes` (the changes of the
  keyring, ADR 0006), and a `reason` of at most 500 bytes;
- `expires`: the time when the proposal ends.

The server never uses the `id` of an item for another intent, in this keyring or later. The
proposal is at most 64 KB. A client refuses a larger one, and says so. A client shows an item
with a longer reason as invalid.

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
  relay core refuses a pin whose chain it does not hold. It keeps the text and does not read
  it. It keeps at most 64 KB for each pin. Intents, events and the choice of items stay in the
  host.

### What the client does
The text of a proposal is not trusted. The client uses only the changes.
1. The client ignores a proposal after its `expires` time, by its own clock, as if the relay
   had none.
2. The client holds a chain of the keyring that it verified. If `base` is not its head, it
   refreshes the chain once. If `base` still differs, it stops and says that the proposal is
   out of date.
3. For each item, the client applies the changes to its own state, with no signature. This
   needs a function `Preview` in `keyring`. An item that does not apply is shown as invalid
   and cannot be chosen.
4. The client shows the difference between the state and the new state, computed by itself.
   It shows the `reason` apart, as a text that the server wrote. It marks each change that
   gives authority: a new admin, a runner, an advisor, a device, a requester. It marks a
   change that removes the device of the signer.
5. The signer chooses for each item: **accept**, **reject** or **skip**. The default is skip.
6. The client builds one version with the changes of the accepted items, in the order of the
   list, and signs it with a device of the signer. For an organization keyring, the device
   must be in the latest user keyring, as ADR 0062 says. The client uploads the version as it
   uploads any version. It refuses to sign when the accepted items do not apply together.
7. The client sends a `reject` frame for the rejected items. It sends it after the upload
   succeeds. When no item is accepted, there is no upload, and it sends the frame at once. The
   frame holds a message that a device of the signer signed. The message has the type
   `application/vnd.pasteless.proposal-reject.v1+json` and the fields `pin` and the `id` of
   each rejected item. If the upload fails, the client sends nothing.

The relay checks the signature and the signer of a `reject` frame, and gives the message to the
host with `Config.OnReject` (as ADR 0059 does for its hooks). The message has no effect on the
keyring. It is advice to the host. A copy of the message that somebody sends again can only
reject an intent that the signer rejected already, because an `id` is not used again. The host
ignores an `id` that it does not know.

One decision settles the whole proposal: each item is accepted, rejected or skipped. A skipped
item sends nothing, so it stays an intent on the server and comes again in the next proposal.
A skip does not hide an item from another signer.

### When the client asks
The client asks when the UI starts and when the user opens the view of the keyring. It does not
ask in the background.

### What a server does
- It keeps one open proposal for each keyring, with the items of all its intents.
- It makes each item so that it applies alone on `base`. If an item depends on another, they
  are one item.
- It closes the intent of an accepted item when the head satisfies it. It closes the intent of
  a rejected item. A new event can make a new intent for the same change, and the signer can
  reject it again.
- It derives a new proposal when the head moves, and drops an intent that the head already
  satisfies.
- It sets the time to live of an intent.

### What a proposal does not do
- It gives no authority. A server that sends a false proposal can only ask. The signer signs
  what the client computed.
- A server can hide proposals or send many. The signer can always sign a version directly.
- A proposal that removes the last device of a user keyring does not apply, because the keyring
  rules refuse it.
- It does not tell the signer that two pins are the same person. Only the signer checks that.
- The protocol says nothing about which events make intents. That is the choice of the server.
- A signer who signs a version and does not upload it signs again. The version has no effect
  before the upload, and the proposal stays on the server.

## Consequences
- **Cost in the client:** a function `Preview` in `keyring`, for both kinds of keyring, one
  question and two frames, one command for the signer, and tests with vectors for the frames
  and the message.
- **Cost in the relay core:** the `proposal` question, the check of the asker, the `reject`
  frame with its check, `SetProposal`, and `Config.OnReject`. The core keeps at most 64 KB for
  each pin.
- **Cost in a server:** a store of intents, the derivation of a proposal, and the call to
  `SetProposal`. Each new kind of event adds a few lines.
- The connection of the device is already authenticated. The proposal needs no other
  authentication, and no route that is specific to one server.
- Accepting needs no new frame. It is the upload of a version.
- A server can only ask for changes that the keyring rules allow, and the client checks them.
- Rejected: an automation key that a server holds. The server would then have authority.
- Rejected: a version that a server signs, or a proposal that carries a signed version. A server
  cannot sign.
- Rejected: to accept with an edit. A signer who wants another change signs it directly.
- Rejected: a route of HTTP in the server. It is specific to one server, it needs its own
  authentication, and a relay over `ssh -R` never has it.
- Rejected: to push a proposal to a connected device. A signer who is not connected misses it. A
  question that the client asks works for a client that starts later.
- Rejected: a flag that tells a decision of a person from a decision of a rule. It is not needed
  here.
- The limits (50 items, 500 bytes, 64 KB) are a choice that a later ADR can raise.
- A proposal can ask for the recovery of a user who lost every device. That policy is the
  subject of its own ADR, because it sets what a server proposes and what the client must show.

Docs updated: the index of the ADRs and `docs/todo.md`. The section of the design on keyring
changes follows when this ADR is accepted.
