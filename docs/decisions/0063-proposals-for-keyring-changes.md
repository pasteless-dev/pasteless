# 0063. Proposals: a server suggests changes of a keyring
Status: proposed
Date: 2026-12-22

## Context
A change of a keyring is a signed version. A device of the signer makes it: an admin for an
organization keyring, a device of the user for a user keyring. A server cannot sign. But a
server learns facts that matter to keyrings: a requester or a device is compromised or no longer
used, an identity provider removed a person, an organization offers an advisor. Today a person
must notice such a fact and sign the change by hand.

A server must not hold a key that the runners trust. A server can still write down what it
wants, and let the signer decide. This ADR defines that mechanism for any change of a keyring,
for example the removal of a requester or of a device from a user keyring. It uses the relay protocol, so that it works the same on every relay.

## Terms
- **Intent:** a record of a server: "this change should happen to that keyring". The protocol
  does not define it. A server keeps it until it is settled.
- **Proposal:** the intents of one keyring, applied to its current head, as a list of items.
- **Item:** one or more changes of the keyring that must go together. A server makes an item
  only when the changes cannot apply alone. For example, an organization that has one admin
  cannot remove the pin of this admin alone. Then "replace pin A with pin B" is one item with two
  changes: add B and remove A.

## Decision

### The proposal
A proposal is one JSON object:
- `base`: the version and the hash of the head that the server used;
- `items`: a list of at most 50 items. Each item has an `id` that the server chose, the
  `changes` (the changes of the keyring, ADR 0006), and a `reason` of at most 500 bytes;
- `expires`: the time when the proposal ends.

The proposal is at most 64 KB. A client refuses a larger one, and says so.

### The frames
A device asks with a `proposal` question that names the pin of a keyring, an organization or a user. The relay
answers with a `proposal` frame. The frame holds the pin and the proposal, or `null` when the
relay has none. The pattern is the one of the `keyring` question and the `keyrings` frame
(ADR 0053).

- The relay answers only a device that may sign the keyring in its head: a device of an admin for
  an organization keyring, a device of the user for a user keyring. It refuses any other device.
- A relay that does not know the question answers with an `error` frame. The client treats it
  as "no proposals". A local relay and a private relay have none.
- The host of the relay core gives the proposal to the core with `SetProposal(pin, text)`. The
  core keeps the text and does not read it. Intents, events and the choice of items stay in
  the host.

### What the client does
The text of a proposal is not trusted. The client uses only the changes.
1. The client holds a chain of the keyring that it verified. If `base` is not its head, it refreshes the
   chain once. If `base` still differs, it stops and says that the proposal is out of date.
2. For each item, the client applies the changes to its own state, with no signature. This
   needs a function `Preview` in `keyring`. An item that does not apply is shown as invalid
   and cannot be chosen.
3. The client shows the difference between the state and the new state, computed by itself.
   It shows the `reason` apart, in safe text, as a text that the server wrote. It marks each
   change that gives authority: a new admin, a runner, an advisor, a device, a requester. It
   marks a change that removes the device of the signer.
4. The signer chooses for each item: **accept**, **reject** or **skip**. The default is skip.
5. The client builds one version with the changes of the accepted items, in the order of the
   list, and signs it with a device of the signer. For an organization keyring, the device must
   be in the latest user keyring, as ADR 0062 says. The client uploads the version as it uploads any version. It
   refuses to sign when the accepted items do not apply together.
6. After the upload succeeds, the client sends a `reject` frame for the rejected items. The
   frame holds a message that a device of the signer signed. The message has the type
   `application/vnd.pasteless.proposal-reject.v1+json` and the fields `pin`, `base` and the
   `id` of each rejected item. If the upload fails, the client sends nothing.

The relay checks the signature and the signer of a `reject` frame, and gives the message to the
host. The message has no effect on the keyring. It is advice to the host.

One decision settles the whole proposal: each item is accepted, rejected or skipped. A skipped
item sends nothing, so it stays an intent on the server and comes again in the next proposal.
A skip does not hide an item from another signer.

### When the client asks
The client asks when the UI starts and when the user opens the view of the keyring. It does not
ask in the background.

### A user who lost every device
No device is left to sign the user keyring, so no proposal can change it. The user makes a new
user keyring with a new pin. The old keyring stays as it is, and the user loses the personal
organization: the user was its only admin, and nobody can sign its next version. The runners of
the personal organization must join a new one.

The server can make proposals for each organization where the old pin is a member:
- **One item that removes the old pin.** It only reduces authority. An admin can accept it at
  once.
- **One item that adds the new pin**, with the roles of the old pin. It gives authority. The
  server knows only that the same account uploaded the new pin. An attacker who takes over the
  account can make the server propose another pin. Thus the client shows the new pin and the
  name that the server gave, and asks the signer to confirm. The default is skip.
- **One item with both changes**, when the old pin is the only admin. The organization needs an
  admin, so the removal cannot apply alone. The same confirmation holds.

An organization where the old pin was the only admin has no signer. It cannot continue, and the
proposal does not reach anybody. A user can prevent this with a device whose key stays offline,
and an organization can prevent it with a second admin of this kind (see the todo).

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
- **Cost in the client:** a function `Preview` in `keyring`, for both kinds of keyring, one question and two frames, one
  command for the signer, and tests with vectors for the frames and the message.
- **Cost in the relay core:** the `proposal` question, the check of the asker, the `reject`
  frame with its check, `SetProposal`, and a callback to the host for a rejection. The core
  keeps at most 64 KB for each organization.
- **Cost in a server:** a store of intents, the derivation of a proposal, and the call to
  `SetProposal`. Each new kind of event adds a few lines.
- The connection of the device is already authenticated. The proposal needs no other
  authentication, and no route that is specific to one server.
- Accepting needs no new frame. It is the upload of a version.
- A server can only ask for changes that the keyring rules allow, and the client checks them.
- A user who lost every device loses the personal organization. The old runners obey the old
  keys until their owners stop them. The server has no authority to change that.
- Rejected: to let a server restore the control of an organization that has no admin, with or
  without a delay. It would give authority to the server, and an account that an attacker takes
  over would be a way to take over the organization.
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

Docs updated: the index of the ADRs and `docs/todo.md`. The section of the design on keyring
changes follows when this ADR is accepted.
