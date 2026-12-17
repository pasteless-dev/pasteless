# 0060. Claim an organization on a server
Status: proposed
Date: 2026-12-17

## Context
A server keeps one relay for each organization (ADR 0053). It answers HTTP 404
to a WebSocket for a pin that it does not know (ADR 0054). So a new
organization cannot connect, and it cannot upload its keyring. The protocol has
no step that makes a server know an organization.

The relay of this repository sends a chain to a connection that asks, when the
connection has sent `hello` and has no proven key (tested 2026-12-17). So
version 1 of an organization is not secret. A person that knows it must not be
able to claim the organization. The claim needs a proof from an admin of
version 1.

A personal organization and a shared organization have the same format and the
same checks (design 5.9). They differ in time. A personal organization has its
version 1 before any login, because `pasteless init` signs it. A shared
organization starts later, when an admin signs its version 1 on a device. The
claim must work for both.

Which accounts may claim, and how many organizations an account may have, are
choices of the server. The protocol does not say.

## Decision
**A client claims an organization with `PUT /v1/orgs/<pin>` over HTTPS.** The
body is JSON: `{"claim": <envelope>, "org": <envelope>, "user": [<envelope>,
…]}`.

- **`org`** is version 1 of the organization chain.
- **`user`** is the user chain of the admin that signed `org`. It has all its
  versions, from version 1.
- **`claim`** is a signed message of the type
  `application/vnd.pasteless.claim.v1+json`: `{"host": "pasteless.example",
  "challenge": "<the challenge>", "pin": "<the pin>"}`. The signer is a device
  key. The client gets the challenge, and sets `host`, as ADR 0046 says for
  `login`.

The server makes these checks in this order. It stops at the first check that
fails.
1. The challenge is valid and new, and `host` is its own host (ADR 0046).
2. `user` is a valid user chain, and `claim` is signed by a device key that is
   linked to an account (ADR 0046).
3. `user` has the pin of the user keyring of that account, and one of the two
   chains is a prefix of the other. The signer of `claim` is a device in the
   last version of the longer chain. When the account has no user keyring yet,
   `user` must hold the device key (ADR 0046, step 6).
4. `org` is a valid version 1 that this user signed (design 5.5). Its hash is
   the `pin` of `claim` and the pin in the URL. Its state is a name and one
   member, the signer, with no excluded key, no runner and no advisor.
5. The organization is new. If it is not new, the answer is `409`.
6. The other rules of the server hold.
7. The server makes the organization. It keeps the longer chain as the user
   keyring of the account, or `user` when the account has none. A claim that
   gets no `201` changes nothing.

**The answers.** `201` when the server made the organization. `409` when it
knew the organization before, and only after the checks 1 to 4 passed. `400`
for a malformed body, a chain that does not verify, or a version 1 that is not
as check 4 says. `401` with the code `bad-signature`, `unknown-key` or
`login-expired` for a failed proof (ADR 0046). `403` with the code `forbidden`
for a refusal by a rule of the server. The body of an error is `{"code":
"<code>", "text": "<text>"}`.

**A chain that fails the check 3** gets `unknown-key`. This is the case of a
machine with its own keyring. The client does what it does for `auth` (design
5.10). It tells the user to run `pasteless invite --device` on a device that
they use, and then `pasteless join STRING` on this machine.

**After `201` or `409`,** the client connects to `/v1/orgs/<pin>/relay` and
uploads its chains as before (ADR 0053). The claim sends version 1 and the user
chain. The relay of the organization still verifies every later version.

**When a client claims.** One rule covers every organization: a client claims
an organization of which it signed version 1, as soon as it has a link.
- `pasteless login` claims the personal organization after the link is `done`.
- A shared organization starts when an admin signs its version 1 on a device.
  That device claims it. What asks the admin to sign is not part of this ADR.
  The claim is the same for every start.

## Consequences
- **Cost:** one endpoint and one message type, about 80 lines in `protocol` and
  `relaynet`, and a test for each (estimates). A server that does not follow
  this ADR keeps its 404, and a client reports it.
- `testdata/vectors/messages.json` gets cases for `claim`, as for `auth` and
  `login` (ADR 0046). Both sides must sign the same bytes.
- A person that reads version 1 from a relay cannot claim. The proof needs a
  device key of an admin and a fresh challenge. A person that steals only the
  pin cannot claim either.
- An organization starts with one member, as `pasteless` makes it. The admin
  adds members with later versions. The relay checks each of them, and a server
  checks the new members with `AllowMembers` (ADR 0059). The claim needs no
  rule for members.
- The claim gives no authority. A runner joins an organization by its own pin
  and verifies the keyring itself.
- The body has the whole user chain, so it grows with the chain. The server
  limits the size of the body, and the limit must be at least 9 MiB. A relay
  allows 8 MiB for one chain (ADR 0051), and version 1 is one line of at most
  256 KiB (design 4.4). The rest is room for the JSON. A smaller limit
  makes the claim impossible for a long chain.
- A lost answer makes a client send the claim again. It gets `409` and goes on.
  The server answers `409` after the proofs and before its own rules, so a
  retry never gets `403` for a limit that the organization itself fills. A
  person that did not make the organization learns nothing about the pin.
- The claim checks version 1 only. If the server forgets the organization, only
  an admin of version 1 can claim it again, also one that left later. A later
  admin cannot. The server decides with its own rules (check 6).

Docs updated: the index of the ADRs and `docs/todo.md`. Design 4.9 and 5.10
change when the code is written.
