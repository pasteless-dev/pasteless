# 0046. The challenge and the login
Status: accepted
Date: 2026-12-07

## Context
Section 4.9 of the design says that a client connects to pasteless.dev with a
signature over a challenge. It does not say what the challenge is, or which
bytes the client signs. Both sides must agree on these bytes.

Section 2.1 says that `pasteless login` links a device key to an account. The
link must need no password, and it must give the client no token (section 4.1,
rule 2). The protocol must say what the client sends and what it gets. Then a
client can talk to any server that follows it.

How the user signs in to the server is the choice of the server. It happens in
a browser. It is not part of the protocol.

## Decision

### The challenge
- `GET /v1/challenge` returns `{"challenge": "<32 random bytes, base64>",
  "expires": "<time>"}`. The server accepts a challenge once. It expires at
  most 60 seconds after the server made it.
- The client signs an `auth` message (type
  `application/vnd.pasteless.auth.v1+json`):
  `{"host": "pasteless.example", "challenge": "<the challenge>", "role":
  "device", "key": "mldsa44:<64 hex digits>"}`.
- The signer is the key in `key`. The role has the values of `hello`.
- `host` is the host name that the client dials. It comes from the setting of
  the client (section 4.9). The client never takes it from an answer of the
  server. Thus a server cannot make a client sign a challenge of another
  server.

### The frame `auth`
On a WebSocket, the first frame of a client is `auth`. It carries the signed
`auth` envelope. The frame `hello` follows. The server refuses a `hello` with a
role that differs from the role in `auth`.

The server answers a wrong proof with `error` and the code `bad-signature`. It
answers a key that no keyring that it holds contains with `unknown-key`. Then
it closes the connection.

### The login
Only a device logs in. A runner, an advisor and a requester do not. They
connect with `auth` alone.

1. The client gets a challenge. It signs a `login` message (type
   `application/vnd.pasteless.login.v1+json`):
   `{"host": …, "challenge": …, "sign": "<the public key, base64>", "name":
   "laptop"}`. `sign` is the full ML-DSA-44 key of the device. The server
   checks the signature with it, and checks that the key id is the hash of it
   (section 4.2). The client sends the signed envelope with `POST /v1/login`.
2. The server answers `{"login": "<id>", "url": "<URL>", "code": "<code>",
   "interval": <seconds>, "expires": "<time>"}`. The `id` has at least 128
   random bits.
3. The client prints the URL, the code, the name of the device and the first 16
   hex digits of its key id. It opens the URL only if the scheme is `https`.
   The user opens the URL in a browser and signs in. The page shows the code
   that the user types or confirms, the name and the 16 digits. The user
   compares them with the terminal.
4. The client asks `GET /v1/login/<id>` every `interval` seconds. The answer is
   `{"status": "pending"}`, `{"status": "denied"}`, `{"status": "expired"}`, or
   `{"status": "done", "name": "<text>", "expires": "<time>"}`.
5. On `done`, the server has linked the device key to an account until
   `expires`. The client keeps `expires` to tell the user. The client then
   connects with `auth` and sends its keyrings as before (ADR 0007).
6. The server keeps one user keyring for each account. The first user keyring
   that an account gets must contain the device key. After that, the server
   refuses a device key that this keyring does not contain. It answers
   `unknown-key`. A second device with another keyring cannot log in until the
   join of section 5.10 exists (Open questions).

The `id` is not a credential. It gives only the status of one login. A thief of
the `id` cannot use the link: it is for the device key.

### The code
- The code has 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, written `BCDF-GHJK`. This
  gives about 34 bits. The server ignores the case and the hyphen.
- A code is for one login. It stops working when the login expires, at most 10
  minutes after the server made it, and after one use.
- The server must limit the wrong entries of a code. The limit is its choice.
- The page of the server must tell the user to continue only if the user
  started the login on a device that is in front of them.

### After the link expires
After `expires`, the server refuses the `auth` of that device key with the
error code `login-expired`. The user runs `pasteless login` again. The same code
can come to a requester, when the server refuses its requests because the login
of its user expired. This is a rule of the service, not a security rule. A
runner never needs it.

`couldyou` shows `rejected (login expired)`. The second line tells the agent to
ask the user to run `pasteless login`.

The code `blocked` means that the server blocks the key (section 5.12).
`couldyou` shows `rejected (key blocked)`.

### What a client must not trust
`name`, `url`, `code` and `status` give no authority. A false `done` changes
nothing: the next connection fails. The client shows `name` as safe text
(section 4.11).

### Differences from RFC 8628
The login has the shape of the device authorization grant. It differs here:

| RFC 8628 | This ADR | Why |
|---|---|---|
| The client has a `client_id` | None. The device key identifies the client | A key is the identity in all of Pasteless |
| The request is not signed | The request is a signed `login` message | It proves that the client holds the key that the server will link |
| `device_code` is a secret that the client uses to get the token | The `id` is not a secret that gives anything | The answer has no token |
| The answer has an access token | The answer has `done` and the time of the link. No token | Section 4.1, rule 2 |
| Errors `authorization_pending`, `slow_down`, `access_denied`, `expired_token` | The statuses `pending`, `denied`, `expired`. HTTP 429 for a poll that is too fast | One answer shape. A standard HTTP status for the rate |
| `user_code` has no fixed form | 8 letters, about 34 bits, 10 minutes at most | A number that a reviewer can check |
| The page shows the code | The page also shows the name and the key id of the device | It helps against remote phishing (below) |

### Abuse and phishing
RFC 8628, section 5, lists the risks of this flow. Here is what applies.

- **Remote phishing.** An attacker starts a login with their own key. They send
  the URL and the code to a victim. If the victim signs in and confirms, the
  server links the key of the attacker to the account of the victim. The defence
  is the page: it shows the name and the key id, and it says to continue only
  for a login that the user started. The victim has no terminal that shows the
  same code, so the victim must refuse.
- **What the attacker gets.** No authority. A runner trusts keyrings that its
  user pinned, not accounts. The key of the attacker is in no keyring that a
  runner trusts.
- **What remains: a squatted account.** A user makes the user keyring on their
  own device, before any account exists (section 5.9). The account gets a
  keyring only when a device uploads it after the first login. The first user
  keyring of an account must contain the key that logs in. An attacker who
  phishes a person that has not logged in before can upload the first keyring,
  and so set the keyring of the account. The real device of the person then gets
  `unknown-key`. The person needs a reset of the
  account (Open questions). The attacker still has no authority over the runners
  of the person.
- **Open start.** Any key can start a login. The server must limit the logins
  that wait, the rate of `POST /v1/login`, and the number of challenges that it
  keeps. It answers HTTP 429 when a client is too fast. A client that gets 429
  waits for the `interval` again.

## Consequences
- Both sides sign the same bytes. Test vectors in `testdata/vectors` must cover
  `auth` and `login`.
- A connection costs one more round trip, for the challenge.
- The client never holds a token. The server needs state for a challenge and for
  a login, but no client does.
- A server can set the time of the link as it wants. The protocol does not fix
  it. The client learns the time in `done`.
- Rejected:
  - the device flow of RFC 8628 as it is: it gives the client an access token,
    which breaks section 4.1, rule 2. We keep its shape (URL, code, polling);
  - a local port for the callback of the browser: it needs a listener on the
    host of the user, and it fails over ssh;
  - a signed poll: the `id` gives no authority, so a signature adds code and
    no safety.

## Open questions
- How does `couldyou` use `auth` for each HTTPS request (section 4.9)? A header
  with a new challenge for each request is one option. This belongs to the ADR
  of the transport.
- A second device of a user whose account already has a user keyring: the
  procedure of section 5.10 (a last version that names its successor) needs its
  own ADR. It changes the keyring format (ADR 0006).
- A way to end a link before it expires (`pasteless logout`): not decided.
- How a user resets an account whose keyring is not theirs (a squatted account).
  Not decided.
- The numbers of the limits (wrong entries, waiting logins, rate). The server
  chooses them. A reviewer may want a minimum in the protocol.

Docs updated: `docs/design.md` (pointers in 4.9 and 5.10), `docs/todo.md`, the
index of the ADRs.

Note (2026-12-07): The field `sign` of the `login` message is the full public
key as lowercase hex, as in the keyrings and in `join` (ADR 0042). It is not
base64. The text above is wrong on this point.

Note (2026-12-07): The challenge is 64 lowercase hex digits (32 random bytes), not base64, as the `nonce` of a request and the key ids are. The client refuses another form. The text above is wrong on this point.

Note (2026-12-07): The first note is not exact. The full public key in `sign` has the prefix `mldsa44:`, then the key as lowercase hex. This is the form of the full key in the keyrings and in `join`. The test vectors in `testdata/vectors/messages.json` show it.

Note (2026-12-07): ADR 0047 (accepted) answers the open question about a second device of a user whose account has a user keyring: `pasteless join` can replace the keyring of a machine, with an invite.

Note (2026-12-07): The open question about a squatted account is closed. The reset of an account is a procedure of the server, and it does not change what a client verifies or trusts. It belongs to a proprietary repository, so it is not recorded here.

Note (2026-12-15): ADR 0054 (accepted) answers the open question about
`couldyou`. It uses one WebSocket and the `auth` frame of ADR 0049, so there is
no `auth` for each HTTPS request.
