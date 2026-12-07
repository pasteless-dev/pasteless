# 0007. Wire frames and questions
Status: accepted
Date: 2026-11-27

## Context
Section 4.4 of the design says "one envelope for each line". Section 4.6
lists the questions. The design does not give these details:

- How a reader knows if a line is a sealed envelope, a signed envelope or a
  question.
- What fields a question has.
- How an answer finds the connection of its asker.
- Which fields the relay must read to route a `decision` or a keyring.

The relay and pasteless.dev read the same lines. Thus these details are part
of the protocol.

## Decision

### The frame
A line is a frame. A frame is a JSON object that follows the rules of ADR
0005. It has exactly one body key. It can also have the keys `ref` and
`conn`. The body key tells the reader what the frame is. The reader never
guesses from the other fields.

| Body key | Carries | Sent by |
|---|---|---|
| `hello` | `protocol`, `role`, `env`, `keys`, `keyrings` (ADR 0005) | Each role, as the first frame |
| `sealed` | A sealed envelope (ADR 0002): request, review, status, blob or record | Requester: request. Runner: review, status, blob, record |
| `decision` | `env` and the signed decision envelope | Device |
| `join` | The signed `join` envelope | Requester, device |
| `policy` | `env`, `org` (a pin), `version` and the signed policy envelope | Device, runner |
| `keyrings` | `pin`, `from`, `versions`, `policies`, `more` | Device, runner. Also the answer to `keyring` |
| `wait` | `env`, `id`, `seconds` (1 to 3600) | Requester, device |
| `get` | `env`, `blob` (a hash) | Requester, device |
| `keyring` | `pin`, `after` (a version number, 0 for all) | Requester, runner, device |
| `watch` | `env` | Device |
| `environments` | Nothing (`{}`) | Requester, device |
| `online` | `envs`: the names of the runners that are connected | The relay or the server, as the answer to `environments` |
| `error` | `code`, `text` | Each role |

In `keyrings`, `versions` is a list of signed envelopes in order. `from` is
the version number of the first envelope. `policies` is a list of policy
entries. `more` is `true` when more frames of the same answer follow.

### Limits for each role
The relay and pasteless.dev refuse a frame that the role of the connection
must not send. They answer with `error` and the code `forbidden`.

- A **requester** can send only these frames: `hello`, `sealed` of type
  `request`, `join`, `wait`, `get`, `keyring` and `environments`. This is
  all that a sandbox can do (section 2.4 of the design).
- A **runner** can send `hello`, `sealed` (review, status, blob, record),
  `keyrings`, `policy`, `keyring` and `error`.
- A **device** can send `hello`, `decision`, `join`, `keyrings`, `policy`,
  `wait`, `get`, `keyring`, `watch` and `environments`.
- No role sends `online`. It comes from the relay or the server.
- The role in `hello` must be the role of the socket.

### Correlation
The asker puts a number `ref` in a question and in a `sealed` request. A
question is `wait`, `get`, `keyring`, `watch` or `environments`.

1. The relay adds the number `conn` when it sends a frame to a runner. `conn`
   names the connection of the asker.
2. The runner copies `ref` and `conn` into each frame that answers.
3. The relay sends a frame that has `conn` to that connection. It removes
   `conn` first.
4. The relay drops a frame if the connection is closed.

The relay ignores a `conn` that a client sends. Only the relay sets `conn`.

With this procedure, the relay keeps no list of requests in transit. This
replaces the sentence in section 2.4 of the design about the connection of
each request.

### What the relay reads
The relay reads only these fields in clear:

- `sealed`: `type`, `env` and `to`.
- `decision`: `env`. The decision then reaches the runner.
- `keyrings`: `pin` and `from`. The relay then keeps chains without reading
  them.
- `policy`: `env`, `org` and `version`. The relay then keeps the newest
  policy.

A reader does not trust these fields. It reads the same data again in the
signed message.

### Answers
- `wait`: the answer is the `sealed` status of the request. If there is no
  status after `seconds`, the answer is `error` with the code `pending`.
- `get`: the answer is the `sealed` blob. If there is no such blob, the
  answer is `error` with the code `unknown-blob`.
- `keyring`: the answer is one or more `keyrings` frames. `more` is `true`
  in all frames but the last. The last frame also has the newest policy of
  each environment of an organization in `policies`. If nobody knows the pin,
  the answer is `error` with the code `unknown-keyring`.
- `watch`: the answer is the `sealed` reviews that wait at the head of a
  queue. They have the `ref` of the question. The runner sends them now.
  While the connection is open, it sends them again when they change.
- `environments`: the answer is `online`.

### Error codes
| Code | Meaning |
|---|---|
| `bad-frame` | The line is not a valid frame. |
| `forbidden` | The role must not send this frame. |
| `too-large` | The line is larger than 64 KiB. |
| `unsupported-version` | No protocol version is common to both sides. |
| `offline` | The runner of this `env` is not connected. `couldyou` shows `rejected (environment offline)`. |
| `pending` | There is no status yet. |
| `unknown-blob` | There is no blob with this hash. |
| `unknown-keyring` | Nobody knows this pin. |
| `name-taken` | A runner with the same name is connected (section 2.1 of the design). |

### Keys in `hello`
A device lists its X25519 keys. It does not list its Ed25519 keys. The relay
sends a sealed review to the devices whose key is in `to`, and `to` has
X25519 keys.

## Consequences
- Each link has one strict reader. A line that is not a frame is refused. A
  line with two bodies is refused.
- The relay and pasteless.dev stay simple. They route on `env`, `to`, `conn`
  and the role. They never open a signed message or a sealed message.
- A runner must copy `ref` and `conn`. If it does not, its askers get no
  answer. Nothing worse happens.
- The design must change in sections 2.4, 4.4 and 4.6. These changes are
  done.

## Open questions
- Is `watch` necessary? A device could get the reviews at the head of the
  queues when it sends `hello`.
- Can a requester upload its own user keyring? Then a sandbox does not need
  help to give the keyring to the relay.
- Can a client guess a `conn` number to confuse other connections? A client
  cannot set `conn`, because the relay ignores it. Only the relay sets it.
  Check that the relay does this in every path.

Docs updated: `docs/design.md` sections 2.4, 4.4 and 4.6.

Note (2026-11-28): ADR 0012 adds the error codes `bad-request`,
`bad-signature`, `unknown-key`, `expired-key`, `not-member` and `unknown-id`.

Note (2026-12-01): ADR 0021 adds the role `advisor`, the frame `ready`, the sealed types `advice_request` and `advice`, and the error codes `no-advisor` and `busy`. The relay adds `conn` to a job, and an advisor copies it into its advice.

Note (2026-12-04): ADR 0042 changes the limit of a line to 256 KiB. The keys in `hello` are ids of encryption keys (`mlkem768x25519:<64 hex digits>`).

Note (2026-12-07): ADR 0045 removes the error code `expired-key`.

Note (2026-12-07): ADR 0046 adds the frame `auth` and the error codes `login-expired` and `blocked`. A server reads `auth` before `hello`. A relay refuses it.
