# 0007. Wire frames and questions
Status: proposed
Date: 2026-11-27

## Context
Design 4.4 says "one envelope for each line", and 4.6 lists the questions
(`hello`, `wait`, `get`, `keyring`, `watch`, `environments`, `error`). It
does not say how a reader tells a sealed envelope from a signed one or a
question, what a question carries, how an answer finds its asker, or what
a relay needs in clear to route a `decision` or a keyring. The relay and
pasteless.dev read the same lines, so these details are protocol.

## Decision
**A line is a frame:** a JSON object (ADR 0005 rules) with exactly one
body key, and the optional keys `ref` and `conn`. The body key says what it
is, so that nobody guesses from the other fields.

| Body key | Carries | Sent by |
|---|---|---|
| `hello` | `protocol`, `role`, `env`, `keys`, `keyrings` (ADR 0005) | everyone, first |
| `sealed` | a sealed envelope (ADR 0002): request, review, status, blob, record | requester: request. Runner: review, status, blob, record |
| `decision` | `env` and the signed decision envelope | device |
| `join` | the signed `join` envelope | requester, device |
| `policy` | `env`, `org` (pin), `version` and the signed policy envelope | device, runner |
| `keyrings` | `pin`, `from` (version of the first entry), `versions` (signed envelopes in order), `policies`, `more` | device, runner; and the answer to `keyring` |
| `wait` | `env`, `id`, `seconds` (1 to 3600) | requester, device |
| `get` | `env`, `blob` (hash) | requester, device |
| `keyring` | `pin`, `after` (a version, 0 for all) | requester, runner, device |
| `watch` | `env` | device |
| `environments` | nothing (`{}`) | requester, device |
| `online` | `envs`: the names of the runners that the relay or server knows to be connected | the answer to `environments` |
| `error` | `code`, `text` | everyone |

**Role limits.** The relay (and pasteless.dev) refuse a frame that the role
of the connection may not send, with `error` code `forbidden`. A requester
may send only `hello`, `sealed` of type `request`, `join`, `wait`, `get`,
`keyring` and `environments`: this is the whole of what a sandbox can do
(design 2.4). A runner sends `hello`, `sealed` (review, status, blob,
record), `keyrings`, `policy`, `keyring` and `error`. A device sends
`hello`, `decision`, `join`, `keyrings`, `policy`, `wait`, `get`, `keyring`,
`watch`, `environments`. No role sends `online`: it comes from the relay.

**Correlation.** An asker puts a number `ref` in a question (`wait`, `get`,
`keyring`, `watch`, `environments`) and in a `sealed` request. The relay
adds `conn`, a number that names the connection of the asker, when it
forwards the frame to a runner. The runner copies `ref` and `conn` into
each frame that answers. The relay sends a frame with a `conn` to that
connection, and removes `conn`. A frame whose connection is gone is dropped.
Thus the relay keeps no memory of requests in transit (this replaces the
sentence in design 2.4 about remembering the connection of each request).
A `conn` that a client sends is ignored.

**What the relay needs in clear.** `sealed` has `type`, `env` and `to`.
`decision` has `env` so that it reaches the runner. `keyrings` has `pin` and
`from`, so that the relay can keep chains without reading them. `policy`
has `env`, `org` and `version`, so that it keeps the newest one. A reader
does not trust these fields: it reads them again in the signed message.

**Answers.**
- `wait` is answered by the `sealed` status of that request. If there is
  none after `seconds`, by `error` with code `pending`.
- `get` by the `sealed` blob, or `error` `unknown-blob`.
- `keyring` by `keyrings` frames (`more` is true on all but the last). The
  last one also has the newest policy of each environment of an
  organization, in `policies`. A pin that nobody knows: `error`
  `unknown-keyring`.
- `watch` by the `sealed` reviews that wait at the head of a queue, with the
  `ref` of the question, now and, for as long as the connection is open,
  when they change.
- `environments` by `online`.

**Error codes:** `bad-frame`, `forbidden`, `too-large`, `unsupported-version`,
`offline` (the runner of this `env` is not connected: this is what
`couldyou` shows as `rejected (environment offline)`), `pending`,
`unknown-blob`, `unknown-keyring`, `name-taken` (a second runner with the
same name, design 2.1).

**`hello` keys.** A device lists its X25519 keys (not Ed25519 keys), because
a relay routes a sealed review to the devices whose key is in `to`.

## Consequences
- One strict reader for every link. A line that is not a frame, or has two
  bodies, is refused at once.
- The relay and pasteless.dev stay simple: they route on `env`, `to`,
  `conn` and the role, and they never open a signed or sealed message.
- A runner must copy `ref` and `conn`. A runner that does not gets no
  answers to its askers; nothing worse.
- Changes to `design.md` 2.4, 4.4 and 4.6 follow from this ADR.

## Open questions
- Whether `watch` should be a question at all, or whether a device should
  get the head reviews when it says `hello`.
- Whether a `keyrings` upload should be allowed from a requester (a
  sandbox would then need no help to give the relay its user keyring).
- Whether `conn` numbers can be guessed to confuse other connections: a
  client cannot send `conn` (it is ignored), so only the relay sets it.

Docs updated: `design.md` 2.4, 4.4, 4.6.
