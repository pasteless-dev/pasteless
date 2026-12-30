# 0011. The invite string and the `join` message
Status: accepted
Date: 2026-11-28

## Context
Section 5.8 of the design says that one procedure adds a key to a keyring:
the owner makes an invite, and the new key joins with it. The design lists
what the invite contains and says that the `join` message has the public
keys, a name, a signature and an HMAC. It does not give the formats, the
exact bytes of the HMAC, the checks that the approval UI makes, or what the
joiner stores. The sandbox has only `couldyou.sock`, so the format must also
work for an agent that has no other help.

## Decision

### The invite string
An invite is one line of text with no space. It has the form
`pasteless-invite-v1.` and then the base64url form (no padding) of a JSON
object that follows ADR 0005:

```json
{"kind": "requester",
 "pin": "sha256:…",
 "env": "chmd@laptop:code/b",
 "org": null,
 "roles": null,
 "secret": "<32 random bytes, base64url>",
 "expires": "2026-11-28T10:10:00Z"}
```

- `kind` is `requester`, `device`, `runner` or `member`.
- `pin` is the pin of the keyring to join: the user keyring for a requester
  or a device, and the organization keyring for a runner or a member.
- `env` is the environment. For a runner, it is the name of the environment.
  For a requester, it is the environment that its requests use when they
  name none. It is `null` for a device or a member.
- `org` and `roles` are for a member: the name of the organization, and the
  roles that the admin gives. They are `null` for the other kinds.
- `secret` is a random secret of 32 bytes. It is used one time.
- The invite does **not** say how to reach the approval UI. The joiner uses
  the transport that its own settings give: `couldyou.sock` (or
  `PASTELESS_SOCKET`) in a sandbox, and `PASTELESS_URL` for pasteless.dev.
  Each transport finds the approval UI from the `pin` in the `join` frame.
  The relay sends a `join` to all approval UIs on the machine. pasteless.dev
  sends it to the approval UIs of the account that has the keyring with this
  pin (section 2.1 of the design). Version 1 of the code has only the relay.
- `expires` is a UTC time. The default is 10 minutes after the invite is
  made. The most is 24 hours.
- The string has at most 1,024 characters.
- The user must keep the string private until it is used. Anyone who has it
  before it is used can join with it.

### The join message
The payload type is `application/vnd.pasteless.join.v1+json`. It follows ADR
0005. The new key signs it (ADR 0003). It is not encrypted.

```json
{"kind": "requester",
 "invite": "<the invite id>",
 "pin": "sha256:…",
 "key": "ed25519:…",
 "x25519": "x25519:…",
 "name": "nas sandbox",
 "env": "chmd@laptop:code/b",
 "user": null,
 "mac": "<32 bytes, base64url>"}
```

- `invite` is the invite id: the first 16 bytes of the SHA-256 hash of the
  secret, in lowercase hex. It lets the approval UI find the invite. The
  hash does not give the secret.
- `pin`, `kind` and `env` are copies of the invite.
- `key` and `x25519` are the new public keys. For a member, `key` is a
  device key of the member, and `x25519` is the X25519 key of that device.
- `user` is for a member only: the pin and the latest version of the user
  keyring of the new member (`{"pin": …, "version": …}`).
- `name` is a text of 1 to 64 characters with no control character. The joiner
  chooses it. The review shows it as the name of the requester.
- `mac` is the HMAC-SHA256 of the **join context**, with the secret as key.

The join context is the bytes of this binary encoding, where `lp(x)` is a
uvarint of the length of `x` and then `x`:

```
"pasteless/join/v1" || lp(kind) || lp(invite) || lp(pin) || lp(key)
|| lp(x25519) || lp(name) || lp(env) || lp(user pin) || lp(user version)
```

A field that is `null` is the empty text. The user version is its decimal
text, or the empty text. The encoding does not depend on the order of the
keys in the JSON.

### The `join` frame
ADR 0007 defines the `join` frame with only the signed envelope. A server that
routes joins must not open the signed payload. So the frame has one more
field, `pin`, in clear:

```json
{"join": {"pin": "sha256:…", "envelope": {…}}}
```

- `pin` is a copy of the `pin` in the message. It is the pin of the keyring to
  join.
- The relay sends the frame to all approval UIs, and does not use `pin`.
  pasteless.dev uses `pin` to find the account that has this keyring, and
  sends the frame to the connected approval UIs of that account only.
- The approval UI does not trust the `pin` of the frame. It checks that it is
  equal to the `pin` in the signed message, and ignores the frame if not.

This changes the `join` frame of ADR 0007. ADR 0007 stays as it is for the
other frames. The index of the ADRs shows the change.

### What the approval UI checks
The approval UI keeps the invites that it made in memory. A restart loses
them: the user must make a new invite. For each `join` frame that it gets,
the UI does these steps in order. If one step fails, it does nothing and
sends no answer. The sender cannot use it to test secrets.

1. Find the invite with this `invite` id. Check that it is not used and not
   expired.
2. Check that `kind`, `pin` and `env` are equal to the invite, and that the
   `pin` of the frame is equal to the `pin` of the message.
3. Check the HMAC in constant time.
4. Verify the signature of the message with `key`.
5. Check that `key` is not in the keyring already.
6. Mark the invite as used. After 5 messages with a wrong HMAC for one
   invite, the UI marks the invite as used. A second valid message with the
   same invite is ignored.
7. Sign a new version of the keyring that adds the key, and send it to the
   relay with a `keyrings` frame:
   - a requester: `add requester`, with `expires` 7 days after this moment;
   - a device: `add device`;
   - a runner: `add runner` with the environment of the invite, in the
     organization keyring (a replace removes the old runner in the same
     version, as section 5.8 of the design says);
   - a member: `add member` with the roles of the invite, in the
     organization keyring. The joining UI also signs a new version of its
     own user keyring that adds the organization to `orgs`.

The user is not asked a question. The invite is the consent. The UI shows one
line: "requester 'nas sandbox' joined".

### What the joiner does
1. Read the invite, check `expires`, and make a key pair if it has none.
2. Send the `join` frame, and then send `keyring` questions for the pin
   every second, for at most 60 seconds.
3. When the chain has a version that contains its key, verify the chain from
   the pin and stop. If there is no such version after 60 seconds, stop with
   the message "no answer: the invite may be wrong, used or expired".
4. A requester stores a file `requester.json` in its directory, next to
   `requester.key`. It has no secret: `{"user": pin, "env": …}`.
   `couldyou` uses it to find the keyrings and the default environment. The
   transport comes from the settings of the joiner, not from this file.
5. Print a short paragraph for the instructions of the agent.

If no approval UI is connected, the relay answers `offline` to the `join`
frame, and the joiner stops at once with the message "no approval UI is
running".

### Limits
- The invite lifetime is 10 minutes by default, and at most 24 hours.
- A requester key expires 7 days after it joined (section 5.12 of the
  design). The UI sets `expires` from its own clock.
- One approval UI can have at most 16 pending invites.

## Consequences
- The sandbox needs only `couldyou.sock` to join. The relay and
  pasteless.dev never see the secret, so they cannot join with their own key.
- An invite that is lost or stolen before use is a risk for its 10 minutes.
  A short expiry and one use limit it.
- A restart of the approval UI loses its invites. This is simple and safe
  because no secret is on disk.
- The message gives no answer on failure. A person who types a wrong invite
  waits 60 seconds to see the error.
- A requester can choose any name. The review shows this name as the name of
  the requester, so a user who makes many invites must watch the lines "joined".

## Open questions
- **A confirmation for the user.** Should the UI ask "add this requester?"
  before it signs? Today the invite is the consent.
- **Invites on disk.** Should the UI keep invites in the data directory, so
  that a restart does not lose them?
- **Names.** Should the UI add a number to a name that another requester has?
- **A shorter secret for typing.** A 32-byte secret makes a long string. A
  user who has to type it may want a shorter one with a longer lifetime
  check.
- **The invite of a member.** The new member signs with a device key. Does the
  admin need to see the user keyring of the member before it signs?

Docs updated: `docs/design.md` section 5.8 points to this ADR.

Note (2026-11-29): ADR 0015 renames `couldyou.sock` to `requesters.sock`, and the
directory `couldyou/` to `requesters/`.

Note (2026-12-04): A requester no longer chooses its name alone. The user confirms the name when the invite is used, and the approval UI refuses a name that a requester has. This is a choice about how the UI works, and it is not an ADR (`CLAUDE.md`, section Rules): design 5.8 has it. The consequence "A requester can choose any name" and the open question "Names" above do not apply.

Note (2026-12-04): ADR 0042 changes the keys of `join`: `key` is the full ML-DSA-44 public key, and `enc` (before: `x25519`) is the full MLKEM768-X25519 public key, each as the name of the algorithm, a colon and lowercase hex. The invite string has no key, so it does not change.

Note (2026-12-07): ADR 0045 removes the 7-day expiry of a requester key. `join` makes `add requester` with no `expires`.

Note (2026-12-11): ADR 0052 adds the field `connect` to the invite of a requester and of a device. It is the pin of the organization that the joiner connects to. It is `null` for the other kinds. The `join` message does not change.

Note (2026-12-26): ADR 0065 adds the field `proof` to the `join` message, for each kind except a member. It is the proof of the key for the role and the pin of the invite, and the HMAC covers it. The approval UI checks it before it signs the version, and copies it into the change.

Note (2026-12-30): ADR 0066 (accepted) gives the invite of a member the field `name`: the admin chooses the name of the member. The `join` of a member has no name, and the approval UI of the admin refuses one that has a name. The `add member` of an invite takes its name from the invite.
