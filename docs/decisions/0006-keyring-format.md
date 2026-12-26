# 0006. Keyring format: changes, state hash and chain rules
Status: accepted
Date: 2026-11-27
Note (ADR 0048): the runner entry has no `env`. Its ID is the ID of its key. The state hash does not encode `env`.

## Context
Design 5.3 to 5.5 describe user keyrings and organization keyrings as chains
of versions with changes and the hash of the state. Writing the code
(`internal/keyring`) meant choosing details that the design leaves open, and
two of them change the design's examples. Other implementations (the
closed server, the mobile app) must follow the same rules.

## Decision
**Hash of a version and pin.** The hash of a version is the hash of its
message (ADR 0003). `previous` is the hash of the previous version, `first`
is the pin. Version 1 has `previous` and `first` as `null`, and every
later version has both. The pin is the hash of version 1.

**Signer of a version.**
- User keyring, version 1: a device that version 1 adds. Later versions: a
  device in the state of the previous version.
- Organization keyring: a device of an `admin` member in the state of the
  previous version (for version 1, in the state that version 1 makes). The
  version carries `signer`: the pin of the user keyring of that member and
  the version of it that the signer knew. The holder checks the signature
  against the devices of that version. *This is new in the design* (rule 7
  of section 4.1 already asks for it): without it, the chain of an
  organization would stop being valid when an admin removes an old device.
  A key in the `excluded` list of the member cannot sign.

**Changes.** Each change has exactly one of `add`, `remove` and `set`, and
exactly the fields of its kind. A holder refuses a change with other fields.

| Keyring | Change | Fields |
|---|---|---|
| user | add device | key, x25519, name |
| user | add requester | key, x25519, name, expires |
| user | add org | pin, name |
| user | remove device / requester | key |
| user | remove org | pin |
| user | set name | name |
| org | add member | user, roles, name (optional) |
| org | remove member | user |
| org | set roles (`"set": "roles"`) | user, roles |
| org | add runner | key, x25519, env |
| org | remove runner | key |
| org | add exclusion | user, key |
| org | set name | name |

*This replaces the design's example* `{"roles": pin, "set": [...]}`, because
`roles` would have two types. `expires` is an RFC 3339 UTC time in whole
seconds (ADR 0005), not a date. A key is expired at the instant `expires`.

**Rules that a chain keeps** (a version that breaks one is refused as a
whole):
- a user keyring always has at least one device;
- an organization always has at least one member with the `admin` role;
- a key is in the keyring once: a device and a requester cannot share a
  key, and a runner key is not listed twice;
- an environment has at most one runner;
- **a removed key never comes back** (design 5.12): a device, requester or
  runner key that was removed in any earlier version cannot be added again.
  This rule is part of the chain and not of the state hash. A member (a
  user pin) can be removed and added again;
- roles are 1 to 32 words of `a-z`, `0-9`, `_` and `-`, up to 64 bytes
  each, sorted and with no duplicate, so that a set of roles has one
  spelling;
- a version has at most 256 changes and fits in one line (64 KiB);
- a user keyring has at most 64 devices, 1024 requesters and 64
  organizations.
- a version that is not newer than the latest one is refused (`not newer`).
  A holder takes this as "nothing to do", not as an attack. A second version
  with the same number as one that the holder has is therefore also
  refused: the first version that a holder sees wins, and only a
  signature of an allowed device makes a fork.

**Hash of a state.** JSON has no single spelling, so the state is encoded
in binary, and its hash is `sha256:` and the SHA-256 of these bytes. A
string is `uvarint(length) || bytes`. A number is a uvarint. A time is its
Unix seconds as a uvarint. A list is its count and then its items.
- user state: `str("pasteless/user-state/v1")`, `str(name)`, devices
  (sorted by key text: `str(key) str(x25519) str(name)`), requesters
  (sorted by key text: `str(key) str(x25519) str(name) time(expires)`),
  orgs (sorted by pin text: `str(pin) str(name)`).
- organization state: `str("pasteless/org-state/v1")`, `str(name)`, members
  (sorted by user pin text: `str(user) str(name) roles excluded`, where
  `roles` is a list of strings in order and `excluded` is a list of key
  texts, sorted), runners (sorted by key text:
  `str(key) str(x25519) str(env)`).

**Test vectors.** `testdata/vectors/keyring.json`: valid chains with the
expected pin, version and state hash, and invalid chains that must be
refused. They are deterministic (Ed25519 signatures are).

## Consequences
- The chain of an organization stays valid for ever, also after a device is
  removed, because each version names the user keyring version of its
  signer.
- A holder of an organization chain needs the user chains of the admins who
  signed it, at the versions that the chain names.
- Checking a chain copies the state at each version. This is fine for
  thousands of members, and must be improved for very large organizations
  (design 7.9).
- A removed device that signs with an old user keyring version is valid for
  the chain, and is refused when received, by the rule of design 5.13: a
  holder that knows a newer version of the user keyring refuses it. That
  rule is not in this package yet.

## Open questions
- Whether `set roles` should be allowed to give an empty list: today a
  member has at least one role.
- Whether the user keyring needs `remove` for a requester that has already
  expired (today it can be removed like any other).
- Rotation (design 5.11) is not a change kind yet: a rotation is a removal
  and an addition.

Docs updated: `design.md` 5.4 and 5.5 (examples and `signer`).

Note (2026-12-07): ADR 0045 removes the field `expires` of `add requester`, and from the entry of a requester in the user state. A requester key does not expire. The state hash of a requester is `str(key) str(enc) str(name)`.

Note (2026-12-04): ADR 0042 changes the keys: a key in a keyring is the full public key, as `mldsa44:<hex>` for signing and `mlkem768x25519:<hex>` for receiving. The field `x25519` is now `enc`. A version has at most 32 changes, because a version must fit in one line of 256 KiB and an `add` is about 6.9 KB. Signatures are not deterministic. This does not matter: the hash of a version covers the payload and not the signature.

Note (2026-12-26): ADR 0065 adds the field `proof` to the changes `add device`, `add requester`, `add runner` and `add advisor`. A version 1 has no proofs: a user keyring lists one device and no requester, and an organization keyring lists no runner and no advisor. A version has at most 20 changes, not 32. The state hash does not change. A chain that does not follow these rules is refused.
