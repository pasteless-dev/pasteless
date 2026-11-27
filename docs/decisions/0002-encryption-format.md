# 0002. Encryption format: HPKE, one encapsulation per recipient
Status: proposed
Date: 2026-11-27

## Context
Design question 7.1. A sealed envelope must encrypt one signed message for
several X25519 keys (the devices of several approvers, for example).

## Decision
HPKE (RFC 9180), base mode, one encapsulation for each recipient, wrapping
one random content key. The content is encrypted once with that key
(an AEAD). Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.
The AEAD was chosen by the user on 2026-11-27.

Library: the Go standard library `crypto/hpke`, new in Go 1.26 (release
notes at https://go.dev/doc/go1.26, checked 2026-11-27). It implements
RFC 9180 and also has post-quantum hybrid KEMs. Go 1.25 and earlier have
no public package. No third-party HPKE library.

## Interoperability: what another language must implement
Other implementations (the Skill for web chats, a mobile app, scripts) must
match this format exactly. The contract is the list below plus the test
vectors in `testdata/vectors`, not the Go code. A vector set for sealing
must contain: recipient keys, the content key, the encapsulations, the
associated data, the plaintext and the sealed envelope.

An HPKE suite is three identifiers: KEM, KDF and AEAD (RFC 9180, section
7). The AEAD is not optional: every implementation names one, even when a
library has a default. The suite must be written here, as numbers:
- KEM: DHKEM(X25519, HKDF-SHA256), id 0x0020
- KDF: HKDF-SHA256, id 0x0001
- AEAD: ChaCha20-Poly1305, id 0x0003
- Mode: base (0x00), `info` string and the associated data: not chosen yet.
- How the content key is wrapped for each recipient, and how the content is
  encrypted with it: not specified yet.

Library support in other languages `[unverified: not checked, 2026-11-27]`:
OpenSSL 3.2 and later has an HPKE API; Python `cryptography` support for
HPKE is not confirmed (design 7.1 says to verify it). If a language has no
HPKE library, the fallback is to implement RFC 9180 base mode from X25519,
HKDF and the AEAD, and to check it against the RFC 9180 test vectors.

## Consequences
- Standard format, no hand-written cryptography (protocol rule 8).
- No dependency for encryption. The cost is a recent minimum Go version.
- The Skill for web chats (later) must open the same format. Not a v1 blocker.

## Open questions
- The `info` string, and the associated data (it should bind `to`, `type`
  and `env`, so that nobody can re-route a sealed message).
- How the content key is wrapped for each recipient, the nonce of the
  content encryption, and the byte layout of `sealed`.
- Whether Python `cryptography` in web chats supports what is needed.

Docs updated: none yet (`design.md` 7.1 keeps the recommendation).
