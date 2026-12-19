# 0002. Encryption format: HPKE, one encapsulation per recipient
Status: accepted
Date: 2026-11-27

## Context
Design question 7.1. A sealed envelope must encrypt one signed message for
several X25519 keys (the devices of several approvers, for example).

## Decision
One random content key encrypts the message one time. The content key is
encrypted for each recipient with HPKE (RFC 9180), base mode.

**Suite** (chosen by the user on 2026-11-27, as RFC 9180 identifiers):

| Part | Choice | Id |
|---|---|---|
| KEM | DHKEM(X25519, HKDF-SHA256) | 0x0020 |
| KDF | HKDF-SHA256 | 0x0001 |
| AEAD | ChaCha20-Poly1305 | 0x0003 |

**Context.** It binds the message to its type, its environment and its
list of recipients, so that nobody can move a sealed message to another
type, environment or list:

```
context = "pasteless/sealed/v1" || lp(type) || lp(env)
          || uvarint(n) || lp(to[0]) || ... || lp(to[n-1])
lp(x)   = uvarint(len(x)) || x          (uvarint: unsigned LEB128)
to[i]   = the text of the recipient key, "x25519:<64 lowercase hex>",
          in the order of `to` in the sealed envelope
type    = request | review | status | blob | record
```

**The `sealed` field**, in standard base64 with padding:

```
0x01                              version
uint16 n                          number of recipients, big endian
n entries, in the order of `to`, each 80 bytes:
    enc (32)                      HPKE encapsulated key
    HPKE ciphertext of the content key (32 + 16 bytes of tag)
       = HPKE-Seal(recipient key, info = context, aad = empty,
                   plaintext = content key)
content:
    ChaCha20-Poly1305(key = content key, nonce = 12 zero bytes,
                      aad = context, plaintext = message)
```

- The content key is 32 random bytes, used for one message only. This is
  why the nonce is fixed.
- `bytes`, in the envelope, is the length of `sealed` after decoding.
- The recipient list has at most 256 entries (80 bytes each), so that an
  envelope fits in a line of 64 KiB (design 4.4). `n` must equal the number
  of entries in `to`, and a key must not be listed twice.
- The message is usually a signed DSSE envelope written as JSON (ADR 0003),
  or a blob. Sealing does not verify signatures.
- The code is `internal/protocol/seal.go`. The test vectors are in
  `testdata/vectors/sealed.json`: valid envelopes to open, and invalid
  ones (changed type, environment, order, recipients, bytes, content) that
  must be refused.

**Library.** The Go standard library `crypto/hpke`, new in Go 1.26 (release
notes at https://go.dev/doc/go1.26, checked 2026-11-27). Go 1.25 and
earlier have no public package. The standard library has no public
ChaCha20-Poly1305, so the encryption of the content uses
`golang.org/x/crypto/chacha20poly1305`, maintained by the Go team. It is
the only dependency of the protocol package. The alternative was AES-256-GCM
from the standard library for the content only. It would remove the
dependency, but every implementation would then need two AEADs.

## Interoperability: what another language must implement
Other implementations (the Skill for web chats, a mobile app, scripts) must
match this format exactly. The contract is this ADR and the test vectors,
not the Go code. An implementation needs:

- X25519, HKDF-SHA256 and ChaCha20-Poly1305;
- HPKE base mode with the suite above, `info` = the context, empty `aad`;
  with a library that has HPKE, for example OpenSSL 3.2 and later, or else
  RFC 9180 written from the primitives and checked against the RFC 9180
  test vectors (the Python package `cryptography` has no HPKE, and the packages
  `pyhpke`, `rfc9180` and PyCryptodome have it, checked 2026-12-15;
  `[unverified: these packages with the KEM of ADR 0042, checked 2026-12-15]`);
- the context encoding and the layout above;
- to open every valid vector and to refuse every invalid vector.

A sealing test vector cannot be deterministic: HPKE uses a fresh ephemeral
key. The vectors therefore test opening, which is what every implementation
must do. An implementation that seals is checked by Go opening its output.

## Consequences
- Standard format, no hand-written cryptography (protocol rule 8).
- One dependency (`golang.org/x/crypto`), and a recent minimum Go version.
- A review for more than 256 devices cannot be one envelope. This is
  enough for version 1.
- The Skill for web chats (later) must open the same format. Not a v1
  blocker.

## Open questions
- Whether to keep `golang.org/x/crypto` or to use AES-256-GCM for the
  content, to have no dependency.
- Whether Python `cryptography` in web chats supports what is needed.
- Whether the sealed envelope needs a way to change suites later. Today the
  version byte is the only way: a new suite is a new version.

Docs updated: none yet (`design.md` 4.3 and 7.1 should point to this ADR
once it is accepted).

Note (2026-12-04): ADR 0042 changes the suite: the KEM is MLKEM768-X25519 (0x647a). An entry of a recipient has 1168 bytes (`enc` of 1120 bytes, and 48 bytes of the wrapped key). The text of a recipient in `to` and in the context is the id of its key: `mlkem768x25519:` and the 64 hex digits of the SHA-256 hash of the key. An envelope has at most 64 recipients, in a line of at most 256 KiB. The rest of this ADR is valid.

Note (2026-12-20): Python `cryptography` 48.0.0 and newer has HPKE with the KEM of ADR 0042. The text above that says it has no HPKE is out of date. This answers the open question about Python `cryptography`. The Skill for web chats uses version 48.0.0 or newer. A private key in the test vectors is a seed of 32 bytes. The KEM expands it as X-Wing does (draft-connolly-cfrg-xwing-kem). SHAKE256 of the seed gives 96 bytes: the ML-KEM seed (64 bytes) and the X25519 secret key (32 bytes).
