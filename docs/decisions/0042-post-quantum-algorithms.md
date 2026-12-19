# 0042. Post-quantum algorithms: ML-KEM for encryption, ML-DSA for signatures
Status: accepted
Date: 2026-12-04

## Context
We want post-quantum resistance for the pasteless protocol, which means
finding a replacement for Ed25519 and X25519. The other algorithms are safe:
ChaCha20-Poly1305 with a 256-bit key, HKDF-SHA256 and SHA-256.

| Use | Today | Risk |
|---|---|---|
| Encryption of messages (ADR 0002) | HPKE with X25519 | An attacker records the sealed frames now and decrypts them later. |
| Signatures (ADR 0003) | Ed25519 | An attacker forges an approval or a keyring change. This needs the quantum computer at the time of the attack. |

The Go standard library has both algorithms:
- `crypto/hpke` has the KEM `MLKEM768X25519` (Go 1.26, checked in the local source,
  2026-12-03).
- `crypto/mldsa` implements FIPS 204. It is new in Go 1.27.0
  (https://go.dev/doc/go1.27, checked 2026-12-03). Go 1.26 does not have it.

## Decision
- **Encryption.** The KEM of HPKE is `MLKEM768X25519` (id 0x647a), a hybrid of ML-KEM-768
  and X25519. The KDF and the AEAD do not change. The hybrid is secure if one of its two
  parts is secure.
- **Signatures.** ML-DSA-44 replaces Ed25519. This is the parameter set that the Go
  documentation recommends for most uses. The mode is the pure mode of FIPS 204, with an
  empty context: the DSSE encoding already ties a signature to its type (design 4.2).
- **Go.** `go.mod` has `go 1.27.0`, and the line `toolchain` names a Go 1.27 patch
  release. This changes the rule of ADR 0028, which names Go 1.26.0 as the minimum. The
  reason is `crypto/mldsa`.
- **No compatibility.** The new format replaces the old one. There is no negotiation,
  and a message has one signature algorithm.
- **A short key id.** A message names a key by the SHA-256 hash of the key, not by the key.
  The full key stays in the keyrings and in the `join` message. A receiver finds the key
  in its keyring. The keys of both algorithms are much longer. A larger line alone does
  not help enough (see Rejected).
- **The text of a key id.** It is the name of the algorithm, a colon and 64 lowercase hex
  digits: the SHA-256 hash of the public key. A signing key is `mldsa44:<hex>`, and an
  encryption key is `mlkem768x25519:<hex>`. The full key is in a field of its own, as
  lowercase hex, in the keyrings and in `join`. A reader finds the key in the keyring, but
  the `join` message has no keyring for the new key yet. This is why `join` has the full
  key.
- **Limits.** `MaxRecipients` is 64, `MaxLine` is 256 KiB, and a keyring version has at
  most 32 changes (`MaxChanges`). A line with 64 recipients has 116 to 146 KB, so it does
  not fit in 64 KiB.
- **A queue limited in bytes.** A server must limit the output queue of a connection in
  bytes, not only in frames. The limit is 1 MiB for each connection. A client that does
  not read, and so fills the queue, is disconnected. The reason is in Consequences.
- **One change.** The encryption, the signatures, the key ids and the limits change
  together. The new key id touches both algorithms, and nothing is deployed.

## Consequences
Sizes in bytes. The size of the private key does not change: each is a seed of 32 bytes.

| Item | Before | After |
|---|---|---|
| Public key for signatures | 32 | 1312 |
| Signature | 64 | 2420 |
| Public key for encryption | 32 | 1216 |
| HPKE `enc` of one recipient | 32 | 1120 |
| One recipient entry in `sealed` (`enc` and the wrapped key) | 80 | 1168 |

Limits that change, from the code and the ADRs. A hex text doubles each size.

- **Recipients of an envelope.** `MaxRecipients` was 256 (`internal/protocol/seal.go`, ADR
  0002 and 0005). With the full key in `to`, each recipient would cost about 4 KB in a
  line: 1.6 KB in `sealed`, in base64, and 2.4 KB for its key. With the short key id, it
  costs about 1.7 KB. Measured lines, with a review of 5 KB and of 20 KB: 4 recipients
  have 20 and 46 KiB, 16 have 39 and 66 KiB, 34 have 68 and 95 KiB, and 64 have 116 and
  143 KiB. A line of 64 KiB holds about 30 recipients, and a line of 256 KiB holds 64 with
  a large margin. An organization with more than 64 approvers for one environment is not
  served: the runner rejects the request with `too many approvers`, as it does today.
  This is a known limit. Two ideas for later: the signed review names roles and a version
  of the keyring, not devices; and the runner seals the same review in several envelopes.
- **Line limit.** `MaxLine` was 64 KiB (`internal/protocol/wire.go`). It is named in ADR
  0002, 0005, 0006, 0007, 0008, 0009 and 0012 and in design 4.4. All of them have a note.
  The relay adds `conn` to a frame, so a frame of the maximum size is refused (ADR 0008).
- **Memory of a server.** A connection has an output queue of 64 frames (`queueSize` in
  `internal/relay/relay.go`). A frame can have `MaxLine` bytes, so a queue of frames only
  holds up to 16 MiB for one connection, and it held 4 MiB before. A client that connects
  and does not read can force this. On a local relay, the client is a process of the same
  user. On a server for many customers, it is anyone with an account, and 1,000
  connections would hold 16 GB. The limit in bytes makes the worst case 1 MiB for each
  connection. The input is bounded by `MaxLine` for each connection already (`ReadLine`).
  An idle connection of the local relay costs 44 KiB at most (320 connections, relay and
  test clients together, 14 MB; measured 2026-12-04). A connection with TLS costs more: 23.5 KiB
  against 13.8 KiB for plain TCP, relay and test client together, in one process
  with `crypto/tls` on both sides. These numbers count the heap and the stacks only,
  so they are smaller than the 44 KiB above (measured 2026-12-15). The relay itself has no
  TLS (ADR 0049).
- **Key text.** Before, the key id was the key: `ed25519:<64 hex>`. A key of ML-DSA-44 as
  text is about 2.6 KB. The id of a key appears in `keyid` of each signature, in `to`,
  `requester` and `decided_by` of the messages, and in the audit log (ADR 0030). The short
  key id (Decision) keeps these small. Only the keyrings and the `join` message have the
  full key.
- **Signed message.** A DSSE envelope has 71 bytes for `keyid` and 3.2 KB for the signature
  in base64. Signatures are not deterministic: ML-DSA signs with fresh random bytes. This
  does not change a hash, because the hash of a message covers the payload only.
- **Keyring version.** An `add` of a key has a signing key and an encryption key, and takes
  about 6.9 KB in a version. One line of 256 KiB holds 32 of them (219 KiB measured), and
  48 do not fit. So a version has at most 32 changes, and a user with 1024 requesters
  needs 32 versions or more. The limits of 1024 requesters and 64 devices stay, but the
  state is about 40 times larger. The keyring in memory and on disk is not measured for
  large organizations (design 7.9).
- **Output.** A stream of 16 KiB in a `blob` takes about 39 KB on the wire before, and about
  51 KB after the change (ADR 0012). It still fits in a line, with a large margin.
- **TLS.** The link to a server uses `crypto/tls`. It offers `X25519MLKEM768` first by
  default (source of Go 1.26.3, `crypto/tls/defaults.go`, checked 2026-12-04).
- **No change.** The invite string (1,024 characters) has no key. The pins, the hashes,
  the AEAD and the seeds in `identity.json` (ADR 0010) keep their size.

Other costs:

- The code and the test vectors (`testdata/vectors/`) changed in the same piece of work.
  About 25 places in `internal/protocol`, `store`, `keyring`, `invite` and `runner` used
  `crypto/ed25519` or the X25519 types.
- The job `minimum` of CI (`.github/workflows/ci.yml`) uses Go 1.27.0. The other jobs read
  `go.mod`. A source build with Go 1.26 stops working. A Go 1.21 or newer downloads the
  toolchain.
- Other implementations (the Skill for web chats, a mobile app) need ML-KEM, X25519 and
  ML-DSA. This is less common than X25519 and Ed25519. Python: `cryptography` has
  ML-KEM and ML-DSA since version 48.0.0 (2026-05-04). iOS: CryptoKit has ML-KEM-768
  and ML-KEM-1024, and ML-DSA-65 and ML-DSA-87, since iOS 26. It does not list
  ML-DSA-44 (checked 2026-12-15).

Rejected:

- **Keep Ed25519.** A break of signatures lets an attacker forge approvals. The cost of
  the change is lowest now, when nothing is deployed.
- **Pure `MLKEM768`.** It has no EC code, but it has no fallback if ML-KEM has a flaw.
  The hybrid costs 32 bytes more for each key and `enc`.
- **A hybrid signature** (Ed25519 and ML-DSA together). It doubles the code and adds a
  signature to each message. A forged signature needs a quantum computer at the time of
  the attack, so the harvest risk does not apply.
- **A library such as `circl`.** The standard library has what is needed. A dependency is
  a risk for a tool that holds secrets.
- **SLH-DSA.** Its signatures are larger than 7 KB.
- **The full key as the key id, with a larger line.** The line would have to be about 260
  KB for 64 recipients, and it grows with each recipient and each signature.

Docs updated: `design.md` (4.2, 4.3, 4.4, 5 and 7.1). Notes in ADR 0002, 0003, 0005, 0006,
0007, 0008, 0009, 0010, 0011, 0012 and 0028.

Note (2026-12-20): Python and Android can run the hybrid KEM and ML-DSA-44. The test vectors confirm it. Each library opens every sealed vector and verifies every signature vector. Go opens what each library seals and verifies what each library signs. Python: `cryptography` 48.0.0 and newer has HPKE with the KEM `MLKEM768_X25519`. Version 47.0.0 has the HPKE API, but it has no ML-KEM. Android: Bouncy Castle 1.86 and newer has HPKE with the KEM 0x647a, and ML-DSA-44. The Android Keystore has no ML-KEM. Its ML-DSA (API level 37) has ML-DSA-65 and ML-DSA-87 only.
