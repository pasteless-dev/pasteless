# 0003. Signing envelope: DSSE
Status: accepted
Date: 2026-11-27

## Context
Design question 7.2. Every message is signed over its exact bytes and its
type, with Ed25519, and several signatures per message must be possible
later (question 7.12).

## Decision
Use DSSE. Implement the encoding in this repository (about 50 lines: the
pre-authentication encoding, sign, verify), and test it with the vectors of
the DSSE specification and our own vectors. Reason: the surface is tiny, and
a dependency on a large supply-chain library for it is not worth it.
The library `go-securesystemslib` (v0.11.1) has a `dsse` package of 359 lines. It
imports `golang.org/x/crypto/ssh`, and its interfaces `Signer` and `Verifier` are its own,
so ML-DSA needs an adapter (checked 2026-12-15).

## Consequences
- We own the code, and must keep it exactly compatible with the spec.
- The message hash is SHA-256 of `PAE(type, payload)`, written
  `sha256:<hex>`, as in design 4.2 (clarified 2026-11-27: the design said
  "of the type and the message" without an encoding).
- Other languages must implement: PAE, Ed25519 over the PAE, standard
  base64 with padding for `payload` and `sig`, and the hash above.

## Open questions
- Whether to switch to `secure-systems-lab/go-securesystemslib` if its
  surface turns out to be small enough.

Docs updated: none yet.

Note (2026-12-04): ADR 0042 changes the algorithm: the signatures are ML-DSA-44, in pure mode with an empty context, and not Ed25519. A `keyid` is `mldsa44:` and the 64 hex digits of the SHA-256 hash of the public key. The rest of this ADR is valid.
