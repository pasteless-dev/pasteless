# 0065. A key proves that it joins a keyring
Status: accepted
Date: 2026-12-26

## Context
A keyring does not carry a proof that its signer holds the keys that it lists. A user can
pretend to own the key of another user, and a relay then denies service to that user. This ADR
fixes that.

## Decision
**The proof.** Each change `add device`, `add requester`, `add runner` and `add advisor` has a
field `proof`: a signature of the key that the change adds (ML-DSA-44, pure mode, empty
context, as in ADR 0042), in base64url without padding. The signed bytes are the encoding of
the state hash (design 5.4) of four strings: `pasteless/key-proof/v1`, the role, the pin of the
keyring that gets the key, and the key. A proof is valid for one role in one keyring only.

**The check.** A holder checks the proof of each add when it applies the change. A chain with
an add that has no valid proof is not valid. The state hash does not cover the proof.

**Version 1.** A version 1 has no pin, so it has no proofs. Its signature is the proof. A user
keyring v1 lists one device and no requester. An organization keyring v1 lists no runner and
no advisor.

**Who makes the proof.** The key that joins:
- by an invite, in a new field `proof` of the `join` message (ADR 0011). The HMAC covers it.
  The admin device copies it into the change;
- in a proposal (ADR 0063), where the changes carry it. The server gets it from the device;
- in the store of the approval UI, for a local runner or advisor. The UI signs with the key.

**Old chains.** A chain with an add that has no proof is refused. There is no compatible mode.

**Limits.** A proof adds about 4.3 KB to an add of 6.9 KB. A version of adds holds at most 22
changes in one line of 256 KiB (measured 2026-12-26). `MaxChanges` goes from 32 to 20.

## Consequences
- **Cost:** about 4.3 KB for each add, a smaller `MaxChanges`, one field in `join`, and one
  signature and one check for each add. The test vectors change. The relay needs no new rule:
  it verifies the chains with the package `keyring`.
- A proposal carries about 7 adds in its limit of 64 KB. A later ADR can raise it.
- Rejected: a relay that binds a key to the chain that its connection uploads. Only the relay
  would be protected, and a client cannot check it.
- Rejected: a relay that drops a key that two chains list. The attacker lists the key of a
  victim, and the victim is locked out.
- Rejected: a mode that accepts old chains. Anyone could have forged an old chain.
- Not covered, later: `add member` names a user pin, and the user does not agree.

Docs updated: design 4.5, 5.3, 5.4 and the message `join`, the test vectors, and the index of
the ADRs. A note in ADR 0006 and ADR 0011 points to this ADR when it is accepted.

Note 2026-12-31: ADR 0068 covers "not covered, later": a member counts only when the user keyring lists the organization.
