# 0018. The auto-accept check: `auto_acceptable` and `blockers`
Status: accepted
Date: 2026-11-30

## Context
The review has a field `eligible` and a field `reasons`. Design 6.8 calls the
rule "Eligibility for auto-accept". The word "eligible" is not exact:

- It does not say for what. A reader can think that the review is eligible
  for approval, or for a decision.
- It sounds like a result. It is a veto: when the field is false, an approval
  UI must not auto-accept the review.
- It is not enough for auto-accept. The approval UI also needs auto-accept on
  for the environment, a strong accept, and a declaration that the advisor
  judges correct (design 6.11). So `eligible: true` does not mean that the
  review will be auto-accepted.
- `reasons` does not say what it explains.

## Decision
- The field `eligible` is now `auto_acceptable`. It is a boolean. It is true
  when no fact blocks auto-accept.
- The field `reasons` is now `blockers`. It lists the facts that make
  `auto_acceptable` false. It is empty when `auto_acceptable` is true. The
  review is not valid when `auto_acceptable` is true and `blockers` is not
  empty.
- The rule of design 6.8 is "the auto-accept check". The text says "not
  auto-acceptable", and not "not eligible".
- The approval UI shows `Auto-accept: possible`, or `Auto-accept: blocked
  (BLOCKERS)`.
- The meaning does not change. The runner computes the field from facts only,
  after the verdict, and the verdict does not change it.

The ADRs 0012, 0013 and 0014 use the old words. They are not rewritten. Read
"eligible" in them as "auto-acceptable", and "reasons" as "blockers".

## Consequences
- This is a change of the wire format of the review. No version of the
  protocol is released, so there is no compatibility rule. After the first
  release, a rename like this needs a version bump.
- The code, the tests and `docs/design.md` use the new names. No test vector
  has the old names.
- The accepted ADR 0016 and the proposed ADR 0017 use the new words.

Docs updated: `docs/design.md` sections 4.7, 6.1, 6.7, 6.8, 6.10, 6.11, 7.19
and 7.20.
