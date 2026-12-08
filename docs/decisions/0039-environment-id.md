# 0039. The identity of an environment is its environment ID
Status: accepted
Date: 2026-12-03
Note (ADR 0048): the environment ID is the key ID of the runner. No program chooses or generates it.

## Context
The documents and the help text call the identity of an environment its "name".
The keyring also has a `name` for a member, an advisor and a requester. That is text
for people, and it can change. With the label of ADR 0038, a reader can mix up the
name of an environment and its label.

## Decision
- In text for people, the identity of an environment is its **environment ID**, or ID
  when the context is clear. The text uses "name" only for text for people.
- The field `env` stays in all formats. Its value is the environment ID.
- The help text of the commands says `ID` where it said `NAME` for an environment.

## Consequences
- No format changes, no new test vectors and no change for `pasteless.dev`.
- We reject a field `id` in all formats. A request and a status already have a field
  `id` (the request ID) next to `env`, so the two fields would have the same name.
- We reject a field `env_id` in all formats. It changes every format, the vectors and
  `pasteless.dev` for a change of words only.
- The cost is about 15 places in `docs/design.md` and 5 lines of help text.

Docs updated: `docs/design.md` (section 1 and the places that say "name" for an
environment), ADR 0038 (the wording).
