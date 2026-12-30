# 0048. The environment ID is the key ID of its runner
Status: accepted
Date: 2026-12-08

## Context
An environment ID is set in three ways today: `pasteless serve ID`, `pasteless invite
--runner --env ID` and a generated ID (ADR 0037). Nothing checks that they agree. Two
organizations can also choose the same ID, for example `prod`. One environment has one
runner, and the key of the runner already identifies it in the keyring, in signatures and
in the sealing of requests. A separate ID names the same thing a second time.

## Decision
- The environment ID is the key ID of the runner: `mldsa44:` and the 64 hex digits of the
  hash of the public key (design 4.2). No program generates or chooses an ID.
- The field `env` keeps its name in all formats. Its value is the key ID. The runner entry
  of the organization keyring has `key`, `enc` and an optional `name`. It has no `env`. The word `label` of ADR 0038 is now `name`, as for all other entries of a keyring.
- A new key is a new environment, with a new policy and a new history. There is no
  `--env` and no `--replace`. To replace a runner, an admin invites a new one and removes
  the old one with `remove runner`.
- A name of a runner is never an address on the wire. A client resolves a name to a key ID before it
  sends a frame. All frames, messages and policies carry key IDs.
- A runner proposes its name, as every joiner does. The admin confirms or
  changes it before the UI signs `add runner`. The UI refuses a name that is not valid or
  that another runner has.
- A name of a runner must not be a valid key ID, and must not contain a slash. The organization
  keyring refuses a version that breaks these rules, with the checks of ADR 0038.
- The request ID is `ENV:N` (ADR 0005). `ENV` now contains a colon. A reader splits the
  request ID at the last colon.

The behavior of `serve`, `couldyou --on` and `join` is in `docs/design.md` (sections 2.1,
4.11 and 5.8).

## Consequences
- The value of `env` in all frames and messages, the runner entry of the keyring, the
  request ID and the test vectors change. `pasteless.dev` must follow. Version 0 has no
  rule for compatibility, so there is no migration.
- A replaced runner loses its policy and its history. The old records stay under the old
  key ID. The name of a runner can pass from one runner to the next.
- A change of the signature suite changes every environment ID. This adds to the open row
  "a way to change suites later" (ADR 0002).
- We reject two other options:
  - A separate ID, generated once and kept when the key changes. It survives a replace
    and a suite change. It adds a field, a generator and a rule for each place that makes
    a runner.
  - Keep `--replace` and the IDs that people choose. It needs a rule for clashes between
    organizations on each relay and server.

## Open questions
- How does the user name an organization in `--on ORG/NAME`: the `name` in `orgs` of the
  user keyring, or the first 8 hex digits of the pin? The program sets that `name`: `personal` at the first
  start (`internal/store/identity.go`), and for a member, the text `org` of the invite
  that the admin made (`internal/invite`) (checked 2026-12-15).
- What command sets the name of a runner in a shared organization? No program edits a
  shared organization today. The command comes with the proposal flow for members and
  teams (design 2.1). The change is `set name` with a `key`, signed by an admin.

Docs updated: `docs/design.md` sections 1, 2.1, 4.11, 5.5 and 5.8. This ADR supersedes ADR 0037.
ADR 0005, 0006, 0015, 0038 and 0039 have a note.

Note (2026-12-30): the first open question is closed. `ORG` in `--on ORG/NAME` is the label of the organization: its `name` in `orgs` of the user keyring. The label is the name that the admin gave. The client adds the smallest free suffix when the user keyring has the label already, and it never uses a pin prefix. Design 4.11 has the rules.
