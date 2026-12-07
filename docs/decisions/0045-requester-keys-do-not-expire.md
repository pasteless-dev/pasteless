# 0045. Requester keys do not expire
Status: accepted
Date: 2026-12-07

## Context
A requester key expired 7 days after it joined (ADR 0011, design 5.12). After
that, the user made a new invite and the sandbox joined again, each week, for
each sandbox. A hosted sandbox also needed a new value in its secret variable
each week (design 7.4).

The expiry limited the time that a thief can use a stolen requester key. The
limit has little value:
- A requester key can only ask. Each request needs an approval, and the review
  shows the requester.
- The user can remove a key at once, and the removal takes effect on all
  runners.
- A renewal that the user approves each week does not find a theft: the stolen
  key and the real key look the same.

## Decision
A requester key does not expire. It stays valid until the user removes it.

- The change `add requester` has the fields `key`, `enc` and `name`. The field
  `expires` does not exist. A holder refuses a change with this field.
- The state of a requester has `key`, `enc` and `name`. The hash of a user state
  does not cover a time for a requester: the entry is
  `str(key) str(enc) str(name)`.
- The runner does not check the time of a requester key. The error code
  `expired-key` does not exist. `couldyou` does not show `expired key`.
- `join` makes `add requester` with no time. The approval UI lists the
  requesters, with their name and key. The user removes a requester that they
  do not use with a signed `remove requester` (design 5.12). The approval UI
  has no command for this yet (`docs/todo.md`).
- A requester name is unique among all the requesters of the user, because an
  old requester always keeps its name.

This supersedes the 7-day rule of ADR 0011 and ADR 0012, the field `expires` of
`add requester` in ADR 0006, and the code `expired-key` of ADR 0007 and ADR 0012.
The expiry of an invite (10 minutes) and of a review (ADR 0004) does not change.

## Consequences
- A sandbox joins one time. The weekly invite stops, also for hosted sandboxes.
- A stolen requester key works until the user removes it. Each request still
  needs an approval. Design 3.4 item 2 says this.
- The format changes: version 1 of the keyring has no `expires` for a requester.
  The hash of a user state changes, and the test vectors change. Version 1 is
  not released. A keyring of version 0 does not verify any more: each tester
  joins again, one last time.
- Less code: no clock check, no error code, no warning line, no rotation.
- Automatic rotation (design 7.13) has no purpose and is removed. A rotation
  that finds a theft can come back as a new question if a user needs it.
- A sandbox that must join again with the name of an old requester needs a
  new name, or the user removes the old requester first.
- The user cannot see when a requester joined: the keyring does not record it.
  A requester that nobody uses stays in the list until the user removes it.
- Rejected: a long fixed expiry such as 90 days (it keeps all the code and the
  re-invite), an expiry that a use renews (a thief keeps the key alive), a
  weekly re-approval by the user (it finds no theft, and the user approves by
  habit), automatic rotation (much code, needs the approval UI to run).
- Later: the runner turns off auto-accept for a requester that has had no
  approved request for 14 days, and the review shows the time since the last
  use. Only a request that ran counts as a use. The runner reads the time from
  the history, which needs a field `at` in the record. This is not built yet.
- An organization can want a periodic check of its agents. This is a policy
  that an owner enforces. Decide it with the first organization (design 7.12).

Docs updated: `docs/design.md` (3.4, 5.6, 5.8, 5.12, 7.4, 7.13, 8, the examples
of the keyring and the error table), `docs/todo.md`, the notes in ADR 0006,
0011 and 0012, and the index of the ADRs.
