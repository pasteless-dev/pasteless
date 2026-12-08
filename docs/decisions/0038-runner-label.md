# 0038. A runner has an optional label in the organization keyring
Status: accepted
Date: 2026-12-03
Note (ADR 0048): the field `label` is now `name`, and `set label` is `set name`. A runner name must not contain a slash and must not be a valid key ID.

## Context
The environment ID is the identity of an environment. The keyrings, the policies, the requests,
the reviews and the history use it. ADR 0037 gives a generated ID to a new
environment, for example `chmd@laptop-3f9a1c`. A user wants a name that is easy to
remember, and wants to change it later. A rename is not possible: a new ID is a new
identity, with a new key and a new policy.

## Decision
- The runner entry of the organization keyring has an optional field `label`. A label is
  text for people. It gives no authority.
- A change `{"set": "label", "key": "ed25519:…", "label": "…"}` sets the label of a
  runner. An empty label removes it. The change `add runner` can also have a `label`.
- The label is part of the state of the keyring, and of its hash. All devices that
  verify the keyring see the same label.
- The admins of the keyring sign the change, like all other changes. This rule is the
  same for the personal organization and for a shared organization. In the personal
  organization, the user is the only admin.
- The organization keyring refuses a version in which a label:
  - is longer than the limit of an environment ID, or has a control character
    (the check of `checkName`);
  - is equal to an environment ID, or to the label of another runner, in the
    same keyring.
- Each program that shows a runner shows the label and the ID, for example
  `laptop, project b (chmd@laptop-3f9a1c)`. It never hides the ID. It shows only the
  ID when the runner has no label.
- The requests, the policies, the history and the audit log use the ID only.
- A user has no personal alias for a runner of an organization. All members of an
  organization use the same label for a runner.

## Consequences
- A user can give a good name to a runner at any time, with one signed version. The
  runner keeps its key, its policy, its queue and its history. Nothing is revoked or
  copied.
- The state of the keyring changes, so the test vectors change (`testdata/vectors`).
  This is a change of a format that clients verify. Version 0 has no rule for
  compatibility, and no tester has an old keyring. `pasteless.dev` follows when it
  updates its dependency.
- An approver can confuse a label with an ID. The rule that no label equals an ID or
  another label, and the display of both, limit this risk. A label can still look like
  another runner to a person who reads fast. The ID is always on the screen.
- The history and the audit log show the ID. A person who reads them sees no label.
  This keeps the record stable when a label changes.
- We reject two other options:
  - Two types of runners, user and organization. Each runner already belongs to one
    keyring, and the admins of this keyring set the label. A type says the same thing a
    second time.
  - A personal alias for each user. It breaks the use of one word for one runner in a
    discussion between colleagues.
- Later: `couldyou --env` can accept a label and resolve it to an ID.

Docs updated: `docs/design.md` (section 1, section 5.5).
