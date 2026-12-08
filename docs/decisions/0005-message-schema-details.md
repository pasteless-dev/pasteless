# 0005. Message schema details that the design left open
Status: accepted
Date: 2026-11-27
Note (ADR 0048): the `ENV` of a request ID is a key ID. It contains a colon. A reader splits the ID at the last colon.

## Context
Design 4.7 shows the fields of each message "to show the content" and says
that the exact schema is in the protocol package. Writing the package meant
choosing details that the design does not state. Other implementations (the
Skill for web chats, the mobile app, `pasteless.dev`) must read the same
schema, so the choices are recorded here.

## Decision
- **Hash of a message:** `sha256:` and 64 lowercase hex digits, over
  `PAE(type, payload)` (ADR 0003, design 4.2).
- **Every field is required.** A field with no value is `null` (`diff`,
  `advisor`, `history`, `exit`, `output`, `review` in a record) or empty
  (`unhide`, `reasons`, `flags`, `label`, `reason`). Only `decision` omits
  the unused one of `approve` and `decline`, and exactly one must be present.
- **Times** are RFC 3339 in UTC, written with `Z`. A time with an offset is
  refused, so that an instant has one spelling.
- **Ids** are `ENV:N`: the environment of the message, a colon, and a
  decimal number from 1 with no leading zero.
- **Nonce:** 32 lowercase hex digits (16 random bytes).
- **Text limits:** `command` 2000 characters, `label` 64 characters (both
  counted in Unicode characters); names 128 bytes; one fact value or
  explanation 4096 bytes. Control characters (Unicode category Cc) are
  refused in all text, including newlines.
- **Facts** are `{"group", "name", "value"}`, all text. The runner chooses
  them; a device shows them as they are.
- **`status` has a `reason` field** (text, empty when none), for the
  `(REASON)` of design 4.8, and `exit` is `null` unless the command ran
  (`done`, `withheld`).
- **Status values:** `done`, `withheld`, `declined`, `rejected`, `ignored`.
  `pending` is never signed: the client prints it when it stops waiting.
- **`hello`** carries `protocol` (versions), `role` (`requester`, `runner`
  or `device`), `env` (a runner), `keys` (a device) and `keyrings`. The
  highest common version is used.
- **Recipients:** a review is sealed for at most 256 devices (ADR 0002), so
  `to` in a review has at most 256 entries.
- **A line** ends with `\n` only, and has at most 65,536 bytes without it.

## Consequences
- The design's examples are now exact, and `design.md` 4.7 should show them
  once this ADR is accepted.
- Strictness is the same in every language only if each implementation
  repeats these rules. The test vectors will include refused messages.

## Open questions
- Whether `facts` should have a closed list of groups and names.
- Whether the schema belongs in `design.md` as a table instead of here.

Docs updated: none yet (`design.md` 4.7 keeps the examples).

Note (2026-11-28): ADR 0013 adds the field `expose` (a sorted list, at most 8
entries) to `request`, `review` and `record`.

Note (2026-12-01): ADR 0026 replaces the field `label` (64 characters) with `why` (128 characters). Both are optional.

Note (2026-12-04): ADR 0042 changes two limits: a review is sealed for at most 64 devices, and a line has at most 262,144 bytes (256 KiB) without the newline. A key in a message is the id of the key, not the key.
