# 0047. `pasteless join` replaces the keyring of a machine
Status: accepted
Date: 2026-12-07

## Context
A machine B can have a user keyring of its own, made at its first start (design
5.9). The user can want B to be a device of the keyring of another device A.
`pasteless join` stops on a machine that has a keyring (ADR 0015, "What a device
stores", step 1), so the user must delete the configuration of B by hand.

## Decision
`pasteless join` can replace the keyring of a machine, after the user confirms.
No new message, frame or server call is needed.

- The command is the one of ADR 0015, with an invite of the kind `device`. If the
  data directory has `self.json`, the command asks the user to confirm, and says
  what the machine loses. Without a confirmation, it changes nothing.
- The device key does not change. The join sends the key that is there, and the
  user keyring of A adds it.
- The command keeps the old keyring until steps 2 to 4 of ADR 0015 succeed. Then
  it deletes the old keyrings and `self.json`, and keeps no copy.
- This supersedes step 1 of "What a device stores" in ADR 0015 for the kind
  `device`. The kinds `runner` and `requester` keep the old rule.

## Consequences
- The security is that of the invite (ADR 0011, ADR 0015): a one-time secret that
  the server never sees. The user must have a device of A that is on.
- The requesters and the runners that joined the old keyring of B must join
  again. They pin that keyring. A merge with a chain of successors (design 5.10)
  would avoid this. It needs a new kind of change in ADR 0006, so it is not part
  of this ADR (`docs/todo.md`).
- Rejected: a proposal from the server, approved on a device, with a comparison of
  key ids by the user. It needs a request, a frame and a queue, and a user who
  does not compare can adopt the keyring of a malicious server.

Docs updated: `docs/design.md` (5.10), `docs/todo.md`, the index of the ADRs.
