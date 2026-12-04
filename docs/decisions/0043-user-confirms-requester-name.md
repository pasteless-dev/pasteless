# 0043. The user confirms the name of a requester when the invite is used
Status: proposed
Date: 2026-12-04

## Context
The review shows the name of the requester: `Requested by: NAME (owner: USER, roles: ROLES)`.
Today the joiner chooses this name with `couldyou --join --name TEXT`. The joiner runs in the sandbox,
so the agent can choose the name, and the user does not see it until a review. Without the option,
the name is `couldyou@HOST`. This text says little, and in a container the host name is a random ID.
ADR 0038 gives the user the label of a runner. A requester must follow the same rule: the user
names what the user approves. The user does not want to choose a name before the sandbox joins.

## Decision
- **The joiner suggests a name, and the user decides.** `couldyou --join STRING --name TEXT` sends
  the name as a suggestion. Without `--name`, the suggestion is the host name. The prefix `couldyou@`
  goes. An agent that knows who it is gives a name such as `claude@myproject`.
- **The program that made the invite asks the user, when the invite is used.** It receives the `join`,
  and it must sign the keyring. Before it signs, it shows:
  ```
  Your invitation was used. The requester wants to join as "claude@myproject".
  The sandbox chose this name: Pasteless does not check it.
  Name: [claude@myproject]
  ```
  The user presses Enter to accept the suggestion, or types another name. The program adds the
  requester with the name of the user.
- **The checks of the name are the checks of the keyring.** The name has 1 to 64 characters and no control
  character. A requester of the keyring must not have the name. When the name is not valid, the program
  says why and asks again. The comparison is exact: it does not ignore case.
- **The same program asks in the TUI and in `pasteless invite`.** In `pasteless invite`, the prompt needs a
  terminal. Without a terminal, the program stops with an error when the invite is used, and it adds
  no requester.
- **The invite string and the format of the `join` do not change.**
- **The other kinds do not change.** A device, a runner and a member keep their names (ADR 0038).
- **No compatibility.** The tester needs no new invites.

## Consequences
- The user sees the name at the moment of the join, and decides it. An agent in a sandbox cannot give
  itself a name that the user does not accept.
- One Enter is the cost of a join. The user must be at the program that made the invite. This is
  already true: the invite lives in its memory for 10 minutes.
- A user who presses Enter without reading accepts the name of the agent, as today. The prompt says that
  the sandbox chose it.
- A script cannot make an invite for a requester with no terminal. The tests of the invite use a
  terminal (tmux), as `test/smoke.sh` does.
- The program shows text of the sandbox, so it must write it as `safe` text (design 4.11).
- The file `requester.json` has a field `name`. I found no code that reads it. The joiner keeps its
  suggestion there, and it can differ from the name in the keyring. The field goes.
- The example `examples/sandbox/sandbox.sh` gives `--name claude@PROJECT` to the user as an example.

Rejected:
- **The user chooses the name when the user makes the invite** (`pasteless invite --name`). The user
  must think of a name before the sandbox exists.
- **The UI shows the name of the joiner as "not verified" in the review, with no prompt.** The user must
  notice a bad name later.
- **A generated name.** A name that means nothing to the user is not easy to check in a review.

## Open questions
- **Rename a requester.** The user can set the name only at the join. A later change needs a keyring
  change, as `set label` of ADR 0038.
- **Names that look alike.** The check is exact, so `Sandbox` and `sandbox` can both exist.
- **A join with no terminal.** A script that makes the invite, for example in a setup of a hosted sandbox
  (design 7.4), cannot answer the prompt. Is an option that accepts the suggestion needed?

Docs updated: none yet. When the user accepts this ADR: `docs/design.md` sections 4.11 (the options of
`couldyou`) and 5.8 (invite and join), and a note in ADR 0011.
