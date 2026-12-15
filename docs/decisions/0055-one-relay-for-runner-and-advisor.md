# 0055. A runner and an advisor use one relay
Status: accepted
Date: 2026-12-15

## Context
A runner and an advisor belong to one organization (ADR 0053). ADR 0054 made them
connect to every entry of `PASTELESS_RELAY`. What one organization owns is then
reachable over several relays. A runner shares one worker between its relays, and
an advisor shares one job lock. A reader must check this code in a tool that holds
secrets and runs commands.

A user is different. A user can belong to several organizations, and reaches each
one over its own relay.

## Decision
- **A runner and an advisor connect to one relay.** For them, `PASTELESS_RELAY` is
  one entry, in one of the forms of ADR 0054. When the variable is not set, the
  entry is `localhost:7785`. A list of more than one entry is an error: the program
  stops, and says that it takes one entry.
- **The approval UI, `couldyou` and `pasteless join` keep the list**, as ADR 0054
  says.
- **This ADR replaces** the rule of ADR 0054 that a runner and an advisor connect
  to every entry. The rest of ADR 0054 stays.

## Consequences
- Cost: a runner is on one relay. An environment that is on two relays needs two
  runners. They are two environments, with two IDs (ADR 0048).
- Cost: an administrator who sets a list for the UI must set one entry for
  `pasteless serve` and `pasteless advisor`.
- With the default, a runner and an advisor connect to the local relay only. They
  do not contact pasteless.dev. This changes a consequence of ADR 0054 for them.
- The code of version 0.15.0 that serves several relays in a runner and an
  advisor goes away.
- Rejected: a flag or a second variable for the relay of a runner. One name for the
  relay is easier to remember.
- Rejected: the first entry of the list. A rule by position is a guess that nobody
  remembers.

Docs updated: `docs/design.md` sections 2.1 and 2.4, the index of the ADRs and
`docs/todo.md`.
