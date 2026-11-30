# 0024. Names: the advice command and the advisor
Status: accepted
Date: 2026-11-30

## Context
Until now, "advisor" was the name of the program that the runner starts to get
advice (design 6.7, ADR 0016). ADR 0017 adds machines of the organization that
give advice. It called them "workers". The word "worker" is too general: a later
machine that does something else would also be a worker. The name `advice_worker`
is exact, but it is long and not good to read.

One word cannot name both the program on the runner and the machine in the
keyring. A sentence like "the advisor asks the advisor" has no clear meaning.

## Decision
- The program that the runner starts is the **advice command**.
- A machine of the organization that gives advice is an **advisor**.
- The advice command can ask the advisors (`pasteless advise`, ADR 0017). It
  can also call a model itself, or be a script (ADR 0016).

| Before | After |
|---|---|
| the advisor (the program of the runner) | the advice command |
| the flag `--advisor` | `--advice-command` |
| the flag `--advisor-timeout` | `--advice-timeout` |
| the record reason `no_advisor` (no command) | `no_command` |
| `testdata/advisor/` | `testdata/advice-command/` |
| worker (a machine of the organization) | advisor |
| the keyring list `workers`, the change `add worker` | `advisors`, `add advisor` |
| the invite kind and the relay role `worker` | `advisor` |
| the socket `workers.sock` | `advisors.sock` |
| `origin: "worker"` | `origin: "advisor"` |
| the relay error `no-worker`, the record reason `no_worker` | `no-advisor`, `no_advisor` |

The record reason `no_advisor` has a new meaning: no advisor is connected. The
old meaning, "the runner has no command", is `no_command`.

Where a text says "the advisor" about a judgment of a request, it means whoever
gave the advice: an advisor, or the advice command. The glossary says so.

## Consequences
- The names say what each thing is. A command runs on the runner. An advisor
  is a machine in the keyring.
- The code, the tests, the design and the ADRs 0016, 0017, 0019, 0020, 0021,
  0022 and 0023 use the new names. ADR 0016 and ADR 0019 are accepted. Only the
  names changed in them. Their decisions are the same. No release has the old
  names.
- The files of ADR 0016, 0017, 0019, 0021 and 0023 have new names.
- A reader of an old text, for example ADR 0009 or ADR 0012, who finds "the
  advisor" for the program, reads "advice command".

Docs updated: `docs/design.md` (the glossary, sections 2.1, 2.3, 4.7, 6.7); ADR
0016, 0017, 0019, 0020, 0021, 0022 and 0023; the ADR index and the todo.
