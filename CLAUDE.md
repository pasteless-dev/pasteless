# pasteless

Public, open source. Contains the `pasteless` CLI (runner and approval UI)
and the `couldyou` client. The protocol and its test vectors live here.

## Layout

- `docs/design.md`: living doc. The protocol and the design, as they are now.
- `docs/decisions/`: ADRs. They say why, and are not rewritten. A new ADR
  supersedes an old one. `README.md` there is the index with the status of
  each ADR.

## Rules

- **This repository depends on no closed-source code.** If this code seems
  to need something from outside this repository, the boundary is wrong:
  raise it instead of working around it.
- **Nothing private goes into this repository:** server internals,
  business reasons, links to private repositories, secrets.
- **A decision that changes what clients see or must trust is recorded
  here**, in an ADR, even when it is about the server. Do not put private
  details in it.

## Record decisions in the same piece of work

Decisions about infrastructure, architecture, providers, security, costs or
data handling are written down in the same piece of work as the change, not
later.

1. Write the decision down before you implement it, even if it was decided
   in conversation.
2. Update every living doc the decision touches (`docs/design.md`).
3. Add an ADR in `docs/decisions/`. If the question is still open, set
   `Status: proposed` and list the open questions.
4. Mark any fact you have not verified as
   `[unverified: source, checked YYYY-MM-DD]`. Remove the tag only when the
   fact is checked.
5. Put the ADR in the repository where the decision takes effect. Never put
   private details in this repository.

Only the user moves an ADR from `proposed` to `accepted`.

## ADR format

```
# NNNN. Title
Status: proposed | accepted | superseded by NNNN
Date: YYYY-MM-DD
Context
Decision
Consequences
Open questions (only while proposed)
Docs updated: the living docs this changed
```

File name: `NNNN-short-title.md`, numbered from 0001.
