# pasteless

Public, source available (FSL-1.1-ALv2). Contains the `pasteless` CLI (runner and approval UI)
and the `couldyou` client. The protocol and its test vectors live here.

## Simplicity, clarity, frugality

Follow the suckless philosophy. When you make a choice, pick the simpler
option. Less code is better code.

- **Simplicity.** Solve the problem that exists now. Do not add a feature,
  an option, a config key or a layer for a future need that nobody has
  stated. Do not add an abstraction before the third use of the same code.
- **Clarity.** Write code that a reader understands in one pass. Use plain
  control flow and short functions. Do not use clever tricks. A reader must
  be able to read the whole program.
- **Frugality.** Add a dependency only when the code it replaces is larger
  and harder to check than the dependency. Prefer the standard library and
  the tools that are already on a Unix system. Each dependency is a risk
  for a tool that runs commands and holds secrets.
- **Small interfaces.** Do one thing well. Use plain text, files, pipes and
  exit codes. Let other tools do the other jobs.
- **Delete before you add.** If a change can remove code, remove it. Do not
  keep dead code, unused options or compatibility layers for no user.
- **Fail loud and early.** Reject bad input with a clear error. Do not add
  silent fallbacks or retries that hide a fault.
- **State the cost.** When you add code or a dependency, say in the ADR or
  in the answer what it costs and what simpler option you rejected.
- **Ask when the simple way is not enough.** If you think the requirement
  needs a complex design, say so and show the simple option first. The
  user decides.

This section does not override a security rule. A simple design that is not
safe is not allowed.

## Layout

- `cmd/`: the programs.
- `protocol/`, `keyring/` and `relay/`: the public packages. The protocol, the
  keyrings and their test vectors, and the core of the relay (ADR 0050). The
  relay has no listener: the caller gives it each connection with `Accept`.
  Other repositories can import them.
- `internal/`: the other code, with one package for each part.
- `testdata/`: the test vectors and the other data of the tests.
- `docs/design.md`: living doc. The protocol and the design, as they are now.
- `docs/decisions/`: ADRs. They say why, and are not rewritten. A new ADR
  supersedes an old one. `README.md` there is the index with the status of
  each ADR. Another repository refers to an ADR of this repository as
  `CLI-NNNN`, for example `CLI-0047`.
- `docs/todo.md`: the index of everything that is open. It has one row for
  each item, with a link to the place that explains it.
- `packaging/`: the scripts that build the `.deb` and `.rpm` files (ADR 0033, 0040).
- `test/smoke.sh`: a test in a real terminal (tmux). CI runs it.
- `test/untested.sh`: checks that every function runs in at least one test. A
  function that no test runs is deleted or tested. `test/untested.txt` lists the
  few exceptions, with the reason. CI runs it in the job where no test skips.
- `examples/`: small programs that show how to use the protocol, for example
  an advice command.

## Rules

- **For everything that happens on a single host, this repository must be
  complete and public.** The runner, the approval UI and `couldyou`
  build and run with no closed-source code. If pasteless.dev is down,
  everything on the same host must keep working.
- **From host to host, a client must talk to a server through the
  protocol in `docs/design.md`.** pasteless.dev is the preferred server.
  The client never links, imports or builds against closed code. If the
  client needs something that the protocol does not say, write it in the
  protocol first, then raise it in the conversation. Do not depend on
  server internals.
- **The server is not hard-coded.** The client assumes one server domain
  name, held in one place. It does not assume that the name is
  pasteless.dev. Self-hosting is not planned, but it must stay possible.
- **A public package imports only the standard library, `golang.org/x` and
  other public packages.** It never imports `internal/` or a closed
  repository. `test/public.sh` checks this, and CI runs it. The API of a
  public package is not stable before version 1. The wire protocol and the
  test vectors are the stable contract. A change to a public package says
  which repositories it affects. They need Go 1.27, like this one.
- **Nothing private goes into this repository:** server internals,
  business reasons, links to private repositories, secrets.
- **A decision that changes what clients must verify or trust is recorded
  here**, in an ADR, even when it is about the server. This means a
  format, a message, a key or a policy. Do not put private details in it.
- **A choice about how the UI looks or works is not an ADR.** This
  includes the text, the keys, the order of the questions and the layout.
  Write it in `docs/design.md`.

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
6. An ADR may only refer to accepted ADRs. Proposed ADRs are not a
   reliable source because they still may change heavily.
7. An ADR should not be accepted while it has open questions. Open
   questions should either be decided in the ADR, or mentioned in the
   notes as "Later" or "to reconsider". This rule applies to new ADRs only
   (some old ADRs are unfortunately breaking it)


Only the user moves an ADR from `proposed` to `accepted`.

## Index every todo item

`docs/todo.md` must list every open item. A todo that is only in a chat, in
a comment or in one ADR is lost.

1. **Index it at once.** When you write a todo item, add its row to
   `docs/todo.md` in the same piece of work. A todo item is:
   - an open question in `docs/design.md` section 7;
   - an entry in "Open questions" of an ADR, or a note in an ADR that says
     "later" or "to reconsider";
   - a fact with the tag `[unverified: ...]`;
   - a step of the build order that we agreed on;
   - a `TODO` comment in the code (write the row, and make the comment point
     to the document that explains it).
2. **One line, with a link.** The row says what is open, links to the text
   that explains it, and has a value in the column "When". Do not copy the
   explanation into `docs/todo.md`.
3. **Remove it when it is closed.** When the user decides an item or it is
   built, remove the row in the same piece of work.
4. **Check before you finish.** Before you commit a change that touches
   `docs/design.md` section 7, an ADR or an `[unverified]` tag, look at
   `docs/todo.md` and make sure that it matches.

## Writing style: Simplified Technical English

All technical documents in this repository follow ASD-STE100 (Simplified
Technical English) to about 80%. This includes `docs/design.md`, the ADRs,
`README` files and code comments that explain more than one line. The aim
is text that a reader who is not a native speaker understands the first
time. It is not a strict check: clear text is more important than a rule.

- **Short sentences.** At most 25 words in a description and 20 words in an
  instruction. One idea in each sentence.
- **Short paragraphs.** At most 6 sentences. Put a list or a table where the
  text has many parallel items.
- **Active voice** and the simple present tense. Write "The runner verifies
  the signature", not "The signature is verified". Use the imperative for
  instructions.
- **One word, one meaning.** Use the same word for the same thing every
  time, and the terms in section 1 of `docs/design.md`. Do not use synonyms
  for variety.
- **Simple words.** Write "use", not "utilize". Write "start", not
  "initiate". Do not use idioms, phrasal verbs with many meanings, or
  humour. A technical name (a key, a command, a field) is fine.
- **Keep the articles** ("the", "a") and the "that" of a relative clause.
  Do not drop them to be short.
- **Be exact.** Give a number or a limit when there is one. Write what
  happens when a rule is broken. Do not write "usually" or "should" when you
  mean "always" or "must".
- **Warnings and rules use "must" and "must not".** Use "can" for what is
  possible and "may" for what is permitted.
- **No long noun chains.** Write "the key of the runner", not "the runner
  key state directory copy".
- **Write dates as YYYY-MM-DD.**

Where a decision needs a longer explanation, split it: one short sentence
for the rule, then the reason in the next sentence.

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

## User documentation

The README and user documentation must not refer to ADR or DESIGN.txt, but
instead be self-contained.
