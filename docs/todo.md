# Todo

This file is the index of everything that is open. It holds no explanation.
Each row has one line of text and a link to the place that explains it.

- **Index only.** The reasons, the options and the recommendation stay in
  the design (`design.md`, section 7) or in the ADR that the row links to.
- **Index at once.** A new item gets its row in the same piece of work as
  the text that raises it (`CLAUDE.md`).
- **Remove when closed.** When an item is decided or done, remove the row.
  Git keeps the history.

The column **When** has one of these values:

| When | Meaning |
|---|---|
| `next` | It blocks the step that we build now. |
| `v0` | It must be decided or done before version 0, the demo for testers. |
| `v1` | It must be decided or done before version 1, the first release. |
| `later` | It is not for version 1. |
| `check` | A fact that we must verify. |

## Build order

The steps of the plan, from the first end-to-end path to the full product.
Done: protocol, keyring, policy, relay, storage, invite, `couldyou`, the
sandbox (with the exposures), the runner (`pasteless serve`), the plain text
approval UI (`pasteless`), `pasteless invite` for a requester, a device and a runner,
`pasteless join` (a device and a runner), and the verb rules (`internal/verbs`,
used by the runner). A person can
now run the first demo: `pasteless`, `invite`, `couldyou --join`, and
`couldyou COMMAND`. Tests run the whole path, and a smoke test ran the real
programs.

| Item | Where | When |
|---|---|---|
| `add member` names a user pin, and the user does not agree: a user can be added to an organization that they do not know | [ADR 0065](decisions/0065-a-key-proves-that-it-joins-a-keyring.md) (Consequences) | later |
| Write the ADR for the recovery of a user who lost every device, after the implementation of ADR 0064. It covers: what a server refuses to route after the reset (the old keys of the user, and the runners and advisors of the abandoned personal organization), who can ask for it and when it ends, the items that a server proposes, the check of the new pin, the wording of the removal of the old pin (the member can still have devices), a guide for a break-glass admin (a second admin, or a device whose key stays offline), and a notice when an organization has one admin. The first version of this text is in the history of git, as the draft "ADR 0064" of the commits 283adb8 and 18ec13d | [ADR 0063](decisions/0063-proposals-for-keyring-changes.md) (Consequences) | later |
| Proposals for the keyrings of other organizations: the device holds one organization, so this needs the support for several organizations first. Now the UI covers the user keyring and the personal organization | [design 5.15](design.md#515-proposals) | later |
| Stale local runners (the directory is gone, or the runner is not used): offer to remove them from the keyring | [design 5.12](design.md#512-removal) | later |
| Generated names: is a name like `user@host-3f9a1c2b` (8 hexadecimal digits) easy to recognize in a review, or does it need a word list? | [ADR 0048](decisions/0048-environment-id-is-the-runner-key.md) | later |
| Audit log, open questions: other steps, secrets in the command, the length of a line with rsyslog (not tested) | [ADR 0030](decisions/0030-audit-log.md) (Open questions) | later |
| The layer that `read` mode discards, what is left: a limit on the size of the layer, the paths that get a layer (`~/.cache`), the verb rules for a write under `read` | [ADR 0032](decisions/0032-read-mode-overlay.md) (Open questions) | later |
| Output scanner, open questions: the rules that need a file name, false positives and a file of allowed values | [ADR 0031](decisions/0031-output-scanner.md) (Open questions) | later |
| Secret files, open questions: the secrets of the process environment, hex and other encodings, a file that changes during the run, the limits of the scan and of the check | [ADR 0029](decisions/0029-secrets-exposure-and-output-check.md) (Open questions) | later |
| The `after_record` rule that ignores commands that cannot change the state | [design 6.2](design.md#62-order-one-queue-for-each-user), ADR 0012 | later |
| Canaries: a false credential that only a thief can know. There is no safe default place for the decoy (the host home, the sandbox and the environment all have a cost) | [design 6.6](design.md#66-facts) | later |
| Facts that the runner does not compute yet: the history of commands and secrets, whether it checked the output for exact values, and facts about the system (kube context) | [design 6.6](design.md#66-facts) | later |
| The history for the advice command (design 6.9): which records, how many, what form, other environments. Version 0 gives it none | [ADR 0023](decisions/0023-no-history-for-the-advice-command-in-version-0.md) | later |
| The diff (design 6.5): the snapshot store, the input of the advice command and the review. Version 0 has none | [ADR 0022](decisions/0022-no-diff-in-version-0.md) | later |
| Follow strong advice, open questions: a kept level (when users ask), the length of the pause as a setting of the user, the place of the line "Auto:" | [ADR 0027](decisions/0027-follow-strong-advice.md) (Open questions) | later |
| TUI, open questions: the history view `h` (a field `at` in the record, and the transport of the records), who is online for devices and advisors, the inbox of proposals from pasteless.dev, a key for the diff | [ADR 0025](decisions/0025-the-tui.md) (Open questions) | later |
| Members and teams: design the proposal flow (it includes the command that sets the name of a runner in a shared organization, [ADR 0048](decisions/0048-environment-id-is-the-runner-key.md), and what asks an admin to start a shared organization, [ADR 0060](decisions/0060-claim-an-organization-on-a-server.md)), so that another program can manage an organization with the same keyrings and invites (design 2.1: a proposal that an admin signs on a device). Keys held by automation are a separate question | [design 2.1](design.md#21-the-components), [design 7.12](design.md#712-admin-keys-held-by-automation) | later |
| Removal, exclusion and rotation | [design 5.11](design.md#511-rotation), [design 5.12](design.md#512-removal) | v1 |
| A command for the local reset of a keyring | [ADR 0010](decisions/0010-key-and-state-storage.md) | v1 |
| The `env` of a runner `hello` must be the key ID of its `auth` key: say it in the protocol (the relay of ADR 0049 does it; pasteless.dev is not said to) | [ADR 0046](decisions/0046-challenge-and-login.md), [ADR 0049](decisions/0049-one-tcp-endpoint-for-the-relay.md) | v1 |
| After a relay restart, `couldyou` gets `unknown-key` until a runner or an approval UI has sent the chains again: let a requester send its user chain | [design 2.4](design.md#24-the-relay) | later |
| Flood limits: a limit for the joiners that wait for an admin (64 connections with no key), if an organization needs more | [ADR 0051](decisions/0051-flood-limits-at-the-relay.md) (Open questions) | later |
| Flood limits: a relay for each user on a shared host (an address that depends on the user) | [ADR 0051](decisions/0051-flood-limits-at-the-relay.md) (Open questions) | later |
| Decide if a keyring chain needs a signed checkpoint, because it only grows and a large organization can reach `maxChainBytes` | [ADR 0051](decisions/0051-flood-limits-at-the-relay.md) (Open questions) | later |
| Build ADR 0053 in the approval UI: one connection for each organization. The UI has one for the personal organization on each entry. A shared organization needs its chain, the check of its reviews and its keyring uploads | [ADR 0053](decisions/0053-one-connection-for-each-organization.md) | v1 |
| Confine a requester to one organization: a policy does not limit one requester of a user | [ADR 0053](decisions/0053-one-connection-for-each-organization.md) (Consequences) | later |
| Build ADR 0053 in `couldyou`: `--on` finds the organization of an environment in the kept keyrings, and a miss fetches all organizations. A connection to a server names the pin of the invite now | [ADR 0053](decisions/0053-one-connection-for-each-organization.md) | v1 |

## Decisions to make

From the section "Open questions" of the design, and from the ADRs. Each row
says where the options are.

### Design, section 7

| Item | Where | When |
|---|---|---|
| Hosted sandboxes that do not keep files: `couldyou --join --print-key` | [design 7.4](design.md#74-hosted-sandboxes-that-do-not-keep-files) | later |
| History readers in an organization | [design 7.5](design.md#75-history-readers-in-an-organization) | v1 |
| Diffs beyond the working directory | [design 7.6](design.md#76-diffs-beyond-the-working-directory) | later |
| Freshness in an organization | [design 7.7](design.md#77-freshness-in-an-organization) | later |
| MCP versions | [design 7.8](design.md#78-mcp-versions-later-with-web-chats) | later |
| Very large organizations | [design 7.9](design.md#79-very-large-organizations) | later |
| Admin control of devices and requesters | [design 7.10](design.md#710-admin-control-of-devices-and-requesters-later) | later |
| Proof of the agent provider | [design 7.11](design.md#711-proof-of-the-agent-provider-later) | later |
| Admin keys held by automation | [design 7.12](design.md#712-admin-keys-held-by-automation) | later |
| Aliases for environments | [design 7.14](design.md#714-aliases-for-environments-later) | later |
| `couldyou mcp` | [design 7.15](design.md#715-couldyou-mcp-later) | later |
| Checks after the run (strace) | [design 7.16](design.md#716-checks-after-the-run-later) | later |
| Accurate declarations | [design 7.17](design.md#717-accurate-declarations-later) | later |
| Input for the command (`--input FILE`) | [design 7.18](design.md#718-input-for-the-command-later) | later |
| Devices and auto-accept: reconsider the exclusion | [design 7.19](design.md#719-devices-and-auto-accept-later), [ADR 0013](decisions/0013-exposures.md) | later |
| Enforcing the auto-accept check: a modified approval UI can ignore `auto_acceptable` | [design 7.20](design.md#720-enforcing-the-auto-accept-check-later) | v1 |

Design 7.1, 7.2 and 7.3 are decided (ADR 0002, 0003, 0004).

### ADRs

| Item | Where | When |
|---|---|---|
| `golang.org/x/crypto` or AES-256-GCM; a way to change suites later | [ADR 0002](decisions/0002-encryption-format.md) | later |
| Use a library for DSSE | [ADR 0003](decisions/0003-dsse-envelope.md) | later |
| A closed list of groups and names for `facts`: design 6.6 lists them, but the protocol accepts any name; the schema as a table in the design | [ADR 0005](decisions/0005-message-schema-details.md), [design 6.6](design.md#66-facts) | later |
| `set roles` with an empty list; rotation as a change kind | [ADR 0006](decisions/0006-keyring-format.md) | later |
| Is `watch` necessary; can a requester upload its keyring; check that only the relay sets `conn` | [ADR 0007](decisions/0007-wire-frames.md) | v1 |
| `watch` gives the reviews once: new reviews reach devices through the routing of the relay, not through `watch` | [ADR 0007](decisions/0007-wire-frames.md) | v1 |
| The relay tests wait with a fixed sleep (`settle`) for the relay to process frames: use a barrier, as a question that the relay answers | [ADR 0008](decisions/0008-relay-behavior.md) | later |
| A wrong first copy of a chain can block the right one at the relay | [ADR 0008](decisions/0008-relay-behavior.md) (Consequences) | later |
| Runners as readers of records; the limit of 256 connections | ADR 0008 | later |
| Separation of duties; one policy for all environments; names of services (the matching of `always_ask` is in ADR 0014) | ADR 0009 | v1 |
| A passphrase for the device key; the OS keyring and hardware keys | [ADR 0010](decisions/0010-key-and-state-storage.md) | later |
| Other systems than Linux; file locks on network file systems | ADR 0010 | later |
| Confirmation before the UI signs a join (only the name of a requester is confirmed, design 5.8); invites on disk; a shorter secret; the invite of a member | ADR 0011 | v1 |
| Requester names: rename a requester later; names that look alike (case); a join with no user | [design 7.21](design.md#721-names-of-requesters-later) | later |
| A mobile approval UI (Android, iOS): the vectors as its contract, the algorithms, the storage of the key | [design 7.22](design.md#722-a-mobile-approval-ui-later) | later |
| ML-DSA-44 on iOS and on Android: CryptoKit (iOS 26) and the Android Keystore (API level 37) have ML-DSA-65 and ML-DSA-87 only. Decide: ML-DSA-44 in software (Bouncy Castle has it on Android, and iOS needs an own implementation), or another parameter set | [ADR 0042](decisions/0042-post-quantum-algorithms.md) (Consequences) | later |
| `hello` has no answer, so a client cannot learn the version | ADR 0012, ADR 0008 | v1 |
| The approval UI gets the runner key from `public.json`, not through the relay | ADR 0012 | v1 |
| Large outputs: several blobs, or a limit from the policy | ADR 0012 | later |
| The runner never removes old requests, statuses and blobs | ADR 0012 | later |
| Exit code 125 for `withheld` | ADR 0012 | later |
| No auto-accept for a requester that had no approved request for 14 days, and a fact with the time since its last use (needs the field `at` in the record) | [ADR 0045](decisions/0045-requester-keys-do-not-expire.md) | later |
| The approval UI cannot remove a requester (a requester key does not expire) | [ADR 0045](decisions/0045-requester-keys-do-not-expire.md) | v1 |
| Records go only to the connected devices of the users that decided. Send them to the other readers, and to a device that connects later | [ADR 0057](decisions/0057-approvers-read-the-output.md) (Consequences), ADR 0012 | v1 |
| Rate limit in the relay for the frames of each device | [ADR 0058](decisions/0058-live-output.md) (Consequences) | v1 |
| A review that nobody decides stays until a decision arrives: no timer makes a new one after 60 minutes | [ADR 0004](decisions/0004-review-expiry.md), [ADR 0012](decisions/0012-couldyou-and-runner.md) | later |
| One organization for each runner: say it in the design | ADR 0012 | v1 |
| Verb rules: add the programs that the first table leaves out (`podman`, `aws`, `gcloud`, `az`, `apt`, `dnf`, `pacman`, `npm`, `pip`, `ip`) and grow the corpus | [ADR 0014](decisions/0014-verb-rules.md) | v1 |
| Nicknames of runners are postponed: decide who has the authority to name a runner (the inviter, the owner of the host, or an admin) | [ADR 0015](decisions/0015-join-device-and-runner.md) | later |
| Join: names of devices that are the same, and telling the runners about a new device at once | ADR 0015 | later |
| Verb rules, open questions: the version of the rules in the review, the list of irreversible deletes (`rm` stays irreversible for now: revisit with the history, for example for files in `/tmp`), `xargs` and `find -exec` with `{}` | ADR 0014 | v1 |
| Auto-accept covers only commands that the rules know, so scripts, `python`, `ssh` and `make` always need a person: revisit how to grow the coverage without weakening it | [ADR 0014](decisions/0014-verb-rules.md), [design 6.11](design.md#611-follow-strong-advice) | later |
| Verb rules: scratch commands. A command that only touches files in `/tmp` or `/var/tmp` (`rm`, `touch`, `mkdir`, `cp`, `mv`) is a write at most, or no effect in mode `read`, as a redirection to `/tmp` is. In mode `write`, `/tmp` is the real `/tmp`: decide with the history | [ADR 0014](decisions/0014-verb-rules.md) | later |
| Verb rules: stricter rules that the owner of a host adds, and a way to grow the table from the unclassified commands of the history | ADR 0014 | later |
| Advisors in the relay, open questions: more than one job for an advisor (a `capacity` in `hello`), the size of a job against the 64 KiB frame, an advisor lost in the middle of a job, fairness between runners | [ADR 0021](decisions/0021-advisors-in-the-relay.md) (Open questions) | later |
| Advice in the record, open questions: reviews that were renewed, and the outcome of a command | [ADR 0020](decisions/0020-advice-and-the-record.md) (Open questions) | later |
| Advice command, open question: a review that shows before the advice | [ADR 0016](decisions/0016-advice-command.md) (Open questions) | later |
| Advisors, open questions: the numbers and the jitter for retries when the pool is busy, a deadline in the job, the size of a job, per-task trust, several advisors for one job, rotation of the key of an advisor, the brief and the index of the organization, subscriptions (Anthropic forbids third-party use of its subscriptions, ADR 0017), latency of a model | [ADR 0017](decisions/0017-advisors.md) (Open questions) | later |
| `couldyou` shows the reason that the relay sends when it closes a connection (now: only "the connection closed") | [Design 2.4](design.md) | later |
| Contributions: write and publish the contributor agreement, then accept pull requests | [CONTRIBUTING.md](../CONTRIBUTING.md) | later |
| License: reconsider FSL-1.1-ALv2 if it blocks the success of the software | [Design 2.1](design.md) | later |
| The tests of `couldyou` that use a TLS relay skip on macOS: the client needs a way to take the trusted roots from a test, because `SSL_CERT_FILE` works on Linux only | [ADR 0028](decisions/0028-go-version-and-build.md) (Note of 2026-12-19) | later |
| More than 64 approvers for one environment (roles in the signed review, or several envelopes) | [ADR 0042](decisions/0042-post-quantum-algorithms.md) (Consequences) | later |
| Other approval UIs (the TUI is the only one now, and a screen reader works badly with it): which UIs, and in which form | [ADR 0025](decisions/0025-the-tui.md) (Note of 2026-12-03) | later |
| Signals in mode `read`: a seccomp filter | [ADR 0013](decisions/0013-exposures.md) | v1 |
| More exposures; `/proc/PID/cmdline` in the review | ADR 0013 | later |
| Network exposure: a line from the runner for a network error; a host that cannot make a network namespace | [ADR 0043](decisions/0043-network-exposure.md) | later |
| Build ADR 0047: `pasteless join` replaces the keyring of a machine, after a confirmation | [ADR 0047](decisions/0047-join-replaces-the-keyring.md) | v1 |
| Join replaces the keyring: the merge with a chain of successors (design 5.10), so that the requesters and runners of the machine follow | ADR 0047 (Consequences) | later |
| Join replaces the keyring: a message from the server to the first device, and a QR code of the invite with the mobile app | design 5.10 | later |
| Challenge and login: a way to end a link before it expires (`pasteless logout`) | ADR 0046 (Open questions) | later |
| Challenge and login: a minimum for the limits of the server | ADR 0046 (Open questions) | v1 |
| The text of the client for `unknown-key` after `auth`: `pasteless login` has it, but the approval UI, the runner and `couldyou` do not. It offers the join first (ADR 0047) and never the reset first | design 5.10 | v1 |
| Let the person who runs a personal relay read the count of requests and block or unblock the relay, for example with a command | [ADR 0061](decisions/0061-count-and-block-requests.md) (Consequences, "Later") | later |

## Facts to check

Each of these has the tag `[unverified: ...]` in the text. Remove the tag
when the fact is checked.

| Item | Where | When |
|---|---|---|
| Which version of Python `cryptography` the web chats have: the Skill needs 48.0.0 or newer | [design 7.1](design.md#71-the-encryption-format) | check |
| Support for HPKE with the KEM of ADR 0042 in other packages and languages: Python `cryptography` 48.0.0 and Bouncy Castle 1.86 are checked (2026-12-20); `pyhpke`, `rfc9180`, PyCryptodome, Swift and JavaScript are not | [ADR 0002](decisions/0002-encryption-format.md), [ADR 0042](decisions/0042-post-quantum-algorithms.md) | check |
| The approval UI and the runner on macOS: do they run, and should the runner refuse to start with no sandbox? CI tests `couldyou` there | [ADR 0028](decisions/0028-go-version-and-build.md) (Open questions) | check |
| Unprivileged `bwrap` on Debian 11 and 12 with the default settings of the kernel (it works on Debian 13, checked 2026-12-15) | [ADR 0033](decisions/0033-distribution-deb.md) (Open questions) | check |
| Sockets of the host that are files and that a command can connect to, outside the runtime directory and `/tmp` (for example the sockets of local services in `/run`): hide them, or block the connection | [design 3.4](design.md#34-what-pasteless-does-not-prevent) (item 17) | later |
| The sockets of containerd and of rootless Docker in the default list of hidden files: test with a connection (the paths are the defaults, checked 2026-12-15) | [design 6.4](design.md#64-secrets) | check |
| Terms of the subscription providers other than Anthropic for use by a third-party advisor | [ADR 0017](decisions/0017-advisors.md) | check |
| How the user names an organization in `--on ORG/NAME`: the `name` in the user keyring, or the pin prefix | [ADR 0048](decisions/0048-environment-id-is-the-runner-key.md) (Open questions) | v1 |
