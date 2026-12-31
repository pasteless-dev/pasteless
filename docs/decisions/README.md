# Decisions

One ADR per decision. See `CLAUDE.md` for the format and the rule.
The rows with status `proposed` are the open questions.

An ADR is not rewritten. A choice about how the UI looks or works (text, keys,
order of the questions, layout) is not an ADR, but some old ADRs have such
details. Where an ADR and `docs/design.md` disagree on a UI detail, the design
wins.

| Number | Title | Status |
|---|---|---|
| [0001](0001-go-and-layout.md) | Go, module path and layout | accepted |
| [0002](0002-encryption-format.md) | Encryption format: HPKE, one encapsulation per recipient | accepted |
| [0003](0003-dsse-envelope.md) | Signing envelope: DSSE | accepted |
| [0004](0004-review-expiry.md) | Review expiry: 60 minutes, runner clock only | accepted |
| [0005](0005-message-schema-details.md) | Message schema details that the design left open | accepted (0048 changes the request ID) |
| [0006](0006-keyring-format.md) | Keyring format: changes, state hash and chain rules | accepted (0045 removes `expires` of a requester, 0048 removes `env`) |
| [0007](0007-wire-frames.md) | Wire frames and questions | accepted (0011 changes the `join` frame, 0012 adds error codes, 0045 removes `expired-key`, 0046 adds `auth`) |
| [0008](0008-relay-behavior.md) | Relay behavior | accepted (0015 renames `couldyou.sock`; 0049 replaces the sockets and the rule that the relay verifies nothing) |
| [0009](0009-policy-message.md) | The policy message | accepted |
| [0010](0010-key-and-state-storage.md) | Where keys and state are stored | accepted |
| [0011](0011-invite-and-join.md) | The invite string and the `join` message | accepted (0045 removes the 7-day rule, 0052 adds `connect`) |
| [0012](0012-couldyou-and-runner.md) | `couldyou`, the runner and the plain text approval UI | accepted (0045 removes the 7-day rule and `expired-key`) |
| [0013](0013-exposures.md) | Exposures: what a command may see of the host | accepted |
| [0014](0014-verb-rules.md) | Verb rules | accepted |
| [0015](0015-join-device-and-runner.md) | Join a device or a runner: `pasteless join`, and the name of the socket of the requesters | accepted (0048 removes the ID of the invite) |
| [0016](0016-advice-command.md) | The advice command | accepted |
| [0017](0017-advisors.md) | Advisors | accepted |
| [0018](0018-auto-acceptable.md) | The auto-accept check: `auto_acceptable` and `blockers` | accepted |
| [0019](0019-every-runner-has-an-advice-command.md) | Every runner runs an advice command; the policy has no field `advisor` | accepted |
| [0020](0020-advice-and-the-record.md) | Advice, and what the history record keeps about it | accepted |
| [0021](0021-advisors-in-the-relay.md) | Advisors in the relay: a role, a socket, two frames, and no queue | accepted (0049 replaces the socket) |
| [0022](0022-no-diff-in-version-0.md) | No diff in version 0 | accepted |
| [0023](0023-no-history-for-the-advice-command-in-version-0.md) | No history for the advice command in version 0 | accepted |
| [0024](0024-advice-command-and-advisor.md) | Names: the advice command and the advisor | accepted |
| [0025](0025-the-tui.md) | The approval TUI | accepted |
| [0026](0026-the-agent-says-why.md) | The agent says why: `--why` | accepted |
| [0027](0027-follow-strong-advice.md) | Follow strong advice: levels 0 to 3 for each runner | accepted |
| [0028](0028-go-version-and-build.md) | The Go version, and how the programs are built | accepted |
| [0029](0029-secrets-exposure-and-output-check.md) | Secret files: what the request shows, and the check of the output | accepted (0056 replaces the values in the output, and does not withhold it) |
| [0030](0030-audit-log.md) | The audit log | accepted |
| [0031](0031-output-scanner.md) | The output scanner: a copy of the engine of gitleaks | accepted |
| [0032](0032-read-mode-overlay.md) | The layer that `read` mode discards, and the probe | accepted |
| [0033](0033-distribution-deb.md) | Distribution: a .deb file on the release | accepted |
| [0034](0034-apt-repository.md) | An apt repository on GitHub Pages | accepted |
| [0035](0035-apt-publish-without-approval.md) | The apt repository publishes on each release, with no approval | accepted |
| [0036](0036-runner-working-directory-file.md) | The runner records its working directory in its state directory | accepted |
| [0037](0037-generated-environment-names.md) | A new environment gets a generated name, not the directory | superseded by 0048 |
| [0038](0038-runner-label.md) | A runner has an optional label in the organization keyring | accepted (0048 renames `label` to `name` and adds rules) |
| [0039](0039-environment-id.md) | The identity of an environment is its environment ID | accepted (0048 sets the ID) |
| [0040](0040-distribution-rpm.md) | Distribution: an .rpm file on the release | accepted |
| [0041](0041-dnf-repository.md) | A dnf repository on GitHub Pages | accepted |
| [0042](0042-post-quantum-algorithms.md) | Post-quantum algorithms: ML-KEM for encryption, ML-DSA for signatures | accepted |
| [0043](0043-network-exposure.md) | Network exposure: a command has no network by default | accepted |
| [0044](0044-advisors-are-the-only-advice.md) | Advisors are the only way to get advice | accepted |
| [0045](0045-requester-keys-do-not-expire.md) | Requester keys do not expire | accepted |
| [0046](0046-challenge-and-login.md) | The challenge and the login | accepted |
| [0047](0047-join-replaces-the-keyring.md) | `pasteless join` replaces the keyring of a machine | accepted |
| [0048](0048-environment-id-is-the-runner-key.md) | The environment ID is the key ID of its runner | accepted |
| [0049](0049-one-tcp-endpoint-for-the-relay.md) | One TCP endpoint for the relay | accepted |
| [0050](0050-public-relay.md) | The relay is a public package | accepted |
| [0051](0051-flood-limits-at-the-relay.md) | Limits against a flood at the relay | accepted |
| [0052](0052-invite-names-the-organization.md) | The invite names the organization to connect to | accepted |
| [0053](0053-one-connection-for-each-organization.md) | One connection for each organization | accepted (0054 changes the connections of a runner and an advisor) |
| [0054](0054-transport-to-a-server.md) | The transport to a server | accepted (0055 changes the connections of a runner and an advisor) |
| [0055](0055-one-relay-for-runner-and-advisor.md) | A runner and an advisor use one relay | accepted |
| [0056](0056-redact-exposed-values.md) | The output check replaces the values of exposed files | accepted |
| [0057](0057-approvers-read-the-output.md) | The approvers read the output that the agent got | accepted |
| [0058](0058-live-output.md) | The deciders see the output while the command runs | accepted |
| [0059](0059-relay-hooks-for-a-server.md) | Hooks of the relay for a server | accepted |
| [0060](0060-claim-an-organization-on-a-server.md) | Claim an organization on a server | accepted |
| [0061](0061-count-and-block-requests.md) | The relay counts requests and can be blocked | accepted |
| [0062](0062-removed-keys-have-no-authority.md) | A removed key has no authority | accepted |
| [0063](0063-proposals-for-keyring-changes.md) | Proposals: a server suggests changes of a keyring | accepted |
| [0064](0064-routes-decides-for-each-key.md) | `Routes` decides for each key | accepted |
| [0065](0065-a-key-proves-that-it-joins-a-keyring.md) | A key proves that it joins a keyring | accepted |
| [0066](0066-the-admin-names-a-member.md) | The admin names a member | accepted |
| [0067](0067-a-proposal-creates-an-organization.md) | A proposal creates an organization | accepted |
| [0068](0068-a-member-counts-when-the-user-lists-the-organization.md) | A member counts when the user lists the organization | accepted |
