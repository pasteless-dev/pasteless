# 0030. The audit log
Status: proposed
Date: 2026-12-01

## Context
Design 6.12 says that the runner writes each step of a request to syslog, with the tag
`pasteless`. The code wrote only a few lines of its own state to the standard error. The
history records (design 6.9) are the other log: they are signed, they are sealed for their readers,
and the runner writes one only when a request is settled. An administrator also needs a plain
log that the tools of the host can read: a line for each step, as it happens, with no key.

## Decision
- The runner writes one line for each step of a request, in the form `key=value`. A value that
  has a space, a quote, or a control character is in quotes, with the escapes of Go. So a command
  of an agent cannot make a second line or a second field.
- The steps are the events:

| Event | When | The fields |
|---|---|---|
| `start` | The runner is ready. | `env`, the key of the runner, the pin and the version of the organization keyring, the version of the policy, the advice command. |
| `request` | The runner accepts a request for the first time. A request that it sent again is not logged again. | `env`, `id`, the hash of the request, the key of the requester, the pin of the user, `mode`, `command`, `secrets` and `expose` (the names that the request gives). |
| `review` | The runner signs a review. | `env`, `id`, the hash of the review and of the request, the number of approvers, all the facts, `auto_acceptable`, `blockers`, the advice (`accept strong`, the judgment of the mode, the origin, the name) or `none`, and when the review expires. |
| `decision` | A decision comes to the runner, valid or not. | `env`, what the runner did (`result`: `approved`, `declined`, `counted: …`, or `ignored: …` with the reason), and, when the decision is readable: `kind`, the hash that it names, the key of the device, the pin of the user and the versions of the keyrings that it names. |
| `status` | A request has its final status. | `env`, `id`, the hash of the request, `status`, `exit`, `reason`, `flags`, `output_bytes`. |

- The log has what the runner can verify, and nothing that a device only says. So it has no
  output of a command, no `why` (the text of the agent), and no time that a device wrote in a
  decision. The time of a line is the time of the runner, and syslog adds it.
- The destination is `--audit-log`: `syslog`, `stderr`, `file:PATH`, or `off`. With no value,
  the runner uses syslog, and when the machine has none, it uses the standard error and says so.
  An explicit `syslog` that does not work is an error. A file has the mode 0600.
- Syslog gets the facility `authpriv` and the level `info`, with the tag `pasteless`. A line for
  syslog has no time and no level of its own. A line for the standard error or a file has the time.

## Consequences
- An administrator can follow a request with `journalctl -t pasteless`, or with `grep` on the
  file, and can find its steps by `id`.
- A decision that was ignored is in the log with the reason. This shows an attempt that the
  runner refused, for example a device that was removed.
- The log is for people and for the tools of the host. It is not signed, and anybody who can
  write to syslog can add a line. The records of the history are the signed evidence (design 6.9).
- The log has the command, so it can have a secret that the agent put in the command. This is
  also true of the history. The runner does not remove it.
- The line of a review has all the facts, so it is long.

## Open questions
- **The length of a line.** A syslog daemon can cut a long line. The line of a review has all
  the facts, and the full review is in the history and in the signed message.
  `[unverified: the limit of a line in rsyslog and in journald, checked 2026-12-01]`
- **Other steps.** The start of the command, the keyring and policy changes, and the moment of
  a relay connection are not logged.
- **A log that is not private.** The command can hold a credential. A later version can
  hide the secrets that the runner knows from the line.

Docs updated: `docs/design.md` section 6.12; the todo.
