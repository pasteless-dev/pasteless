# 0058. The deciders see the output while the command runs
Status: accepted
Date: 2026-12-16

## Context
A command can run for minutes, for example an ansible run. Since ADR 0057
the approver reads the output after the run. During the run the approver
sees nothing, and cannot tell if the command works or is stuck.

The runner holds the output in memory while the command runs. The sandbox
keeps the first 8 KiB and the last 8 KiB of each stream (ADR 0012). Nothing
leaves the runner before the end.

## Decision
- **The runner sends the output so far.** While a command runs, the runner
  sends a snapshot of each stream to the devices that can read the final
  output (ADR 0057). It sends at most one snapshot every 2 seconds, and
  only when the output changed since the last one. It sends a last snapshot
  when the command ends, before the status. The snapshot is the sealed
  frame `progress`.
- **The snapshot is a whole view, not a difference.** It has the request
  id, a counter that grows with each snapshot, and the text of each stream
  with the same head, tail and omitted-bytes marker as the final output.
  The device replaces the text that it shows. A lost frame costs nothing.
- **The runner checks the snapshot as it checks the final output.** It
  replaces the values of the exposed files (ADR 0056) and runs the scanner
  (ADR 0031) on the text. It cuts the text after the last newline of each
  stream, so that the runner never shows a line that is not complete. The
  final output is not cut and not changed by this.
- **Only the deciders can read it.** The runner seals the snapshot for the
  devices of the users in `decided_by`, as it seals the record. The
  requester and the advisor are not recipients. The agent gets the output
  only in the status, as before.
- **A sealed envelope has at most 64 recipients.** This applies to the
  snapshot, and also to the output blob and the record of ADR 0057. The
  requester is always a recipient of the blob. The runner then adds the
  devices that decided, and then the other devices of the deciders, in the
  order of the keyring, until it has 64. It does not add the others. A
  device that is not added cannot read the output. The runner does not fail
  the request for this reason, and does not log an error for each frame.
- **The device shows it as a preview.** The device verifies the frame as it
  verifies a record: the runner key signs it, it names the organization
  of the device, and the device is a recipient. It ignores a frame with a
  counter that is not larger than the last one. The preview is not the
  final output: the final output can differ, because the runner checks it
  once more as a whole.
- **No new question.** The device does not ask for a snapshot. The runner
  pushes it. A device that connects during the run gets the next snapshot.
- **The executor reports the output.** The sandbox gets a callback that it
  calls every 2 seconds with a copy of the output so far. The command, the
  limits and the status do not change.

## Consequences
- The approver sees the output as it grows, and can see if a command is
  stuck. The approver cannot stop the command from the preview: this is
  not part of this ADR.
- The scanner can miss a secret that has many lines, for example a private
  key, while its last line is missing. The preview can show such a text,
  to the deciders only. The final output has the whole text, and the
  scanner then sees it. This is the cost of the preview.
- The runner seals and sends up to 16 KiB for each stream and each device
  every 2 seconds. A user with many devices makes more traffic. The relay
  forwards the frames and stores nothing.
- A device that is offline misses the snapshots. It gets the final result
  as in ADR 0057.
- A user with many devices can have a device that cannot read the output.
  The limit is the one of the protocol (`MaxRecipients`).
- The wire protocol has a new sealed type. A server that routes frames of
  the runner by `to` already forwards it. A server that filters by type
  must forward it as it forwards the record.
- The relay does not limit the rate of the frames of a device. This ADR
  does not add a limit. A limit for all frames is a general item (todo).
- The runner does more work during the run: a copy of the output, the
  value check and the scanner every 2 seconds.

Docs updated: `docs/design.md` sections 4.5 (the table and the message
`progress`), 5.2 (the table of the keys), 6.1 and 6.9; the todo.
