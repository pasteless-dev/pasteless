# 0057. The approvers read the output that the agent got
Status: accepted
Date: 2026-12-16

## Context
After a run, the approval UI shows nothing about the request. The approver
does not see the exit code, and does not see the output, and so does not know
what the agent got. Two things cause this:
- The runner seals each output for the requester only (design 5.2).
- The runner writes the history record to a file and does not send it. The
  record has `output_bytes` and no reference to the output.

The output that the agent gets is the output after the check of ADR 0056
and the scanner of ADR 0031. If the approver could read it, the approver
would see what the agent sees, `[REDACTED]` included.

## Decision
- **One sealed blob for the requester and the devices of the deciders.** The
  runner seals each output stream for the requester and for all the devices
  of each user that has a device in `decided_by` of the record. A user who
  approves on a phone can then read the output on a laptop. The runner reads
  the devices from the user keyring. It keeps one blob for each stream. The
  status and the record name the same blob. Thus the approver reads the same
  bytes as the agent: the runner cannot send a different text to each.
- **The record names the output.** The record has two new fields, `stdout`
  and `stderr`. Each one is a reference like the one in the status: the
  hash of the blob and the number of bytes, or `null` when the stream is
  empty. They are `null` when the status is not `done`. `output_bytes` stays
  the sum of the two sizes.
- **The runner sends the record to these devices.** When the runner settles a
  request that has a decider, it seals the record for the same devices as the
  output, and sends it as a frame, as it sends a review. The relay routes it
  by `to`. A device that is not connected misses the record, and the runner
  does not send it again. A request that has no decider, for example one that
  the runner rejected, sends no record. The file of the runner does not
  change.
- **The device checks the record and reads the output.** The device opens the
  record with its device key. It checks that the runner key of the
  environment signed it, that it names the organization of the device, and
  that the device is a recipient. It asks for each blob with the question
  `get` (design 4.6), opens it, and checks that the hash of the blob is the
  hash in the record.
- **The other readers of the record learn nothing new.** The reference has a
  hash and a size. A reader that is not one of these devices cannot open the
  blob.
- **What does not change.** The output is still redacted before it is sealed.
  The status for the requester, the limits on the output and the status
  `withheld` do not change.

## Consequences
- The approver sees the result and what the agent got, and does not need to
  ask the agent.
- A device of a user that decided can read the output. Before, a device could
  read the command and the facts, and no output. An output can hold more
  sensitive text than a command. The policy does not control this, and a user
  that approves a request accepts it for all their devices.
- A device of a user that did not decide cannot read the output. The advisor
  is not a recipient of the blob, so it cannot read it either. This is the
  cryptography, not a missing feature. To let the advisor read outputs, the
  runner would have to seal for its key: that needs a new ADR.
- A blob has one key wrap for each recipient, so it grows a little for each
  device. A user with many devices makes a larger blob.
- A device that the user adds after the run cannot read the output, because
  the blob is already sealed.
- A device that is offline when the request settles never gets the record.
  Sending the history to all its readers, and to devices that connect later,
  stays open (the todo).
- The record grows by two references. A client that reads old records sees
  `null` for the new fields.
- The format of the record changes. The wire protocol is not stable before
  version 1, so this needs no rule for compatibility.

Docs updated: `docs/design.md` sections 4.5 (the table of the messages), 4.7
(the field of the record), 5.2 (the table of the keys), 6.9 and the approval
UI; the todo.
