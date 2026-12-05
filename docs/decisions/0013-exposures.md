# 0013. Exposures: what a command may see of the host
Status: accepted
Date: 2026-11-28

## Context
The sandbox of a command (ADR 0012, design 5.14 and 6.3) hides parts of the
host: the processes of the host (a new pid namespace), the devices (a minimal
`/dev`) and the secret files (design 6.4). Secrets have a way to be shown:
the request names them, and the review shows them.

Other parts have no such way. An agent that debugs a machine under memory
pressure must see the list of processes. An agent that checks a disk must
open the device. Pasteless exists to let the agent help with such problems,
so a command must be able to ask for these parts.

We checked on 2026-11-28, on Linux 6.12 with bubblewrap 0.12.0 and
`kernel.yama.ptrace_scope` = 0:

- In a sandbox with no pid namespace, `ps` shows all 519 processes of the
  host, with their memory use.
- The same sandbox cannot read `/proc/PID/environ` or `/proc/PID/maps` of
  another process of the same user. The user namespace of bwrap refuses this.
  `/proc/PID/cmdline` is readable.
- A sandbox with no pid namespace can send signals to every process of the
  same user. That includes the approval UI and the runner.
- In the sandbox with the pid namespace, `journalctl` and `/var/log` work:
  the kernel still counts the groups of the user (`adm`, `systemd-journal`).

## Decision

### The field `expose`
A request, a review and a history record get the field `expose`. It is a
list of exposures, sorted and with no duplicate (ADR 0005), with at most 8
entries. An empty list means that the command gets the default sandbox. An
exposure is one of:

| Exposure | What the command gets |
|---|---|
| `processes` | It sees all processes of the host, with `ps` or `/proc`. The runner starts it with no pid namespace |
| `device:/dev/NAME` | It can open this one device. The path starts with `/dev/`, has at most 256 bytes, and has no `..` and no control character |

- `couldyou --expose WHAT` adds an exposure. The option can repeat:
  `couldyou --expose processes ps aux --sort=-rss`.
- The runner refuses a name that is not in this table: `rejected ID (unknown
  exposure)`. It refuses a `device:` path that is not a device node of the
  host: `rejected ID (device not found)`. It resolves links first.
- The exposure does not give more than the table says. `processes` does not
  show the memory or the environment of other processes (see Context), and
  does not show the files of the sandbox of another command.

### What the user and the advisor see
- The review has the field `expose`. The approval UI shows it with the secrets,
  in the same block, in plain words: "exposes: host processes (the command
  can see and signal all your processes)", or "exposes: device /dev/sda".
- The facts of the group `enforcement` say it too (design 6.6).
- The advisor gets the request with `expose` as a field of its own. It must
  judge the command with the exposure in view (design 6.7).
- The history record has `expose`, so that the history shows which requests
  needed an exposure.

### Eligibility for auto-accept
- **`processes` follows the same rule as secrets** (design 6.4). It does not
  stop auto-accept. The advisor judges. If the advisor strongly accepts a
  command that names its exposure, this is a better sign than a strong accept
  of a command that has none.
- **`device:` makes the review not eligible.** The reason is "exposes a
  device". Reason: a device that the user can read, such as a disk, shows
  every file on it, also the files that the sandbox hides (design 6.4). The
  advisor cannot judge this from the text of a command. See the first open
  question.

### Rules for signals
`processes` lets a command send signals to every process of the user, also in
mode `read`. The verb rules of the runner (design 6.3) close this for a
command that names its verbs:

- `kill`, `pkill`, `killall` and `skill` are writes. A `read` request with
  one of them gets `rejected ID (declared read, but kill writes)`. This holds
  for all requests: the rule does not depend on the exposure.
- `systemctl` and `service` are classified by the subcommand: `status`,
  `show`, `list-units` and the like read, `stop`, `restart`, `kill` and the
  like write.
- A command that the rules cannot classify (`eval`, `bash -c "$(...)"`) is
  not eligible (design 6.8). An approval UI then does not auto-accept it.

The list of the verbs is written in the hardening step.

### The policy
Each rule of `request` in the policy gets the field `expose`: a list of the
kinds that the roles of the rule may ask for, with the modes of the rule.
The kinds are `processes` and `devices` (any `device:` path).

```json
"request": [
  {"roles": ["sre"], "modes": ["read", "write"], "expose": ["processes"]},
  {"roles": ["admin"], "modes": ["read", "write", "irreversible"],
   "expose": ["devices", "processes"]}]
```

- A request is allowed when one rule has a role of the user, has the mode of
  the request, and has every kind of exposure of the request. If not, the
  runner answers `rejected ID (exposure not allowed)`. A request with no
  exposure does not look at `expose`.
- A local policy file (ADR 0009) can only narrow: for each rule, the list of
  kinds is the intersection of both lists.
- The default policy for personal use allows both kinds.
- This changes the format of ADR 0009. Nothing exists in the field yet, so the
  field is required, and the test vectors change.

### How the runner enforces it
- **No exposure.** The sandbox is as in ADR 0012.
- **`processes`.** The runner does not start a pid namespace, and does not
  mount a new `/proc`: the command sees the `/proc` of the host through the
  bind of the root. The fact says so.
- **`device:PATH`.** The runner binds this device node into the sandbox with
  `--dev-bind PATH PATH`. The file permissions of the host still apply: the
  command can open the device only when the unix user of the runner can.
- **Ending a command.** With no pid namespace, killing bwrap does not end every
  process of the command. The runner makes itself the sub-reaper of its
  children (`PR_SET_CHILD_SUBREAPER`). At the end or at the time limit, it
  kills the descendants of the command, found from `/proc`, until none
  remains. The runner does this for every command, so that there is one
  code path.

### Alternative that we reject: a default on the runner
We considered a flag of `pasteless serve` that shows the exposure to every
command of the runner. We reject it:

- It widens what the signed policy allows. A local setting can only narrow
  (ADR 0009).
- The request then does not say what it needs. The review, the advisor and
  the history cannot tell "needed" from "always shown".
- The danger is quiet: a `read` command that can signal every process.
- The wish behind it is fewer approvals. Auto-accept of `processes` (above)
  gives this, and the exposure stays in each request.

## Consequences
- A debugging agent can see processes and open devices. The user sees each
  time that it did, in the review and in the history.
- The protocol changes: `expose` in `request`, `review` and `record`, and in
  the rules of the policy. The test vectors change. `couldyou` gets
  `--expose`. The sandbox gets the field `Expose` in `Spec`.
- The runner needs the code for a command with no pid namespace, and a
  sub-reaper. This is more work than the default sandbox.
- A command with `processes` can read the command line of every process of
  the user. Command lines can hold secrets, for example `--password=...`.
  The review says so.
- The request limit for the number of exposures (8) is a first choice.

## Open questions
- **`device:` and auto-accept (to reconsider).** We exclude devices from
  auto-accept because a readable block device shows every file on it, also the
  hidden ones. This blocks the useful cases `smartctl` and `nvme smart-log`,
  which only read the health of a disk. Options: a policy per device that the
  admin marks as safe to auto-accept; a list of read-only commands that are
  safe with a device; or auto-accept for char devices only. Decide with real
  use.
- **Signals in mode `read`.** A seccomp filter that blocks `kill`, `tkill`,
  `tgkill` and `pidfd_send_signal` for a `read` request would close the gap
  that the verb rules leave (a command that hides its verbs). It also stops
  `timeout 5 cmd` from killing its child. Is the gap serious enough?
- **Sub-reaper (closed 2026-12-05).** The scan of `/proc` is enough, and a
  cgroup is not needed. The runner sets `PR_SET_CHILD_SUBREAPER` when a command
  has the exposure `processes`. At the timeout and at the end of the command,
  it kills the descendants of the sandbox and every child that started after the
  command did, and removes their zombies. This is right because a runner runs
  one command at a time.
- **More exposures.** Candidates: the network namespace of the host (already
  open), the journal of the system (works now), the sockets of a container
  runtime. Add each with its own review text.
- **`/proc/PID/cmdline`.** Should the review show a count of the processes, or
  a warning only?

Docs updated: `docs/design.md` sections 4.7, 4.11, 6.3, 6.6, 6.7, 6.8 and a
new open question 7.19; `docs/decisions/0009-policy-message.md` and
`docs/decisions/0005-message-schema-details.md` have a note.

Notes after acceptance (2026-11-28), from the code:
- `Narrow` makes the narrowed rules from each pair of rules (one signed, one
  local): the roles, the modes and the kinds that both have. A role must be in
  a rule of both lists, as before.
- `couldyou` sorts and de-duplicates `--expose`, and refuses a wrong exposure
  before it sends anything.

Note (2026-12-05): ADR 0043 adds the exposure `network`. A command has no network unless its request has it.
