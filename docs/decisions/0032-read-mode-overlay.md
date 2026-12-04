# 0032. The layer that `read` mode discards, and the probe
Status: accepted
Date: 2026-12-02

## Context
In `read` mode the sandbox mounts the file system of the host read-only. A command that writes,
even a scratch file, fails. Design 6.3 says that in `read` mode, "writes go to a temporary layer
that the runner discards". This layer is not built.

`bwrap` can make it with an overlay (`--tmp-overlay`, `--overlay-src`). The options are new in
bubblewrap 0.11.0 (2024-10-30), as the changelog of 0.12.0 says. An older `bwrap` stops with an
error when it gets an option that it does not know, so every `read` command would fail on it. The
changelog also says that overlays do not work when `bwrap` is installed setuid. They need kernel
support for overlayfs in a user namespace, too.

## Decision
- When the runner starts, it probes `bwrap` once: it runs it with the overlay options on a trivial
  command. The result stays the same until the runner stops.
- If the probe works, a `read` command runs with the temporary layer. Its writes succeed, and
  they are lost when the command ends. If the probe fails, a `read` command runs as now, with a
  read-only file system. The log says why the probe failed.
- The review fact `file system` says which case applies: `read-only`, or `read-only; writes are
  discarded`. The approver sees what runs.
- There is no minimum version of `bwrap`. The probe decides, because the version does not say
  if the layer works on this host.
- The probe is not repeated for each command. The fact of the review and the run must agree, and
  a start-time result keeps them the same.
- `write` and `irreversible` requests do not change.

## Consequences
- A `read` command that writes scratch files works, and the host does not change. The agent has
  less reason to ask for `--write`.
- Two code paths exist. The CI must run the sandbox tests with an old `bwrap` and with a new one.
- A command that succeeds in the layer can fail on the real host, where the same write is
  allowed or not. The fact tells the approver that writes are discarded.
- An agent cannot learn from a `read` command that a write was lost. A command that writes a
  result that the agent needs must use `--write`.
- The runner needs a restart to use a new `bwrap`.

## Open questions
- **The size of the layer.** `--tmp-overlay` keeps the writes in memory, and bwrap cannot size it:
  `--size` works for `--tmpfs` only, and `--overlay` needs host paths. The new `/tmp` of `read` mode
  is a tmpfs with no limit, too, so the risk is not new. A limit needs another way, for example a
  cgroup.
- **Which paths get a layer.** Only the working directory does, and `/tmp` and `/var/tmp` are
  tmpfs as before. A tool that writes its cache under `~` (for example `~/.cache`) still fails in
  `read` mode. This needs a test with real tools.
- **The verb rules.** ADR 0014 treats a write to a path as a likely write in a `read` request. With
  the layer, such a write does no harm. The rules do not change now.

Note (2026-12-02): built. The CI builds bwrap 0.6.1, 0.8.0, 0.10.0, 0.11.0 and 0.12.0 and runs all
the tests with each. 0.11.0 and 0.12.0 pass the probe. The older ones stop with `Unknown option
--overlay-src`, the runner falls back to a read-only file system, and the other tests pass. So the
sandbox works on 0.6.1, and the layer needs 0.11.0.

Note (2026-12-05): the CI builds only bwrap 0.6.1, 0.10.0 and 0.11.0, to spend fewer minutes of the
quota. The other versions passed when this ADR was built.

Docs updated: `docs/design.md` section 6.3; ADR 0012 (the open question on the version is
closed); the todo.
