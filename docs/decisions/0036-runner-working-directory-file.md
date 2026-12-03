# 0036. The runner records its working directory in its state directory
Status: accepted
Date: 2026-12-03

## Context
The approval UI must know where each local runner runs. For example, it can offer a
list of known directories when the user starts a new runner. Today the only record of
the working directory is the name of the environment, for example `chmd@laptop:code/b`.
This is a label for people. To read a path from it, the UI must parse the name. That
fails for a custom name such as `prod`. It also fails when the name was made on another
host.

## Decision
- When `pasteless serve` starts, it writes the file `working-directory` in its state directory. The
  file holds the absolute path of the working directory of the runner, and nothing else.
  The runner writes the file with an atomic replace, as it does for the other files
  (ADR 0010).
- The runner writes the file at each start. When an admin starts a name in another
  directory (design 2.1), the file shows the last directory.
- `Store.ListRunners` returns the content of `working-directory` for each runner. A state directory
  with no `working-directory` file gives an empty path.
- No program reads a path from the name of an environment.
- The path is a local fact. It does not go into `public.json`, into a keyring or into
  any message.

## Consequences
- A runner with a custom name has a known working directory.
- The data directory is local, so each runner in it runs on this host. The UI does not
  compare the host in the name.
- A state directory can exist before the runner starts. `pasteless join` and the
  approval UI make it, and `pasteless serve` writes the file later. A program that
  lists runners must accept a state directory with no `working-directory` file.
- The file can be wrong. A directory can be deleted, or be on a disk that is not
  mounted. A program that uses the path must check that it exists.
- The cost is one small file and about 10 lines of code. We reject two other options:
  - A field in `public.json`. This file describes the identity of the runner, and the
    path is local state.
  - A central index of runners. It repeats what the state directories say, and it can
    differ from them.
- The file shows the path to a person who can read the data directory. Reviews already
  show the same path to the approver (design 6.6).

Docs updated: `docs/design.md` (section 2.1, "An environment can move").
