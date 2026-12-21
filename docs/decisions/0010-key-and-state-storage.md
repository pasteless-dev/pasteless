# 0010. Where keys and state are stored
Status: accepted
Date: 2026-11-28

## Context
Section 5.2 of the design says who makes each key and where it lives, in
general terms. Section 5.14 says that the command sandbox must hide the state
of the runners and the directory of the approval UI. The code that does the
first start (section 5.9) needs exact answers:

- which directories and files exist;
- the format of a key file;
- how a runner name becomes a directory name;
- how the code writes files without losing a key;
- which paths the command sandbox hides.

A wrong choice here can lose a key or leak it, so we decide it before we
write the code.

## Decision

### Directories
All state of Pasteless on one host is in one directory. The sandbox for
commands can then hide it with one rule.

| Directory | Default | Holds |
|---|---|---|
| Data directory | `$XDG_DATA_HOME/pasteless`, or `~/.local/share/pasteless` | Device key, keyrings, policies, state of the runners |
| Runtime directory | `$XDG_RUNTIME_DIR/pasteless` | The sockets of the relay (ADR 0008) |
| Requester directory | `$XDG_CONFIG_HOME/couldyou`, or `~/.config/couldyou` | The key of a requester. It is in the sandbox of the agent |

- A flag `--data-dir` and the variable `PASTELESS_DATA_DIR` set another data
  directory. The flag wins.
- A runner that systemd starts uses `$STATE_DIRECTORY` when `--data-dir` and
  the variable are not set. This is the variable that systemd sets for
  `StateDirectory=pasteless`.
- A runner that runs as another unix user has its own data directory. It does
  not use the directory of the first user.

### Layout of the data directory
```
device/key.json            the device key
device/lock                lock of the approval UI
self.json                  pins of the user keyring and of the personal organization
keyrings/user-<pin>.json   a chain of user keyring versions
keyrings/org-<pin>.json    a chain of organization keyring versions
policies/<org pin>/<env>.json   the newest policy of an environment
runners/<name>/key.json    the runner key
runners/<name>/lock        lock of the runner
runners/<name>/name        the exact name of the runner
runners/<name>/...         queues, diff bases and history (later ADRs)
```
`<pin>` is the pin without the `sha256:` prefix. `<name>` is the encoded name
(see below). A chain file is a JSON list of envelopes in order, from version
1. The code verifies the whole chain from its pin each time it loads the
file. The requester directory has `requester.key`, in the same format as
`key.json`.

### Key file
A key file is a JSON object that follows ADR 0005. It has these fields:

```json
{"format": "pasteless-key-v1",
 "signing": "<32 bytes of the Ed25519 seed, 64 hex digits>",
 "encryption": "<32 bytes of the X25519 key, 64 hex digits>"}
```
- The two keys are different random keys (section 5.2 of the design). One is
  not derived from the other.
- The code reads the file only with a strict reader. It refuses a file with
  another `format`.
- The public keys are not in the file. The code computes them.

### Permissions
- The data directory, `device/`, `runners/`, each runner directory and the
  requester directory have the mode 0700. A key file has the mode 0600.
- The code checks the owner and the mode before it reads a key. It refuses a
  key file or a key directory that another user owns, or that has more
  permission bits than the modes above. The error message says which path and
  which `chmod` to run. The code never changes a mode without being asked,
  because the owner of the host may have set it on purpose.
- The code makes missing directories with the mode 0700.

### Writing files
- **A key is never overwritten.** The code writes a new key file to a
  temporary file in the same directory, with the mode 0600 and the flag
  `O_EXCL`. It writes all the bytes, calls `fsync`, links the file to its
  final name (so that it fails if the name exists), removes the temporary
  name, and calls `fsync` on the directory.
- **Other files** (chains, policies, `self.json`) are written in the same way,
  but replace the old file with an atomic `rename`. A reader sees the old file
  or the new file, never half of a file.
- **Chains only grow.** The code refuses to write a chain that is shorter than
  the chain on disk, or that does not contain it as a start.
- **Locks.** A runner takes an exclusive `flock` on `runners/<name>/lock`
  before it uses the state, and holds it until it stops. It writes its process
  number in the file, so that a second runner can say "`bar` is already
  running (pid 1234)" (section 2.1 of the design). The approval UI takes a
  shared lock on `device/lock` to read, and an exclusive lock to change
  `self.json` or a chain.

### Names in paths
A runner name can have `/`, `:`, `@` and other characters, for example
`chmd@laptop:code/b`. The directory name is made like this:

1. Keep the bytes `A-Z`, `a-z`, `0-9`, `.`, `_`, `@` and `-`. Write each other
   byte as `%` and two uppercase hex digits. A name that starts with `.` has
   its first byte written as `%2E`.
2. If the result has more than 200 bytes, keep its first 150 bytes, add `-`,
   and add the first 32 hex digits of the SHA-256 hash of the exact name.
3. The file `name` has the exact name. When the code opens a directory, it
   checks that `name` is equal to the name that it looks for. If not, it stops
   with an error. This finds a collision between two names.

### What the command sandbox hides
The runner starts each command in a bwrap sandbox (section 5.14 of the
design). The sandbox hides these paths, in every mode:

- the data directory of this runner, and the default data directory of the
  user;
- the runtime directory `$XDG_RUNTIME_DIR/pasteless`;
- the requester directory `~/.config/couldyou`;
- the directory that `--data-dir`, `PASTELESS_DATA_DIR` or
  `$STATE_DIRECTORY` name.

A request can name none of these as a secret file.

### Other places for a key (later)
The code does not read a private key directly. It uses two small interfaces:
one signs bytes, and one opens an HPKE ciphertext. The file store is the
only one in version 1. An OS keyring or a hardware key can be added later
without a change to the callers (section 5.14 of the design says to keep the
device key in one of them for stronger setups).

## Consequences
- One rule hides all state from commands. A new file in the data directory is
  hidden without a change to the sandbox.
- A user can back up or move one directory. A copy of the runner directory to
  another host makes a second runner with the same key, which section 3.4
  (item 15) of the design says Pasteless cannot prevent.
- A key file has no passphrase. A person who can read the file as the user can
  use the key. This is the same as for an SSH key with no passphrase.
- The runner and the approval UI check the modes of the key files at each
  start. A backup tool that changes modes makes them stop, with a message.
- The code does not lock memory pages or clear key bytes. The key is in memory
  while the process runs.

## Open questions
- **A passphrase for the device key.** The approval UI is interactive, so it
  can ask for one. Do we want it in version 1?
- **The OS keyring and hardware keys** (the interfaces exist, the stores do
  not).
- **Other systems.** The paths are for Linux. macOS may need
  `~/Library/Application Support`. The Go function `os.UserConfigDir` gives
  `$HOME/Library/Application Support` on macOS (checked 2026-12-15).
- **File locks on network file systems.** `flock` may not work on NFS. A
  runner that uses one has no protection against a second runner.
- **Recovery.** Section 5.12 of the design describes a local reset of the
  keyring on a host. It needs a command. This ADR does not define it.

Docs updated: `docs/design.md` sections 5.2 and 5.14 point to this ADR.

Note (2026-12-03): the table had a config file. It is gone: the file had one key, and the key is gone too.

Note (2026-12-04): ADR 0042 changes the keys: the file has the seed of the ML-DSA-44 key (32 bytes) and the seed of the MLKEM768-X25519 key (32 bytes), each as 64 hex digits.

Note (2026-12-21): the sandbox also hides the whole runtime directory (`$XDG_RUNTIME_DIR` and `/run/user/UID`), not only `pasteless` in it. The directory is empty, and a request shows a path in it with `--unhide`. Design 6.3 has the reason.
