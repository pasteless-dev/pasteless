# 0001. Go, module path and layout
Status: accepted
Date: 2026-11-27

## Context
Pasteless v1 needs one static binary for the runner, the relay and the
approval UI (`pasteless`), and a small client for sandboxes (`couldyou`).
The protocol and its test vectors live in this public repository, and the
closed `pasteless.dev` server depends on them (never the reverse).

## Decision
- Language: Go, minimum version 1.26, for `crypto/hpke` (ADR 0002).
  Verified in the Go 1.26 release notes (https://go.dev/doc/go1.26,
  "New crypto/hpke package"), checked 2026-11-27. The Go 1.25 notes do not
  mention it. The toolchain installed on the development machine is 1.24.4.
  With `go 1.26` in `go.mod`, Go 1.21 and later download the matching
  toolchain by themselves (`GOTOOLCHAIN=auto`, the default).
- Module path: `github.com/pasteless-dev/pasteless`, from the git remote.
- Layout: `cmd/pasteless`, `cmd/couldyou`, and `internal/{protocol,keyring,
  relay,runner,approval}`, with test vectors in `testdata/vectors`.
- `protocol` and `keyring` start in `internal/`. When `pasteless.dev` needs
  them, they move to public packages in this repository, in a change that
  is its own piece of work.

## Consequences
- Static binaries; easy to install in sandboxes.
- Moving a package from `internal/` to public is a visible API commitment.

## Open questions
- Whether a minimum of Go 1.26 is acceptable to users who build from source.
- Whether the approval UI TUI library is Bubble Tea (decide at step 7).

Docs updated: none yet (`design.md` says nothing about the language).

Note (2026-12-01): ADR 0025 proposes the TUI library: Bubble Tea 1.3. The question about the minimum of Go 1.26 stays open.

Note (2026-12-01): ADR 0028 decides the minimum of Go (1.26.0, with the toolchain that the line `toolchain` names) and the build.
