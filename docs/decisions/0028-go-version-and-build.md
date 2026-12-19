# 0028. The Go version, and how the programs are built
Status: accepted
Date: 2026-12-01

## Context
ADR 0001 asked if a minimum of Go 1.26 is acceptable to users who build from source.
`go.mod` said `go 1.26.3`. That line is the version that the toolchain wrote when it
updated the dependencies, not a decision. Four facts decide the question:

- The dependencies need Go 1.26.0: `golang.org/x/crypto`, `x/sys`, `x/term`, `x/text`
  and `mvdan.cc/sh/v3`. Our code needs less, but we cannot go below them without older
  versions of the dependencies.
- Go 1.21 and newer download the toolchain that `go.mod` names (`GOTOOLCHAIN=auto`, the
  default). A Go 1.21.13 built the repository in a test on 2026-12-01: it fetched 1.26.0.
  Go 1.20 and older cannot read the line `go 1.26.0`.
- The default build is not static. It links libc, because `net` and `os/user` use cgo.
  With `CGO_ENABLED=0`, the Linux binary is static (`ldd`: "not a dynamic executable").
  ADR 0001 promises static binaries for sandboxes.
- The programs compile for Linux and macOS. The relay does not compile for Windows
  (`Setsid`, `umask`).

## Decision
- `go.mod` has `go 1.26.0`: the minimum to build. It also has `toolchain go1.26.3`: the
  version that CI and the releases use. A source build with Go 1.26.0 to 1.26.2 works. A
  Go 1.21 or newer with the automatic toolchain works too.
- Raise the line `go` only when a dependency needs it, and say so in the commit.
- A release is built with `CGO_ENABLED=0 go build -trimpath`. A build with cgo is for
  development. The documentation says `CGO_ENABLED=0 go install ...` for a user who
  installs from source.
- The supported targets are `linux/amd64`, `linux/arm64`, `darwin/amd64` and
  `darwin/arm64`. CI builds each of them with `CGO_ENABLED=0`, and it builds and tests
  with the minimum version. Windows is not supported.
- The sandbox of the runner (`bwrap`) is Linux only. On macOS, `couldyou` and the
  approval UI compile and are meant to run, and the runner has no sandbox there.
  `[unverified: the programs run on macOS, checked 2026-12-01]`

## Consequences
- CI has a job that builds and tests with Go 1.26.0, and a job that builds the four
  targets. A change that needs a newer Go, or a system call that one platform lacks,
  fails there. One such change was found by this work: `SOCK_CLOEXEC` does not exist on
  macOS, and the advice command used it.
- A user who installs from source needs network access for the first build with an old
  Go, to download the toolchain.
- `go mod tidy` must be clean (CI checks it). The commit of the TUI failed this check
  because `termenv` should have been a direct dependency.

## Open questions
- Does the runner work on macOS without a sandbox, and should it refuse to start there?
  Design 3.5 says that the runner needs a sandbox. This is the same question as the
  paths on macOS (ADR 0010).

Docs updated: none. `docs/design.md` says nothing about the language. ADR 0001 has a note.

Note (2026-12-04): ADR 0042 raises the minimum to Go 1.27.0 (`go 1.27.0` in `go.mod`, with `toolchain go1.27.4`), because `crypto/mldsa` is new in Go 1.27. The job `minimum` of CI uses 1.27.0.

Note (2026-12-19): the job `macos` of CI runs the tests of `couldyou` and of the packages that it imports, on macOS with arm64. It passes. Two tests skip there: they trust the certificate of a TLS server through `SSL_CERT_FILE`, which only Linux reads. The tests do not run the binary, and `darwin/amd64` has no test at run time. The approval UI and the runner stay unchecked on macOS, so the tag `[unverified]` of the decision stays for them.
