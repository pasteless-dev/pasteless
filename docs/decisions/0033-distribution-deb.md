# 0033. Distribution: a .deb file on the release
Status: accepted
Date: 2026-12-02

## Context
The testers of version 0 use Debian.

- `pasteless` runs on a host with `bwrap`. `couldyou` runs in the sandbox of an agent,
  where there is no root, no `bwrap` and a restricted network. Both are static
  binaries (ADR 0028).
- The names are reserved with empty placeholders (version 0.0.1, no code, no license):
  `pasteless` and `couldyou` on PyPI, `couldyou` and `@pasteless.dev/pasteless` on npm.
  npm refuses `pasteless` without a scope: the name is too close to `caseless`.
- The license of the code is not chosen. The decision waits for the feedback of users.

## Decision
- **The first channel is a `.deb` file** for each architecture (`amd64` and `arm64`).
  The script `packaging/build-deb.sh` builds it. The workflow `release.yml` runs on a
  tag `vX.Y.Z`. It checks that CI passed on the commit, builds both files, and creates
  a GitHub pre-release with the files and a `SHA256SUMS` file. The user installs a file
  with `apt install ./FILE.deb`. There is no apt repository.
- **One package, `pasteless`,** with `/usr/bin/pasteless` and `/usr/bin/couldyou`. The
  runner never comes without the client, so the user can mount the `couldyou` of the
  package in a sandbox. The package has `Depends: bubblewrap`.
- **The binaries are the static build of ADR 0028** (`CGO_ENABLED=0 go build -trimpath`).
- **The terms are those of a pre-release.** The file `packaging/copyright` gives the
  right to evaluate the programs, and no other right. The package adds the licenses
  of the modules that are in the programs, and the license of Go. The binary
  distribution of BSD code needs these notices. The terms change when the license is
  chosen.
- **PyPI and npm come later,** with the same binaries. `couldyou` has the client
  only. `pasteless` has both binaries, in one directory. Nothing is published there now
  except the placeholders.
- **A Debian repository does not come now.** If it comes, it is a separate repository
  that takes the `.deb` from the release and holds the signing key.

## Consequences
- Cost: one script of about 40 lines, one workflow of about 50 lines, one file of terms,
  and `dpkg-deb`, which every
  Debian system has. Nothing is added to `go.mod`.
- Rejected: an apt repository now (a long-lived signing key, hosting, and a root
  install for a test phase); `debhelper`, `nfpm` or `fpm` (a framework or a dependency
  for two files and a control file); PyPI or npm first (the testers use Debian);
  `curl | sh` (it hides what runs).
- The file is not signed. A person who can change the release can change the file. The
  release notes give the SHA-256 of each file, and the tester checks it. A build
  attestation of GitHub would tie the file to the workflow. It is not added yet. A signed
  repository removes this weak point, and it costs a key to keep.
- The `.deb` is for Linux. It does not give `couldyou` to a macOS host.
- The version of the package is the version of the tag. The versions `0.0.1` of the
  placeholders on PyPI and npm are used, so the first release is `v0.1.0`. The client and the runner
  always have the same version.

## Open questions
- Which license? The decision waits for the feedback of the testers.
- PyPI and npm: how the packages of each platform are built, and the layout of the
  packages on npm (shared packages for the platforms, or one set for each program).
- A signed apt repository, when the number of testers grows.
- Does unprivileged `bwrap` work on a plain Debian, with the default settings of the
  kernel? `kernel.unprivileged_userns_clone` is 1 by default since Debian 11. Unprivileged `bwrap`
  0.12.0 works on Debian 13 with kernel 6.12 and no change to the settings (checked
  2026-12-15).

Docs updated: none. `docs/design.md` has no section about installation yet.

Note (2026-12-04): Each package also has the example `examples/sandbox/sandbox.sh` in `/usr/share/doc/pasteless/examples/`. It is not executable (design 3.5).
