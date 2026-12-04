# 0040. Distribution: an .rpm file on the release
Status: accepted
Date: 2026-12-03

## Context
A tester uses Fedora and asks for a package. ADR 0033 gives a `.deb` file on each
release, and it says that the first channel is for Debian.

- The programs are static binaries (ADR 0028). They need no library of the host.
- The runner needs `bwrap`. The package has the name `bubblewrap` on Fedora, as on
  Debian. Fedora 44 has version 0.12.0. On 2026-12-03 we checked a Fedora 44 virtual
  machine (kernel 6.19, SELinux enforcing, default settings, normal user). The `bwrap`
  command works with no change of the settings. All the tests of the sandbox pass,
  with the layer of mode `read`. All the tests of the runner that need `bwrap` pass.
  `test/smoke.sh` passes in a real terminal. SELinux gave no denial. We tested the
  programs of the repository and not an `.rpm` file, because the file does not exist
  yet.
- The terms of the package are those of a pre-release (ADR 0033). The license of the
  code is not chosen.

## Decision
- **A second file for each release: an `.rpm` for each architecture** (`x86_64` and
  `aarch64`). The script `packaging/build-rpm.sh` builds it from the file
  `packaging/pasteless.spec` with `rpmbuild`. The workflow `release.yml` builds both
  `.rpm` files after the `.deb` files. It adds them to the release and to
  `SHA256SUMS`. The user installs a file with `sudo dnf install ./FILE.rpm`.
- **One package, `pasteless`,** with the same content as the `.deb`: `/usr/bin/pasteless`,
  `/usr/bin/couldyou` and the file of the terms in `/usr/share/doc/pasteless`. The
  package has `Requires: bubblewrap`.
- **The binaries are the static build of ADR 0028.** The script builds them with
  `go build`, and the spec file only installs them. `rpmbuild` does not compile Go.
- **The version of the package is the version of the tag,** as for the `.deb`.
- **The workflow checks that the programs in the `.rpm` are static,** as it does for
  the `.deb`. CI builds both packages on each push, so that a broken script or spec
  file fails before a tag. No job installs a package: the `.deb` has none.
- **The file is not signed.** The release notes give the SHA-256 of each file. This is
  the same weak point as in ADR 0033.
- **A dnf repository does not come in this ADR.** A repository on GitHub Pages, as in
  ADR 0034, can take the `.rpm` files from the releases. It needs its own decision,
  because it concerns a signing key.

## Consequences
- Cost: one script of about 30 lines, one spec file of about 30 lines, and a few lines
  in `release.yml`. The workflow installs `rpm` (the `rpmbuild` program) on the runner
  of Ubuntu. Nothing is added to `go.mod`.
- Rejected: `nfpm` and `fpm` (a dependency for two files, the reason of ADR 0033);
  a COPR project of Fedora now (an account, and the build happens on the servers of
  Fedora, so the file is not the one of our release); an `.rpm` that builds the
  programs from the source (it needs the Go toolchain and the network in the build,
  and the result is not the binary that we test).
- The `.rpm` is for Linux. It does not give `couldyou` to a macOS host.
- A Fedora container cannot test `bwrap`: rootless `podman` forbids the mount of
  `/proc` there. For this reason, and because the `.deb` has no install test, there is
  no install job for the `.rpm`. We installed the file in a Fedora container by hand on
  2026-12-03. It installs, pulls `bubblewrap`, and the programs start.
- The script `build-rpm.sh` repeats the code of `build-deb.sh` that makes the file of
  the terms. We do not share it before a third package needs it.

## Open questions
- A dnf repository, signed, on GitHub Pages. It can use the same key as the apt
  repository, or a second key.

Docs updated: none. `docs/design.md` has no section about installation yet.

Note (2026-12-04): Each package also has the example `examples/sandbox/sandbox.sh` in `/usr/share/doc/pasteless/examples/`. It is not executable (design 3.5).
