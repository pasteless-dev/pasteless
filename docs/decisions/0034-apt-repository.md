# 0034. An apt repository on GitHub Pages
Status: accepted
Date: 2026-12-02

## Context
ADR 0033 gives a `.deb` file on each release. It says that a Debian repository does not
come now, and it lists a signed apt repository as an open question. After `v0.1.0`
the testers asked for a repository, to get the updates with `apt upgrade`. This ADR
answers that question and replaces the sentence "A Debian repository does not come
now" of ADR 0033.

## Decision
- **A separate public repository** holds the apt repository. It has no program code. It
  has one workflow, the public key and a README. The README tells a tester how to set
  up apt.
- **GitHub Pages serves it at `https://apt.pasteless.dev/`.** A `CNAME` record points
  the name at Pages. The testers write this URL in their configuration, so the host
  can change with no work for them.
- **The workflow** takes the `.deb` files from the releases of `pasteless`, checks
  them against `SHA256SUMS`, builds a flat repository with `apt-ftparchive`, signs it,
  and deploys it with the Pages action. No built file goes into git, and there is no
  `gh-pages` branch.
- **The signing key** is for this purpose only, and it expires. The private key is an
  Actions secret of the apt repository, in an environment that needs the approval of
  the owner. The `pasteless` repository has no signing key.

## Consequences
- Cost: one repository with one workflow, and one key to keep. Nothing is added to
  `go.mod`.
- The key is the main risk. A person who has it can sign a package that the `apt` of
  the testers accepts. When the key expires, each tester must install the new one.
- The signature covers the index, and the index holds the SHA-256 of each package, so
  a host or a proxy cannot change a package without detection.
- Rejected: the `.deb` files in git (about 12 MB more in the history for each release);
  a reverse proxy (a server to run, with the bandwidth of every download); the
  `github.io` URL (a move would break the configuration of each tester).

## Open questions
- The validity of the key, and who keeps a copy for recovery.
- The releases that the index lists: all, or the newest few.

Docs updated: none. `docs/design.md` has no section about installation yet.
