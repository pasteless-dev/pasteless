# 0041. A dnf repository on GitHub Pages
Status: proposed
Date: 2026-12-03

## Context
ADR 0040 gives an `.rpm` file on each release. A Fedora tester must download each new
file by hand. ADR 0034 and ADR 0035 solved this for Debian with an apt repository on
GitHub Pages. A Pages site has one custom domain, and `apt.pasteless.dev` is taken.

## Decision
- **Do as ADR 0034 and ADR 0035,** with a dnf repository: the workflow takes the `.rpm`
  files from the releases, checks them against `SHA256SUMS`, builds the index, signs
  it and deploys it. The release workflow of `pasteless` starts it.
- **A separate public repository `rpm`,** served at `https://rpm.pasteless.dev/`.
- **A second signing key,** for this repository only. It expires after two years, as
  the apt key does. The owner keeps a copy in a password store, with the revocation
  certificate. A leak of one key does not break the other repository.
- **The metadata is signed, and the packages are not.** The metadata has the SHA-256 of
  each package, so a change of a package is detected. The repository file sets
  `repo_gpgcheck=1` and `gpgcheck=0`.

## Consequences
- A person who has the key can sign metadata that the `dnf` of the testers accepts.
- There is no package that renews the key, as `pasteless-keyring` does for apt. When the
  key changes, each tester imports it again.
- Rejected: a subpath of the apt site (the name `apt` is wrong for Fedora, and one bad
  run breaks both repositories); the key of apt (one leak breaks both).

## Open questions
- The releases that the index lists: all, or the newest few.

Docs updated: none.
