# 0035. The apt repository publishes on each release, with no approval
Status: accepted
Date: 2026-12-02

## Context
ADR 0034 says that the signing key is in an environment that needs the approval of
the owner. The owner is the only developer, and the approval is a click that adds no
check: nobody else can approve. A release needs a second manual run in the apt
repository.

## Decision
- The environment `signing` has no required reviewer. Only the branch `main` can use
  the environment.
- The last step of `release.yml` starts the workflow of the apt repository. It uses
  the secret `APT_TRIGGER_TOKEN`: a fine-grained token with the permission
  "Actions: read and write" on the apt repository, and nothing else.
- This replaces the sentence about the approval in ADR 0034.

## Consequences
- A tag makes a release and updates the apt repository, with no click.
- A person who controls the account of the owner, or who can push to `main` of the apt
  repository, can make the workflow use the signing key. The approval did not stop a
  person who controls the account either. The account has two-factor authentication.
- The token can start a run and nothing else. It expires, and the renewal is a task
  of the owner. When it expires, the release still works, and the last step fails.

Docs updated: none.
