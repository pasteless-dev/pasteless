# 0004. Review expiry: 60 minutes, runner clock only
Status: accepted
Date: 2026-11-27

## Context
Design question 7.3. A review that waits too long may show a stale state.

## Decision
A review expires after 60 minutes, measured by the clock of the runner only.
After that, the runner signs a new review of the same request. Clocks of
devices and requesters do not matter.

## Consequences
- No clock agreement is needed between machines.
- A user who comes back after an hour sees a fresh review.

Docs updated: none yet (`design.md` 7.3 keeps the recommendation).
