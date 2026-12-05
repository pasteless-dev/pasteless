> Amended by ADR 0019: the field `advisor` is removed from the policy. The
> description of `advisor` below is history.

# 0009. The policy message
Status: accepted
Date: 2026-11-28

## Context
Section 6.10 of the design says that an admin signs a policy for each
environment. It lists what the policy says, but not the fields, the rules
that connect the fields to a request, or how a local policy file narrows a
policy. The runner needs these details to accept or refuse a request and to
count approvals. The first start (section 5.9) also needs an exact default
policy for personal use.

## Decision

### The message
The payload type is `application/vnd.pasteless.policy.v1+json`. A device of
an admin signs it. It follows the rules of ADR 0005: all fields are
required.

```json
{"env": "prod",
 "version": 7,
 "signer": {"pin": "sha256:…", "version": 9},
 "org": {"pin": "sha256:…", "version": 31},
 "request": [
   {"roles": ["sre"], "modes": ["read", "write"]}],
 "approve": {
   "read":         {"roles": ["sre"], "count": 1},
   "write":        {"roles": ["sre"], "count": 1},
   "irreversible": {"roles": ["admin"], "count": 2}},
 "always_ask": ["terraform apply"],
 "history": {"roles": ["sre"], "runners": ["staging"]},
 "advisor": {"services": ["example-model-service"]}}
```

- `env` is the environment. `version` is a number from 1. The runner refuses
  a policy that has a `version` not higher than the one that it has.
- `signer` names the user keyring of the admin and the version that the
  admin knew. `org` names the organization keyring and its latest known
  version (section 4.1, rule 7 of the design). The runner checks that the
  signer is an admin in the organization keyring at the version in `org`.
- The runner must also have the organization keyring at the version in
  `org`. If it has not, it asks for it, and it refuses the policy until it
  has it.

### What each field means
- **`request`** is a list of rules. A rule has `roles` and `modes`. A
  request is allowed when one rule has a role that the user of the requester
  has, and has the mode of the request. If no rule allows the request, the
  runner answers `rejected ID (mode not allowed)`. A policy with no rules
  allows nothing.
- **`approve`** has exactly three keys: `read`, `write` and `irreversible`.
  Each key has `roles` (at least one) and `count` (1 to 16). A decision
  counts when a device of a member with one of the roles signs it. The count
  is a number of users. Two devices of the same user count as one. To
  disable a mode, leave it out of every `request` rule.
- **`always_ask`** is a list of strings, at most 256, each at most 128
  characters. They add to the built-in list of section 6.8. The runner
  defines how a string matches a command (open question).
- **`history`** says who can read the history records that the runner of
  this environment writes. `roles` are roles of members: the readers are the
  devices of these members. `runners` are environment names, or `"*"` for all
  runners of the organization. The runner of this environment always reads
  its own records. Both lists can be empty.
- **`advisor`** has `services`: the names of the model services that the
  advisor can use. An empty list means that the runner must not start an
  advisor. `"*"` means any service. The owner of the runner gives the name of
  the service of its advisor with a flag. The runner starts the advisor only
  when that name is in the list.

Roles follow the rules of ADR 0006. Lists have no duplicates, and the
roles inside a rule are sorted.

### No policy
A runner that has no policy for its environment refuses every request with
`rejected ID (no policy)`. The first start in section 5.9 signs the policy
of a personal environment before any request.

### The default policy for personal use
The user of a personal organization is its only member and has the role
`admin`. The default policy for each environment is:

```json
{"env": "<name>", "version": 1, "signer": "<the user>", "org": "<the personal organization>",
 "request": [{"roles": ["admin"], "modes": ["read", "write", "irreversible"]}],
 "approve": {
   "read":         {"roles": ["admin"], "count": 1},
   "write":        {"roles": ["admin"], "count": 1},
   "irreversible": {"roles": ["admin"], "count": 1}},
 "always_ask": [],
 "history": {"roles": ["admin"], "runners": ["*"]},
 "advisor": {"services": ["*"]}}
```

This is the policy that section 6.10 describes: all modes, one approval from
a device of the user, any advisor, and history for the devices of the user
and all runners of the personal organization.

### A local policy file narrows the policy
The owner of the host can give the runner a local policy file with a flag.
It has the same fields as a policy, with no `version`, `signer` or `org`.
The runner uses the **narrowed policy** that these rules give:

- `request`: a request must be allowed by the signed policy and by the local
  file. For each mode, the allowed roles are the roles that both allow.
- `approve`: for each mode, the roles are the roles that both lists have.
  The count is the higher of the two counts. If no role stays, the mode
  cannot be approved.
- `always_ask`: the union of both lists.
- `history`: `roles` and `runners` are the items that both lists have.
- `advisor`: `services` are the items that both lists have. `"*"` keeps all
  items of the other list.

A local file never adds a role, a mode, a reader or a service.

### Limits
- At most 64 `request` rules, 32 roles in a rule, 256 `always_ask` entries,
  256 `history.runners` and 64 `advisor.services`.
- A policy must fit in one frame of 64 KiB.

### The `join` message
This ADR does not define `join`. It has its own ADR with the invite
procedure.

## Consequences
- The runner can decide a request and count approvals with the policy and
  the keyrings only. It does not need a server.
- A policy cannot be rolled back, because the runner refuses a lower
  `version`. A lost newest policy is a problem for an admin: the next policy
  must have a higher version.
- Auto-accept is not in the policy. It is a setting of each approval UI
  (section 6.11 of the design). An automatic approval counts as one approval
  of its user.
- An advisor can use any service that its command uses. The runner cannot
  check this. The service name is a promise of the owner of the runner.

## Open questions
- **Separation of duties.** With `count` 2, can the user who sent the
  request be one of the approvers? Today the answer is yes. An option such as
  `exclude_requester` can change this.
- **Matching in `always_ask`.** A string could match the first word, the
  first words, or a pattern. The runner ADR for the verb rules must decide.
- **One policy for all environments of an organization.** Today each
  environment has its own policy. A large organization may want a default.
- **Names of the services.** Who keeps the list of the names? The names are
  free text today.
- **A test vector file for policies,** after the code exists.

Docs updated: `docs/design.md` section 6.10 points to this ADR.

Note (2026-11-28): ADR 0013 adds the field `expose` to each rule of `request`:
the kinds of exposure (`processes`, `devices`) that the roles may ask for.

Note (2026-11-29): ADR 0014 defines how an `always_ask` entry matches a
command: the words of the entry against the normalized commands, at any depth.

Note (2026-12-04): ADR 0042 changes the limit of a frame to 256 KiB, so a policy must fit in 256 KiB.

Note (2026-12-05): ADR 0043 adds the kind `network` to the field `expose` of a rule of `request`. The default policy allows it.
