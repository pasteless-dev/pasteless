# 0062. A removed key has no authority
Status: accepted
Date: 2026-12-22

## Context
A message names the version of the user keyring where its signer is a member
(`user`, `signer`). A verifier looks for the key at that version. A key that the
user removed later is still in that version. Thus a verifier that checks only the
named version accepts a removed key, when the signer names an old version.

A decision already goes further (design 5.6): the device must also be in the latest
user keyring that the runner knows. A request, a new version of an organization
keyring and a new policy did not.

A verifier cannot apply this rule to every version of a chain that it checks from
version 1. A device that signed a version before its removal made a valid version,
and the removal does not change that.

## Decision
A verifier checks the latest user keyring that it knows, not only the version that the
message names. It does this for each message or version that it accepts for the first
time.

1. **A request.** The key of the requester must be in the latest version of the user
   keyring.
2. **A new version of an organization keyring.** `OrgChain.AppendNew` appends it. It
   does what `Append` does. It also needs each key that signed to be a device in the
   latest user keyring of the signer. A runner and a relay use it for each version that
   comes to a chain that they hold.
3. **A new policy.** `Holder.Accept` needs the signer to be an admin in the latest
   organization keyring, with a device in the latest user keyring of the signer, as
   rule 2. `Holder.Load` reads a policy that the runner stored, with the checks that
   the policy had when it came.
4. **`couldyou`.** It reads the organization keyring to find the key of a runner. For a
   chain that it holds in its cache, it adds each version that the relay gives with
   `AppendNew`. It asks the relay once in a run for the latest user keyring of the signer.

A verifier that checks a whole chain from version 1 (`VerifyOrgChain`) does not apply
this rule. It accepts the versions that were valid when they were signed.

The approval UI and `pasteless join` need no change. The approval UI accepts no new
version from a relay: it signs the versions of its own keyrings. `pasteless join` has no
earlier copy: it builds each chain from version 1.

## Consequences
- A removed requester, a removed device and a removed admin lose their authority at
  each verifier that knows the removal. The runner asks the relay for the latest user
  keyring when its copy is 30 seconds old (design 5.6).
- A policy that an admin signed stays valid after the admin leaves. Only a new policy
  of that admin is refused.
- A verifier with no earlier copy of a chain, for example a new runner or a relay that
  restarted, accepts a version that a removed device signed after its removal. It cannot
  tell this version from one that the device signed before. The relay and the runners that
  hold the chain refuse the version, so it reaches a new verifier only from a source that
  does not verify.
- A verifier that accepted a version before the removal keeps it. A verifier that
  gets the version after the removal refuses it, and an admin must sign it again.
- The cost is more code in each verifier: one more argument for the call that accepts
  a new version, and one lookup of the latest user keyring.

Docs updated: `docs/design.md` section 5.6.
