# 0064. `Routes` decides for each key
Status: accepted
Date: 2026-12-25

## Context
A server that holds accounts uses the package `relay` (ADR 0050). Sometimes it must stop one
key and keep the others. For example, the owner of a device reports that it is lost. The
keyring still lists the key until a signer signs a new version. The server cannot sign it
(ADR 0059).

`Config.Routes` (ADR 0059) cannot do this. It decides for a whole user keyring: the relay calls
it with the pin of a user chain. It has no answer for one key, and none for the runners and the
advisors of an organization. A server that stops one key with `Routes` would stop the user.

## Decision
`Config.Routes` gets the key. Its type changes from `func(pin protocol.Hash) bool` to
`func(pin protocol.Hash, key protocol.SigKey) bool`. It replaces the old hook. The relay has no
second hook.

When the relay builds its index of keys, it calls `Routes` for each key that it would put in a
group. The argument `pin` is the pin of the keyring that lists the key:
- for a device or a requester, the pin of the user chain. This holds for a key that the relay
  reaches through a member of an organization too;
- for a runner or an advisor, the pin of the organization chain.

With `false`, the key is in no group. The relay keeps the chains, so that the organizations
verify. A connection of that key gets `unknown-key`, as it does now for a stopped user. With a
`nil` hook, every key routes.

A server that stops a whole user answers `false` for each key with the pin of that user. The
effect is the one of ADR 0059.

`Refresh` is unchanged. The caller calls it after it changes an answer, and it closes each
connection whose key left the index. The hook still runs while the relay holds its lock. It must
read memory only, must be fast, and must not call the relay. It must give the same answer after a
restart, so that nothing comes back.

## Consequences
- **Cost in the relay:** the call moves from the loop over the users to the loop over the keys.
  The relay calls the hook once for each key at each build of the index, while it holds its lock.
  The cost grows with the number of keys. The hook is a lookup in memory, so each call is fast.
  About 20 lines change, and the test of `Routes` changes with them.
- **One hook is enough.** The API does not grow. The new power (one key, and the keys of an
  organization) contains the old one (one user).
- **A change of the signature breaks a caller.** The only caller is the server of the same
  project. Its update is one function. The version is below 1.0, so the module has not promised
  the signature.
- A refused key does not change what the runners trust. The runners still verify the keyrings.
  A server only chooses which connections it relays, as it does with `Block` (ADR 0061).
- Rejected: a second hook `Refuse(key)` next to `Routes`. Two hooks would decide the same thing.
- Rejected: a set of refused keys in the relay. The relay would keep a state that the caller
  must set again after a restart, as it sets the chains.

Docs updated: the doc comment of `relay.Config`, and the index of the ADRs. A note in ADR 0059
points to this ADR when it is accepted.
