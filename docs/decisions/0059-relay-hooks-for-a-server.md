# 0059. Hooks of the relay for a server
Status: accepted
Date: 2026-12-17

## Context
A server that holds accounts uses the package `relay` (ADR 0050). It needs two
things that the relay cannot do now.

- **To check the members of an organization.** `Config.AllowPin` gets only the
  pin, before the relay verifies the chain (ADR 0051). To keep an organization
  keyring only when each member has an account, the server needs the members of
  the version.
- **To stop a user.** The relay cannot forget a chain. After a user keyring is
  replaced, a device with an old key still connects to a relay that holds the old
  chain, with no upload (tested 2026-12-13). This is not a fault of safety,
  because the endpoints verify the keys. It delays the cut-off.

The relay cannot just drop the chain of a stopped user. It verifies each version
of an organization chain with the user chain of its signer, and a signer can be a
former member. A relay that restarts holds nothing, and it refuses such an
organization until a client uploads the old user chain (tested 2026-12-17).

## Decision
**1. `Config.AllowMembers`.** The field is
`func(pin protocol.Hash, version int, members []protocol.Hash) error`. A
`keyrings` frame for an organization can bring new versions. The relay adds them
to a copy of its chain (decision 3) and stops at the first version that is not
valid, as now. With a `nil` hook, the relay keeps every version. `AllowPin` stays,
because it runs before the verification (ADR 0051).

When the copy has a new valid version, the relay calls the hook with the number of
the newest version and the pins of its members, sorted. It does this after its
other checks, so `nil` also says that the relay keeps this version. When the hook
returns an error, the relay keeps none of the versions of the frame and answers
`forbidden` with the text of the error.

The relay calls the hook once for each frame, and a chain that is longer than one
frame (`protocol.MaxLine`) comes in more than one. So the hook can see a version
that the caller accepted before. The caller keeps the number and the members of
the last version that it accepted. For a version that is not newer, it returns
`nil`. For a newer version, it checks only the new members. Thus a restart does
not refuse an organization.

**2. `Config.Routes` and `Relay.Refresh()`.** `Routes` is
`func(pin protocol.Hash) bool`. When the relay builds its index of keys, it calls
`Routes` for each user chain. For `false`, the relay keeps the chain, so that the
organizations verify, but the keys of that user are in no group. Their devices get
`unknown-key`. With a `nil` hook, every user routes.

`Refresh` builds the index again and closes each connection whose key left, as a
new version does (ADR 0049). The caller calls it after it changes the answer of
`Routes`. The caller must also make `AllowPin` allow the pin of a user that it
stopped. `Routes` gives the same answer after a restart, so nothing comes back.

The relay keeps nothing on disk, so the caller stores the chains. After the hook
returns `nil`, the caller reads the organization chain and the user chain of each
signer of its new versions, with a `keyring` frame. The connection has sent
`hello` and has no proven key, so it holds one of the 64 slots of ADR 0051 while
it reads.

After a restart, the caller replays the stored chains into a new relay before it
gives the relay a client, with the user chains first. Only the caller can do it,
because no client sends the chain of a former member. It needs no new method:
`Accept` takes the connection, and a client with no key can send `keyrings` and
`keyring` frames. We tested the read and the replay (2026-12-17): a new relay got
the chains, and a device connected with no upload.

Both hooks run while the relay holds its lock. They must read memory only, must be
fast, and must not call the relay.

**3. `OrgChain.Clone()` in `keyring`.** It copies the slices of the chain and
verifies nothing. It shares the states and the map of removed keys, because
`Append` makes a new map and nobody changes a state. A copy that `NewOrgChain` and
`Append` build would verify each version again at each upload.

## Consequences
- **Cost:** about 60 lines in `relay` and `keyring`, and a test for each
  (estimates). These changes add to public packages. The server that calls the
  hooks is the only repository that needs an update. A caller that does not use
  the hooks sees no change.
- A user chain is in the relay of each organization of that user (ADR 0053). The
  caller calls `Refresh` on each of these relays.
- A caller that checks every member refuses a chain when one member left, and the
  organization has no relay until an admin signs a new version.
- The hook does not check a version that is not newer. A fork of an older version,
  signed by an admin of that time who left later, can block the real chain on a
  relay that restarted. This is as today (ADR 0008), and the replay of the real
  chain first avoids it. It is a risk to the availability, not to the safety,
  because the endpoints verify.
- Rejected: `Relay.Forget`, a method that removes a chain. A restart brings the
  chain back, and the relay cannot verify the old versions of an organization
  without it.
- Rejected: to keep the earlier versions of a refused frame. The newest of them
  becomes the state that the relay indexes, and the hook has not checked it.
- Rejected: a call of `AllowMembers` for each version of a frame. A later version
  can replace a version, for example when it removes a member that has no account.
  The relay would refuse the first version, and the admin could not upload the
  chain.

Docs updated: the index of the ADRs and `docs/todo.md`. `docs/design.md` 2.4 and
the package comment of `relay`.

Note (2026-12-26): ADR 0064 changes `Config.Routes`. It gets the key: `func(pin protocol.Hash, key protocol.SigKey) bool`. The relay calls it for each key that it would put in a group, with the pin of the keyring that lists the key. A server that stops a whole user answers `false` for each key with the pin of that user. The rest of this ADR is valid.
