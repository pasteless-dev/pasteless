# 0053. One connection for each organization
Status: proposed
Date: 2026-12-11

## Context
A server keeps one relay for each organization, and the relays share no state.
A connection to a server then serves one organization. A local relay serves all
the organizations of its host (ADR 0049).

A device that belongs to several organizations needs one connection for each of
them. A requester can also need several: an agent on a laptop, with no
container, can run commands on servers of a personal organization and of a
company. The user keyring lists the organizations in `orgs`, at most 64, the
personal organization included (design 5.9).

## Decision
- **A connection to a server is for one organization.** The client names the
  pin of that organization when it connects. A connection to a local relay names
  none. How the pin travels is a question of the transport.
- **The approval UI opens one connection for each organization in `orgs`.** It
  opens or closes a connection when a new version of the user keyring changes
  `orgs`. A connection uploads only what its relay needs: the user keyring and
  the keyring of its organization. A decision goes back on the connection of its
  review.
- **The connections are independent.** When one fails, the UI shows a line that
  names the organization, and the other connections go on.
- **A runner and an advisor open one connection**, to the organization that
  they serve (`org.json`, ADR 0012). This does not change.
- **`couldyou` opens one connection for a request.** Without `--on`, it connects
  to the organization in `connect` of `requester.json` (ADR 0052). With `--on`,
  it finds the organization of the environment in the keyrings that it keeps on
  disk. If none has it, `couldyou` gets the keyrings of all the organizations,
  one connection at a time, and keeps them. If no organization has the
  environment, or a name matches several, it stops with an error (design 4.11).
  `couldyou --environments` connects to each organization.
- **`pasteless join` connects** to `connect` for a device or a requester, and to
  `pin` for the other kinds (ADR 0052).

## Consequences
- Cost: the approval UI keeps up to 64 connections, and each review knows its
  connection. `relaynet.Connect` takes the pin of an organization, and the local
  transport ignores it.
- A requester can reach every organization of its user. Its key is in the user
  keyring, so the keyring already gave it this right. The limit by `connect` was
  never a security rule. A policy limits what a user can do. It does not limit
  one requester of that user. Confining an agent to one organization is not
  possible yet.
- The first request to an unknown environment can need up to 64 connections. The
  kept keyrings make later requests need one. A kept keyring can be old: if a
  runner left, the relay refuses the request, and `couldyou` stops with an error.
- Rejected: one connection that serves many organizations. The relay would route
  between its groups, and a flood in one organization would reach the others.
- Rejected: a requester that belongs to one organization. An agent outside a
  container needs servers of several organizations.
- Rejected: `couldyou` connects to every organization for each request. The kept
  keyrings find the relay with one connection.

## Open questions
- **Which address is a server.** The client must know that an address needs a
  pin. This belongs to the ADR for `pasteless login` and the transport.

Docs updated: `docs/design.md` sections 4.9 and 4.11, the index of the ADRs and
`docs/todo.md`.
