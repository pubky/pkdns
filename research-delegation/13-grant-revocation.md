# Portable grants and local revocation

Pubky grants have no audience (`aud`) claim, so an app can use the same grant
across homeservers. This simplifies mirroring and migration. **Each homeserver
tracks revocations independently.**

## Mirroring

Alice's app uses the same grant to read her data from two homeservers,
`HS1` and `HS2`. Alice revokes the grant on `HS1`. The app can still read
her data from `HS2` because `HS2` never received the revocation.

## Migration

Alice revokes an app's grant on `HS1`. Later, she moves her account to `HS2`.
If the migration leaves the revocation behind, the app can regain access
by presenting the unexpired grant to `HS2` with a fresh proof of possession.

## Consequences for parent grants

Revoking a parent grant on `HS1` also revokes its child grants and ends their
sessions there. A homeserver unaware of the revocation can still accept
existing child grants. Anyone who holds the parent grant and its private key
can also issue new child grants while the parent remains valid there.

## Why proof of possession doesn't solve this

Each proof names a specific homeserver as its audience. The holder of the
private key bound to the grant can sign a fresh proof for another homeserver.
The proof establishes possession of the key. It says nothing about whether
Alice revoked the grant elsewhere.

## Design question

How can Alice revoke a grant once and ensure that all current and future
homeservers respect that decision?

## Possible solutions

### Bind each grant to one homeserver

Alice could include `"aud": "HS1"` in the grant she signs. Every homeserver
would check the audience, and child grants would inherit their parent's
restriction. Only `HS1` could accept the grant, so revoking it there would
be enough.

Alice would need a separate grant for each mirror and a new grant when she
migrates. She would have to revoke each mirror's grant to remove an app
everywhere.

### Share revocation information across homeservers

Alice could keep grants portable and publish signed Pkarr records that
every homeserver checks. She could use one of three mechanisms.

- **Allowlist.** Remove a key from the set of authorized public keys.
- **Blocklist.** List revoked public keys or individual grant IDs.
- **Generation counter.** Include the current generation in each signed
  grant. Increment the published counter to invalidate all earlier grants.

Each homeserver would need to check for updates, reject stale or replayed
records, and end affected sessions, including those derived from a revoked
parent. A signature alone cannot establish that a record is current.

Alternatively, homeservers could synchronize revocations directly and
transfer them with the account during migration.
