# Multiple homeservers

Users may want to read their data from a replica when their primary homeserver
is unavailable. Publishing several `HTTPS 0` records at `_pubky.K1` leaves
clients unable to tell which homeserver is primary. All AliasMode records have
priority zero, and record order has no meaning under [RFC 9460][priority].

## Proposed delegation

Keep `_pubky.K1` for the primary and prefix each secondary with a number
starting at `_1`. Here `K1` represents the user's public key and `HS1` through
`HS3` represent homeserver public keys. The user signs all four records in one
Pkarr packet.

```dns
_pubky.K1.    IN HTTPS 0 HS1.
_1._pubky.K1. IN HTTPS 0 HS2.
_1._pubky.K1. IN TXT "pubky-v=1; access=read-only"
_2._pubky.K1. IN HTTPS 0 HS3.
```

Clients that only look up `_pubky.K1` still find `HS1`. Clients that understand
the numbered names can try `HS2` and then `HS3` for reads if `HS1` is
unavailable. The numeric prefix sets the order.

An optional TXT record describes the homeserver at the same owner name.
Here it explicitly marks `HS2` as read-only. Secondaries default to read-only,
so clients also treat `HS3` as read-only. Clients send writes and write
credentials only to the primary.

Homeservers must enforce access permissions. Data replication and freshness
checks are separate from discovery.

[priority]: https://www.rfc-editor.org/rfc/rfc9460.html#section-2.4.1
