# Service delegation

This alternative to the [main proposal](./05-routing-and-tls-delegation.md)
keeps the current Pubky convention. A single HTTPS AliasMode record selects
a homeserver and delegates both routing and TLS to it.

```dns
_pubky.K1. IN HTTPS 0 HS1.
```

Users can also delegate three decisions independently.

- **Homeserver selection.** Follow signed CNAMEs from `_pubky.K1` until an
  `HTTPS 0` record names the homeserver. Its key stays the same through
  subsequent routing and TLS changes.
- **Routing.** An HTTPS alias at `_route.S` overrides only the route for
  service `S`. The router can delegate further or select an endpoint with
  HTTPS ServiceMode. It cannot grant TLS authority.
- **TLS.** A CNAME at `_tls.S` delegates authentication for that service.
  Changing the connection port leaves the TLS authority unchanged.

## Example

Alice keeps her identity key `K1` offline and lets an operational key `OP`
choose her primary homeserver. She selects a read-only replica herself.
Each group belongs to the indicated signer's Pkarr packet.

```dns
; Signed by K1
_pubky.K1.    IN CNAME _pubky.OP.
_1._pubky.K1. IN HTTPS 0 HS2.

; Signed by OP
_pubky.OP. IN HTTPS 0 HS1.

; Signed by HS1
_route.HS1. IN HTTPS 0 router.
_tls.HS1.   IN CNAME _tls.manager.
```

Clients verify each packet. They use `HS1` for sign-in, follow `router` for
connection settings, and verify server credentials authorized by `manager`.
If the primary is unreachable, clients can try `HS2` for public reads.

Existing clients support direct selection. The new conventions require
clients to distinguish these permissions and preserve the records on refresh.
