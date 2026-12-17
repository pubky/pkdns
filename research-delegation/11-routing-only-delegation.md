# Routing-only delegation

How can a user let a provider choose addresses, ports, and other routers
while keeping control of the TLS key?

These alternatives to the [main proposal](./05-routing-and-tls-delegation.md)
preserve the current Pubky convention. An HTTPS AliasMode record at the
service name delegates both routing and TLS to its target, here `HS1`.

```dns
_pubky.K1. IN HTTPS 0 HS1.
```

## Ways to delegate routing alone

Each example below replaces that record in the packet signed by the user's
key `K1`. The client follows the HTTPS records at `router`, a provider's
public-key name. Each option requires client support.

### Prefix the service name with `_route`

```dns
_route._pubky.K1. IN HTTPS 0 router.
```

The prefix applies to the complete service name. Use `_route.K1` for the
website and `_route._pubky.K1` for the homeserver. Clients can check both
names in the same signed packet. This leaves `_pubky.K1` available for
[homeserver metadata](./10-homeserver-key.md).

### Use a CNAME at the service name

```dns
_pubky.K1. IN CNAME router.
```

Clients follow the CNAME when looking up HTTPS records. This reuses ordinary
DNS aliasing, but prevents publishing TXT or other service records at
`_pubky.K1`. It also aliases queries for other record types at that name.

### Name the router in TXT

```dns
_pubky.K1. IN TXT "pubky-route=router."
```

This can coexist with other TXT metadata. Pubky clients would need to parse
the field and start a new HTTPS lookup at its target.

### Extend HTTPS ServiceMode

```dns
_pubky.K1. IN HTTPS 1 router. mandatory=follow follow
```

The proposed `follow` parameter would tell clients to resolve the target's
HTTPS records. ServiceMode priorities would let users rank several routes.
Older Pkarr clients may trust the router's key despite `mandatory`, making
this unsafe for those clients. AliasMode cannot carry this flag because
[RFC 9460](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.4.2)
requires clients to ignore its parameters.

## What happens at the next hop?

```dns
; Signed by router
router. IN HTTPS 0 region.
; Signed by region
region. IN HTTPS 1 edge.example. port=443
```

In all four cases, the client connects to `edge.example:443` and still
authenticates `K1` unless `K1` separately delegated TLS. Once a hop grants
only routing, later aliases cannot grant TLS authority. Clients should
reject conflicting routes and never fall back to trusting the router's key.
