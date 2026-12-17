# Routing and TLS delegation

**HTTPS selects where to connect. TLSA specifies which server keys to trust.**

Alice wants a provider to manage addresses, ports, and failover while she
keeps control of the TLS key. Today, a Pubky HTTPS alias delegates both
decisions. This proposal separates them so Alice can delegate either one
or both, and keep her identity key offline between delegation changes.

This changes the meaning of existing HTTPS aliases. Publishers need to add
TLSA records and clients need to enforce them. [Service delegation][legacy]
explores an alternative that preserves the current convention.

## Two independent lookups

Start both lookups at the original service. Each delegation applies to that
exact name. The website at `identity` and the homeserver at `_pubky.identity`
have separate records. [Homeserver identity][hs], login, and permissions
remain application decisions.

For example, Alice delegates routing to a provider and pins her own TLS key.
The names `identity` and `router` stand for Pkarr public keys.

```dns
; Signed by Alice's identity key
identity.           IN HTTPS 0 router.
_443._tcp.identity. IN TLSA 3 1 1 <sha256-of-alice-server-spki>

; Signed by the routing provider
router.             IN HTTPS 1 . port=443
router.             IN A 203.0.113.10
```

For `https://identity/`, the client connects to `203.0.113.10:443` and
requires proof of Alice's pinned key. The provider can move or block traffic.
Pointing the route at its own server gives it no way to satisfy Alice's pin.

Clients can fetch Pkarr packets from the DHT or a relay. Verify each complete
packet against the public key in the name. Reuse one verified version per
signer during resolution. Reject invalid signatures, conflicting delegations,
loops, and exhausted hop limits.

## Routing through HTTPS

Use [HTTPS service binding][https]. Query `identity` for the default HTTPS
port or `_8443._https.identity` for a URL specifying port 8443.

- Follow `HTTPS 0 target` (AliasMode) by querying HTTPS at the exact target.
  The target can delegate again. Treat `HTTPS 0 .` as unavailable.
- For `HTTPS N target` (ServiceMode, `N > 0`), prefer the lowest compatible
  priority. Look up A or AAAA at the target, using the record owner for
  `.`. Use the advertised port or retain the URL port.
- Ordinary DNS can supply routes. HTTPS aliases and routing CNAMEs leave the
  original URL, HTTP authority, [SNI][sni], and TLSA base name unchanged.

This proposal requires a compatible ServiceMode record. Reject multiple
aliases or mixed modes at one name. If routing fails, stop without falling
back to bare addresses.

## TLS authorization through TLSA

For each candidate, query `_<connection-port>._tcp.<original-service>`.
For example, a homeserver routed to port 9443 needs a binding at
`_9443._tcp._pubky.identity`. A pin at the routing target has no effect
unless the TLSA lookup independently leads there.

The router can choose among ports with published pins. If two services
require different sets of trusted keys, give them distinct names.

Accept a signed TLSA record set or follow a [CNAME at the TLSA name][cname]
to another Pkarr name, preserving port and transport. A hostname CNAME alone
never moves this lookup. Reject a CNAME alongside pins at the same name.

Initially support [TLSA][fields] `3 1 1` only. The pin is the SHA-256 hash
of the server's DER-encoded SubjectPublicKeyInfo, written as 64 hex digits.
The server must prove possession of a matching private key in TLS. It can
present a raw public key or a certificate containing that key. The TLS key
needs no Pkarr packet of its own.

As in [DANE-EE][ee], this check requires no CA chain, certificate name, or
certificate validity dates. Pkarr signatures authenticate the binding.
If no verified pin matches, reject the connection. Never infer a pin from
a packet signer or fall back to WebPKI.

## Delegation and rotation

To delegate TLS management too, Alice replaces her direct pin with a CNAME.
A separate manager can now rotate server keys while Alice stays offline.

```dns
; Signed by Alice's identity key
_443._tcp.identity. IN CNAME _443._tcp.manager.

; Signed by the TLS manager during rotation
_443._tcp.manager.  IN TLSA 3 1 1 <sha256-of-old-spki>
_443._tcp.manager.  IN TLSA 3 1 1 <sha256-of-new-spki>
```

The manager publishes both pins, waits for caches to refresh, switches
servers, then removes the old pin. For a compromised key, remove its pin
immediately. A TTL limits caching but cannot prevent replay of a signed
packet. Clients should reject versions older than ones they have seen.

Alice can give one provider both roles by pointing the HTTPS alias at
`router.` and the TLSA CNAME at `_443._tcp.router.`. She can later change
either record independently while retaining her identity.

## Native clients and DNS tools

These are proposed changes to both interfaces.

- **Native clients** would use `pkresolve` to verify both chains from signed
  Pkarr packets and return each endpoint with its authorized pins. The TLS
  client enforces the pins during the handshake.
- **DNS clients** could query a Pkarr-verifying `pkdns` resolver. With the
  example names replaced by real keys, [standard tools][tools] can inspect
  each step.

```sh
dig @127.0.0.1 identity. HTTPS
dig @127.0.0.1 router. HTTPS
dig @127.0.0.1 router. A
dig @127.0.0.1 _443._tcp.identity. TLSA
```

An A query alone does not follow HTTPS aliases. Inspecting TLSA with `dig`
does not enforce a pin. Initially, clients that can explicitly trust a local
resolver or an authenticated connection to a trusted resolver could use its
answers for Pubky names. This gives the resolver authority over the pins.

### Optional resolver-side DNSSEC

[Standard DANE][dane] requires DNSSEC-authenticated answers. A future
resolver could sign verified answers and denial proofs for a configured
namespace. Clients would need to route those queries to that resolver and
configure its DNSSEC trust anchor. This keeps signatures out of the
[Pkarr packet budget][size]. Clients still trust the resolver's signing key.
DNSSEC alone does not make browsers enforce TLSA.

## Open questions

- How should we bound replay for new clients and invalidate resumed sessions
  after a key is withdrawn?
- How can an owner restrict which connection ports a router may select for
  a given URL port?
- How should clients handle SNI for `_pubky` names and TLSA for HTTP/3?

[Deployment notes][notes] explore additional pin types, certificate names,
browser support, and migration from existing clients.

[legacy]: ./12-service-delegation.md
[hs]: ./10-homeserver-key.md
[https]: https://www.rfc-editor.org/rfc/rfc9460.html#section-9.1
[sni]: https://www.rfc-editor.org/rfc/rfc9460.html#section-9.4
[cname]: https://www.rfc-editor.org/rfc/rfc7671.html#section-6
[fields]: https://www.rfc-editor.org/rfc/rfc6698.html#section-2
[ee]: https://www.rfc-editor.org/rfc/rfc7671.html#section-5.1
[dane]: https://www.rfc-editor.org/rfc/rfc6698.html#section-4.1
[tools]: ./09-discussion.md#inspecting-tlsa-records-and-testing-pins
[size]: ./06-pkarr-packet-size.md
[notes]: ./09-discussion.md
