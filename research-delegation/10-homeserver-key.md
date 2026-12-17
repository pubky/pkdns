# Identifying the homeserver key

The SDK needs the homeserver's public key to address sign-in proofs.
Homeservers use it to decide which signed packets to republish, and Nexus
uses it to check event sources. All three need to agree on the same key.

Today, `homeserver_key_from_packet()` reads the first `_pubky` HTTPS or SVCB
record in the user's verified packet, regardless of priority. It takes the
last label of the target as the key. If the user delegates through an
operational key, this returns the operational key. Following the route to
the end could instead return a router's key.

## Possible rules

Here `K1`, `OP`, and `HS1` stand for the public keys of the user, an
operational delegate, and the homeserver.

### Require a direct delegation

Keep the current lookup and require the user to name the homeserver directly.
The homeserver can change its own routes. Switching homeservers requires a
new packet signed by `K1`.

```dns
_pubky.K1. IN HTTPS 0 HS1.
```

### Follow explicit delegation steps

Reserve a target of the form `_pubky.OP` to mean that `OP` may choose the
homeserver. Follow these targets until a bare key names the homeserver.
Stop there, even if `HS1` delegates routing further.

```dns
; Signed by K1
_pubky.K1. IN HTTPS 0 _pubky.OP.
; Signed by OP
_pubky.OP. IN HTTPS 0 HS1.
```

This lets `OP` switch providers. Clients must verify each signed packet and
reject cycles or ambiguous targets. If a lookup fails, the key remains
unknown. Older clients would identify `OP` as the server.

### Declare the key in TXT

The user could name the homeserver in TXT and use the proposed `_route`
prefix to let `router` choose only where to connect.

```dns
; Signed by K1
_pubky.K1.        IN TXT "pubky-v=1; hs-key=HS1"
_route._pubky.K1. IN HTTPS 0 router.
```

The signed TXT field identifies `HS1` independently of routing and TLS.
Clients can verify the choice from the user's packet alone and must reject
conflicting or malformed declarations. Older clients would find no homeserver
in this example.

## Replicas

For [multiple homeservers](./08-multiple-homeservers.md), apply the chosen
rule separately to each name, including `_1._pubky.K1` for the first replica.
