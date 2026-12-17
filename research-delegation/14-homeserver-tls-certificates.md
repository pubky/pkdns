# Homeserver TLS certificates

Alice delegates hosting to `HS` with her identity key `K1`. The operator
wants to keep the homeserver's root key off the TLS server. We propose
letting the signer of the final HTTPS ServiceMode record issue short-lived
TLS certificates. The optional `key65281=cert` parameter selects this mode.

## Example 1. The homeserver root key issues certificates

Alice signs the first record. The operator signs the other two with `HS`.

```dns
_pubky.K1. IN HTTPS 0 HS.
HS.        IN HTTPS 1 . port=443 key65281=cert
HS.        IN A 203.0.113.10
```

The operator uses `HS` to sign a certificate for a separate server key.
For TLS, the server needs only that certificate and its matching private
key. Native clients connect to `203.0.113.10:443` and verify the certificate
against `HS`.

This leaves two limitations.

- **Routine rotation requires the root key.** The operator must use `HS`
  every time a server needs a new certificate, even if the Pkarr records
  stay unchanged.
- **A replacement certificate does not revoke the old one.** If the server's
  private key leaks, an attacker can use it with the old certificate until
  it expires, unless the operator changes who can issue certificates.
  There is no way to revoke just one certificate in this design.

## Example 2. Delegate to a replaceable operational key

Alice publishes exactly the same record. The operator uses `HS` to delegate
routing and TLS to `OP`. The operational key signs the endpoint records and
issues server certificates.

```dns
_pubky.K1. IN HTTPS 0 HS.
HS.        IN HTTPS 0 OP.
OP.        IN HTTPS 1 . port=443 key65281=cert
OP.        IN A 203.0.113.10
```

**Routine rotation.** The operator issues a new certificate with `OP` and
installs it on the server. The root key stays offline. Neither Alice nor
the operator needs to update Pkarr.

**Recovery after compromise.** If a server private key or `OP` leaks, the
operator can withdraw the entire delegation before the certificates expire.

1. Create `OP2`, publish its endpoint records, and issue a certificate for
   a fresh server key.
2. Install the new certificate and server key.
3. Use `HS` to replace the alias with `HS. IN HTTPS 0 OP2.`.

Clients that see the update reject **all** certificates issued by `OP` and
must discard sessions tied to it. Cached or replayed packets can delay
revocation. Alice's record and the [homeserver key][hs] used for sign-in
stay unchanged.

## How native clients choose the TLS credential

Verify each Pkarr packet and follow HTTPS aliases until ServiceMode. During
migration, use the selected record's [private-use parameter][key] to choose
a verifier before connecting. We propose `65281` because Pubky already
uses `65280` for the HTTP port on localhost.

- If `key65281` is absent, require the final signer's raw public key.
- With `key65281=cert`, send the signer's public key label as [SNI][sni]
  (`HS` in example 1, `OP` in example 2). Require a valid X.509 server
  certificate for that label signed directly by that signer. Check its
  validity dates and the server's proof of possession of the private key.
- Skip records with an unknown value. If verification fails, never retry
  with a different credential type or fall back to WebPKI.

[RFC 7250][rpk] allows clients to offer both credential types in one
handshake. [rustls 0.23.49][rustls] can offer only one at a time. Older
clients that ignore the parameter still need a server offering raw keys.

Once rustls and other TLS libraries reliably support advertising both
types, updated clients can offer both when `key65281` is absent. They
still verify the negotiated credential against the final Pkarr signer.
Operators can then remove `key65281=cert` once the clients they support
can negotiate the certificate type without it.

## Optional browser access

Both examples work without a domain. To support browser `fetch()`, the
operator can replace `.` in the ServiceMode record with an ICANN domain
such as `hs.example.com.`. This proposal treats the signed domain and port
as an authorized browser origin. [Standard HTTPS records][https] preserve
the original origin, so operators must review existing routing targets
before adopting this rule.

The browser SDK verifies the delegation, ignores `key65281`, and uses
`https://hs.example.com/`. The server uses SNI to present a public CA
certificate for the domain and must allow cross-origin requests from the
app. The browser relies on DNS and WebPKI. Rotating `OP` leaves the browser
certificate valid, so use separate server keys for the two paths.

For independent routing and TLS delegation, see the [TLSA proposal][tlsa].

[hs]: ./10-homeserver-key.md
[key]: https://www.rfc-editor.org/rfc/rfc9460.html#section-14.3.2
[rpk]: https://www.rfc-editor.org/rfc/rfc7250.html#section-4.1
[rustls]: https://docs.rs/rustls/0.23.49/src/rustls/client/hs.rs.html#331-336
[sni]: https://www.rfc-editor.org/rfc/rfc6066.html#section-3
[https]: https://www.rfc-editor.org/rfc/rfc9460.html#section-9.1
[tlsa]: ./05-routing-and-tls-delegation.md
