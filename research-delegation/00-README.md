# Delegation research

How can Pubky users keep identity keys offline while delegating hosting and TLS
management, rotating server keys, and retaining control of their identity?

These documents explore proposals and tradeoffs; client and browser support
still needs assessment. First principles take precedence over compatibility.

Read in this order:

1. [First principles](./01-first-principles.md): what must be preserved.
2. [Design principles](./02-design-principles.md): compatibility and adoption.
3. [Problem statement](./03-problem-statement.md): user and operator needs.
4. [Terminology](./04-terminology.md): key concepts.
5. [Routing and TLS delegation](./05-routing-and-tls-delegation.md) is the
   main proposal. HTTPS selects routes and TLSA authorizes server keys.
6. [Pkarr packet size](./06-pkarr-packet-size.md): record costs and limits.
7. [Sovereign web projects](./07-sovereign-web-projects.md): approaches and
   lessons from other projects.
8. [Multiple homeservers](./08-multiple-homeservers.md) explains how to
   advertise a primary homeserver and read-only replicas.
9. [TLSA pinning and deployment options](./09-discussion.md) explores
   additional pin types, certificate names, and client support.
10. [Identifying the homeserver key](./10-homeserver-key.md) compares direct
    delegation, delegated selection, and an explicit TXT field.
11. [Routing-only delegation](./11-routing-only-delegation.md) compares four
    ways to delegate routing while keeping combined HTTPS aliases.
12. [Service delegation](./12-service-delegation.md) keeps combined HTTPS
    aliases and adds separate routing and TLS overrides.
13. [Portable grants and local revocation](./13-grant-revocation.md) explains
    how revoked grants can remain usable across mirrors and migrations.
14. [Homeserver TLS certificates](./14-homeserver-tls-certificates.md) keeps
    combined HTTPS delegation and lets the final Pkarr signer issue server
    certificates for native clients.
