# Design principles

The [first principles](./01-first-principles.md) take precedence.

Our goal is to let users enter a Pubky domain, a web address based on a public
key, in an unmodified mainstream browser and securely load it as an ordinary
website. The approaches in this research are proposals; browser and client
support must be assessed separately.

- **Reuse standards.** Preserve established protocol behavior where possible.
  Use extension mechanisms and document departures.
- **Work with the web.** Preserve familiar URLs, navigation, secure
  connections, and browser security boundaries. Support existing content,
  servers, and tools within the first principles.
- **Use the same delegation rules for native clients and DNS resolvers.**
  Native clients should verify signed Pkarr packets independently. Users
  should be able to inspect addresses, ports, and TLS delegation records
  with standard DNS tools such as `dig`.
- **Prefer ordinary DNS lookups.** Favor designs that let existing apps
  discover endpoints through `A`, `AAAA`, and `HTTPS` queries without knowing
  Pubky-specific prefixes. Preserve independent verification and keep each
  delegate's permissions unambiguous.
- **Keep changes small.** State what browsers, resolvers, servers, and
  deployment infrastructure must change. Prefer changes that are practical
  to adopt.
