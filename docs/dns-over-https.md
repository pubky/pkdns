# DNS over HTTPS (DoH)

## What is DoH?

DNS over HTTPS (DoH) encrypts DNS queries by sending them over HTTPS instead of
plain UDP or TCP. This enhances privacy and security by preventing eavesdropping
and tampering of DNS traffic.

Popular web browsers like Firefox, Chrome, Brave, and Edge support DoH out of
the box. It is a convenient way to enable Public Key Domains (PKD) in your
browser without changing your system dns.

## Use A Hosted DoH Server In Your Browser

1. Pick a DNS-over-HTTPS URL from our public [servers.txt](../servers.txt) list.
2. Configure your browser. See [this
   guide](https://support.privadovpn.com/kb/article/848-how-to-enable-doh-on-your-browser/).
3. Test if everything is working with
   <http://7fmjpcuuzf54hw18bsgi3zihzyh4awseeuq5tmojefaezjbd64cy/>.

## Enable DoH In PKDNS

**pkdns** supports [RFC8484](https://datatracker.ietf.org/doc/html/rfc8484).

For the tests below, check that `dig -h` lists `+http-plain` and `+https`.

1. Open `~/.pkdns/config.toml`, or `config.toml` in the directory you passed to
   `--pkdns-dir`. In a generated config, uncomment both `[general]` and
   `dns_over_http_socket`. If `[general]` is already active, set the value in
   that section.

   ```toml
   [general]
   dns_over_http_socket = "127.0.0.1:3000"
   ```

   Restart pkdns and test the local listener with `dig`.

   ```sh
   dig @127.0.0.1 -p 3000 +http-plain \
     7fmjpcuuzf54hw18bsgi3zihzyh4awseeuq5tmojefaezjbd64cy
   ```

2. For browser access, configure NGINX on the same host to accept HTTPS on port
   443 with a certificate your browser trusts. Enable HTTP/2 on the HTTPS
   server block so `dig` can query it. See
   the [NGINX HTTPS setup tutorial][nginx-https]. Add this location to the same
   server block and reload NGINX.

   ```nginx
   location = /dns-query {
       proxy_set_header X-Forwarded-For $remote_addr;
       proxy_pass http://127.0.0.1:3000;
   }
   ```

   Test the HTTPS endpoint with `dig`, using your hostname for `dns.example.com`.

   ```sh
   dig @dns.example.com +https +tls-ca \
     7fmjpcuuzf54hw18bsgi3zihzyh4awseeuq5tmojefaezjbd64cy
   ```

3. In your browser's custom DNS-over-HTTPS setting, enter
   `https://dns.example.com/dns-query`. Replace `dns.example.com` with the
   hostname on your certificate and keep `/dns-query`.

4. Test public-key domain resolution in the browser by opening
   <http://7fmjpcuuzf54hw18bsgi3zihzyh4awseeuq5tmojefaezjbd64cy/>.

## Run Alongside a Resolver on Port 53

If your system resolver already listens on UDP port 53, leave it running
and set pkdns to a different port. For local testing, set these keys in
the same `[general]` section:

```toml
socket = "127.0.0.1:5300"
dns_over_http_socket = "127.0.0.1:3000"
```

Restart pkdns and test the UDP listener without changing your system DNS:

```sh
dig @127.0.0.1 -p 5300 example.com
```

The DoH listener still uses port 3000. For browser access, use the reverse
proxy's HTTPS URL with `/dns-query` as shown above.

[nginx-https]: https://www.digitalocean.com/community/tutorials/how-to-secure-nginx-with-let-s-encrypt-on-ubuntu-22-04
