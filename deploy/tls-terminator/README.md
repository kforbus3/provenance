# TLS terminator (reference configuration)

Provenance's frontend speaks plain HTTP; TLS is terminated in front of it —
by Nginx Proxy Manager (see `docs/internet-exposure.md`), Caddy, Traefik, a
Kubernetes ingress, or plain nginx. This directory is the plain-nginx case:
one configuration file to drop in front of the frontend container.

## Why plain nginx

An nginx linked against **OpenSSL 3.5 or later** (Debian 13's package,
Ubuntu 24.04's, and others) offers the **X25519MLKEM768** (ML-KEM-768) hybrid
post-quantum key exchange by default — no configuration needed. See
`docs/post-quantum.md`.

Not every terminator can: a binary *compiled* against an older OpenSSL
(stunnel 5.74's Debian package, for example) negotiates classical key
exchange even when the host's system library is new enough, because
key-exchange support is baked in at compile time. The verification step
below tells you which one you have.

## Using it

1. Copy `nginx-terminator.conf` to the terminator host
   (`/etc/nginx/conf.d/` on Debian/Ubuntu) and edit the placeholders marked
   EDIT: certificate + key (full chain, leaf first), the listen
   address/port, and the frontend upstream (default `http://127.0.0.1:5173`
   — the port the compose stack publishes).
2. `nginx -t && systemctl reload nginx`.
3. Add the terminator's address to `PROV_TRUSTED_PROXIES` so Provenance sees
   the real client IP (audit log, rate limiter, IP allowlist).
4. The certificate's SAN must match the hostname in `PROV_PUBLIC_URL` —
   Provenance derives the cookie domain, CORS origin, and the WebAuthn
   relying party from it, so a mismatch breaks login and passkeys, not just
   the padlock.

## Verify

From any client with OpenSSL 3.5+:

    echo | openssl s_client -connect <host>:<port> -groups X25519MLKEM768

must complete with TLS 1.3. If it fails with a handshake alert, the
terminator cannot do ML-KEM — replace it, or accept classical key exchange
on that leg (a hybrid session is never weaker than the classical exchange it
replaces, but a classical one is not post-quantum).

Then verify the app itself: the UI loads, the terminal connects (that is a
WebSocket), and an upload of the size you expect succeeds —
`client_max_body_size` should match `PROV_MAX_UPLOAD_BYTES`.
