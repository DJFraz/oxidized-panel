# Caddy with the Cloudflare DNS plugin, so it can get a Let's Encrypt certificate for a name that points to a
# private IP (the certificate is proven through a DNS record, not by Let's Encrypt connecting in).
FROM caddy:2-builder AS build
RUN xcaddy build --with github.com/caddy-dns/cloudflare
FROM caddy:2
COPY --from=build /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile
