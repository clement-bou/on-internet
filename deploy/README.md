# deploy/ — production deployment assets

Canonical, hardened deployment of on-internet on the OVH VPS
(148.113.150.159, Ubuntu). Everything here is idempotent.

```
sudo ./install.sh
```

What it does:

1. **Shared secret** — reads `auth_request_secret` from
   `/opt/on-internet/config.yaml` (generates one and appends it if absent).
   This secret gates the internal `auth_request` endpoint
   (`/auth/site-access`): nginx presents it via the `X-OI-Internal-Auth`
   header, the app rejects any call without it. Without this gate, the
   endpoint was publicly callable (site-existence oracle, and before the
   injection fix, unauthenticated RCE).
2. **nginx vhosts** — installs `nginx/on-internet-{apex,api,subdomains}.conf`
   with the secret substituted for the `__INTERNAL_AUTH_SECRET__` placeholder.
   - `on-internet-apex.conf` — path-based sites (`https://on-internet.cloud/<site>/`)
     plus the raw-vs-normalized URI guard (auth decision and served file must
     agree on the path; `/a/../b/` is rejected with 403).
   - `on-internet-subdomains.conf` — wildcard vhost
     (`https://<site>.on-internet.cloud/`). Serves the anniversaire cert until
     the `*.on-internet.cloud` wildcard is issued (certbot DNS-01 with an OVH
     API token).
   - `on-internet-api.conf` — public API/MCP behind TLS + rate limits.
3. **systemd unit** — `on-internet.service` runs the service under a sandbox
   (NoNewPrivileges, ProtectSystem=strict, ProtectHome=read-only,
   PrivateTmp, MemoryDenyWriteExecute, SystemCallFilter=@system-service,
   no capabilities).
4. **logrotate** — per-site access logs created `0640 root:adm`.

Manual prerequisites (one-time):

- Certbot certificates: `on-internet.cloud`, `api.on-internet.cloud`,
  `anniversaire.on-internet.cloud` (webroot HTTP-01, auto-renew).
- nginx `limit_req_zone` definitions (`api_limit`, `mcp_limit`) in
  `/etc/nginx/nginx.conf`.
- `/var/www/on-internet` (webroot) and `/var/lib/on-internet` (git mirror +
  deploy key) owned by `deploy`.
