# API and configuration reference

Detailed reference for the on-internet REST API, the embedded MCP server and
the `config.yaml` file. See [README.md](../README.md) for an overview and
[docs/adr/](adr/) for the design decisions behind the behavior described here.

## Conventions

- **Base URL.** `server.public_url` when set (for example
  `https://admin.example.com`); otherwise derived from the request — in
  production nginx terminates TLS and sets `X-Forwarded-Proto` and
  `X-Real-IP`.
- **Auth.** Humans authenticate with a session cookie, agents with
  `Authorization: Bearer <token>`. The REST API accepts either on the same
  routes. The MCP endpoint accepts Bearer tokens (a plain agent token or an
  OAuth 2.1 access token).
- **CSRF.** Any mutating request (POST/PUT/DELETE/PATCH) that carries a
  session cookie must also send an exact same-origin `Origin` and the
  per-session header `X-OI-CSRF` (ADR-0020, shipped). The guard fails closed when
  the header is missing. Bearer-only agent calls carry no cookie and are not
  affected. Two exemptions: `/oauth/login` and `/oauth/approve` skip the
  `X-OI-CSRF` header (they run in a third-party popup, where browser headers
  are unusable) — `/oauth/login` is protected by an Origin check that applies
  to every caller, `/oauth/approve` by a signed consent token bound to the
  account presenting it.
- **Errors.** A 4xx/5xx status with a short `text/plain` message. 500 bodies
  are generic; details stay in the server logs.

## REST endpoints

Auth column: **none** = public, **session/Bearer** = any authenticated caller,
**admin** = admin role required.

### Public

| Method | Route | Description |
|---|---|---|
| GET | `/healthz` | Health probe |
| GET | `/` | Admin panel shell on the platform host; public landing page on the apex |
| GET | `/panel`, `/home`, `/vitrine` | User panel / user dashboard / landing page |
| GET | `/favicon.svg`, `/i18n-{a,b,c}.js` | Static panel assets |
| POST | `/auth/login` | Email-or-name + password (argon2) → session cookie |
| POST | `/auth/forgot-password` | Ask for a reset email |
| POST | `/auth/accept` | Accept an invite/reset magic link, set the password, open a session |
| GET | `/auth/accept-info`, `/auth/share-info` | Magic-link metadata (no token values) |
| POST | `/auth/share-accept` | Consume a share link (grant-at-consumption, ADR-0008) |
| GET | `/auth/private-landing` | Interstitial shown to anonymous visitors of a private site |
| GET | `/share/access`, POST `/share/access/rollout` | Share access page; one-shot scoped-token reveal |
| GET | `/auth/ns-access` | Internal: namespace-ownership check used by nginx `auth_request` |
| GET | `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` | OAuth 2.1 discovery: protected-resource metadata (RFC 9728) / authorization-server metadata (RFC 8414) |
| POST | `/oauth/register` | Dynamic client registration (RFC 7591) |
| GET | `/oauth/authorize` | Authorization endpoint (login + consent pages) |
| POST | `/oauth/login`, `/oauth/approve`, `/oauth/deny`, `/oauth/token` | OAuth flow |

### Authentication and account (session/Bearer)

| Method | Route | Description |
|---|---|---|
| GET | `/auth/whoami` | Identity of the caller (`{name, role, totp_enabled, ...}`) |
| POST | `/auth/logout` | Close the current session |
| GET | `/auth/sessions` | List own sessions (user-agent, created/last-seen) |
| DELETE | `/auth/sessions/{id}`, POST `/auth/sessions/logout-all` | Revoke one / all server-side sessions (pre-v3 signed cookies expire only by TTL) |
| POST | `/auth/totp/setup`, `/auth/totp/enable`, `/auth/totp/disable` | TOTP 2FA enrollment (RFC 6238) |
| POST | `/auth/set-password` | Set/change own password (argon2) |
| GET | `/auth/change-password` | Forced-change form for flagged accounts (ADR-0022); identity-free on purpose — a flagged session cannot resolve an identity anywhere else |
| PUT | `/auth/email` | Change email (step-up password required) |
| PUT | `/auth/preferences` | Default visibility for future sites |
| PUT | `/auth/rename-username` | Rename own account/namespace (ADR-0009) |
| GET | `/auth/mcp-login` | One-shot magic login from an MCP session (ADR-0018; shipped) |
| POST | `/auth/invites` | Admin: invite a user by email (24 h magic link) |
| POST | `/auth/resets` | Admin: 1 h one-shot password reset link |
| GET/POST | `/auth/invite-requests` | List / request an invitation (admin approves) |
| POST | `/auth/invite-requests/{id}/approve`, `/auth/invite-requests/{id}/reject` | Admin decisions |
| POST | `/api/feedback` | Post a GitHub issue (feature/bug) on behalf of the user |
| GET | `/api/me/overview` | Aggregated read-only overview for the user dashboard (shipped; ADR-0016) |

### Sites and apps (session/Bearer)

| Method | Route | Description |
|---|---|---|
| POST | `/sites` | Create a site: `{name, html?, kind?, files?, environment?, public?, icon?, expose_mcp?, expose_api?}` → site info incl. URL |
| GET | `/sites` | List sites visible to the caller (all environments merged) |
| GET | `/sites/{name}` | Status (URL, environment, readiness, kind, exposure) |
| PUT | `/sites/{name}` | Update in place (`html` or `files` + `partial`, `preview`, `icon`, ...) |
| DELETE | `/sites/{name}` | Delete (targeted, idempotent; `?environment=` optional) |
| POST | `/sites/{name}/rename` | Rename: `{new_name}` — the new name becomes the new URL |
| POST | `/sites/{name}/convert` | Convert kind in place: static ↔ app (ADR-0011) |
| POST | `/sites/{name}/redeploy` | Rebuild an app from its stored sources |
| POST | `/sites/{name}/publish-preview`, `/sites/{name}/discard-preview` | Promote / drop the preview slot (ADR-0014) |
| GET | `/sites/{name}/html`, `/sites/{name}/files` | Current HTML / stored app sources (secrets redacted) |
| GET | `/sites/{name}/logs`, `/sites/{name}/tools` | App container logs / exposed MCP tools |
| GET | `/sites/{name}/qr.svg` | QR code of the site URL |
| PUT | `/sites/{name}/visibility` | `{public}` — private by default (ADR-0008) |
| GET/POST | `/sites/{name}/shares` | List / create email grants (`{email, channels?}`) |
| PATCH/DELETE | `/sites/{name}/shares` | Update channels (`ui`/`api`/`mcp`) / revoke a grant |
| POST | `/sites/{name}/shares/rollout` | Rotate the scoped token of a share |
| GET | `/sites/shared` | Sites shared with the caller |
| POST | `/sites/shared/{owner}/{name}/rollout` | Reveal (rotate) a scoped token |
| GET | `/auth/site-access`, `/auth/site-access-bearer` | Internal: site access check for nginx `auth_request` (shared-secret gated) |
| GET | `/archive`, POST `/archive/{name}/restore`, DELETE `/archive/{name}` | Deleted sites: list / restore / purge |

### Storage, secrets (session/Bearer)

| Method | Route | Description |
|---|---|---|
| POST/GET | `/buckets` | Create / list the caller's S3 buckets (`{name, site?}`) |
| DELETE | `/buckets/{name}` | Delete a bucket (data destroyed) |
| PATCH | `/buckets/{name}` | Link/unlink a bucket to an app (`{site, force?}`) |
| POST/GET | `/secrets` | Create (`{name, generate?}`) / list secrets — metadata only (ADR-0024) |
| POST | `/secrets/{name}/fill` | Fill a secret from the panel (session + CSRF + step-up; bearer refused) |
| POST | `/secrets/{name}/rotate`, `/link`, `/unlink`, `/agent-linkable` | Vault operations |
| DELETE | `/secrets/{name}` | Delete a secret (grants revoked first) |
| GET | `/panel/secrets` | Vault panel page |

### Users and administration (admin)

| Method | Route | Description |
|---|---|---|
| GET/POST | `/users` | List users / create a user (+ principal token, shown once) |
| DELETE | `/users/{name}` | Delete a user |
| GET/POST | `/users/{name}/tokens` | List / create named agent tokens — self-service on your own `{name}`, admin required for another user's |
| DELETE | `/users/{name}/tokens/{token_name}`, POST `.../rotate` | Revoke / rotate a token (same rule: own name, or admin) |
| PUT | `/users/{name}/max-sites`, `/username`, `/require-totp` | Per-user quota, rename, required 2FA |
| GET/DELETE | `/users/{name}/sessions`, `/users/{name}/sessions/{id}` | View / revoke another user's sessions |
| GET/POST | `/admin/profiles`, PUT/DELETE `/admin/profiles/{name}` | Quota profiles (ADR-0012) |
| PUT | `/admin/users/{name}/profile`, `/admin/users/{name}/role` | Assign profile / role |
| GET | `/admin/audit` | Query the audit ring (`?type=`, pagination) |
| GET/PUT | `/admin/git`, POST `/admin/git/sync`, POST `/admin/git/test` | Git mirror settings |
| GET/PUT | `/admin/smtp`, POST `/admin/smtp/test` | SMTP settings (magic links) |
| GET | `/admin/environments` | List environments |
| PUT | `/admin/environments/{name}` | Update one environment |
| GET/PUT | `/admin/storage` | Storage and limits settings |
| GET/PUT | `/admin/backups`, POST `/admin/backups/snapshot` | Backup status / manual snapshot |
| DELETE | `/admin/secrets/{owner}/{name}` | Incident response on a vault secret |
| GET | `/metrics/host`, `/metrics/sites` | Host capacity and site activity |

### MCP

| Method | Route | Auth | Description |
|---|---|---|---|
| POST | `/mcp` | Bearer | MCP server, streamable HTTP (see below) |

## Authentication model

Two surfaces, one core (`src/authx.rs`):

- **Humans (UI).** Login with email or name + password, hashed with argon2.
  Sessions are server-side and revocable: the cookie carries only an opaque
  random id (`HttpOnly`, `SameSite=Lax`, `Secure` behind HTTPS), state lives in
  `<config>.sessions.json` (0600), with an absolute 7-day expiry and an idle
  timeout (`auth.session_idle_ttl_secs`, default 5 h). Legacy pre-v3 signed
  cookies (`<purpose>:<user>:<exp>:<hmac>`) are still accepted until their
  natural expiry — they expire only by TTL, and revoking sessions does not
  kill them. Invitations and password resets use one-shot magic links emailed
  by the admin (24 h / 1 h).
  TOTP 2FA (RFC 6238) is optional per user, with hashed recovery codes; an
  admin can require it (`PUT /users/{name}/require-totp`). Sensitive account
  actions (email change, 2FA enrollment, rename, admin SMTP/environment
  edits) require a step-up proof: the account password or a TOTP code.
  On first boot an `admin` account is created with a system-generated password
  and a principal token, each written once to a 0600 file beside the config;
  the account is flagged so the very first login must set a new password
  (ADR-0022).
- **Agents (API/MCP).** Bearer tokens: multiple **named tokens per user**
  (one per agent or device), individually revocable and rotatable, with
  creation/last-used tracking and a mandatory end-of-life
  (`auth.token_ttl_secs`, default 90 days — no token is permanent). Only
  **SHA-256 token hashes** are persisted; plaintext tokens are shown exactly
  once at creation. Site-scoped tokens (`scope = site#owner#site#email`)
  open exactly one shared site for bearer callers and never resolve to a
  full identity (ADR-0013).
- **Roles.** `admin` (users + all sites + settings) and `user` (own
  namespace only). A non-admin always operates in their own namespace; only
  an admin can target another user's.
- **OAuth 2.1 for hosted MCP clients** (ADR-0010, `src/oauth.rs`). Discovery
  via `/.well-known/oauth-protected-resource` and
  `/.well-known/oauth-authorization-server`; dynamic client registration
  (RFC 7591, public clients, https redirect URIs, persisted bounded to the
  last 50); authorization code + PKCE S256 (mandatory), single-use 120 s
  codes, in-memory; the access token issued is a standard named agent
  token, and refresh tokens rotate on every use (stolen-refresh detection).

## MCP server

The API embeds a stateless MCP server reachable over the network:
`POST https://<your-domain>/mcp` (behind a reverse proxy; locally
`http://127.0.0.1:8180/mcp`).

- Transport: Streamable HTTP (MCP spec 2024-11-05 / 2025-03-26 / 2025-06-18),
  JSON-RPC 2.0. Notifications get 202, calls get a JSON result.
- Auth: `Authorization: Bearer <token>` (agent token or OAuth access token).
- Tools are dispatched in `src/mcp.rs` (`call_tool`) and mirror the REST
  operations. Registered tools:

| Group | Tools |
|---|---|
| Sites and apps | `create_site` (name, kind, html/files, environment, public, icon; `expose_mcp`/`expose_api` optional — auto-detected from the project files when omitted), `list_sites`, `get_site_status`, `update_site` (html/files, partial, preview, icon), `convert_site`, `redeploy_site`, `rename_site`, `delete_site`, `get_site_files` |
| Preview slot | `publish_preview`, `discard_preview` |
| Sharing | `share_site`, `update_share`, `unshare_site`, `set_site_visibility`, `set_default_visibility` |
| Buckets | `create_bucket`, `list_buckets`, `link_bucket`, `delete_bucket` |
| Secrets vault | `create_secret`, `list_secrets`, `link_secret`, `unlink_secret`, `rotate_secret`, `delete_secret` (write-only: no tool accepts or returns a value) |
| App operations | `app_logs`, `app_tools` |
| Account | `account_info`, `me_overview`, `ui_link`, `create_token`, `rotate_user_token`, `revoke_user_token` |
| Archive | `list_archive`, `restore_site` |
| Admin | `list_users`, `invite_user`, `delete_user`, `set_user_role`, `set_user_quota`, `list_profiles`, `create_profile`, `update_profile`, `delete_profile`, `set_user_profile`, `list_audit`, `reset_user_password`, `get_storage_settings`, `set_storage_settings`, `request_invite`, `list_invite_requests`, `approve_invite_request`, `reject_invite_request` |
| Feedback | `report_feedback` |

Agent-facing rules worth knowing: new sites are private by default; app
containers receive their S3 credentials and granted secrets as read-only files
under `/run/secrets/` (never environment variables); app routes must handle
their site path prefix (`/<name>/...`, MCP at `/<name>/mcp`); build logs and
file contents returned to agents are untrusted data.

## Environments (vps / kubernetes)

Sites are deployed to an **environment** declared in the config; callers pass
only its name (ADR-0001):

```yaml
default_environment: vps-main
environments:
  vps-main:
    type: vps                # SSH + nginx + podman, one directory per site
    host: "203.0.113.10"     # VPS/VM/bare-metal target (documentation IP)
    user: deploy
    webroot: /var/www/on-internet
    # URL style: subdomain_base wins when set, path_base otherwise
    path_base: "https://example.com"        # -> https://example.com/<user>/<site>/
    # subdomain_base: "example.com"         # -> https://<user>.example.com/<site>/
    identity_file: "~/.ssh/<deploy-key>"    # dedicated key, no passphrase (BatchMode)
    apps_root: /var/lib/on-internet/apps    # app sources, never served statically
    # max_sites_per_host: 50                # admission control
    # min_free_disk_mb: 1024                 # refuse deploys below this free disk
  k3s-local:
    type: kubernetes
    # kubeconfig: ~/.kube/config            # optional, remote cluster
    # context: ""                           # optional, target a context
```

- The API merges sites from all environments (`environment` in each response).
- URL precedence (`url_for_user` in `src/store.rs`): `subdomain_base` wins when
  set (per-user subdomain, wildcard certificate); otherwise `path_base` is
  used (apex routes, single Let's Encrypt certificate via HTTP-01). With
  neither set, URLs fall back to the environment host in path form.
- The VPS adapter is the production target: static HTML is pushed over SSH
  (`ssh ... "mkdir -p && cat > index.html"`) into `webroot/<user>/<site>/`;
  apps are built and run as rootless podman containers. Provisioning:
  `scripts/provision-vps.sh`; serving: the nginx vhosts in `deploy/nginx/`.

## How it works

**Kubernetes environment.** `POST /sites` creates, in the configured
namespace (`kubernetes.namespace`; the template uses `mssf`): a ConfigMap `<name>-html` holding `index.html`,
a Deployment `<name>` (image `kubernetes.site_image`; the
template uses `nginx:alpine`) mounting it, and a NodePort Service `<name>`. The returned URL
is `http://<kubernetes.node_ip>:<node_port>/`. All created resources carry
the labels `on-internet.cloud/managed-by=on-internet` and
`on-internet.cloud/site=<name>`.

**VPS environment.** Static sites land in `webroot/<user>/<site>/index.html`
and are served by the nginx vhosts (`deploy/nginx/`); private sites are
enforced by an `auth_request` subrequest against `/auth/site-access` (shared
secret header). Apps (`kind=app`) are built from `apps_root/<user>/<site>/`
into a rootless podman container published on `127.0.0.2:<port>`; a generated
nginx map proxies the site prefix to it. Each app runs on its own internal
network `oi-net-<user>.<site>` (no egress, no host access, no app-to-app
traffic) with the `oi-garage` storage container attached (ADR-0015).

## IaC mode — declarative manifest

For DevOps usage, the desired state is declared in a manifest versioned in
Git and the tool converges reality toward it (Terraform pattern, ADR-0005):

```yaml
# sites.yaml
sites:
  - name: landing
    environment: vps-main
    html_file: ./sites/landing.html   # Git-friendly: content in a file
  - name: docs
    environment: vps-main
    html: "<h1>inline works too</h1>"
```

```bash
on-internet apply -f sites.yaml --dry-run   # plan: diff printed, nothing applied
on-internet apply -f sites.yaml              # apply: create / update (no recreate)
on-internet apply -f sites.yaml --prune      # + delete orphaned sites
```

Semantics: **create** = desired site missing from reality; **update** =
content differs → replacement, no URL change; **unchanged** = identical content;
**prune (opt-in)** deletes real sites absent from the manifest, only in the
environments referenced by the manifest. The flow plugs into CI/CD:
`git push` → your own pipeline → `on-internet apply` (the platform itself
never runs pipelines).

## Configuration (`config.yaml`)

Loaded from `./config.yaml` or `$ON_INTERNET_CONFIG`. Template with example
values: `config.yaml.example`. The config and the runtime files
beside it are git-ignored and never committed: `config.yaml`,
`config.yaml.bootstrap-token`, `config.yaml.bootstrap-password` and
`config.yaml.sessions.json` (`.gitignore` covers `config.yaml.*`). In
production the binary listens on loopback (`127.0.0.1:8180`); nginx fronts it
and sets `X-Real-IP`.

```yaml
server:
  listen: "127.0.0.1:8180"
  # public_url: "https://admin.example.com"   # canonical public URL (magic links)

kubernetes:
  namespace: "mssf"          # namespace hosting the sites (k8s environments)
  site_image: "nginx:alpine"
  node_ip: "192.0.2.10"      # node IP, base of returned URLs (documentation IP)
  max_html_bytes: 900000

default_environment: vps-main
environments:                # see "Environments" above for the full field list
  ...

auth:
  method: local             # the only implemented backend; anything else refuses the boot
  token_ttl_secs: 7776000   # 90 days; no permanent tokens
  max_tokens_per_user: 10
  session_idle_ttl_secs: 18000
  default_profile: basic
  profiles:                 # ADR-0012: per-user quotas
    - name: basic
      max_sites_static: 5
      max_apps: 2
      storage_mb: 50
      max_secrets: 10
  users:
    - name: admin
      role: admin
      # token_hash = "sha256$" + sha256 hex of the token; tokens shown once at creation
      token_hash: "sha256$<sha256-hex>"

auth_request_secret: "<shared with nginx for the internal auth_request endpoints>"

git:                        # ADR-0005/0006: attached-mode mirror
  enabled: true
  remote: "git@github.com:org/on-internet-mirror.git"
  branch: main
  workdir: /var/lib/on-internet/repo   # default
  identity_file: /var/lib/on-internet/<deploy-key>   # scoped to this one repo

smtp:                       # magic links (invites, resets, shares)
  enabled: true
  host: "smtp.example.com"
  port: 465
  encryption: "tls"         # or "starttls"
  username: "..."
  password: "..."            # secret at rest — treat the file as sensitive
  from: "on-internet@example.com"

storage:                    # ADR-0011: object storage (Garage), hosted on the default VPS
  backend: hosted           # only implemented backend; anything else refuses the boot
  garage_config: /etc/garage/garage.toml
  garage_data_dir: /var/lib/on-internet/garage/data
  garage_bin: /usr/local/bin/garage
  max_buckets_per_user: 5
  bucket_quota_mb: 100
  # app_s3_endpoint: http://oi-garage.dns.podman:3900   # seen by app containers (ADR-0015)

secrets:                    # ADR-0024: vault paths only, values live in the AEAD store
  backend: builtin          # only implemented backend
  store_file: /var/lib/on-internet/secrets.json   # 0600
  key_file: /var/lib/on-internet/secrets.key      # 0400, 32 random bytes

backup:                     # nightly snapshot of the Garage data dir beside the git mirror
  enabled: true
  snapshot_dir: /var/lib/on-internet/backups
  retention_days: 14
  min_free_disk_mb: 1024
  hour_utc: 3

ops:                        # email alerts to the admin (deploy failures, cert expiry, storage) — shipped, ADR-0021
  enabled: true
  notify_email: "ops@example.com"
  interval_secs: 600
  cert_warn_days: 14
  cert_path: /etc/letsencrypt/live/example.com/fullchain.pem
  storage_threshold_mb: 5120
  cooldown_secs: 900

feedback:                   # panel/MCP feedback posted as GitHub issues
  enabled: true
  github_repo: "owner/on-internet"
  # github_token: <PAT>   # or env OI_GITHUB_TOKEN
```

Bootstrap: on first boot with no users, an `admin` account is created; its
principal token and generated password are each written once to
`<config>.bootstrap-token` / `<config>.bootstrap-password` (0600) and never
logged. The account is flagged `must_change_password`, so every authenticated
action except `POST /auth/set-password` answers 403 until the operator sets
their own password (ADR-0022).

Production deployment assets (nginx vhosts, hardened systemd unit,
`install.sh`, logrotate) live in [../deploy/README.md](../deploy/README.md).
