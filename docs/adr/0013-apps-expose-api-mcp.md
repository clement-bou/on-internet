# ADR-0013 — Apps expose API & MCP endpoints; quotas split static/apps

**Status**: accepted (implemented 2026-10-31)

## Scope expansion

A `kind=app` artifact is a container that can serve **more than a web
page**: a UI, an HTTP API under its own path prefix, and a
**streamable-http MCP endpoint at `/<site>/mcp`**. The end-user product
stays two-kind simple: **static** (page) or **app** (stateful container
with optional storage / API / MCP). Secrets management and egress
control are follow-ups (issues #16/#18), not part of this ADR.

## Exposure model

- `expose_mcp: true` on an app → `https://<user>.<domain>/<site>/mcp`
  is served by the container (nginx proxies the whole prefix already).
- `expose_api: true` → documents that the app serves an API under its
  prefix.
- **Auth is the site's own visibility**: public app = open; private app =
  session cookie OR `Authorization: Bearer <token>` of any user with
  access to the site (the `auth_request` subrequest inherits headers and
  `OptionalIdentity` already accepts bearer). No separate ACL.
- nginx: `proxy_buffering off` + long read timeouts on the site location
  so SSE/MCP streams pass through.
- Flags are set at create/update/convert (REST `expose_mcp`/`expose_api`,
  MCP same args), stored in the site meta, surfaced in `SiteInfo` and as
  badges in the admin UI.

## Quotas split (profiles, ADR-0012 evolution)

A profile now bounds **three** resources per user:

```yaml
auth:
  profiles:
    - name: basic
      max_sites_static: 5   # pages statiques
      max_apps: 2           # conteneurs stateful
      storage_mb: 50        # object storage agrégé
```

- `check_quota` counts per kind (static vs app) at creation/restore.
- Migration: v1 `max_sites` is read through a serde alias into
  `max_sites_static`; v1 profiles get `max_apps = 2` (basic default).
- Admin UI/MCP/REST expose all three fields.

## Rationale

One container = one artifact that may be a site, an API or an MCP —
forcing users to choose "site vs service" upfront is artificial. Keeping
the product surface at two kinds (static/app) preserves simplicity while
the quotas stay honest about what an app costs (compute) vs a static
page (disk).

## Auth model for exposed endpoints (refined 2026-10-31)

- **Web UI + API (`expose_api`)** follow the SITE's visibility:
  public = open to anyone; private = session cookie OR bearer token of a
  user with access (owner, admin, or shared email).
- **MCP endpoint `/<site>/mcp` ALWAYS requires a valid bearer token**
  of a user with access — even on a PUBLIC site. A tool endpoint is a
  machine control plane (tool calls can mutate state); it is never
  anonymous. Anonymous callers get `401` with a JSON hint.

Implementation: nginx `location ~ ^/[a-z0-9-]+/mcp/?$` (only matches app
sites via the upstream map, else 404) with `auth_request
/_site_auth_bearer` → platform endpoint `/auth/site-access-bearer`
(internal secret + bearer-only resolution via
`authx::identity_from_bearer`, no cookie fallback). 401 is rendered as
JSON via `error_page 401 = @mcp_401`. `proxy_buffering off` + long
timeouts for streamable-http/SSE.
