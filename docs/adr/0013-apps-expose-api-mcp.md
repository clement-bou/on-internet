---
date: 2026-10-31
author: clement-bou
status: accepted
---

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
      max_sites_static: 5   # static pages
      max_apps: 2           # stateful containers
      storage_mb: 50        # aggregated object storage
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

## Amendment 2026-12-09: apps never see platform credentials (SEC-98, #98)

The platform checks the caller; the app does not take part. nginx removes the
session cookie and every `Authorization` header, whatever its scheme, before
proxying to an app. An app's own cookies are kept. Consequences:

- an app that needs its own login or API key uses its own cookie or another
  header (e.g. `X-Api-Key`), never `Authorization`;
- a hosted MCP app cannot tell callers apart. A trusted identity header set
  by nginx is possible later, if an app needs it.

conf_lint refuses any nginx route to an app without both strip lines.

## Share-scoped tokens for exposed apps (2026-10-31)

Sharing a **private app that exposes API/MCP** mints a **site-scoped
bearer token** (`scope = "site#<owner>#<site>#<email>"`):

- It opens ONLY that site for bearer callers (`/auth/site-access` and
  `/auth/site-access-bearer` accept it) — on `/<site>/mcp` it works even
  without an account.
- It NEVER yields a full identity: the bearer extractors skip scoped
  tokens, so it cannot call the general API.
- Delivered once in the share response (UI copy button) AND in the share
  email; rollout via `POST /sites/{name}/shares/rollout` (old value
  revoked immediately); revoked on unshare. TTL = `auth.token_ttl_secs`.
- Grant model: `ui` = account-based share (session, existing flow);
  `api`/`mcp` = the scoped bearer token. An owner can thus invite Mar to
  the UI only, or UI + MCP + API.

## Never expose tokens to agents (LLM) — 2026-10-31 refinement

A token must NEVER appear in an MCP tool result (the agent would read it)
nor in a REST response. Delivery model:

- `share_site` (REST + MCP) returns `access_url` — a signed one-shot link
  to the platform page `GET /share/access?token=…` — never the token.
- The share email contains that link (not the token).
- The access page reveals the scoped token ONLY via an explicit rollout
  button (`POST /share/access/rollout`), shown once; each reveal rotates
  (previous value revoked). Tokens stay hashed at rest.
- Owner-side rollout: `POST /sites/{name}/shares/rollout` (session);
  unshare revokes the scoped token immediately.

## Amendment 2026-12-31 (rev 4, E7-S1b #152): stable account ids, pairwise key, config backup

- Every account carries an immutable **internal id**
  (`^u_[a-z2-7]{26}$`, minted once by the single constructor
  `userid::UserId::mint`, backfilled at boot before the listener binds),
  stored as `auth.users[].user_id` in config.yaml (0600). It NEVER leaves
  the platform: no API, MCP tool, UI or log returns it. Apps only ever
  see the **pairwise** id derived from it at emission time (S1c):
  `u_` + 26 base32 chars of HMAC-SHA256(pairwise_key, owner_id || caller_id).
- The **pairwise key** lives in the exact config field `auth.pairwise_key`
  (32 random bytes hex, generated at boot when missing, stored 0600 with
  the config, never returned by any API/MCP/UI). Missing or empty key
  means NO identity is emitted (fail closed). **Rotation is BREAKING**
  (every pairwise id changes) and is an explicit owner action: edit
  config.yaml + restart.
- E4 backups snapshot only the Garage data dir + the manifest `storage:`
  section, NOT config.yaml (`src/backup.rs`). The ids and the pairwise
  key are therefore backed up by a **manual owner copy of config.yaml
  (0600)** kept alongside the owner's /opt/on-internet backup. A rollback
  restores the config copy together with the old binary — serde would
  drop the unknown `user_id`/`pairwise_key` fields on rewrite, re-minting
  on re-upgrade and orphaning app-side permissions.
