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

## Amendment 2026-12-31 rev 7 — caller identity contract (#152)

**Status**: proposed (revision 7 — round-2, round-3, round-4 and
round-5 adversarial spec reviews applied; spec rev 8 applied the
round-6 reports, rev 9 the round-7 reports, rev 10 the round-8
reports and rev 10.1 the round-9 nits (both APPROVE), all S1a-only — see
below; the story is SPLIT into E7-S1a
network isolation, E7-S1b stable ids, E7-S1c identity headers — full
spec, EARS ACs ac280-ac314 and the review dispositions in
target/vibe/E7-kind-mcp.new.md E7-S1 rev 10). Rev 6/7 apply the
coordinator decision: the name suffix `-pv` is RESERVED for NEW names
(create/rename refuse it ONLY via `validate_site_name`,
src/domain.rs:181-187 — create src/deploy.rs:183, rename target
src/deploy.rs:914 — plus the early checks src/api/sites.rs:227 and
src/mcp.rs:790; `validate_name`/`validate_ns_legacy`/`check_ns`/
`page_names`/`validate_username` are unchanged), so for every name that
can still be created `"<name>-pv"` always means the preview slot of
`"<name>"` — gates 2/3 below are simplified accordingly; pre-existing
`-pv` sites stay readable, access-checked, mapped, deletable and
renamable from, are detected at boot, listed for owner rename, their
owner's preview map entries are suppressed while they exist, and get no
identity (E7-S1a ac289). Spec rev 8 (round 6) and rev 9 (round 7, S1a only) extend the same
reservation to the suffix `-lake`: lake host dirs keep their historical
`<apps_root>/<user>/<name>-lake` / `<name>-pv-lake` paths — S1a does not
move, migrate or newly delete any lake dir (existing removals,
vps.rs:3132-3153, ac221, unchanged) — so no new `-lake` collision can be
created; the handling of EXISTING `-lake` collisions (detection, listing,
destructive-path guard) is split out of S1a into the follow-up story
E7-LAKE collision guard (spec OQ6; E7-S1a keeps only the reservation,
ac289).

**Decision.** When a request to a `kind=app` site passes the nginx
`auth_request` (`/_site_auth` for the UI/API path, `/_site_auth_bearer`
for the site's `/mcp` path) AND all six emission gates below hold, the
two platform endpoints `/auth/site-access` and `/auth/site-access-bearer`
emit the verified caller identity as RESPONSE headers on their 200, and
nginx forwards them to the container. The header names are FROZEN — an app
MUST trust only these seven names and MUST ignore every other `X-OI-*`
header (nginx has no wildcard strip: unlisted client-sent `X-OI-*` are NOT
removed and do reach the container):

- `X-OI-User-Id` — PAIRWISE id of the caller for this app's owner:
  `u_` + 26 chars of lowercase base32 (RFC 4648 a-z2-7, no padding) of
  HMAC-SHA256(platform pairwise key `auth.pairwise_key`, owner internal id
  concatenated with caller internal id), truncated to 26 chars, computed at
  emission time, never stored. Format `^u_[a-z2-7]{26}$`. Two different
  owners see unrelated ids for the same visitor; one owner sees the same
  id across all their apps. **Apps MUST key permissions on X-OI-User-Id.**
  The internal per-account id (`user_id` on the user record, minted once
  at every account creation site, backfilled at boot before listen) is
  NEVER sent to apps.
- `X-OI-User` — DISPLAY name of the caller, renamable (ADR-0009);
  platform-unique, never a stable key; display text apps must not
  parse. Absent for scoped tokens.
- `X-OI-Role` — `admin` or `user`.
- `X-OI-Relation` — `owner`, `admin`, `share` (email grant),
  `scoped-token` (site-scoped share token); precedence: owner, then
  admin, then share.
- `X-OI-Via` — `session`, `token`, `oauth` (OAuth-issued access tokens are
  named agent tokens, ADR-0010). An invalid bearer plus a valid cookie
  falls back to the session (via=session, and the CSRF gate applies).
- `X-OI-Token-Name` — bearer token name, only when Via is `token`/`oauth`.
  ATTACKER-CHOSEN DISPLAY TEXT (OAuth names come from unauthenticated
  dynamic client registration): apps MUST NOT authorize on it nor render
  it unsanitized; never an identifier. Created within
  `[A-Za-z0-9._ -]{1,40}`; OAuth-minted names land in `[a-z0-9-]{1,31}`;
  legacy out-of-charset names are emitted sanitized.
- `X-OI-Share-Email` — grantee email of a scoped share token, only when
  Relation is `scoped-token`.

Scoped share tokens (scope site#owner#site#email#channel) carry NO
account identity: no `X-OI-User` and no `X-OI-User-Id` — only
`X-OI-Relation: scoped-token`, `X-OI-Via: token` and `X-OI-Share-Email`.

A header that does not apply is ABSENT, never empty or stale. PUBLIC
apps get NO identity: on a PUBLIC app, ANY path (the site path and
`/site/mcp` included), no `X-OI-*` header is sent to the container, even
for a logged-in visitor — a public app must not learn who visits it. The
`/site/mcp` bearer gate is unchanged; it decides whether the container is
called, not what it sees. On the MCP path Authorization is cleared
(SEC-98), so the token itself never reaches the app.

**Emission gates (all six must hold; any failure emits no identity at
all — the request may still be proxied, fail closed for the app):**

1. the `X-OI-Internal-Auth` secret check runs FIRST on
   `/auth/site-access` and `/auth/site-access-bearer` (fail closed when
   unset); identity headers are emitted only after it, and only on those
   two routes;
2. visibility + ownership: with `-pv` RESERVED for new names (E7-S1a
   ac289) the slot of page `<name>-pv` is ALWAYS the preview slot of
   `<name>` for every name that can still be created —
   unambiguous; the slot's base metadata is the meta of `<name>` for a
   `-pv` page (the page's own meta otherwise). Identity is emitted only
   if that base metadata EXISTS, is kind=app and PRIVATE, every name of
   the requested page (`page_names`) that has metadata is PRIVATE, and
   the base meta's `meta.owner` resolves to a user record; no-meta,
   unknown or public emits nothing for any credential. A legacy site
   literally named `<name>-pv` (pre-reservation) gets NO identity —
   detected at boot and listed for owner rename, its owner's preview map
   entries suppressed while it exists (ac289);
3. routing (mandatory): both auth locations pass
   `&upstream=$app_upstream` in their proxy_pass query (the apps map is
   keyed on `"$host|$path_site"` and nginx copies unparsed_uri +
   headers_in into auth subrequests, so `$app_upstream` survives there on
   every app route; a client-sent `?upstream=` does not override it —
   do not "fix" this to `$uri`), and identity is emitted only if that
   value equals `127.0.0.2:<the slot's port>` (app_port for a live page,
   preview_port of the base meta for the `-pv` page) — the endpoint
   compares ONLY the upstream value with the slot's port; port uniqueness
   across metas is enforced by the E7-S1a reconcile (ac286, ac280
   allocation) and read through the gate 4 flag (round-5 LOW); a missing
   or mismatched upstream (direct API call, stale map entry, recycled
   port) emits nothing;
4. isolation: the per-slot isolation state of E7-S1a — keyed
   (env, user, name, slot), its OWN store OUTSIDE the site meta written
   locally by the server (one file per env, default
   `<previews_root>/<env_salt>/isolation.json`, in the directory the
   server creates 0750 for the service user; the env is the one that
   served the request — for IDENTITY the endpoint resolves ALL envs
   holding a meta for the (user, name), not the short-circuit first-Some
   of the access check, and two or more envs holding the same user/name
   means no identity; the access decision itself is unchanged and never
   falls to the no-meta default (spec rev 10.1, round 9)), default false,
   refreshed by
   its own reconcile task regardless of ops.enabled and at deploy/boot —
   is true: each app and each preview on its OWN podman network, no legacy
   shared network, oi-garage the only platform peer with forwarding
   disabled. Prerequisite: until the runbook step recreating oi-garage
   with `--sysctl net.ipv4.ip_forward=0` is done, every flag is false and
   NO identity is emitted platform-wide; the validation lane must assert
   a positive case (flag true ⇒ identity emitted), else INCOMPLETE;
5. one credential resolution (session / agent token / oauth / scoped
   bearer — bearer beats cookie; a scoped bearer yields no account
   identity even with a valid cookie; a `must_change_password` account
   gets no identity) produced the identity;
6. CSRF for `Via: session` on unsafe methods: the auth subrequest is
   always a GET on nginx, so both auth locations pass
   `X-Original-Method $request_method` and `X-Original-Host $host`;
   identity is emitted only when the original method is present and
   known (a missing/unknown method counts as unsafe) AND `Origin` exactly
   equals `https://<X-Original-Host>`. Safe methods (GET/HEAD/OPTIONS)
   always pass. All pages of the same user subdomain are same-origin and
   trusted (cookie Domain=root, SameSite=Lax, ADR-0020).

**Anti-spoof / trust rule for apps.** Each of the seven frozen names is
set with `proxy_set_header H $oi_h;` (bound by `auth_request_set` from the
auth subrequest response) at location level on EVERY app location — BOTH
app locations, the `/<site>/mcp` regex location and `location /` — so
client-sent copies — any letter case, duplicated — are overwritten and an
empty value means absent. `X-OI-CSRF` and `X-OI-Internal-Auth` are
explicitly cleared on every app location. Unlisted `X-OI-*` are NOT
stripped (impossible in nginx): **an app SHALL trust only the seven frozen
names and SHALL ignore all other `X-OI-*`.** The underscore variant
`X_OI_USER` is dropped at parse time (`underscores_in_headers` off, pinned
by conf_lint). conf_lint pins the list (case-insensitively, skipping
comment lines and excluding
the `$upstream_http_x_oi_*`/`$oi_*` variable spellings), the
X-Original-Method/X-Original-Host lines and the `&upstream=$app_upstream`
query parameter in both auth locations, the two
explicit clears, `underscores_in_headers` off, and
`proxy_ignore_headers X-Accel-Redirect` on app locations; the scan
excepts `X-OI-Internal-Auth` exactly at the four internal subrequest
locations (`/_site_auth`, `/_site_auth_bearer`, `/_ns_auth`,
`/__oi_denied`) and `X-OI-CSRF` only in the app-location clears, and fails
both inside any app location. Every emitted
string passes one sanitizer at emission time, so CR/LF/comma injection is
impossible by construction. Websockets are not proxied to apps today
and are out of scope.

An app SHALL: authorize on `X-OI-User-Id` + `X-OI-Role` +
`X-OI-Relation`, re-read them on every request (absent = anonymous or
public app); MUST NOT trust `X-OI-*` on any port it opens itself that is
reachable from outside the platform proxy (app ports are published only
on the host loopback alias 127.0.0.2, ADR-0015); MUST NOT mutate on GET
(documentation rule — a mutation behind a GET is the app's own CSRF hole);
and MUST NOT log or forward `X-OI-Internal-Auth`, which is never sent to
apps. If the loopback-only publication invariant is ever relaxed, this
contract is void and needs a new ADR.

**What a private-app owner learns** (shown in the share/invite UI and the
docs): per visitor who passes the access check — a pairwise visitor id
(stable across all of that owner's apps, unrelated between owners), the
display name, the role, the relation, the credential kind, the bearer
token name when a token is used, and the share email for scoped tokens.
Note the correlation this allows: `X-OI-User` is platform-unique and
`X-OI-Share-Email` identifies the grantee, so owners CAN correlate visitors
by name/email across owners — accepted (the owner wants display names) and
documented. The internal account id never leaves the platform.

**Staleness bounds.** Identity is resolved per request from the live
config; the 30 s generation-guarded meta cache bounds the access and
visibility decisions; scoped-token revocation is immediate; session share
revocation bounds by the 30 s cache; long-lived streaming requests (3600 s)
keep the identity fixed at subrequest time; legacy HMAC cookies survive
logout until natural expiry.

**Durability.** The internal id is minted once by a single constructor at
every account creation site (bootstrap, create_user, create_invite,
share_accept, approve_invite_core, the MCP invite tool), backfilled once
at boot before the listener binds, under the config write lock, persisted
with atomic tmp+rename (0600), boot aborts on persist failure; rename
and role change never touch it; ids are never reused after deletion. The
pairwise key (`auth.pairwise_key`) is generated once at boot on existing
installs (32 random bytes hex), stored 0600 with the config, never
API-exposed, backed up by a documented manual owner copy of config.yaml
(E4 snapshots do not cover the config); a missing key means no identity;
rotating it is BREAKING (all pairwise ids change) and an explicit owner
action.

Spec: target/vibe/E7-kind-mcp.new.md (E7-S1 rev 10, stories S1a/S1b/S1c,
ACs ac280-ac314). Companion: ADR-0015 amendment (draft
target/vibe/adr-0015-amendment.md revision 10, applied with S1a).
