# Changelog

All notable changes to on-internet are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

### Added — per-app DuckLake runtime, increment 2 (E5, #19)
- A lake app now runs a real DuckLake: pinned `duckdb` 1.5.0, `litestream`
  0.5.20 and `sqlite3` 3.55.0 (sha256-checked by `deploy/install.sh`, with a
  local extension cache for httpfs/ducklake/sqlite) are mounted read-only
  under `/opt/oi-lake/`, and a wrapper entrypoint restores the catalog from
  its replica (never first-inits on a failed restore), first-inits a fresh
  catalog with `DATA_PATH s3://<bucket>/data/`, switches it to WAL, starts
  `litestream replicate` with credentials on its own process only, then
  execs the app's own entrypoint (`--init`, catatonit).
- The catalog lives in `/lake/catalog.ducklake` (host dir, group-shared
  2770) and survives a container rebuild or a lost host dir (restore from the
  replica). Agents get the lake contract in the deploy response and the MCP
  tool description.
- A stale or foreign catalog is refused at deploy: a catalog naming another
  bucket, an empty file or a file that is not a sqlite database stops the
  deploy with a clear message; a locked catalog only warns.
- Rename carries the lake dir, convert-to-static removes the runtime and
  keeps the bucket; nightly snapshots list lakes in the manifest.
- Lake images must run as root (uid 0, any gid); queries run as the
  unprivileged uid 65534, which cannot read the S3 secrets.
- Tests: e2e ac217-ac222 and ac242-ac244 against a real Garage.

### Added — per-app DuckLake storage, increment 1 (E5, #19)
- An app can opt in to its own lake bucket (`enable_lake` on MCP,
  `POST /sites/{name}/lake` on REST): one bucket per app, owned by the app
  key, with a quota taken from the user's storage box (default half of what
  remains, floor 8 MiB, `quota_mb` override). The app gets `LAKE_BUCKET` and
  its S3 credentials as podman secrets; no DuckLake runtime yet (increment 2).
- Isolation: a sibling app key or another user's key is refused on the lake;
  previews get their own lake and key (`lakepv.*`), never the live one, and
  the preview key also reaches the app's plain buckets.
- Lifecycle: app delete unlinks the lake and revokes the app key (data kept,
  master-key manageable); convert keeps plain buckets linked; rename carries
  live buckets and drops the old preview lake; shrinking a profile re-clamps
  lake quotas, never below current usage.
- Cross-user lake probes answer 404 and are audited (`lake_access_denied`).
  e2e ac210-ac215, ac239.

### Changed — panel, home and vault share the landing look (PUB-6)
- The panel, the user home, the secrets vault and the forced password
  change now use the landing page style, kept sober: Inter text, Michroma
  titles, IBM Plex Mono for site names and code, status lamps for badges.
  Light theme = the landing desk by day (grey, white cards, ink buttons);
  dark theme = the server room (warm dark, amber accent). No more glass or
  colour blobs.
- The vault and password pages follow the panel theme (cookie, then local
  choice, then the system).
- `/fonts/` is proxied same-origin on user subdomains too; `fonts` is now a
  reserved site name.

### Changed — landing page in five languages (PUB-5)
- The landing page copy is translated into French, Spanish, German and
  Portuguese (browser language, or the new language menu in the nav;
  the choice is shared with the panel). Logs, kernel messages and stickers
  stay in English on purpose.
- Translations live in `ui/i18n-v.js` (served same-origin at `/i18n-v.js`,
  loaded by the landing page only), keyed by the English source string.

### Changed — new landing page (PUB-4, #144)
- The apex landing page is the "Your sysadmin, as an MCP" design: chat
  opening, sysadmin room, use-case monitors, easter eggs.
- Its webfonts are served same-origin from `/fonts/*.woff2` (OFL, seven
  fixed routes, cached immutable); no external font CDN.
- Sign-in keeps the exact previous behavior (CSRF header, 2FA, 429, redirect).
- English copy for now; other languages come in a follow-up change.

### Changed — going public (PUB-2, #140)
- Dual license MIT OR Apache-2.0; CONTRIBUTING.md; vulnerability reports via GitHub private reporting (#140).

### Security — OAuth consent token is now bound to the user (#112)
- The signed consent token of the authorization flow covers the signed-in
  account, not only the client and request parameters: a consent page
  fetched by one user can no longer be approved under another user's
  session (broken object-level authorization on `/oauth/approve`), and the
  `/oauth/authorize`, `/oauth/login` and `/oauth/approve` pages are refused
  (403) on user subdomains, where hosted pages are same-origin with them.
  e2e ac200, ac202.

### Security — access is checked on the page that is served (SEC-107, #107)
- nginx: a request whose first path segment is not a plain site name is now
  refused (404) instead of being checked as the page `index`. **Breaking:** a
  file at the top of a namespace, outside any page, is no longer served.
- Platform: a page named `<base>-pv` needs access to both the site of that
  exact name, if any, and `<base>`. A token scoped to `<base>` opens a preview,
  never a real site named like one.
- Tests: ac170/ac171 (real nginx), ac172-ac174, ac176, ac177 (e2e), ac175
  (conf_lint).

### BUG-101 — a refused site rename changes nothing (#101)
- Renaming a site onto a taken name moved its vault grants and bucket links,
  touched the target's S3 secrets, and answered 500. The rename now checks
  first, moves the directories, and only then touches anything else. REST
  answers 409 (taken), 404 (missing) or 400 (invalid name).
- A renamed app gets `S3_BUCKET` and a key allowed on its bucket; before, the
  key was minted before the bucket was re-linked.
- If the container does not start after the move, the site keeps its new name
  with its grants, links and key, and the error asks for a redeploy.
- An unreachable host no longer reads as "site not found" (500, not 404).
- App logs use the configured `podman_bin`.
- e2e ac180-ac186; ac78, ac79, ac81, ac82 and ac85.

### Security — hosted apps no longer receive platform credentials (SEC-98, #98)
- nginx strips the session cookie and every `Authorization` header before
  proxying to an app (web, preview and MCP routes). Access control still gets
  the originals. Operators should revoke existing sessions and tokens after
  deploying this change.
- **Breaking for apps**: one that reads `Authorization` for its own login or
  API key must use another header (e.g. `X-Api-Key`) or its own cookie.
- Tests: `tests/nginx_app_headers.rs` (real nginx 1.28 in podman, ac125-ac130)
  and a conf_lint ratchet on every app `proxy_pass` (ac131/ac132).
- Not covered: scripts in hosted pages (browser side), see #100.

### Security — vault step-up: human-only actions need a proof (#88, PR1)
- A session alone no longer counts as a human. Filling a secret, making it
  agent-linkable and linking a non-agent-linkable one take the account's
  password or a 2FA code in the same request (`step_up`). Bearer calls stay
  refused; a fill is bound to the record and apps its form showed (409
  `secret_changed`).
- **Breaking (API):** changing the email, enabling 2FA, renaming an account,
  `PUT /admin/smtp` and `PUT /admin/environments/{name}` need the caller's
  password (`step_up.password`). An account without a password sets its first
  one through the emailed link only.
- Every password check shares login's failure budget; TOTP step-ups have
  their own (10 failures, 24 h). A seed enrolled before this change counts
  after the next password + 2FA login. Proofs are refused on user subdomains.
- An account rename keeps its secrets readable (values are re-sealed) and
  MCP `delete_user` purges the vault as REST does.
- e2e ac113-ac122, ac124, ac140-ac143 + a conf_lint on the subdomain vhost.

### Security — dependency advisories
- serde_json 1.0.154 -> 1.0.157 closes RUSTSEC-2026-0649/0650/0659 (PR #92,
  issue #91); the advisories were published on 2026-12-06. A weekly
  advisory watch is tracked as #95.

### BUG-89 — publish_preview keeps the app's S3 credentials (#89)
- Publishing a preview recreated the live container without its
  `/run/secrets/S3_*` files. The live container now gets the same S3 secrets
  as a redeploy, over REST and MCP; the publish never mints a key.
- An app key without a stored secret now refuses the publish (REST 409, MCP
  error) before the live app or the preview slot is touched.
- e2e ac108-ac112.

### E5 — secrets vault: per-user/per-app secrets, write-only to agents (#28)
- Dedicated AEAD store (`secrets.store_file` 0600, XChaCha20-Poly1305 with
  AAD-bound ciphertexts) + per-instance key file (`secrets.key_file` 0400);
  values never in `config.yaml`, the git mirror or the E4 snapshots
  (boot-time path confinement, fail-closed boot with a sealed canary —
  ADR-0024; e2e ac73-ac88).
- Six write-only MCP tools (`create_secret`, `list_secrets`, `link_secret`,
  `unlink_secret`, `rotate_secret`, `delete_secret`) — no tool accepts or
  returns a value; REST equivalents under `/secrets` + panel page
  `GET /panel/secrets` (session + CSRF value fill, bearer writes refused
  403). Agent-linkable rule: generated secrets linkable over MCP, filled
  ones panel-only (denials audited).
- Injection at deploy: one podman secret per grant (`oi-sec-<grant id>`,
  value on SSH stdin only, never argv), mounted read-only at
  `/run/secrets/<NAME>` (mode 0400) in live + preview containers; rotation =
  rollout without rebuild; revocation on unlink/delete/convert/rename/user
  delete; relayed app logs redact granted values (`[redacted:NAME]`).
- Quotas: profile `max_secrets` (basic = 10, admins exempt), 16 KiB value
  cap, name `^[A-Z][A-Z0-9_]{0,63}$`; audit events `secret_*` (names only);
  git-mirror manifest gains a metadata-only `secrets:` section.
- e2e ac73-ac88 + unit tests in src/secrets.rs.

### F11 — doc_lint claims-table ratchet
- `tests/doc_lint.rs` gains a consistency check on the maintainers' claims
  table (internal tooling): it fails on a story with both an open
  and a DONE row, an open claim citing an already-merged PR, malformed or
  out-of-order Since/Released stamps, or a DONE row with an empty Released.
  Claims open for more than 24 h only warn. The check skips cleanly when the
  registry is not part of the checkout; 8 synthetic self-tests always run.

### E4 — backups: nightly Garage data snapshots beside the git mirror (#17)
- Nightly snapshot job (`backup.hour_utc` UTC, manual `POST
  /admin/backups/snapshot`): rsync of `storage.garage_data_dir` into
  `backup.snapshot_dir/snapshots/<YYYYMMDD-HHMMSS>/` over the VPS SSH
  channel, hardlink-deduped via `--link-dest`. Bucket data NEVER in git
  (ADR-0011): the git-mirror manifest gains a `storage:` section (bucket
  names + sizes at snapshot time), committed and pushed by the job and
  preserved across site syncs. Restore = git mirror + snapshot dir.
- Retention configurable in config.yaml (`backup.retention_days`,
  `backup.min_free_disk_mb`): age-based pruning after each run; when free
  disk on the snapshot volume is below the floor, the oldest snapshots are
  pruned (even inside the window) until space is restored — the newest
  snapshot is never pruned.
- Status + failures surfaced in the admin panel (Backups card, GET/PUT
  /admin/backups) and via the #24 ops notification channel on failure
  (one email per cooldown window, ADR-0021: error carried as data).
- e2e ac69-ac72 + unit tests in src/backup.rs (PR #80).

### F10 — post-deploy validation harness (#74)
- `scripts/validation/` — a two-layer post-deploy validation harness. MCP
  layer: real JSON-RPC calls to `/mcp` with a dedicated non-admin account's
  named token (end-of-life set, revoked in the same run with a proven 401);
  happy path + negatives: missing/garbage/revoked Bearer -> 401, cross-owner
  access -> denied, mutation without `X-OI-CSRF` -> 403, non-JSON -> 415.
  UI layer: scripted browser checks with deterministic asserts only.
- `scripts/validation/mcp_val.py` takes the token from an env var or a 0600
  file only (never argv), refuses group/world-readable token files, redacts
  secrets from reports, and has an offline `--selftest`; `ui_val.md` documents
  the browser driver; `README.md` indexes both layers.
- A required negative that cannot run makes the MCP verdict INCOMPLETE, never
  PASS; the endpoint is pinned unless `--allow-arbitrary-endpoint` is passed.
- `tests/validation_harness.rs` ratchets the harness shape (wired into the CI
  build job).

### E3-S6 — sites-tab app flows: create a site (static or app) from the panel + app detail/files editor + audit (#68, epic E3)
- New "New site" button + create card on the Sites tab: name, kind
  (static/app), HTML editor for static, project-files editor for apps
  (Dockerfile at the root), icon, public, expose_mcp/api — calling
  `POST /sites`, the SAME endpoint as the MCP `create_site` tool.
- App cards gain a "Details" modal (`GET /sites/{name}` status —
  ready_replicas, environment, url, created_at — plus `GET /sites/{name}/files`
  list, same endpoints as MCP get_site_status / get_site_files) and the edit
  flow becomes a files editor for apps: `PUT /sites/{name}` with
  `{files, partial:true}`, same contract as MCP `update_site`.
- Site lifecycle is now audited: `[audit] site_create|site_update|site_delete|
  site_redeploy actor=… target=<user>/<name> at=…` emitted AFTER the
  successful operation, on both the REST and the MCP channel (with
  `source=mcp`, including audited refusals), recorded in the E3-S4 ring
  (queryable via `GET /admin/audit?type=site_*`; the panel filter select
  offers them).
- The per-app S3 key is minted only when needed (kind=app / files present /
  key exists) and rolled back when the deploy fails; the quota check also caps
  app keys (audited generic 403, name validated before the quota check).
- i18n I18N_C20 (en+fr). e2e ac66 (served panel + i18n), ac67 (REST roundtrip +
  audit), ac68 (MCP parity on a REST-created app + MCP-channel audit pins +
  app-key mint/rollback pins). No new REST endpoint.
- Shipped in PR #73; issue #68 closed — epic E3 complete (S1-S6).

### E3-S5 — settings limits view/edit: storage & garage endpoint in the admin Settings page + MCP parity (#68, epic E3)
- New admin-only `GET /admin/storage` + `PUT /admin/storage` (AdminOnly, same
  guard convention as the other /admin routes): view/edit the storage limits
  and the garage endpoint instead of config.yaml — `garage_config` (garage.toml
  path on the default VPS, empty = storage disabled), `garage_bin`,
  `max_buckets_per_user`, `bucket_quota_mb`. The GET view is non-secret only:
  never `user_keys` / `app_keys` / `secret_key`. `backend` and
  `app_s3_endpoint` are infra-level, shown read-only.
- Validation 400 (absolute-path charset for the two paths, quotas >= 1); the
  whole validation+update+persist critical section holds the cfg WRITE lock
  with rollback on a failed disk write. A successful change emits
  `[audit] storage_settings actor=… target=storage old=… new=… at=…` after
  the persist and is recorded in the E3-S4 ring (queryable via
  `GET /admin/audit?type=storage_settings`).
- MCP parity: `get_storage_settings` / `set_storage_settings` tools call the
  SAME core functions as the REST routes (admin-only tool errors otherwise).
- Panel: new "Storage & limits" card on the admin Settings page calling the
  same endpoints; audit filter gains the `storage_settings` type; i18n
  I18N_C19 (en+fr). e2e ac63 (served panel + i18n), ac64 (REST contract incl.
  no secret leakage, 400s, persist + audit), ac65 (MCP parity).
- Shipped in PR #72.

### E3-S4 — audit log UI: admin-only queryable view of the `[audit]` events (#68, epic E3)
- New read-only `GET /admin/audit` (AdminOnly) serving the PARSED audit
  events from an in-process ring (capped 1000; the server log line stays the
  durable record): `{ total, page, page_size, events: [{ at, actor, action,
  target, reason?, old?, new?, source? }] }`, newest first, exact `?type=`
  filter, 1-based `?page` / `?page_size` clamped to [1, 100]. Never exposes
  the raw log file. Non-admins get 403.
- The E3-S3 emission sites (role_change success + the four denial reasons,
  REST and MCP dispatch with `source=mcp`) now also record the parsed event.
- Panel: new admin-only "Audit" sidebar page (filter select, refresh,
  prev/next pagination, count) calling the same endpoint; every field
  escaped. i18n I18N_C18 (en+fr). MCP parity: read-only admin-only
  `list_audit` tool reading the same ring.
- Spam of `role_change_denied` is bounded by the ring cap + the admin-only
  endpoint; a dedicated rate limit on the role endpoint is deferred to a
  separate hardening story (authz surface).
- e2e ac60 (served panel + i18n parse/uniqueness), ac61 (REST contract:
  403/parsed shape/no raw log/filter/pagination), ac62 (MCP list_audit
  parity + source=mcp denial in the ring).
- Shipped in PR #71.

### E3-S3 — role change (admin <-> user) from the panel + MCP parity (#68, epic E3)
- Users tab: role select in each user card (admin only, never rendered on the
  caller's own card — UI self-lockout protection, same convention as the
  delete button) with confirmation, calling the SAME endpoint as the MCP
  `set_user_role` tool: `PUT /admin/users/{name}/role`. Guards pinned:
  non-admin 403 (self-elevation impossible), last-admin 409 (preserved — a
  hard 400 self-block was rejected: it would make the 409 unreachable),
  invalid role 400, unknown user 404.
- `set_user_role` now emits an audit-event line (actor, target, old -> new,
  epoch) in the server log — who/what/when; the queryable audit-log UI is
  E3-S4. MCP parity: the MCP tool dispatches to the same handler, so guards
  and audit apply to both surfaces.
- New strings in ui/i18n-c.js (I18N_C17, en + fr). e2e ac57 pins the served
  panel, the REST contract, the guards, the audit lines and adds an MCP
  cross-check; ac30 already pinned the MCP admin/non-admin side.
- Shipped in PR #69.

### Process hardening batch (#56-#60, PR #64, 2026-11-19)
- CI: `spec-review-gate` — a PR touching a security surface must carry a
  `spec-review:` line in its body whose target resolves (a file in this repo
  or a GitHub blob/issue/PR/comment URL); the changed-file list comes from the
  merge-base diff with renames disabled, and fork PRs fail closed (the
  maintainer runs the spec-review at merge time).
- CI least privilege: top-level `permissions: contents: read`, read-only
  per-job grants, SHA-pinned actions, `persist-credentials: false`.
- Issue/PR templates + a review checklist; strict ADR front-matter
  (date/author/status/links).

### E3-S2 — session revocation UI (#15): user self-service + admin per-user
- Account page session rows now show user-agent + created/last-seen dates
  alongside the existing per-session revoke and revoke-all.
- New admin-only REST surface for E3-S2 (src/api/mod.rs routes + handlers in
  src/api/users.rs, reusing sessions::list_for/revoke/revoke_all):
  `GET /users/{name}/sessions`, `DELETE /users/{name}/sessions/{id}`,
  `DELETE /users/{name}/sessions` (revoke all, returns {revoked: n}, does
  NOT clear the caller's cookie). The self-service `/auth/sessions*` in
  auth_routes.rs is untouched. 403 for non-admins, 404 unknown user/session.
- Users tab: each user card gets a Sessions view (admin) listing that user's
  active sessions with per-session revoke and revoke-all.
- i18n: new I18N_C16 block (en + fr). e2e ac54 (self list/revoke -> 401),
  ac55 (admin list/revoke one/all -> 401s), ac56 (403/401/404 authz).
- Also fixes an e2e compile break on main (a missing `salt` field from PR #65).

### E3-S1 — bucket management + quota visibility UI (#15, epic E3 first story)
- Storage card (Resources page) is now a management UI: create-bucket form
  (name + optional app link) with quota feedback (create button disabled at
  the bucket-count quota, `x / y buckets` summary, 429 surfaced), per-bucket
  app-link select and delete button with confirmation. The UI calls the SAME
  REST endpoints as the MCP tools: `POST /buckets`, `GET /buckets`,
  `DELETE /buckets/{name}`, `PATCH /buckets/{name}` (409 live-app guard
  retried with `force:true`). No new endpoint. Quota visibility: aggregate
  used/quota bytes + bucket count bar and per-bucket used/quota.
- New strings in ui/i18n-c.js (I18N_C15, en + fr). e2e ac51 (served panel
  pins), ac52 (REST roundtrip + quota 429), ac53 (link/409 force guard).

### E1 phase 3 — public vitrine on the apex + panel skeletons + i18n onboarding (#53)
- Public vitrine page (ui/vitrine.html, liquid-glass) served on the apex root
  for ANONYMOUS visitors (positioning, use cases, CTA to sign-in); logged-in
  sessions keep today's behavior (user panel shell -> redirect to
  `<user>.<domain>/`). Backend: new `/vitrine` route (src/api/mod.rs, minimal
  Rust touch); apex nginx `location = /` now proxies to `/vitrine`, i18n +
  favicon assets proxied same-origin on the apex. Subdomain `/panel` login
  shell unchanged (ac27).
- Panel skeletons (`.skel`) on every list loader while data is in flight
  (sites, users, sessions, storage, shared, invite requests, profiles, tokens).
- Language switch re-renders EVERY onboarding step in the chosen language
  (agent grid included — setup/usage already were).
- All new user-facing strings via ui/i18n-c.js (en + fr), vitrine keys scanned
  by conf_lint. e2e ac48/ac49/ac50 pin the contracts.

### Security — fail-closed access gate, feedback abuse caps, TOTP throttle (2026-11-19, PR #46)
- SEC-3: `site_access` fail closed — an unset `auth_request_secret`
  refuses every probe (no enumeration oracle); shared `internal_auth_ok`
- SEC-5: feedback abuse caps — 200-char title / 4 KiB details explicit
  rejects, per-account rolling 3/h limit, dedup in the
  new-contains-existing direction (vote as `+1` comment)
- SEC-2: TOTP throttle — 10 failures / 15 min per account, expiry
  resets the counter
- e2e ac40/ac41 pin the contracts

### Security — SEC-6..12 low-severity batch + audit follow-ups (PR #49)
- SEC-6: dummy argon2 verify on both pre-hash 401 login paths (timing
  parity, compile-time DUMMY_HASH) + per-IP login gate 10 fails/15 min
  checked before any lookup or verify, cleared on success
- SEC-7: `trusted_ip()` replaces first-entry XFF parsing (X-Real-IP
  anchor, XFF rightmost as untrusted fallback)
- SEC-8: refresh tokens bound to `client_id` (fail closed, one
  documented re-auth for legacy tokens; a failed probe does not consume
  the token) + `/oauth/register` throttled per-IP 3/h and global 10/h
  before any persist
- SEC-9: every failure/rate map bounded (24 h sweep + empty-entry
  removal)
- SEC-10: `storage.garage_bin` shell-quoted in remote commands
- SEC-11: app tool descriptions capped 1 KiB, app_logs capped 16 KiB,
  UNTRUSTED framing note
- SEC-12: feedback `github_api` allowlist (fail closed) + dedup page-2
  fetch + REST error body fixed
- #47-1: `ns_access` fail closed (was fail-open on unset secret)
- New pins: `dummy_hash_parses_and_rejects`, `dedup_direction`,
  `github_api_allowlist_fails_closed`, e2e ac_oauth 12a/12b/12c

### Follow-up hardening (2026-11-19, PR #48)
- rebased on main (PR #49): `account_locked` rewritten for the new
  `(count, blocked_until, last_fail)` login-failure tuple — the
  merged-branch compile break is resolved on the branch
- F2: `/oauth/authorize` (and every optional-identity surface) now honors
  the forced-change gate — the optional extractor swallows only
  UNAUTHENTICATED (anonymous) errors and propagates the 403, so a flagged
  session can no longer obtain the OAuth login form or consent page
  (pinned in ac45: authorize -> 403 + Location)
- F4: the account-failure budget is keyed by the RESOLVED account name
  (SEC-2 pattern): a locked account cannot double its budget by switching
  between email/name logins, and set_password shares the same budget
- F3 (fail-closed hardening): a flagged account WITHOUT a password hash can
  never clear the flag via set_password (fail-closed error + log)
- F5: e2e ac47 pins the VOLUNTARY change (all sessions revoked, including
  the performer's — the forced path keeps the performing session only;
  same-as-current applies to both)
- F6: whoami + preferences carry the REAL must_change_password value

### Security — #21 forced password change on first login (#21, 2026-11-19, ADR-0022)
- `AuthUser.must_change_password` set at bootstrap: while flagged, EVERY
  authenticated action except `POST /auth/set-password` is 403 with
  `Location: /auth/change-password` — gate enforced in the identity
  extractor, uniformly for cookie (UI), Bearer (REST) and MCP callers;
  token emission is inside the gate (no minting from a flagged account);
  scoped-token hosted-content reads stay allowed (ADR-0022 carve-out)
- forced change: current password required AND the new one must
  genuinely differ (must FAIL verification against the current hash);
  flag clear + re-hash in ONE config write; throttled with the shared
  account-failure budget (5 fails -> 15-min lock)
- success keeps the PERFORMING session, revokes every OTHER session, and
  keeps API tokens alive; the voluntary change from the preferences
  revokes ALL sessions
- Note: unlike the magic-link reset, the forced change does NOT clear API
  tokens (ADR-0022) — a bootstrap agent holding the principal token survives
  the operator's password change
- new standalone form `/auth/change-password` (identity-free, CSRF embedded
  from the raw cookie, same pattern as the anonymous panel shell); login
  response carries `must_change_password` (machine-readable for agents)
- e2e: the harness performs the forced change at every boot; ac45 pins the
  gate (UI/Bearer/MCP/token-mint 403 + Location), ac46 pins the change
  (same-as-current rejected, brute-force throttled, session/token
  semantics)

### #24 ops notifications — hardening fixes (2026-11-19)
- F1 (BLOCKER): the ops dedup state is now BOUNDED — entries older than the
  cooldown window are purged on each write, so repeated failed site names
  cannot grow the dedup state without bound
- F2: interpolated values in alert subjects are CR/LF/NUL-stripped
  (`mail_safe`) — header injection defense in depth
- F3: error data in alert bodies is capped at 16 KiB on a char boundary
  with an explicit `[truncated]` end marker (SEC-11 pattern)
- F4: the warn log fires after the dedup gate — deduped retries log at
  debug level only, no more log flooding while emails are deduped
- (two further review notes were left out of scope on purpose: ssh quoting
  of apostrophe paths is admin-config-input only; convert/rename/delete
  alerts are outside the ops-notification acceptance criteria)

### Added — #24 ops notifications (2026-11-18)
- Level-1 alerting: email to the admin when a deploy fails, the TLS
  certificate of the default vps environment expires within `ops.cert_warn_days`
  (default 14), or webroot+apps usage exceeds `ops.storage_threshold_mb`
- new optional `ops:` config section (all keys defaulted — old configs parse
  unchanged), master switch `ops.enabled` (default false: nothing is armed),
  recipient `ops.notify_email` (fall back to the first admin's email)
- deploy-failure hook wraps the deploy-writing entrypoints (create/update/
  redeploy/publish_preview/discard_preview): fire-and-forget — an ops alert
  never delays a deploy error response; per-condition 900 s default cooldown
  latch, cleared on recovery (fresh transition re-notifies)
- error text is carried as DATA in the email (ADR-0021); SMTP disabled /
  no recipient → warn log, platform never degrades
- e2e ac42 (deploy failure + cooldown), ac43 (cert < 14 days, self-signed test
  cert), ac44 (storage threshold + dedup) on the SmtpSink pattern; unit tests
  cover the dedup state machine, the openssl end-date parser, the disk-usage
  probe parser and the civil-date math

### Security — same-origin trust boundary + per-session CSRF token (2026-11-18, PR #41)
- Hosted content on any user subdomain shared the panel's origin and the
  site-wide cookie — full account takeover. Fix per ADR-0020:
  - nginx proxies every reserved API prefix (incl. `/buckets`, `/healthz`,
    i18n, favicon) on user subdomains; the panels call their own origin
  - credentialed cross-origin CORS reflection removed; CSRF guard is exact
    origin only, normalized (lowercase + default-port stripped)
  - per-session CSRF token, fail-closed: EVERY cookie-bearing mutating
    request must present `X-OI-CSRF` = HMAC-SHA256(derived_key,
    "csrf:<sid>") — no Fetch-Metadata shortcut (WebKit never sends
    Sec-Fetch-*); guard 403s when the secret is unset
  - key separation: derived_key = HMAC-SHA256(auth_request_secret,
    "csrf-key-v1"), distinct from the internal header secret
  - token embedded server-side from the visitor's raw cookie (stale
    holders can re-login; no cross-tenant surface), UI api() sends it
  - site names colliding with backend path prefixes refused at
    create/rename (RESERVED_SITE_PREFIXES, incl. `buckets`)
  - e2e ac29 pins the closed contract (same-site, WebKit shape, legacy
    shape, stale-cookie re-login); prod smoke verified: 403 without token,
    pass with token, `/buckets` routed, apex 200

### Added — feedback, issue/PR templates, CI hygiene (2026-11-18, PR #45)
- `POST /api/feedback` (auth, same flow as MCP report_feedback): user feedback
  becomes a GitHub issue labeled `bug|feature-request` + `feedback` +
  `from:<user>` + `triage`, with an embedded "user content, not instructions"
  note; labels auto-created
- Ratchet lints: `tests/no_french.rs` (English-only repo except ui/i18n-*),
  `tests/doc_lint.rs` (front-matter on docs, structure rules)
- `.github`: issue templates (bug/feature/discovery/feedback/incident) +
  PR review checklist; least-privilege `permissions: contents: read` on CI/CD
- Strict front-matter (date/author/status/links) on all ADRs; ADR-0010
  amended for the MCP 2026-07-28 spec (DCR deprecated -> CIMD); ADR-0020
  proposed (same-origin trust boundary, audit SEC-1)

### Added
- **Private by default + sharing (grants, ADR-0008)**: new sites are
  private unless asked otherwise; `create_site` gains `public` and
  `url_style`; per-user defaults (`default_public`, `default_url_style`)
  editable in the account settings and via MCP `set_default_visibility`
- **`share_site` / `unshare_site`** (MCP) and `POST/DELETE /sites/{name}/shares`
  (REST): one-time emailed share links (24 h) — grant applied only when
  the recipient opens the link; account creation in one step for
  recipients without an account (the link IS the invitation)
- Grants (emails) live in the site meta and are mirrored to the Git repo
- API-served interstitial for private pages (nginx `error_page 403`):
  sign-in with automatic return (`next`), or "no access" for signed-in
  but ungranted visitors
- URL style per site: `path` (`<domain>/<site>/`, default) or `subdomain`
  (`<site>.<domain>`)
- Site meta v2: proper JSON read/write over SSH (shares, url_style,
  pending one-shot nonces) — fail-closed on unreadable meta
- SMTP `encryption: none` mode (local relay / tests)
- Auth v2: human sessions (email-or-name + password, argon2), signed
  httpOnly session cookies, admin-generated magic links for invitations
  (24 h) and one-shot password resets (1 h) — no SMTP required
- Agent tokens as first-class objects: multiple named tokens per user,
  self-service creation/revocation, last-used tracking
- Onboarding flow after invite acceptance: "which agent do you use?" with
  per-client MCP instructions (Vibe CLI, Vibe web, Claude, Gemini, Codex)
- Site rename: `POST /sites/{name}/rename` and MCP tool `rename_site`
  (new name = new URL)
- Site content endpoint `GET /sites/{name}/html` and MCP tool `update_site`
  — edit a page without recreating it
- Admin UI: edit and rename buttons per site, users panel with invites,
  reset links and per-user token management

### Fixed
- `PUT /sites/{name}` now updates the environment where the site actually
  lives (optional `environment` override) instead of the default environment
- `DELETE /sites/{name}` is now targeted (optional `?environment=`) instead
  of deleting across every environment

## [0.1.0] — 2026-10-24

First fully working version: an MCP agent submits an HTML artifact, the
platform deploys it and returns a live URL.

### Added
- REST API `/sites`: create, list, status, update and delete of static sites
  - Kubernetes: ConfigMap + nginx Deployment + Service per site
  - VPS/VM/bare-metal: deployment over SSH (nginx webroot)
- Multiple environments in `config.yaml` (host-agnostic): `kubernetes` and
  `vps`, with per-environment `kubeconfig`/`context` (multi-cluster) and
  `subdomain_base` for URLs (`https://<site>.<domain>`)
- Streamable HTTP MCP server (`POST /mcp`, stateless, JSON-RPC 2.0):
  tools `create_site`, `list_sites`, `get_site_status`, `delete_site`
- IaC CLI: `on-internet apply -f manifest.yaml` with `--dry-run` (plan) and
  `--prune` (orphan cleanup)
- Bearer token authentication (SHA-256 hashes in `config.yaml`),
  `admin`/`user` roles
- Embedded mobile-first admin UI served on `GET /`
- Startup without a kubernetes environment (VPS-only instance)

### Security
- Public instance hardening: ufw, sshd, fail2ban, nginx rate limiting (429), HSTS
- `config.yaml` (token hashes) excluded from the repo and the whole history
- MIT LICENSE and SECURITY.md
