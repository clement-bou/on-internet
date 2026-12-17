# Changelog

All notable changes to on-internet are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

- PUB-1 (#139, PR-B): the deploy (`cd`), validation-drift and e2e-nightly workflows are deleted from this public repo and now live in the private `clement-bou/on-internet-ops` on its own runner (deploys = Run workflow on `cd` there, owner-triggered only — agents never trigger it); new ratchet `tests/public_ci_lint.rs` (acP7) keeps this repo's workflows on GitHub-hosted runners with the acP5 trigger allowlist, read-only permissions and no YAML merge keys; `tests/validation_harness.rs` drops its `validation.yml` pins (acP7b).

### Changed — landing page in five languages (PUB-5)
- The landing page copy is translated into French, Spanish, German and
  Portuguese (browser language, or the new language menu in the nav;
  the choice is shared with the panel). Logs, kernel messages and stickers
  stay in English on purpose.
- Translations live in `ui/i18n-v.js` (served same-origin at `/i18n-v.js`,
  loaded by the landing page only), keyed by the English source string.

### Changed — new landing page (PUB-4, #144)
- The apex landing page is the owner-approved "Your sysadmin, as an MCP"
  design: chat opening, sysadmin room, use-case monitors, easter eggs.
- Its webfonts are served same-origin from `/fonts/*.woff2` (OFL, seven
  fixed routes, cached immutable); no external font CDN.
- Sign-in keeps the exact previous behavior (CSRF header, 2FA, 429, redirect).
- English copy for now; other languages come in a follow-up story.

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
- e2e ac180-ac186; ac78, ac79, ac81, ac82 and ac85 repaired.

### Security — hosted apps no longer receive platform credentials (SEC-98, #98)
- nginx strips the session cookie and every `Authorization` header before
  proxying to an app (web, preview and MCP routes). Access control still gets
  the originals. Owner, after the deploy: run the cleanup in
  specs/SEC-98-app-credentials.md (sessions, tokens).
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
- serde_json 1.0.154 -> 1.0.157: closes RUSTSEC-2026-0649/0650/0659 (PR #92, squash e12573e, 2026-12-09; issue #91). Found by the 2026-12-09 security housekeeping cargo audit — advisories published 2026-12-06, after the last green audit; weekly advisory watch proposed as #95.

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
  ADR-0024, specs/E5-secrets-db.md ac73-ac88).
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
### F11 — factory: ROADMAP claims-table ratchet (doc_lint check 6)
- `tests/doc_lint.rs` check 6 parses the "Claims in progress" table of
  `../on-internet-doc/ROADMAP.md` and fails on: a story with both an open
  and a DONE row, an open claim citing a PR already merged on origin/main,
  malformed or out-of-order Since/Released, DONE with an empty Released.
  Claims open for more than 24 h only warn. Skips cleanly in CI (no doc
  sibling); 8 synthetic self-tests always run. Caught 3 real drifts on its
  first run (duplicate F10 row, unreleased #77 and F0-F6 claims).

### E4 — backups: nightly Garage data snapshots beside the git mirror (#17)
- Nightly snapshot job (`backup.hour_utc` UTC, manual `POST
  /admin/backups/snapshot`): rsync of `storage.garage_data_dir` into
  `backup.snapshot_dir/snapshots/<YYYYMMDD-HHMMSS>/` over the VPS SSH
  channel, hardlink-deduped via `--link-dest`. Bucket data NEVER in git
  (ADR-0011): the git-mirror manifest gains a `storage:` section (bucket
  names + sizes at snapshot time), committed and pushed by the job and
  preserved across site syncs. Restore = git mirror + snapshot dir
  (specs/E4-backup-snapshots.md).
- Retention configurable in config.yaml (`backup.retention_days`,
  `backup.min_free_disk_mb`): age-based pruning after each run; when free
  disk on the snapshot volume is below the floor, the oldest snapshots are
  pruned (even inside the window) until space is restored — the newest
  snapshot is never pruned.
- Status + failures surfaced in the admin panel (Backups card, GET/PUT
  /admin/backups) and via the #24 ops notification channel on failure
  (one email per cooldown window, ADR-0021: error carried as data).
- e2e ac69-ac72 + unit tests in src/backup.rs.
- Merged via PR #80 (squash e1a06ed on main, autonomous merge per ADR-0023;
  CI 5/5 green on head dd1cf1a). validated-by: goldfish APPROVE R2 +
  redteam APPROVE R2 + CI 5/5 + blocking e2e with E2E_REQUIRE_SSH=1 (skip
  census 0; ac69-ac72) + unit 66/66 + conf_lint/no_french/doc_lint. Merge
  did NOT deploy (cd manual-only per the new deploy gate).

### F10 — validation harness: real post-deploy MCP + browser-UI validation lane (#74)
- AGENTS.md section 3.4 "validation lane": every full-lane story PR gets an
  MCP-val run (real prod /mcp calls with the dedicated non-admin `validator`
  account's named agent token, EOL + per-run rotation + revocation proof,
  negatives: 401 garbage/revoked Bearer, 403 cookie-without-X-OI-CSRF, 415
  non-JSON, cross-owner denied, non-mcp scoped token 401) and a UI-val run
  (Firefox MCP, ADR-0014 preview slot else prod synthetic-only,
  deterministic asserts only), by a dedicated validation subagent; reports
  in on-internet-doc/validations/<run-id>/ with front-matter; validated-by
  cites both runs.
- scripts/validation/mcp_val.py (token from env/0600 file only, never argv;
  refuses group/world-readable token files; redacts secrets from reports;
  offline --selftest), ui_val.md (Firefox MCP driver instructions),
  README.md.
- .github/workflows/validation.yml: nightly drift on main (healthz, TLS
  cert expiry, unauthenticated /mcp shape, nginx -t + service via VPS ssh),
  self-hosted, non-blocking (continue-on-error), report artifact always +
  tracking issue on drift; no secret in CI.
- tests/validation_harness.rs ratchet tests (wired into the ci build job).
- Spec (EARS acV1-acV18), runbook and report template live in on-internet-doc
  (specs/F10-validation-harness.md, ops/validation-harness.md,
  validations/TEMPLATE.md) and were pushed BEFORE this code.
- Round-1 review fixes (PR #76): a required negative that cannot run makes
  the MCP-val verdict INCOMPLETE, never PASS (acV17, spec pushed as doc
  f9f974f before the code fix); the rotated token is assigned on both the
  env and token-file paths; the endpoint is pinned to prod unless
  --allow-arbitrary-endpoint is passed (acV18); the nightly workflow removes
  the deploy ssh key from the persistent runner at job end (trap + cleanup
  step); redact() has no length threshold and tool-result parsing is safe on
  empty content lists.
- Merged via PR #76 (squash 1672035 on main, autonomous merge per ADR-0023;
  CI 5/5 green on head 164985b). validated-by: goldfish APPROVE R3 +
  redteam APPROVE R2 + CI 5/5 + mcp_val.py --selftest 51 checks +
  validation_harness ratchet 7/7. Merge did NOT deploy (cd manual-only per
  the new deploy gate). Live lane pending owner actions on #74: prod
  `validator` account + initial `val-run-*` token (0600+scp) +
  OI_VAL_FOREIGN_SITE / OI_VAL_UI_SCOPED_TOKEN.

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
  successful operation, recorded in the E3-S4 ring (queryable via
  `GET /admin/audit?type=site_*`; the panel filter select offers them).
- i18n I18N_C20 (en+fr). e2e ac66 (served panel + i18n), ac67 (REST roundtrip +
  audit), ac68 (MCP parity on a REST-created app + MCP-channel audit pins +
  app-key mint/rollback pins). No new REST endpoint.
- Merged via PR #73 (squash d98688d219ab14c86752c72d4228846e321c19c8, owner go
  2026-11-21 ~17:1x UTC). CI 5/5 green on head dae4f78 (changes / spec-review-
  gate / build / doc_lint / audit); goldfish + redteam APPROVE (round 3, after
  two review fix batches: MCP-channel site_* audit with source=mcp incl.
  audited refusals, app-key mint only-when-needed with conditional
  access_key-compared rollback, app_keys quota cap, quota 403 leak-safe,
  name validated before quota, ac68 fail-closed). Blocking e2e 72/72 (763.7 s,
  no skips, ac66/67/68). CD green on the main push, prod smoke healthz 200,
  service active. Issue #68 closed — epic E3 complete (S1-S6).
- PR #73 review round 1: the MCP dispatch now emits the SAME site_* audit
  events with `source=mcp` (success and audited refusals `site_<op>_denied`,
  single emission — the MCP path never runs the REST handlers); the per-app
  S3 key is minted only when needed (kind=app / files present / key exists)
  and rolled back when the deploy fails; the quota check also caps app_keys
  (audited generic 403, name validated before the quota check — no SSH stderr
  leak).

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
  with `persist_or_revert` rollback on a failed disk write (PR #69 R1/N1
  pattern). A successful change emits `[audit] storage_settings
  actor=… target=storage old=… new=… at=…` after the persist and is recorded
  in the E3-S4 ring (queryable via `GET /admin/audit?type=storage_settings`).
- MCP parity: `get_storage_settings` / `set_storage_settings` tools call the
  SAME core functions as the REST routes (admin-only tool errors otherwise).
- Panel: new "Storage & limits" card on the admin Settings page calling the
  same endpoints; audit filter gains the `storage_settings` type; i18n
  I18N_C19 (en+fr). e2e ac63 (served panel + i18n), ac64 (REST contract incl.
  no secret leakage, 400s, persist + audit), ac65 (MCP parity).
- Merged via PR #72 (squash fccc97f69cc4e0619a81638f8bd7609a70d7aa15, owner go
  2026-11-21 ~13:5x UTC). CI 5/5 green on head fb4ac6c (changes / spec-review-
  gate / build / doc_lint / audit); goldfish + redteam APPROVE (COMMENT reviews,
  3 LOW non-blocking noted: MCP null-vs-empty garage_config semantic trap,
  empty PUT emits a no-op audit event, no upper bound on quotas). Blocking
  e2e 69/69 (ac63/64/65). CD green on the main push, prod smoke healthz 200,
  service active.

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
- P2 decision (redteam LOW, PR #69 R3, documented in the spec): spam of
  role_change_denied is bounded by the ring cap + the admin-only endpoint; a
  dedicated rate limit on the role endpoint is DEFERRED to the owner
  (authz surface, separate hardening story).
- e2e ac60 (served panel + i18n parse/uniqueness), ac61 (REST contract:
  403/parsed shape/no raw log/filter/pagination), ac62 (MCP list_audit
  parity + source=mcp denial in the ring).
- Merged via PR #71 (squash cda0b67c5aa3accf5715644b51466b3a942dcb25, owner go
  2026-11-20 ~21:1x UTC). CI 5/5 green on head 63c5291 (changes / spec-review-
  gate / build / doc_lint / audit); goldfish + redteam APPROVE (COMMENT reviews,
  3 LOW non-blocking noted: audit_field keeps space/=, role_change_denied spam
  bounded by the ring cap with the rate-limit deferred to owner (P2),
  non-admin probes of /admin/audit not audited — consistent with the other
  admin routes). Blocking e2e 66/66 (ac60/61/62). CD green on the main push,
  prod smoke healthz 200, service active.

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
  panel, the REST contract, the guards, the audit lines (harness stdout.log)
  and adds an MCP cross-check; ac30 already pinned the MCP admin/non-admin
  side.
- Merged via PR #69 (squash 7fc6062fb2c3663d1875f114f454c6e5bf8cf31b, owner go
  2026-11-20 19:21 UTC). CI 5/5 green on head 1db155d (changes / spec-review-
  gate / build / doc_lint / audit); goldfish + redteam APPROVE (round 3).
  Two review fix batches folded in before merge: write-locked
  guard+update+persist on every reachable persister (storage/sites/mcp
  included, frozen files left to owner issue #70) with persist_or_revert
  rollback on failed saves, audited denials (REST + MCP dispatch),
  ac58 (parallel demotions -> [204, 409]) and ac59 (concurrent bucket create
  cannot resurrect a demoted role). Blocking e2e 63/63. CD green on the
  main push, prod smoke healthz 200, service active.

### Process audit P0-P2 batch (#56-#60) — 2026-11-19, PR #64, merge 6b63d30
- Merged via PR #64 (squash 6b63d30, owner go). CI 5/5 green on head 4f41f0c
  (changes / spec-review-gate / build / doc_lint / audit). CD green on the
  self-hosted runner, prod smoke healthz 200 (systemd restart 18:54:43 UTC).
- AGENTS.md + PR template: formal GitHub APPROVE reviews required (>=1 from a
  different identity than the PR author; >=2 goldfish+redteam on security
  surfaces; doc-repo verdicts must also be posted on GitHub) — #56.
- Branch-protection checklist + test-PR plan delivered in on-internet-doc
  ops/branch-protection-checklist.md; the Settings change is an owner action
  — #57 closed (auto-closed by the PR #64 merge; owner decision: rule
  declared but unenforced on the free private plan, risk accepted).
- ci.yml: doc_lint job with on-internet-doc cloned as sibling ../on-internet-doc
  (read-only PAT secret DOC_REPO_READ_PAT, prefix-env git config, base64
  newline-stripped); fails loudly when the sibling is missing — #58.
- ROADMAP claims table: immutable Since (UTC) + new Released (UTC) column,
  enforced structurally by doc_lint — #59.
- spec-review-gate hardened: link target must resolve (realpath-confined to
  the workspace/doc sibling, or https://github.com/clement-bou/ URL with real
  blob/issue/PR/comment target), extended security-surface list, merge-base
  diff with --no-renames and core.quotepath=false — #60.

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
- Also fixes a compile break of the e2e test target on main (start_storage_instance
  missing the #44 `salt` field added by PR #65 after PR #62 squashed in).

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

### Security — SEC-batch-1: fail-closed access gate, feedback abuse caps, TOTP throttle (2026-11-19, PR #46, merge 8b7885a)
- **Audit fix rank 2 (SEC-3 + SEC-5 + SEC-2)**, per specs/SEC-batch-1.md
  (spec-review apex before code, redteam verdict CLOSED):
  - SEC-3: `site_access` fail closed — an unset `auth_request_secret`
    refuses every probe (no enumeration oracle); shared `internal_auth_ok`
  - SEC-5: feedback abuse caps — 200-char title / 4 KiB details explicit
    rejects, per-account rolling 3/h limit, dedup in the
    new-contains-existing direction (vote as `+1` comment)
  - SEC-2: TOTP throttle — 10 failures / 15 min per account, expiry
    resets the counter
  - e2e ac40/ac41 pin the contracts; deployed 2026-11-19 (healthz 200)

### Security — SEC-6..12 low-severity batch + audit follow-ups (PR #49, ca6b0cd)
- **Audit fix rank 3 (#47)**, per specs/SEC-low-batch.md (spec-review
  rounds 1+2 approved before code):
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

### Review round 2 (goldfish, PR #48) — rebase + hardening (2026-11-19)
- branch rebased on main (ca6b0cd, PR #49): `account_locked` rewritten for
  the new `(count, blocked_until, last_fail)` LOGIN_FAILS tuple + SEC-9
  sweep — the merged-branch compile break is resolved on the branch
- F2: `/oauth/authorize` (and every OptionalIdentity surface) now honors
  the forced-change gate — the optional extractor swallows only
  UNAUTHENTICATED (anonymous) errors and propagates the 403, so a flagged
  session can no longer obtain the OAuth login form or consent page
  (pinned in ac45: authorize -> 403 + Location)
- F4: the account-failure budget is keyed by the RESOLVED account name
  (SEC-2 pattern): a locked account cannot double its budget by switching
  between email/name logins, and set_password shares the same budget
- F3 (unreachable hardening): a flagged account WITHOUT a password hash can
  never clear the flag via set_password (fail-closed 500 + error log)
- F5: e2e ac47 pins the VOLUNTARY change (M2: ALL sessions revoked,
  including the performer — G4 stays the exception for the forced path
  only, G1 same-as-current applies to both)
- F6: whoami + preferences carry the REAL must_change_password value

### Security — #21 forced password change on first login (#21, 2026-11-19, ADR-0022)
- **F7: SPEC-CHANGES verdict recorded in the spec BEFORE code** (doc-repo
  commit 6b5cd4d; RQ-1/RQ-3 approved, G1-G4 applied).
- `AuthUser.must_change_password` set at bootstrap: while flagged, EVERY
  authenticated action except `POST /auth/set-password` is 403 with
  `Location: /auth/change-password` — gate enforced in the identity
  extractor, uniformly for cookie (UI), Bearer (REST) and MCP callers;
  token emission is inside the gate (no minting from a flagged account);
  scoped-token hosted-content reads stay allowed (ADR-0022 carve-out)
- forced change (G1): current password required AND the new one must
  genuinely differ (must FAIL verification against the current hash);
  flag clear + re-hash in ONE config write; throttled with the shared
  account-failure budget (G2: LOGIN_FAILS, 5 fails -> 15-min lock)
- success keeps the PERFORMING session, revokes every OTHER session, and
  keeps API tokens alive (G4); the voluntary change from the preferences
  keeps the old M2 semantics (all sessions revoked)
- **NOTED DEVIATION (RQ-3, condition ii)**: unlike the magic-link reset,
  the forced change does NOT clear API tokens — a bootstrap agent holding
  the principal token survives the operator's password change (ADR-0022)
- new standalone form `/auth/change-password` (identity-free, CSRF embedded
  from the raw cookie, same pattern as the anonymous panel shell); login
  response carries `must_change_password` (machine-readable for agents)
- e2e: the harness performs the forced change at every boot; ac45 pins the
  gate (UI/Bearer/MCP/token-mint 403 + Location), ac46 pins the change
  (same-as-current rejected, brute-force throttled, session/token
  semantics per G4)

### #24 ops notifications — goldfish review F1-F4 fixes (2026-11-19)
- F1 (BLOCKER): the ops dedup state is now BOUNDED — entries older than the
  cooldown window are purged on each write, so repeated failed site names
  cannot grow NOTIFY_STATE without bound
- F2: interpolated values in alert subjects are CR/LF/NUL-stripped
  (`mail_safe`) — header injection defense in depth
- F3: error data in alert bodies is capped at 16 KiB on a char boundary
  with an explicit `[truncated]` end marker (SEC-11 pattern)
- F4: the warn log fires after the dedup gate — deduped retries log at
  debug level only, no more log flooding while emails are deduped
- (F5/F6 left out of scope on purpose, noted in the PR: ssh quoting of
  apostrophe paths is admin-config-input only; convert/rename/delete
  alerts are outside the E2 spec EARS)

### Added — #24 ops notifications (E2 ops hardening, 2026-11-18)
- Level-1 alerting (spec E2): email to the admin when a deploy fails, the TLS
  certificate of the default vps environment expires within `ops.cert_warn_days`
  (default 14), or webroot+apps usage exceeds `ops.storage_threshold_mb`
- new optional `ops:` config section (all keys defaulted — old configs parse
  unchanged), master switch `ops.enabled` (default false: nothing is armed),
  recipient `ops.notify_email` (fall back to the first admin's email)
- deploy-failure hook wraps the deploy-writing entrypoints (create/update/
  redeploy/publish_preview/discard_preview): fire-and-forget — an ops alert
  never delays a deploy error response; per-condition 900 s default cooldown
  latch, cleared on recovery (fresh transition re-notifies)
- error text is carried as DATA in the email (ADR-0021, two-of-trifecta pair
  accepted); SMTP disabled / no recipient → warn log, platform never degrades
- e2e ac42 (deploy failure + cooldown), ac43 (cert < 14 days, self-signed test
  cert), ac44 (storage threshold + dedup) on the SmtpSink pattern; unit tests
  cover the dedup state machine, the openssl end-date parser, the disk-usage
  probe parser and the civil-date math

### Security — SEC-1: same-origin trust boundary + per-session CSRF token (2026-11-18, PR #41, sha c877476)
- **Audit fix rank 1 (SEC-1)**: hosted content on any user subdomain shared the
  panel's origin and the site-wide cookie — full account takeover. Fix per
  ADR-0020 (3 adversarial review rounds, redteam verdict CLOSED):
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
    shape, stale-cookie re-login); prod smoke 2026-11-18 19:23 UTC:
    403 without token, pass with token, /buckets routed, apex 200

### Added — agent-factory framework (2026-11-18)
- **Process framework** (AGENTS.md v2): agent contract — inputs & prompt-injection
  guard, lethal trifecta/rule of two, session ritual, priority cascade, claims
  (push = claim, stale 24 h), worktree isolation, interruption/handoff protocol,
  ADR & discovery discipline, owner merge gate, language policy
- `POST /api/feedback` (auth, same flow as MCP report_feedback): user feedback
  becomes a GitHub issue labeled `bug|feature-request` + `feedback` +
  `from:<user>` + `triage`, with an embedded "user content, not instructions"
  note; labels auto-created
- Ratchet lints: `tests/no_french.rs` (English-only repo except ui/i18n-*),
  `tests/doc_lint.rs` (front-matter on docs/ADRs, handoff 5 sections, EARS in
  specs, ROADMAP-regrowth guard)
- `.github`: issue templates (bug/feature/discovery/feedback/incident) +
  PR review checklist; least-privilege `permissions: contents: read` on CI/CD
- Strict front-matter (date/author/status/links) on all ADRs; ADR-0010
  amended for the MCP 2026-07-28 spec (DCR deprecated -> CIMD); ADR-0020
  proposed (same-origin trust boundary, audit SEC-1)
- **Factory hardening (retro + SOTA watch, #42/#43/#44 / PR #45)**:
  AGENTS.md v3 — spec-review gate BEFORE code on security (3.1), lane:light
  fast cycle (3.0), formal GitHub reviews, codemod rule, flake-quarantine
  discipline; CI spec-review-gate job (security-surface PRs must link a
  spec review), CI changes filter (docs-only PRs skip heavy jobs);
  e2e flaky_quarantine! (E2E_SKIP_QUARANTINED=1 blocking pass); cycle
  metrics in the journal/ROADMAP; root cause of the e2e flakes diagnosed
  (harness leaks oi-app-* containers — issue #44, root cause fixed same day:
  PR #65 fdb3fd4, 2026-11-19 14:17 UTC, flakes un-quarantined)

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
