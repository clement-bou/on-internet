# Changelog

All notable changes to on-internet are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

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
  (harness leaks oi-app-* containers — issue #44, SLA 2 weeks)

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
