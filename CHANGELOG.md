# Changelog

All notable changes to on-internet are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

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
