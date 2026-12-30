# on-internet

A self-hosted publishing platform, shipped as a single Rust binary: an AI
agent submits an HTML page or a full application over MCP and gets back a
live URL — with Git versioning, per-user subdomains, quotas and
authentication handled. Run it on your own infrastructure (a VPS over SSH
or a Kubernetes cluster); your users' agents connect to your instance.

## What it does

### Publishing and hosting

- **Two artifact kinds.** `static`: a single HTML page, live in seconds.
  `app`: a project folder (a `Dockerfile` at the root plus sources) that the
  platform builds and runs in a rootless container. Sites convert between
  kinds in place (`convert_site`) — URL, visibility and shares survive.
- **Config-declared environments.** Targets are declared in `config.yaml`:
  `vps` (SSH + nginx + podman, the production target) and `kubernetes`
  (ConfigMap + Deployment + NodePort Service). Callers pass only an
  environment name (ADR-0001).
- **Per-user namespaces.** Sites live at `https://<user>.<domain>/<site>/`
  when the environment sets `subdomain_base` (it takes precedence when set),
  otherwise on the apex as `https://<domain>/<user>/<site>/` via `path_base`
  (ADR-0009). Usernames are editable; a rename moves the whole namespace.
- **Private by default.** Sites are private unless published
  (`public: true`). Sharing emails a one-shot, replay-proof link that
  doubles as the invite for recipients without an account (ADR-0008); on
  apps, shares can expose `ui`/`api`/`mcp` channels via site-scoped
  tokens (ADR-0013).
- **Preview slot.** An app can be built into a second slot at `/<site>-pv/`
  (ADR-0014): iterate with `update_site(preview: true)`, then
  `publish_preview` — the live site is never touched meanwhile.
- **Git versioning.** Every change is pushed to a Git repository you attach
  (deploy key scoped to that one repo, ADR-0006); the repo doubles as backup
  and as the IaC manifest for `on-internet apply` (ADR-0005).
- **Archive and restore** of deleted sites; per-site QR code.
- **In progress:** per-site rollback from Git history (ADR-0017), custom
  domains with DNS-TXT proof (ADR-0019).

### Apps and data

- **Isolated runtime.** Apps run rootless (podman) on a per-app internal
  network — zero runtime egress, no host access, no app-to-app traffic —
  with ports on a dedicated loopback alias proxied by nginx (ADR-0015).
- **Object storage for persistence.** An S3-compatible store (Garage, run by
  the platform as a container on each app's network) gives each user
  buckets; each app gets its own key, scoped to the buckets linked to it.
  Bucket data is never in Git.
- **Exposed endpoints.** An app can serve an HTTP API and a streamable-HTTP
  MCP endpoint at `/<site>/mcp` (ADR-0013) — always bearer-token protected,
  even on public sites. Omitted exposure flags are auto-detected from the
  project files.
- **Secrets vault.** Per-user secrets, AEAD-encrypted at rest
  (XChaCha20-Poly1305), injected into app containers as read-only files at
  `/run/secrets/<NAME>` (ADR-0024). No read path: values never leave the vault
  over the API/MCP surface — they enter only through the panel fill endpoint
  (`POST /secrets/{name}/fill`, session + CSRF + step-up; bearer refused).
- **Quotas.** Named profiles bound per user: max static sites, max apps,
  aggregate storage MB, max secrets; admin-managed and enforced at creation
  (ADR-0012).
- **Ops visibility.** `app_logs`, `app_tools`, `get_site_files` (secrets
  redacted), an audit ring (`GET /admin/audit`), host/site metrics, nightly
  object-store backups, ops alerts by email (shipped; ADR-0021).

### Identity and security

- **Humans:** argon2-hashed passwords; server-side, individually revocable
  sessions (opaque `HttpOnly` cookie; pre-v3 signed session cookies are still
  accepted and expire only by TTL); optional TOTP 2FA with hashed
  recovery codes (an admin can require it per user); invite-only accounts
  via one-shot email magic links; reset links; forced password change on
  first login (ADR-0022).
- **Agents:** named bearer tokens per user, stored as SHA-256 hashes only,
  with a mandatory end-of-life, rotation and revocation; site-scoped tokens
  for shared apps.
- **OAuth 2.1 authorization server** built in (discovery documents, dynamic
  client registration, authorization code + PKCE S256, rotating refresh
  tokens), so hosted MCP clients such as claude.ai can connect without a
  static header (ADR-0010).
- **Roles** `admin` / `user`; a same-origin trust boundary with a per-session
  CSRF token on cookie-authenticated mutations (shipped; ADR-0020); private
  sites enforced fail-closed by nginx `auth_request`; security headers on
  every response.

### Operations

- One binary serves the REST API, the MCP server (`POST /mcp`, streamable
  HTTP) and the embedded web UI (admin panel, per-user panel, public landing
  page), behind nginx (TLS termination, rate limits, vhosts).
- Fully config-driven: `config.yaml` (template with example values:
  `config.yaml.example`), plus an IaC mode:
  `on-internet apply -f sites.yaml [--dry-run] [--prune]`.
- Production assets in `deploy/` (nginx vhosts, hardened systemd unit,
  `install.sh`); `scripts/provision-vps.sh` provisions a VPS.
- Local development: `scripts/dev-stack.sh start` boots a disposable
  loopback-only stack (platform + Garage S3 + SMTP sink); see
  [docs/local-dev.md](docs/local-dev.md).
- In-app feedback (`report_feedback` tool / `POST /api/feedback`) posts a
  GitHub issue on this repository.

## Architecture

```mermaid
flowchart LR
    agent["AI agent (MCP client)"] -- "POST /mcp, Bearer token or OAuth 2.1" --> nginx
    browser["Browser (panels, published sites)"] -- HTTPS --> nginx
    nginx["nginx: TLS, rate limits, auth_request, vhosts"] -- "127.0.0.1:8180" --> oi

    subgraph oi["on-internet: one Rust binary"]
        rest["REST API"]
        mcp["MCP server, streamable HTTP"]
        ui["Embedded web UI (admin + user panels)"]
    end

    oi -- "SSH, deploy user" --> vps["VPS provider: webroot + nginx + rootless podman apps"]
    oi -- "kube API" --> k8s["Kubernetes provider: ConfigMap / Deployment / Service"]
    oi -- "git push, scoped deploy key" --> git["Git mirror (your repository)"]
    oi -- "S3 API, loopback" --> s3["Garage object storage, per-user buckets"]
    oi --- vault["Secrets vault: AEAD store (store 0600, key 0400)"]
```

## Connect an agent

Add the MCP server to the agent's config (endpoint `https://<your-domain>/mcp`):

```json
{
  "mcpServers": {
    "on-internet": {
      "url": "https://<your-domain>/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

Tokens are created in the panel (or `POST /users/{name}/tokens`) and shown
exactly once. Hosted clients that cannot send a static header (claude.ai,
...) use the OAuth 2.1 flow instead (discovery at
`/.well-known/oauth-protected-resource`).

Main MCP tools (registered in `src/mcp.rs`; full reference in
[docs/api.md](docs/api.md)):

| Group | Tools |
|---|---|
| Sites and apps | `create_site` `list_sites` `get_site_status` `update_site` `convert_site` `redeploy_site` `rename_site` `delete_site` `get_site_files` |
| Preview slot | `publish_preview` `discard_preview` |
| Sharing and visibility | `share_site` `update_share` `unshare_site` `set_site_visibility` `set_default_visibility` |
| Storage buckets | `create_bucket` `list_buckets` `link_bucket` `delete_bucket` |
| Secrets vault | `create_secret` `list_secrets` `link_secret` `unlink_secret` `rotate_secret` `delete_secret` |
| App operations | `app_logs` `app_tools` |
| Account | `account_info` `me_overview` `ui_link` `create_token` `rotate_user_token` `revoke_user_token` |
| Archive | `list_archive` `restore_site` |
| Admin | `list_users` `invite_user` `delete_user` `set_user_role` `set_user_quota` `list_profiles` `create_profile` `update_profile` `delete_profile` `set_user_profile` `list_audit` `reset_user_password` `get_storage_settings` `set_storage_settings` `request_invite` `list_invite_requests` `approve_invite_request` `reject_invite_request` |
| Feedback | `report_feedback` |

Manual test:

```bash
curl -X POST https://<your-domain>/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"create_site","arguments":{"name":"demo","html":"<h1>Hi</h1>","public":true}}}'
```

## Quickstart

The supported local boot is the disposable dev stack — it generates its own
config, so there is nothing to copy or edit first:

```bash
git clone <this-repository> && cd on-internet
scripts/dev-stack.sh start   # platform + Garage S3 + SMTP sink, loopback only
```

It needs rootless podman (with a working user session), `python3`, `curl`,
`openssl`, `cargo` (the first start builds the binary from this checkout),
and `ssh 127.0.0.1` working in BatchMode (a local sshd with your key
authorized), with loopback ports 8181/1025/3900 free; the first start also
pulls the Garage image from a public registry. Everything stays on loopback
and all data lives under `/tmp/oi-dev-stack`.

On first boot an `admin` account is created; its token and generated
password are written once to `/tmp/oi-dev-stack/config.yaml.bootstrap-token`
/ `config.yaml.bootstrap-password` (0600), and the first login forces a
password change. The panel is at `http://127.0.0.1:8181`. Create an agent
token in the panel, plug it into the snippet above, and call `create_site`.

Teardown: `scripts/dev-stack.sh stop` (`clean` also wipes the data); `status`
and `--help` list the rest — see [docs/local-dev.md](docs/local-dev.md).

For a production boot, write a real `config.yaml` (start from the template
`config.yaml.example`) and run `cargo run`, which reads `./config.yaml` (or
`$ON_INTERNET_CONFIG`). A bare `cp config.yaml.example config.yaml && cargo
run` does not boot on a fresh machine: the example defaults to a
`kubernetes` environment, which requires a reachable cluster at boot, and
the default vault paths under `/var/lib/on-internet` must already exist.

## How it's built

This repository is developed almost entirely by AI agents, under the rules
written down in [AGENTS.md](AGENTS.md):

- **Specs first.** Every story starts from a spec with EARS acceptance
  criteria (`WHEN ... THEN ...`). Work that can change who may access what,
  expose secrets or weaken CI/deploy goes through the full lane: spec pushed
  and reviewed *before* the first code commit, two independent reviewers. The
  default light lane is one PR with one review.
- **ADRs.** Architectural decisions are recorded in
  [docs/adr/](docs/adr/) (24 today), one file per decision.
- **One story, one agent, one worktree.** Each story is developed by an AI
  agent in its own git worktree on a branch `agent/<slug>`, as a single PR
  against `main`. Pushes to `main` are forbidden; PRs only.
- **Review before merge.** Every PR gets at least one formal review from a
  different agent identity (a comment whose first line is
  `VERDICT: APPROVE`), plus an adversarial security review on security
  surfaces. CI must be green (GitHub-hosted runners only): build, unit and
  integration tests, and the ratchet lints `conf_lint` (nginx config safety),
  `no_french` (English-only), `doc_lint` (doc structure), `public_ci_lint`
  (no self-hosted runner, no risky trigger or write permission in workflows).
- **Merge and deploy gates.** Agents may merge autonomously once CI is green
  and the required reviews are posted (ADR-0023). Deploying is a separate,
  human-only gate: the deploy workflow lives in a private operations
  repository and runs only on a manual dispatch by the owner, so a merge
  never deploys by itself.
- **Post-deploy validation.** A dedicated lane replays the story on
  production: real MCP calls with a non-admin validator account (happy path
  plus negatives: bad/revoked token, cross-owner access, mutation without
  CSRF token) and browser-driven UI checks.

## Security

- Passwords are hashed with argon2; only SHA-256 hashes of tokens (and hashed
  recovery codes) are persisted; sessions live server-side and can be
  revoked individually or all at once (pre-v3 signed session cookies are the
  exception: they expire only by their TTL and cannot be revoked).
- Agent tokens are named, per-user, never permanent (mandatory TTL) and
  individually revocable or rotatable; scoped tokens for shared apps never
  yield a full identity.
- Optional TOTP 2FA (RFC 6238); admins can require it per user; fresh
  installs force a password change at first login.
- Hosted MCP clients authenticate through the built-in OAuth 2.1 server
  (PKCE S256, rotating refresh tokens, dynamic client registration).
- Apps are contained: rootless podman, per-app internal networks with zero
  runtime egress, per-app S3 keys, secrets injected as read-only files from an
  AEAD-encrypted vault; platform credentials are stripped before proxying to
  an app.
- Every cookie-authenticated mutation requires a per-session CSRF token and
  an exact origin match (ADR-0020, shipped) — except `/oauth/login` and
  `/oauth/approve`, which skip the CSRF header because they run in a
  third-party popup: `/oauth/login` is protected by an Origin check that
  applies to every caller, `/oauth/approve` by a signed consent token bound
  to the presenting account. Private sites are enforced fail-closed.
- To report a vulnerability, use GitHub private vulnerability reporting
  (see [SECURITY.md](SECURITY.md)).

## Documentation

- [docs/adr/](docs/adr/) — architecture decision records
- [docs/api.md](docs/api.md) — REST API, MCP tools and configuration reference
- [docs/local-dev.md](docs/local-dev.md) — local dev stack
- [SECURITY.md](SECURITY.md) — security policy and responsible disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to contribute
- [CHANGELOG.md](CHANGELOG.md) — release notes

## License

Licensed under either of Apache License 2.0 (LICENSE-APACHE) or MIT (LICENSE-MIT)
at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
