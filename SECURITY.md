# Security Policy

## Responsible disclosure

If you discover a vulnerability in on-internet, please **do not open a public
issue**. Report it through **GitHub private vulnerability reporting**:
<https://github.com/clement-bou/on-internet/security/advisories/new>
(`Security` tab → `Report a vulnerability`).

Please include:

- a description of the issue and its potential impact;
- reproduction steps or a proof-of-concept;
- the affected version / commit.

We commit to acknowledging reports quickly and keeping you informed of the
fix's progress. Validated reports will be credited if you wish.

## on-internet security model

Relevant points for vulnerability analysis:

- **Agent authentication**: Bearer tokens (`Authorization: Bearer <token>`)
  on all sensitive routes (REST API and MCP server). Tokens are named,
  scoped per user, individually revocable. **No token is permanent**:
  every token carries a mandatory end of life (`expires_at`, set at
  creation to `auth.token_ttl_secs`, default 90 days); expired or
  dateless tokens are refused fail-closed. The rollout (rotate) and the
  OAuth refresh grant are the supported ways to renew a lease.
- **Human authentication**: passwords hashed with **argon2**; optional
  **TOTP two-factor authentication** (RFC 6238) with one-time recovery codes
  stored hashed; an administrator can require 2FA per user; one-shot magic
  links for invitations and resets.
- **Sessions are server-side and revocable**: the cookie carries only an
  opaque random identifier (`HttpOnly`, `SameSite=Lax`, `Secure` behind
  HTTPS); session state lives on the server (`<config>.sessions.json`,
  created with `0600` permissions), so any session can be revoked
  individually ("log out everywhere"). A legacy signed-cookie format is
  accepted only until natural expiry, for migration.
- **Secret storage**: tokens are persisted as **SHA-256 hashes**, passwords
  and recovery codes as **argon2 / SHA-256 hashes**. Two at-rest exceptions
  exist and must be treated as sensitive files: TOTP secrets (base32, needed
  to verify codes) and live session identifiers in
  `<config>.sessions.json` (equivalent to bearer credentials). Keep the
  config directory accessible only to the service user.
- **App runtime isolation** (ADR-0015): app containers run rootless
  (podman) on per-app **internal** networks — no runtime internet egress,
  no host access (no sshd/platform API reachability), and no
  app-to-app traffic. Storage is reached through a containerized S3
  backend on the app's own network (`http://oi-garage.dns.podman:3900`),
  published app ports listen on a dedicated `127.0.0.2` loopback alias
  proxied by nginx. Egress is available **only during image build**.
- **Per-app S3 keys** (F3, ADR-0015): each app receives its own garage
  key (`oi-app-<owner>-<site>`) granted only on the buckets linked to
  that site — a hostile app cannot read another app's or the user's
  other buckets. The user's master key is never injected into a
  container. Keys are revoked on app deletion or downgrade to static.
- The configuration file `config.yaml` (which holds these hashes and
  secrets) is **excluded from the Git repository** (`.gitignore`) and never
  committed; a sanitized template is provided as `config.yaml.example`.
