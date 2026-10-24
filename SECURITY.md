# Security Policy

## Responsible disclosure

If you discover a vulnerability in on-internet, please **do not open a public
issue**. Prefer reporting via the repo's **GitHub Security Advisories**
(`Security` tab → `Report a vulnerability`), or by email to
**clementboulanger@icloud.com**.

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
  scoped per user, individually revocable.
- **Human authentication**: passwords hashed with **argon2**, signed
  `HttpOnly` session cookies (HMAC-SHA256, `SameSite=Lax`, `Secure` behind
  HTTPS), one-shot magic links for invitations and resets.
- **No secret is stored in plaintext**: only **SHA-256 hashes** of tokens and
  **argon2 hashes** of passwords are persisted in the configuration.
- The configuration file `config.yaml` (which holds these hashes) is
  **excluded from the Git repository** (`.gitignore`) and never committed; a
  sanitized template is provided as `config.yaml.example`.
