---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0003: Local auth backend now, SSO/LDAP as a seam only

- Status: Accepted
- Date: 2026-10-25

## Context

Auth requirements ahead: optional TOTP 2FA, admin-choice SSO (OIDC — Google,
Microsoft, Apple — or a custom IdP), possibly LDAP. Implementing any of them
now would be speculative; ignoring them would paint us into a corner.

## Decision

Front-load the architecture, do not implement:

- Auth lives in `src/authx.rs`, isolated from the HTTP layer (extractors depend
  on `store::AppState`, not on `api`).
- `AuthConfig` carries a `method` field (default `"local"`). Only `local`
  exists: argon2 passwords, HMAC-signed session cookies, one-shot magic links
  (invites 24 h / resets 1 h), named agent tokens (SHA-256 hashes).
- At boot, any `method` other than `"local"` is rejected with an explicit error
  message, never silently ignored.

## Consequences

- Adding OIDC or LDAP later = one new module inside `authx` + a match arm,
  without touching handlers, MCP or providers.
- Server-side revocable sessions must land before TOTP ("log out everywhere"),
  which also unlocks future session hardening.
- Apple OIDC quirk to remember: email is only provided on the first
  authorization — account linking must be designed around that.
