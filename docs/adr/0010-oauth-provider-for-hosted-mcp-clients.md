---
date: 2026-10-27
author: clement-bou
status: accepted
---

# ADR-0010: OAuth 2.1 provider for hosted MCP clients (claude.ai et al.)

## Status

Accepted

## Context

Hosted MCP clients — claude.ai, Cowork, mobile apps — only support two auth
mechanisms for custom connectors: OAuth or fully open access. They cannot
attach a static `Authorization: Bearer` header (and even when configured,
claude.ai ignores it and falls back to a broken OAuth flow — see
anthropics/claude-ai-mcp#644). Our MCP server was Bearer-token only, which
blocked the claude.ai connector entirely, while the product goal is "add the
connector to your agent without thinking".

The existing auth stack (ADR-0003) already has: argon2 passwords, server-side
revocable sessions, TOTP, per-user named agent tokens with SHA-256 hashes.

## Decision

Implement a minimal OAuth 2.1 **authorization server** on the on-internet
instance itself (`src/oauth.rs`), backed by the existing account system:

- **Discovery**: `/.well-known/oauth-protected-resource` and
  `/.well-known/oauth-authorization-server` (RFC 8414 / MCP spec).
- **Dynamic client registration** (RFC 7591): public clients, no secret,
  redirect URIs must be https and exact-matched. Clients are persisted in
  `config.yaml` (bounded to the last 50).
- **Authorization code + PKCE S256** (mandatory): the authorize endpoint
  renders a server-side login form (argon2 + TOTP via the shared
  `login_core`) then a consent page. Codes are single-use, 120s TTL,
  in-memory only.
- **Token exchange**: the access token IS a standard named agent token
  (visible and revocable in the UI like any other). The token name derives
  from the client name (e.g. "claude-ai"). A refresh token is issued and
  rotated on every refresh — only hashes are persisted, and the old
  access/refresh pair is invalidated at rotation (stolen-refresh
  detection). Codes are consumed even on a failed exchange (strict
  single-use, RFC 6749).

CIMD (Claude's published identity) is not implemented; clients use DCR
("Register automatically" in claude.ai).

## Consequences

- claude.ai-style connectors work with the existing credentials: sign in
  with the on-internet account, approve once, get a normal agent token.
- No new external dependency, no new secret material class (same token and
  session stores, same config file protection rules).
- The authorize pages are server-rendered (EN/FR via Accept-Language),
  consistent with the share/private landing pages; no i18n of the SPA is
  involved.
- Future SaaS/enterprise IdP (OIDC, LDAP — ADR-0003 seam) remains possible:
  this provider lives beside the local method and mints the same tokens.
