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

## Amendment 2026-11-18 — DCR deprecated upstream (factory phase F4)

The MCP specification revision of 2026-07-28 **formally deprecates Dynamic
Client Registration** in favor of CIMD (Client-Initiated Managed DCR /
Client ID Metadata Documents), alongside: RFC 9728 protected-resource
metadata and RFC 9207 issuer validation, RFC 8707 resource indicators, an
explicit ban on token passthrough, and the removal of session IDs from the
initialize handshake. DCR remains permitted only for authorization servers
without CIMD support, under a >=12-month deprecation window.

Consequences for this ADR, decided (not yet implemented — product work
stays queued, see specs/F4-sota-security.md):
1. Our unauthenticated `POST /oauth/register` (SEC-8 in the 2026-11-18
   audit) aligns with the deprecated flow only; the migration target is
   CIMD: a client posts its Client ID Metadata Document
   (`.well-known/oauth-protected-resource` style discovery + signed
   metadata), no unauthenticated config writes.
2. Follow the upstream timeline within the deprecation window: implement
   CIMD + issuer validation; keep DCR enabled meanwhile (hosted clients
   still rely on it), behind a config flag slated for removal.
3. The status of the ORIGINAL decision stays "accepted"; this amendment
   narrows the registration mechanism only. Implementation lands as a
   queued story (labels security/auth) linking this amendment.
