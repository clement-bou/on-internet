---
date: 2026-11-01
author: clement-bou
status: proposed
---

# ADR-0018: Contextual UI link from MCP — one-shot magic login

## Status

Proposed (2026-10-31)

## Context

Agents talk to on-internet over MCP with a bearer token bound to a user
(`identity.name` in `call_tool`). The human behind the agent sometimes needs
to jump into the web UI (admin panel, user home dashboard ADR-0016) without
re-typing credentials. Today the only paths are password login or an
admin-generated magic link — neither is contextual to the MCP session.

## Decision

1. **New MCP tool `ui_link`** (optional `next` path arg, default
   `/u/<user>/`): the server, knowing the caller's identity from the bearer
   token, generates a **one-shot magic login link**:
   `https://<host>/auth/mcp-login?token=<nonce>&next=<path>`.
2. **Mechanics reuse the existing magic-link machinery**
   (`/auth/accept`, `src/api/auth_routes.rs`): nonce hashed server-side,
   TTL 5 minutes, single use with anti-replay, bound to the token's user —
   accepting the link opens a normal signed session cookie (ADR: auth v2)
   and redirects to `next`.
3. **The tool returns only the URL** — no session token, no secret in the
   MCP response (ADR-0013 rule applies: tokens are never exposed to agents).
4. **Scope of `next`**: must start with `/` and stay on the platform origin
   (no open redirect); deep links into the user dashboard sections
   (`/u/<user>/#sites`) are allowed.

## Consequences

- One new endpoint (`/auth/mcp-login`) + one new MCP tool; session creation
  reuses the existing cookie path, so no new auth surface.
- Short TTL + one-shot + same-origin `next` bound the risk of the token
  appearing in URLs/logs.
- Natural pairing with ADR-0016: the agent can send the user straight to the
  relevant dashboard section from the conversation.
