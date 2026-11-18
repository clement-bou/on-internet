---
date: 2026-10-31
author: clement-bou
status: accepted
---

# ADR-0016: User home dashboard — `<user>.<domain>/` as a personal command center

## Status

Proposed (2026-10-31)

## Context

Today `<user>.<domain>/` (the per-user root page, ADR-0009 namespace model)
serves the user's sites but exposes no consolidated view of everything the
platform knows about them. The admin panel (`GET /`) is a global ops tool;
there is no per-user "home" that answers "what do I have, who can see it,
what does it cost me, what changed recently".

The product direction (playground for non-technical users, feels like prod)
means users need a single glanceable page to understand and trust their own
footprint on the platform.

## Decision

1. **Route.** `GET https://<user>.<domain>/` (when the connected user matches
   the namespace owner) renders a **user home dashboard** instead of a bare
   site listing. Other visitors get the current behavior (site listing /
   404). Admins can view any user's dashboard via the admin panel.

2. **Sections (cards).**
   - **Sites & apps** — live, with per-card preview thumbnail, visibility,
     last update, and quick actions (edit, rename, share, archive);
   - **Preview slots** — active `-pv` previews (ADR-0014) with
     publish/discard;
   - **Access** — grants on own sites: who, which channels
     (ui/api/mcp), since when; incoming shares on other people's sites
     with the right granted and by whom;
   - **Resources** — buckets, storage usage vs quota, linked sites;
   - **Secrets/connections** — metadata only (names, scopes, last rotation);
     values never rendered (ADR-0013 rule extended to the dashboard);
   - **Sessions & tokens** — active sessions, agent tokens with last-used;
   - **Archive** — archived sites with restore.

3. **Data source.** A single authenticated endpoint
   `GET /api/me/overview` aggregating existing reads (sites, shares, buckets,
   sessions, tokens). No new write paths; the dashboard is read-only, actions
   reuse existing endpoints. MCP gets an equivalent `me_overview` tool so
   agents see the same picture (minus secrets, per ADR-0013).

4. **UI language.** Light "liquid glass" redesign of this page: soft gradient
   background, generous spacing, delimited glass cards
   (`backdrop-filter`, translucent surfaces), consistent with the existing
   dark/light themes. Scope is this page first; the admin panel redesign
   (parked PR #1 / issue #26) is a separate decision.

5. **Privacy.** The dashboard shows only the owner's data plus share metadata
   where the owner is grantee or grantor. No cross-user visibility.

## Consequences

- One new read-only aggregation endpoint + one page + one MCP tool; no change
  to site serving or auth (existing session/token auth applies).
- Gives non-technical users a trust anchor ("I see everything about my
  stuff") which supports the managed offering's "absence of thinking"
  promise.
- The aggregation endpoint becomes a natural place for future notifications
  (roadmap §7.8: quota close, failed deploy, approved invite).
