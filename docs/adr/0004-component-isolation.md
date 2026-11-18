---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0004: Component isolation (domain / providers / access / authx / store)

- Status: Accepted
- Date: 2026-10-25

## Context

After the first features landed, two files concentrated everything:
`api.rs` (~960 lines: routing, auth handlers, users, sites, metrics) and
`deploy.rs` (~600 lines: dispatch, admission, access rules, quotas, meta
cache). Shared models (`SiteInfo`, `SiteStatus`) lived in the Kubernetes
adapter while every layer used them. Upcoming work (grants, TOTP, OIDC, Git
versioning) would have piled onto that monolith.

## Decision

One crate, strictly separated modules, minimal `pub` between them:

- `domain.rs` — shared models, zero infrastructure imports.
- `providers/` — host adapters (k8s, vps) behind a documented adapter
  contract; new targets land here.
- `access.rs` — the single home for "who can see/do what" (ownership,
  visibility, quotas, meta cache). Site grants (email-based sharing) will be
  added here.
- `authx.rs` — authentication, independent of the HTTP layer.
- `store.rs` — config persistence + shared `AppState`.
- `deploy.rs` — pure orchestrator: dispatch, admission, host metrics.
- `api/` — router + thin handlers split by resource (auth_routes, sites,
  users, metrics).
- `mcp.rs`, `cli.rs` — thin wrappers over the same core.

Refactors are incremental with the E2E chain (panel, MCP, deploy, delete)
verified after each step.

## Consequences

- Each upcoming chantier has a designated landing zone instead of a fat
  controller.
- No Cargo workspace split for now: module boundaries are proven first;
  crate extraction happens when a boundary is stable.
- Behavior-preserving: verified E2E locally (k3s) and in production before
  release (commit b622468).
