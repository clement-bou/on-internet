---
date: 2026-10-27
author: clement-bou
status: accepted
---

# ADR-0009: v3 namespace model — user-owned namespaces, editable username

## Status

Accepted (retroactive — referenced by the code since the v3 model landed)

## Context

In the v2 model, sites lived in a flat shared space and users had fixed
identifiers. Sharing private pages required per-site grants without a stable
per-user URL space, and URL styles (apex path vs subdomain) could collide
between users.

## Decision

- Every user owns a **namespace** (their username). Each site lives inside
  its owner's namespace: disk layout is `webroot/<user>/<page>`, and the
  canonical URL is either `<user>.<domain>/<page>` (subdomain style) or
  `<domain>/<user>/<page>` (path style). The subdomain is the NAMESPACE, not
  the site name.
- **Usernames are editable**: renaming a user renames their namespace across
  disk, sessions, and site metadata. Constraints remain `[a-z0-9-]` and
  uniqueness.
- Only an admin can target another user's namespace; a non-admin always
  operates in their own.

## Consequences

- Per-user URL spaces never collide; a user can host
  `username.on-internet.cloud/portfolio` and rename themselves without
  breaking the format.
- All v3 code paths (providers, deploy, manifest, sites API) take an explicit
  namespace parameter.
- The pre-v3 e2e tests that assumed a flat webroot had to be migrated
  (webroot/<user>/<page>) — 6 of them are still on the old layout and fail
  until adapted.
