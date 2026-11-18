---
date: 2026-10-31
author: clement-bou
status: accepted
---

# ADR-0012 — Quota profiles per user

**Status**: accepted (implemented 2026-10-30)

## Decision

Resources are bounded **per user, via named profiles** — not per site:

```yaml
auth:
  default_profile: basic
  profiles:
    - name: basic        # default: 5 sites / 50 MB aggregate object storage
      max_sites: 5
      storage_mb: 50
    - name: pro
      max_sites: 20
      storage_mb: 500
```

- A user with no explicit profile gets `default_profile` (boot-migrated to
  `basic` = 5 sites / 50 MB).
- A legacy per-user `max_sites` override still wins if set (back-compat).
- New users are created with `max_sites: null` — the profile decides.

## Enforcement

- **Sites**: `access::check_quota` uses the effective quota
  (override → profile). Admins are exempt.
- **Object storage (aggregate per user)**: Garage 2.5 has no per-key global
  quota, so the platform enforces it: each new bucket gets
  `min(bucket_quota_mb, user_quota - used)` as its native Garage quota, and
  bucket creation is refused once the aggregate is reached. The sum of
  writes is therefore hard-bounded by the profile quota. Usage is the sum of
  `bucket info` sizes, exposed in the UI and `account_info`.

## Admin surface

- REST (admin-only): `GET/POST /admin/profiles`, `PUT/DELETE
  /admin/profiles/{name}`, `PUT /admin/users/{name}/profile`.
- MCP (admin-only): `list_profiles`, `create_profile`, `update_profile`,
  `delete_profile`, `set_user_profile`.
- UI admin tab: profiles table (create/edit/delete) + per-user profile
  selector in the Users tab.
- Protections: the default profile cannot be deleted; a profile in use
  cannot be deleted (reassign users first).

## Rationale

Per-user is the natural billing unit for a future SaaS (self-hosted stays
free/open): "basic = 5 sites / 50 MB" is a plan. Per-site storage quotas
would be arbitrary since data belongs to the user, not to a site (a site
can be converted or deleted; its buckets survive).
