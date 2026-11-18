---
date: 2026-10-31
author: clement-bou
status: proposed
---

# ADR-0017: Per-site rollback via selective git history

## Status

Proposed (2026-10-31)

## Context

Every site is versioned in the attached git mirror (ADR-0005/0006) under
`sites/<env>/<user>/<name>/`. Today a user can restore an **archived** site
(whole-site, from the archive mechanism in `src/git.rs`), but cannot go back
to a previous version of a **live** site without redeploying by hand. A bad
`update_site` is currently irreversible from the UI/MCP.

The mirror layout makes per-site history naturally addressable: each site
owns a distinct path prefix, so git can list and restore commits touching
only that prefix.

## Decision

1. **History listing.** `GET /sites/{name}/history` (REST) and MCP tool
   `site_history(name)` run `git log --format=... -- sites/<env>/<user>/<name>/`
   in the mirror and return commit hash, date, author, message — scoped to
   that site's path only, never the whole repo.

2. **Rollback.** `POST /sites/{name}/rollback {"commit": "<sha>"}` and MCP
   `rollback_site(name, commit)`:
   - verify the commit touches only the site's own prefix
     (`git diff-tree --no-commit-id --name-only -r <sha>` ⊆ site prefix),
     reject otherwise;
   - `git checkout <sha> -- sites/<env>/<user>/<name>/` in the mirror;
   - redeploy the site from the restored files (same path as `update_site`);
   - write a new snapshot commit so the rollback itself is versioned and
     auditable (the repo remains the source of truth).

3. **Scope rules.** Rollback is per site + per environment (the site's
   current environment unless `environment` is passed, consistent with
   PUT/DELETE). Apps (`kind=app`) are included: their sources live under the
   same prefix. Storage/bucket contents are **not** rolled back (git versions
   files, not S3 data — snapshots are issue #17's scope).

4. **Permissions.** Owner or admin only. Scoped share tokens cannot roll back
   (ADR-0013 channel rules apply: ui channel gets the UI button, api/mcp
   channels get the tools).

5. **UI.** Site card gains a "history" drawer listing versions with a
   one-click "restore this version"; the current version is marked.

## Consequences

- Turns the git mirror from passive backup into an active per-site time
  machine — directly supports the "playground, feels like prod" positioning:
  users can experiment freely knowing any site can be reverted in one click.
- Read-only git operations + existing deploy path: no new infra, no new
  write surface beyond what `update_site` already does.
- The prefix-containment check is the safety invariant; it must be tested
  (a commit touching two sites must be refused).
