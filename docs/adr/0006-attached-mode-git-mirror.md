---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0006: Attached-mode Git mirror (no platform-managed repo creation)

- Status: Accepted
- Date: 2026-10-25

## Context

The Git mirror (ADR-0005) needs a repository to push to. Two operating models
were considered:

- **Managed mode**: the admin gives the platform an API token with repo
  creation rights; the platform creates the repository, keys and remote
  automatically.
- **Attached mode**: the admin creates the repository ahead of time and
  grants the platform write access scoped to that single repository
  (SSH deploy key or a repository-scoped token). The platform only pushes.

Enterprise adoption was a decisive factor: organizations already have
repositories, organizations and permission policies; an attached mirror fits
into their existing structure instead of requiring an account-wide powerful
credential handed to a self-hosted service.

## Decision

Attached mode is the core (and for now, the only) model:

- The admin declares the remote, branch and SSH key in the admin panel; a
  "test connection" action (`ls-remote` with the configured key) validates
  the setup step by step.
- The platform stores no forge API token and never creates repositories.
- Push credentials are a deploy key scoped to one repository — minimal blast
  radius, revocable in one click, no expiry management.

A managed convenience layer (provider-specific, opt-in, off by default) may be
added later if onboarding friction is observed with real users; it must not
become a requirement.

## Consequences

- Works with any Git host (GitHub, GitLab, Gitea, self-hosted forges) today —
  the platform stays a Git mirror, not a forge manager.
- One-time manual setup per instance, absorbed by the connection test in the
  panel rather than by automation.
- No account-wide credential at risk if the instance is compromised.
