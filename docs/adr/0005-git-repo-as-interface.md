---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0005: The Git repository is the interface, not the engine

- Status: Accepted
- Date: 2026-10-25

## Context

Planned feature: version and back up published pages in a Git repository
(motivated by a real incident: a site deleted during testing had to be
recovered from a stray `/tmp` copy). Question raised: should the platform also
run continuous deployment from that repo?

The product's stated balance: end users love it because they do not have to
think (a button, an agent tool); technical profiles can adapt it to their own
architecture. An embedded pipeline engine (triggers, runs, statuses, CI
secrets) would turn the platform into a GitOps system and tax every user with
that complexity.

## Decision

The Git repository is a mirror **and** a desired-state manifest, but never the
deployment engine:

- The platform keeps deploying directly and instantly via API/MCP (default
  path, zero thought required).
- The repo stores the published pages plus a declarative manifest — the exact
  format `on-internet apply` already consumes — so it doubles as backup and as
  an IaC entry point.
- Continuous deployment is opt-in and external: the user's own CI
  (Woodpecker, GitHub Actions, GitLab...) runs on push and calls
  `on-internet apply` or the REST API. We document the manifest format and
  ship one example workflow; we do not implement or host pipelines.
- If strict GitOps is ever requested (push as the only deployment path), it
  will be a per-environment/user flag disabling direct deploy — seam noted,
  not implemented.

## Consequences

- One convergence primitive (`apply`), two ways to invoke it: UI/agent button
  or the user's CI. Same core for both audiences.
- No pipeline state, secrets, or job scheduling in the platform.
- The manifest format becomes a public contract and must be documented and
  versioned accordingly.
