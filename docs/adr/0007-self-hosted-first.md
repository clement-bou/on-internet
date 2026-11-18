---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0007: Self-hosted first; a managed SaaS would be one full-option deployment plus pricing

- Status: Accepted
- Date: 2026-10-25
- Product note: the full business reasoning (audiences, open-core model,
  monetization) lives in on-internet-doc (2026-10-25-product-positioning.md);
  this ADR records only the architecture-side decision and its rules.

## Context

The product serves two distinct audiences:

- **Companies (self-hosted, open source)**. The people involved are DevOps
  engineers (deployment, IaC, Git-attached versioning) and sysadmins who
  assign users, roles, quotas and SSO. Self-hosting is the adoption argument;
  open source builds the trust.
- **Non-technical individuals (full managed, subscription)**. They deploy on
  the fly by paying; compute, domains and versioning are managed for them.
  Their only interaction is the onboarding magic link and their agent.

The long-term question was raised: should the managed offering drive the
roadmap, or the self-hosted one?

## Decision

**Self-hosted is the current focus.** Build the core cleanly first; a SaaS
may or may not come later.

The key realization shaping the architecture: a full managed offering is not
a different product — it is **one large full-option deployment of this
product, plus pricing**. The instances a company self-hosts and the instances
a subscriber uses are the same binary. Therefore:

- One core, two (potential) distributions. Feature flags per edition, never
  divergent code paths.
- Every architectural decision must stay neutral to the deployment model.
  The existing ADRs already comply: host-agnostic environments (0001),
  attached-mode Git (0006), auth backend seam (0003).
- Quotas, admission control and per-user site limits are not just ops
  hygiene — they are the same mechanisms a paid plan would enforce. They are
  built as first-class primitives.
- SaaS-only concerns (billing, automated per-user domain provisioning, abuse
  moderation, multi-tenant hardening) are parked and must not leak into the
  critical path while the product is self-hosted-only.

## Consequences

- The current production instance (`on-internet.cloud`) is dogfooding, not a
  commercial offering.
- Enterprise-oriented hardening (TOTP, SMTP, grants, OIDC, k8s provider,
  packaging, audit) is the roadmap backbone.
- If a SaaS is ever launched, most of the work should be billing plus
  onboarding polish — not architecture. If it is not, that is a signal the
  core stopped being deployment-neutral, and the ADRs should be revisited.
