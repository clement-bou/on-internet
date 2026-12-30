---
date: 2026-11-21
author: clement-bou (owner decision)
status: accepted
supersedes: [AGENTS.md section 4 line "Merge = owner manual every time"]
links: [issue #57, issue #56, ../on-internet-doc/ops/branch-protection-checklist.md, ../on-internet-doc/ops/deploy-gate-checklist.md, ../on-internet-doc/journal/2026-11-21-policy-change.md, ../on-internet-doc/journal/2026-11-21-deploy-gate-free-plan.md, ../on-internet/AGENTS.md]
---

# ADR-0023 — Agent-autonomous merge; deploy owner-gated via GitHub protected environment

Owner decision, 2026-11-21 (clement-bou). Supersedes the "Merge = owner
manual every time" line of AGENTS.md section 4.

## Context
Until now every merge on `main` was a manual owner action (AGENTS.md §4),
because branch protection is DECLARED but NOT enforced: the repo is private
and the owner is on the free plan, so GitHub applies no blocking effect to
the protection rule (accepted risk 2026-11-19, issue #57, compensations =
owner merge gate + formal reviews + PR-only pushes — see
ops/branch-protection-checklist.md in on-internet-doc). The compensating
controls that actually gate quality are the ones GitHub DOES enforce
mechanically: CI checks and formal APPROVE review events (#56 — GitHub
refuses self-APPROVE from the PR-author identity, so every counting APPROVE
comes from a different real account). The review loop, not the merge click,
is the real gate — so the owner delegates the merge click to agents and
keeps the one action that must stay human: deploying to production.

## Decision
- **Agent MAY merge autonomously** a PR on `main` once ALL of:
  1. CI checks green on the PR head (the required `ci` jobs per #57:
     `changes`, `spec-review-gate`, `doc_lint`, and `build` + `audit` when
     the diff is not docs-only);
  2. the required formal APPROVE reviews are posted on the PR — >=1 APPROVE
     from a GitHub identity different from the PR author (#56), >=2
     (goldfish + redteam) on security/auth/mcp surfaces;
  3. on security-surface PRs, the spec-review ORDER is verified: the
     `spec-review:` line target existed and the review predates the first
     code commit (F7, #42/#60).
  Self-merge is therefore ALLOWED for agents under exactly those
  conditions — never without green CI + the required reviews.
- **Agent MUST NOT deploy.** Deploy to prod requires the owner's approval on
  the GitHub protected environment `production`: the `cd` deploy job (the
  job that SSHes to the VPS) declares `environment: production`, and the
  owner creates that environment in repo Settings > Environments with
  required reviewer = clement-bou (checklist: ops/deploy-gate-checklist.md
  in on-internet-doc). A merge that pushes `main` starts CD, but the deploy
  job then WAITS for the owner's approval on the environment — merging no
  longer implies deploying.
- Agents still never push to `main` directly — PR only. Until the
  `production` environment exists it is unprotected and deploys proceed
  immediately (transition note documented in the checklist); the owner
  creates it as the follow-up action of this policy change.

## Consequences
- The owner merge gate in AGENTS.md §4 is amended accordingly (self-merge
  allowed per the rule above; deploy gate unchanged = owner).
- `.github/workflows/cd.yml` gains `environment: production` on the deploy
  job — the single mechanical enforcement point for the deploy gate.
- Reviewers (goldfish + redteam on security surfaces) remain dispatched by
  the coordinator; the merging agent verifies the DoD before merging and
  records validated-by in ROADMAP.
- If the plan upgrades or the repo goes public, the DECLARED branch
  protection rule on main activates as-is (#57) and composes with this
  policy: required checks + required reviews become GitHub-enforced, and
  the agent merge remains allowed within them.

## Amendment 2026-11-21 (owner decision, follow-up to merged PR #75 ae6c7e7) — free-plan mechanical deploy gate

Verified in the GitHub UI on 2026-11-21: on a free plan + private repo,
environment protection rules are PAYWALLED — the `production` environment
page shows no protection-rules section, so `environment: production` on the
deploy job provides NO gate. The deploy gate is therefore made FREE and
mechanical instead:

- `.github/workflows/cd.yml` triggers become `on: workflow_dispatch` ONLY —
  the deploy job NEVER runs on push to main (the push-to-main trigger stays
  on `ci.yml` for the build/test jobs, untouched). The
  `environment: production` line is kept on the job: harmless on the free
  plan, and if a paid plan is ever enabled it composes as an extra review
  layer on top of the manual trigger.
- AGENTS.md §4 carries the explicit guardrail: DEPLOY GATE (free plan) — the
  deploy job runs only on manual workflow_dispatch; agents NEVER trigger
  it; the owner triggers it (Actions → Run workflow) or says go/deploy =
  owner approves. A merge on main NEVER deploys by itself.

The merge rule of the Decision section is unchanged: agents MAY merge
autonomously once CI green + required APPROVE reviews posted + spec-review
order verified; agents MUST NOT deploy — on the free plan that is enforced
mechanically by the workflow trigger, not by an environment reviewer.

## Note 2026-12-30 — the deploy workflow left this repo

PUB-1 PR-B (#147) deleted `.github/workflows/cd.yml` from this public repo:
the deploy workflow now lives in the private `clement-bou/on-internet-ops`
repo (owner-triggered `workflow_dispatch` only, on its own runner instance).
Every `cd.yml` reference in the sections above is therefore historical — it
describes the workflow as it was when this ADR was written, not a file that
exists in this tree today.
