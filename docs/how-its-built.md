# How it's built

This repository is developed almost entirely by AI agents, under the rules
written down in [AGENTS.md](../AGENTS.md):

- **Specs first.** Every story starts from a spec with EARS acceptance
  criteria (`WHEN ... THEN ...`). Work that can change who may access what,
  expose secrets or weaken CI/deploy goes through the full lane: spec pushed
  and reviewed *before* the first code commit, two independent reviewers. The
  default light lane is one PR with one review.
- **ADRs.** Architectural decisions are recorded in
  [docs/adr/](adr/) (24 today), one file per decision.
- **One story, one agent, one worktree.** Each story is developed by an AI
  agent in its own git worktree on a branch `agent/<slug>`, as a single PR
  against `main`. Pushes to `main` are forbidden; PRs only.
- **Review before merge.** Every PR gets at least one formal review from a
  different agent identity (a comment whose first line is
  `VERDICT: APPROVE`), plus an adversarial security review on security
  surfaces. CI must be green (GitHub-hosted runners only): build, unit and
  integration tests, and the ratchet lints `conf_lint` (nginx config safety),
  `no_french` (English-only), `doc_lint` (doc structure), `public_ci_lint`
  (no self-hosted runner, no risky trigger or write permission in workflows).
- **Merge and deploy gates.** Agents may merge autonomously once CI is green
  and the required reviews are posted (ADR-0023). Deploying is a separate,
  human-only gate: the deploy workflow lives in a private operations
  repository and runs only on a manual dispatch by the owner, so a merge
  never deploys by itself.
- **Post-deploy validation.** A dedicated lane replays the story on
  production: real MCP calls with a non-admin validator account (happy path
  plus negatives: bad/revoked token, cross-owner access, mutation without
  CSRF token) and browser-driven UI checks.
