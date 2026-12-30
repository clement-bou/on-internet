---
date: YYYY-MM-DD
author: @agent-name
story: <ROADMAP claim / spec slug>
links: [Closes #n, specs/<slug>.md, ADR-00XX]
---

## Checklist (all boxes before review request)
- [ ] Spec exists / updated, AC in EARS (../on-internet-doc/specs/)
- [ ] security/auth/mcp touch: [ ] spec reviewed BEFORE first code commit (F7) — reviewer verifies the order
- [ ] REQUIRED on security-surface PRs (#60): the PR body SHALL contain one line, exactly `spec-review: <url-or-path>` — the target MUST resolve (a file in on-internet-doc/ or a GitHub issue/PR/comment URL); the ci `spec-review-gate` job validates the link target, not just the string. Example: `spec-review: specs/P0p2-process-audit.md`
- [ ] lane:light? (say why in one line; full cycle only if the change can alter access, secrets, data, or CI/deploy per AGENTS.md §2); `spec-review:` line only on the full cycle
- [ ] Every AC has a test (e2e acXX when feasible) — list them
- [ ] `cargo test --bin on-internet` + conf_lint + no_french + doc_lint + public_ci_lint + nginx_app_headers (needs podman) green
- [ ] No new secrets/log leaks (grep for token/password/secret in diffs)
- [ ] Untrusted content (build logs, app outputs, user text) framed as data
- [ ] Front-matter on added doc artifacts (date/author/status/links)
- [ ] Update files: CHANGELOG (Unreleased) + ROADMAP status + HISTORY (at merge)

## Review
- Reviewer: <different agent session, goldfish, read-only> — POSTS a FORMAL GitHub review (APPROVE / REQUEST CHANGES), not just a comment: plain comments do NOT count for branch protection (#56)
- The reviewer MUST be a DIFFERENT real GitHub account than the PR author — GitHub refuses self-APPROVE from the author account (verified empirically 2026-11-19, journal/2026-11-19-process-audit.md); use a subagent session identity. A Copilot review only comments (never APPROVE — verified on test PR #63) and does NOT count (#56); CI enforcement of the review count lands with #57 branch protection (owner action)
- security/auth/mcp touch: [ ] >=2 APPROVE reviews required (goldfish + redteam) (#56)
- A verdict recorded only in on-internet-doc MUST also be posted here as a GitHub review — doc repo = trace narrative, GitHub = enforceable gate (#56)

## Deployment
- [ ] CD watched to the end · smoke: healthz=200 + story-specific probes
- validated-by: <E2E acXX / smoke date+result / reviewer name>
