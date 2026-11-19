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
- [ ] lane:light? (owner label or agent heuristic — no security surface + small diff; note it here)
- [ ] Every AC has a test (e2e acXX when feasible) — list them
- [ ] `cargo test --bin on-internet` + conf_lint + no_french + doc_lint green
- [ ] No new secrets/log leaks (grep for token/password/secret in diffs)
- [ ] Untrusted content (build logs, app outputs, user text) framed as data
- [ ] Front-matter on added doc artifacts (date/author/status/links)
- [ ] Update files: CHANGELOG (Unreleased) + ROADMAP status + HISTORY (at merge)

## Review
- Reviewer: <different agent session, goldfish, read-only> — POSTS a FORMAL GitHub review (APPROVE / REQUEST CHANGES)
- security/auth/mcp touch: [ ] second reviewer / adversarial child attached

## Deployment
- [ ] CD watched to the end · smoke: healthz=200 + story-specific probes
- validated-by: <E2E acXX / smoke date+result / reviewer name>
