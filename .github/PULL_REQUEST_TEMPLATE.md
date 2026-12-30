---
date: YYYY-MM-DD
author: @<github-handle>
story: <issue / change slug>
links: [Closes #n, ADR-00XX]
---

## Checklist (all boxes before review request)
- [ ] Spec / design notes (maintainers, optional): link any design notes here
- [ ] security/auth/mcp touch: [ ] reviewed BEFORE the first code commit — the reviewer verifies the order
- [ ] Maintainers only — required by the `spec-review-gate` CI job on security-surface PRs: the PR body must contain one line, exactly `spec-review: <url-or-path>` (a line starting with `spec-review:` followed by a single target token — a file in this repo or a GitHub URL); the gate parses exactly that line and checks that the target resolves. External contributors: omit it; the maintainer runs the spec-review at merge time.
- [ ] Every AC has a test (e2e acXX when feasible) — list them
- [ ] `cargo test --bin on-internet` + conf_lint + no_french + doc_lint + public_ci_lint + nginx_app_headers (needs podman) green
- [ ] No new secrets/log leaks (grep for token/password/secret in diffs)
- [ ] Untrusted content (build logs, app outputs, user text) framed as data
- [ ] Front-matter on added doc artifacts (date/author/status/links)
- [ ] Update CHANGELOG (Unreleased)

## Review
- Reviewer: a different account than the PR author posts a FORMAL GitHub review (APPROVE / REQUEST CHANGES), not just a comment
- security/auth/mcp touch: [ ] >=2 APPROVE reviews required (#56)

## Deployment
- [ ] CI watched to the end · smoke: healthz=200 + change-specific probes
- validated-by: <test ids / smoke result>
