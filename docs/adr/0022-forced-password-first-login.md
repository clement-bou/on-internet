---
date: 2026-11-19
author: vibe:/root/e2-ops
status: accepted (F7 SPEC-CHANGES verdict applied; implementation reviewed with the PR)
supersedes: []
links: [../on-internet-doc/specs/E2-ops-hardening.md, ADR-0003, 0020-same-origin-trust-boundary.md, ../on-internet-doc/specs/SEC-batch-1.md]
---

# ADR-0022 — Forced password change on first login (#21)

## Context
Story #21 (E2 ops hardening): the bootstrap admin is born with a
SYSTEM-generated password (written once to a 0600 file). Until now the
boot banner merely ADVISED changing it. Anyone reading the bootstrap
file (or its author forgetting) keeps a password the operator never
chose. F7 adversarial spec review (verdict SPEC-CHANGES, 2026-11-19)
approved the design below with changes G1–G4 (spec §Review).

## Decision
- `AuthUser.must_change_password` (serde-defaulted false; not serialized
  when false) is set TRUE at bootstrap. A future admin-assigned-password
  flow must set it too (RQ-1: invite magic-link accounts never do — the
  invitee self-chooses at accept_invite; verified by the reviewer).
- The gate lives in the IDENTITY EXTRACTOR (authx.rs), uniformly for
  cookie (UI), Bearer (REST agents) and MCP callers: while flagged,
  every authenticated action EXCEPT `POST /auth/set-password` answers
  403 with `Location: /auth/change-password`; Bearer/MCP bodies carry a
  machine-readable `password_change_required` reason so an agent can
  surface "the operator must change the password".
- Scope carve-out: hosted-content READS via scoped site tokens (the
  nginx `auth_request` internal path, ADR-0013) are NOT account actions
  and stay readable while the owner is flagged — the guard exists to
  move the account state, not to pull live sites.
- Token EMISSION is inside the gate (RQ-3 condition (i)): a flagged
  account mints no new token (all minting routes extract the same
  identity).
- `POST /auth/set-password` while flagged = the FORCED change:
  - G1: requires the current password AND a genuinely NEW one (the new
    password must FAIL verification against the current hash); the flag
    clear and the re-hash ride ONE config write (atomic).
  - G2: the current-password check reuses the account-failure throttle
    (LOGIN_FAILS, M4/SEC-6: 5 fails → 15-min lock, reset on success).
  - G4: the PERFORMING session survives; every OTHER session of the
    account is revoked; API tokens are NOT revoked.
- Voluntary change from the preferences (unflagged account) keeps the
  existing M2 semantics: ALL sessions revoked, tokens kept.

## Deviations accepted by the reviewer (RQ-3, condition ii)
The forced change does NOT clear API tokens, unlike the magic-link
reset flow (which clears them, M2). Rationale: a bootstrap agent holding
the principal token is mid-first-setup when the operator changes the
password; killing the token would lock the agent out and gain nothing —
the token holder already had full API access BEFORE the change. The
deviation is recorded here and in the CHANGELOG at the reviewer's
request.

## Consequences
- First login on a fresh install: the operator lands on
  /auth/change-password (served identity-free, CSRF embedded from the
  raw cookie like the anonymous panel shell) and nothing else works
  until the password is theirs.
- The e2e harness performs the forced change at boot for every test
  instance (the whole suite re-exercises the flow ~50×), and ac45/ac46
  pin the flagged state itself.
- Third-party OAuth flows gate too: their identity extraction resolves
  through the same extractor.
