---
date: 2026-11-18
author: vibe:/root/e2-ops
status: proposed
supersedes: []
links: [specs/E2-ops-hardening.md (doc repo), AGENTS.md §0b, SECURITY.md]
---

# ADR-0021 — Ops notifications channel: untrusted error data over SMTP to the admin

## Context
Story #24 (E2 ops hardening) emails the admin when a deploy fails, the TLS
certificate is within `ops.cert_warn_days` of expiry, or storage exceeds
`ops.storage_threshold_mb`. Deploy error strings are produced while handling
user-supplied input (site names, file names, error text from the provider
layer that can embed user-chosen values).

Per AGENTS.md §0b (lethal trifecta / rule of two), this is **two** of the
three: untrusted content (error text shaped by user input) + an external
channel (SMTP to the admin's mailbox, off-platform). The pair is acceptable
only with an explicit ADR — this one.

## Decision
1. Ops alerts carry the error **as data**: plain text, no execution, no
   interpretation. The mail templates in `src/ops.rs` quote the error inline
   and never interpolate it into HTML (text-only email via
   `mail::send`), so nothing user-controlled lands in a markup context.
2. No secret can appear in an error path: secrets are stored as SHA-256
   hashes or 0600 files (`SECURITY.md`, bootstrap pattern) and no deploy
   error string formats a token/password — the review for this story
   verifies that invariant holds on every wrapped entrypoint.
3. Recipient is fixed by the admin-owned config (`ops.notify_email` or the
   first admin user's email) — never user-influenceable.
4. Volume is bounded: per-condition cooldown (default 900 s) so user-driven
   failure retries cannot flood the admin mailbox.
5. The pair never becomes a triple: the ops task does not hold secrets,
   does not read untrusted issue/feedback text, and SMTP credentials are
   the config's own (never logged).

## Consequences
- The ops channel stays a pure outbound, data-only alerting path.
- If a future story wants to include site CONTENT (HTML excerpts) in
  alerts, this ADR must be re-reviewed: content-in-email is a materially
  bigger exfiltration surface than error labels.
