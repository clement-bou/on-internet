---
date: 2026-11-18
author: vibe:/root (main agent)
status: proposed
supersedes: []
links: [audits/2026-11-18-security-audit-findings.md, specs/SEC1-same-origin-trust-boundary.md]
---

# ADR-0020 — Same-origin trust boundary for user subdomains

## Context
All subdomains of `on-internet.cloud` share one site (registrable domain).
The session cookie is scoped `Domain=.on-internet.cloud` with `SameSite=Lax`,
sent on every subdomain request. Until now the API treated
"same-registrable-domain" as trusted for CSRF and credentialed CORS, because
the user panel at `<user>.<domain>/` called the API on the apex
cross-origin. But hosted content (static sites, apps) is served from the
SAME origins — a malicious page on any user subdomain could therefore forge
authenticated mutating requests and read the responses (SEC-1, audit
2026-11-18): full account takeover of any visiting user, admin included.
Origin-based discrimination between panels and hosted pages is impossible,
since they share origins by design.

## Reviews (2026-11-18)
Round 1 (two adversarial reviews of the v1 fix) reached the same HIGH
finding: proxying the API on subdomains that also host content makes a
malicious page SAME-ORIGIN with the API on its own subdomain — the
exact-origin guard passes and the cookie rides along, recreating SEC-1.
Same-origin alone is therefore NOT a trust boundary when the origin hosts
user content. v2 keyed the token requirement on the PRESENCE of
Sec-Fetch-Site.
Round 2 (redteam re-review of v2) found the same-site hole again for
browsers without Fetch Metadata: WebKit has never implemented Sec-Fetch-*,
and pre-2019 browsers or many embedded WebViews never send it — those
clients skipped the token entirely (fail-open). v3 closes it: the token is
required for EVERY cookie-bearing mutating request, no browser
fingerprinting involved.

## Decision (v3)
1. User panels become SAME-ORIGIN consumers: nginx proxies the API prefixes
   on every user subdomain to the backend, and `__API_BASE__` renders as ""
   (relative) for `PANEL_KIND=user` pages.
2. Cross-origin credentialed access ceases to exist: the CSRF guard requires
   exact origin match (Sec-Fetch-Site same-origin/none + Origin == host,
   both sides normalized: lowercase + scheme default port stripped), and
   the credentialed CORS reflection layer is removed.
3. Per-session CSRF token on top of the origin checks (v3): EVERY mutating
   request that carries a session cookie must present
   `X-OI-CSRF == HMAC-SHA256(derived_key, "csrf:<session_id>")`, compared
   in constant time — regardless of Fetch Metadata or Origin headers
   (browsers that never send Sec-Fetch-* must not fail open; a missing
   header cannot skip the check). Key separation: derived_key =
   HMAC-SHA256(auth_request_secret, "csrf-key-v1"), distinct from the raw
   internal-header secret. The token is embedded server-side in the panel
   surfaces (`index`, `panel`, `/home`) via the `__CSRF__` placeholder,
   derived from the visitor's RAW cookie (valid or stale): a returning
   user whose session expired server-side still holds the cookie for its
   Max-Age and must be able to log back in from the anonymous shell —
   whoever reads the token owns that cookie, so there is no cross-tenant
   surface; it is empty only when no cookie is present at all. The guard
   FAILS CLOSED when the secret is not configured. Cookie-bearing scripted
   clients (runbooks, tests) present the same token; MCP/API bearer flows
   carry no cookie and are unaffected.
4. Site names colliding with backend path prefixes on user subdomains are
   refused at creation and rename (auth, api, home, panel, share, sites,
   archive, buckets, mcp, oauth, admin, users, i18n-a/b/c.js, favicon,
   .well-known) and nginx routes every reserved prefix (incl. /buckets,
   /healthz) to the backend.
5. The OAuth popup exemptions stay (signed consent token, not cookie-CSRF).

## Residual risks (accepted)
- Content hosted on a user's OWN subdomain can read that user's token
  (same-origin by definition): self-compromise of the owner. Cross-tenant
  forgery — the actual SEC-1 threat — is closed.
  **Amended 2026-12-09 (SEC-98, #98)**: "self-compromise of the owner" is
  wrong when someone else visits. Their session is valid on the page owner's
  subdomain too, so a hosted script runs with the **visitor's** rights, admin
  included. Open, tracked in #100. SEC-98 only closes the server-side leak
  (credentials forwarded to app containers).
- Legacy sites named like a reserved prefix must be audited before the
  nginx change ships; discovered at deploy, they hard-fail (visible).

## Review round 3 (final)
Verdict CLOSED for the security findings (F1, F2, v1-#1, v1-#2 all
closed). New availability advisory R1 [MED] fixed in the same PR: v3
initially embedded the token only for valid owner/admin identities, which
locked stale-cookie holders out of the anonymous login shell — remediated
by embedding from the raw cookie in every panel branch (guard token check
binds to the cookie, not to session validity). R2 [INFO]: stale comment
fixed.

## Consequences
- One origin per capability: panels talk to their own origin; nothing shares.
- The MCP bearer flows (Authorization header, no cookies) are unaffected.
- Any future cross-origin panel MUST justify itself in a new ADR with a
  token-based (not cookie) scheme.
