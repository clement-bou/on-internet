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

## Decision
1. User panels become SAME-ORIGIN consumers: nginx proxies the API prefixes
   on every user subdomain to the backend, and `__API_BASE__` renders as ""
   (relative) for `PANEL_KIND=user` pages.
2. Cross-origin credentialed access ceases to exist: the CSRF guard requires
   exact origin match (Sec-Fetch-Site same-origin/none + Origin == host),
   and the credentialed CORS reflection layer is removed.
3. Site names colliding with backend path prefixes on user subdomains are
   refused at creation and rename (auth, api, home, panel, share, sites,
   archive, mcp, oauth, admin, users, i18n-a/b/c.js, favicon, .well-known).
4. The OAuth popup exemptions stay (signed consent token, not cookie-CSRF).

## Consequences
- One origin per capability: panels talk to their own origin; nothing shares.
- Existing hosted sites named like a reserved prefix must be renamed before
  the nginx change ships (checked at deploy: none in production today).
- The MCP bearer flows (Authorization header, no cookies) are unaffected.
- Any future cross-origin panel MUST justify itself in a new ADR with a
  token-based (not cookie) scheme.
