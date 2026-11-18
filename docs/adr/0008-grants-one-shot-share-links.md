---
date: 2026-10-26
author: clement-bou
status: accepted
---

# ADR-0008: Page sharing via email grants (one-shot links)

Date: 2026-10-26
Status: accepted

## Context

on-internet pages are deployed private by default (safe default). Owners
need a way to give specific people access to a private page, including
people who do not have an account yet. The account-creation policy is
invite-only: only an admin may invite, via a magic link delivered by
email. SMTP delivery is now a hard requirement for the product
(ADR-0003 gap closed in v2 auth).

## Decision

1. **Grants live in the site meta** (`.on-internet.json`, `shares[]`):
   a list of emails allowed to view that private site. The meta is a real
   JSON document (read with `cat` + serde, written server-side), mirrored
   to the Git repo like the page itself.

2. **Grant-at-consumption, never at share time.** `share_site(name,
   email)` stores a random `nonce` in the site meta (`pending_shares`),
   signs `<site>#<email>#<nonce>` with the session secret (24 h TTL), and
   emails the link. The grant is applied **only when the recipient opens
   the link** — possession of the emailed link is the proof of mailbox
   ownership. A direct grant without that proof was rejected as too risky.

3. **One-shot, replay-proof links.** The nonce is consumed on first use
   and replaced on re-share; replays fail with 410. Link delivery is
   email-only — the API and MCP never return the link.

4. **The share link IS the invitation** for recipients without an
   account: opening it pre-fills account creation (email fixed, username
   editable, derived from the local part of the email), then applies the
   grant and opens a session that lands directly on the shared page.
   Global invite-only is preserved: no share link, no account.

5. **Access rule (fail-closed):** a private page is visible to the owner,
   admins, and signed-in users whose **email** (case-insensitive) is in
   `shares[]`. Users without an email cannot be granted access. A
   corrupted/unreadable meta denies access — never opens it.

6. **Anonymous visitors see an API-served interstitial** (nginx
   `error_page 403` -> `/auth/private-landing?site=`): a sign-in button
   that carries a `next` parameter back to the page. Signed-in but
   ungranted visitors see a "no access" variant. No content leaks.

7. **Visibility and URL style defaults are per-user preferences**
   (`private` + `path` by default), overridable per creation
   (`create_site(public, url_style)`) — the agent offers both URL styles
   and the user decides; the user's defaults live in their account
   settings and in `set_default_visibility` (MCP).

8. **Admins have full rights on shares**: add, remove, on any site.

## Consequences

- Sharing requires SMTP to be configured (clear error otherwise).
- The vps provider is the supported target; kubernetes visibility/grants
  remain out of scope until its meta layer exists (same seam as
  `set_site_visibility`).
- The email-match rule means renaming an email invalidates grants on
  renewal (documented, acceptable).
- Follow-ups: "shared with me" listing in the UI, grant expiry, in-app
  access-request button on the interstitial.
