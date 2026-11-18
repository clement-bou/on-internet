---
date: 2026-10-31
author: clement-bou
status: accepted
---

# ADR-0014 — Preview slot for apps (iterate UI without touching live)

**Status**: accepted (implemented 2026-10-31)

## Decision

Each `kind=app` site has a **preview slot** served at
`https://<user>.<domain>/<name>-pv/`: a second container (suffixed `-pv`),
a second port (`preview_port` in the site meta), and its own sources dir
(`apps_root/<user>/<name>-pv/`). The live site is never touched while
iterating.

- `update_site(files, preview: true)` (REST + MCP `preview` arg) builds
  the preview slot; rollback clean if the build fails.
- `publish_preview` (REST `POST /sites/{name}/publish-preview`, MCP tool):
  rebuilds the LIVE container from the preview sources, then clears the
  slot. `discard_preview` clears the slot only.
- nginx map gains a `<user>.<domain>|<name>-pv` entry while a preview
  runs; the preview **inherits the site's visibility** (auth resolves the
  `-pv` suffix to the base site, scoped tokens included).
- No quota impact: the preview is not a separate site.
- UI: app cards show a `preview ↗` badge and Publish/Discard buttons.
- MCP guidance: while iterating on an app UI, use `preview:true`, then
  `publish_preview` — avoids redeploying the live site every few minutes.
