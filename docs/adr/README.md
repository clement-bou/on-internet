# Architecture Decision Records

ADR entries live here, one file per decision, numbered in decision order.
Template: Status / Context / Decision / Consequences. Content is in English.

| # | Decision | Status |
|---|----------|--------|
| 0001 | Config-driven host-agnostic deployment targets | Accepted |
| 0002 | Path-based site URLs over wildcard subdomains | Accepted |
| 0003 | Local auth backend now, SSO/LDAP as a seam only | Accepted |
| 0004 | Component isolation (domain / providers / access / authx / store) | Accepted |
| 0005 | The Git repository is the interface, not the engine | Accepted |
| 0006 | Attached-mode Git mirror (no platform-managed repo creation) | Accepted |
| 0007 | Self-hosted first; SaaS would be one full-option deployment plus pricing | Accepted |
| 0008 | Grants: private-by-default, one-shot share links | Accepted |
| 0009 | v3 namespace model — user-owned namespaces, editable username | Accepted (retroactive) |
| 0010 | OAuth 2.1 provider for hosted MCP clients (claude.ai et al.) | Accepted |
| 0011 | Stateful artifacts — apps via podman + object storage; VPS first, K8s later | Accepted (VPS-first scope) |
| 0012 | Quota profiles (site/app/storage per profile, admin-managed) | Accepted |
| 0013 | Apps expose API/MCP endpoints; tokens revealed only in the panel, never to agents | Accepted |
| 0014 | App preview slot (`/<name>-pv/`) for UI iteration without touching the live | Accepted |
| 0015 | Per-app internal networks — zero runtime egress, containerized storage, no host loopback | Accepted (verified in prod) |
| 0016 | User home dashboard at `<user>.<domain>/` — consolidated personal overview, liquid-glass UI | Proposed |
| 0017 | Per-site rollback from git history (path-scoped commits only) | Proposed |
| 0018 | Contextual UI link from MCP — one-shot magic login to the web UI | Proposed |
| 0019 | Custom domains — DNS-TXT proof, platform-issued certs, zero secrets to agents | Proposed |
