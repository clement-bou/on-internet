# ADR-0011: Stateful artifacts — apps, APIs and MCP servers with persistent volumes

## Status

Proposed (companion issue: #13 — not implemented yet)

## Context

Today a site is a single static `index.html` deployed to the webroot. The
product direction includes stateful artifacts: small web apps, APIs, and
eventually MCP servers and user-managed databases. These need:

- execution (process/container) instead of a file,
- persistent state that survives redeploys,
- per-site storage limits (e.g. 100 MB) tied to the quota model (ADR-0008
  added `max_sites`; storage adds a second dimension),
- isolation: untrusted code on the host is a new threat class — the static
  path never executed anything.

## Decision (direction)

Two artifact kinds, one platform:

- `static` (current, default): unchanged — `index.html` to the webroot.
- `app`: a **container** per site, reverse-proxied by nginx under the same
  namespace rules (ADR-0009):
  - VPS environment: one container (systemd-managed runtime: Docker or
    podman, to decide with the host hardening constraints) named
    `on-internet-<user>-<site>`, with a named volume
    `/srv/on-internet/<user>/<site>/` mounted at the app's data path;
  - Kubernetes environment: Deployment + PVC per site (the provider seam,
    ADR-0001, carries the difference);
  - a **storage quota** on the volume (hard limit at the filesystem or
    runtime level), surfaced as a first-class error to the UI and to the
    agent via MCP ("quota exceeded: clean up or ask for more");
  - **backup**: the Git mirror (ADR-0005/0006) snapshots volumes as
    archives (not in Git itself) or a dedicated snapshot path — volume data
    does not belong in a Git repo, the manifest only references it.

Not decided yet (blocking implementation):

1. Runtime choice on VPS (docker vs podman/rootless) and the egress/CPU
   isolation policy — needs a security review like the hardening sprint.
2. Artifact source for `app`: build from a Git repo branch, or accept an
   OCI image reference, or both.
3. Where MCP-server artifacts fit (they need inbound MCP transport, not
   only HTTP) — likely a third kind rather than an `app` subtype.

## Consequences

- The static path stays the default and stays trivially safe.
- `create_site` MCP tool grows a `kind` field; quotas become
  (sites, storage) per user; the UI site cards show a storage bar.
- The security model change (code execution) is the main cost and the
  reason this stays Proposed until the runtime decision is made.
