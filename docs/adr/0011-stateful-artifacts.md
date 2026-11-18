---
date: 2026-10-29
author: clement-bou
status: accepted
---

# ADR-0011: Stateful artifacts — apps, APIs and MCP servers

## Status

Accepted (arbitrated 2026-10-27) — VPS-first scope; implementation pending

## Context

Today a site is a single static `index.html` deployed to the webroot. The
product direction includes dynamic artifacts: full apps (frontend +
backend, e.g. a todo list with a database), APIs, and later MCP servers
and user-managed databases. The hosting model has two tiers:

- **easy mode**: VMs/VPS → containers (podman) — the current production
  target (`vps-ovh`);
- **advanced mode**: Kubernetes → pods — carried by the provider seam
  (ADR-0001), implemented later.

## Decision

Two artifact kinds now, a third later:

- `static` (current, default): unchanged — `index.html` to the webroot,
  nothing executes.
- `app`: a **structured project folder** (source code: frontend, backend,
  `Dockerfile`) submitted by the agent, **built and wrapped into a
  container by the platform**, run with **rootless podman**:
  - `--network=none` with a localhost-only published port, nginx proxies
    the namespace URL to it (ADR-0009 rules unchanged);
  - memory/CPU caps; the container is disposable — redeploys replace it;
  - **persistence is all object storage**: an S3-compatible object store
    (self-hosted, e.g. MinIO/Garage on the same host) exposes per-user
    buckets; quota model is (number of buckets per user, size per bucket
    — default 100 MB, configurable). App data lives in buckets, not
    volumes;
  - the container's local filesystem is ephemeral — anything that must
    survive a redeploy goes through the bucket API;
  - **secrets**: deferred (a dedicated mechanism comes later; the first
    iteration does not pass secrets).

- `kind=mcp` (MCP servers with inbound streamable-HTTP + their own token
  chain): a separate follow-up ADR, deliberately not folded into `app`.

Backup: the Git mirror (ADR-0005/0006) keeps snapshotting the static
webroot and the manifest; bucket data is backed up by object-store
snapshot (not in Git), referenced from the manifest.

## Storage backends (refined 2026-10-29)

Two modes, decided:

- **`local` (default)**: the object store runs ON the hosting
  environment as a **pod-style instance** — a rootless podman container
  (Garage) started and managed by the platform itself, data dir on a
  volume (`/var/lib/on-internet/garage/data`), S3 API bound to the host
  loopback only. Same isolation class as app sites; the platform owns
  the lifecycle (start at boot, upgrade = pull image, no manual install
  step in the self-hosting journey). Platform operations go through
  the container (`podman exec oi-storage garage ...`).
  *Transitional*: today's production runs Garage as a bare systemd
  service installed by hand — migrating it into the platform-managed
  container is part of this decision's implementation.
- **`dedicated`**: a remote, dedicated object-storage endpoint (managed
  S3, or a remote Garage). Not implemented yet; the boot refuses it
  fail-closed. When it lands: Garage admin API over HTTP for remote
  Garage instances, or platform-side quota tracking for vanilla S3
  (degraded: quotas reported, not enforced).

The S3-credentials injection (#14, shipped) applies to both modes —
apps always receive their owner's key; only the endpoint differs.

## Known tension (to resolve during implementation)

Embedded databases (SQLite in the app container) need a filesystem; under
the all-object-storage model a DB file is wiped at each redeploy. Options:
(a) v1 apps persist as objects (key/value style) and DB-backed apps wait
for the future databases chantier; (b) allow one small quota'd local
volume for the DB file alongside buckets. Default: (a) — simplest, and
the databases chantier will bring the right primitive.

## Consequences

- The static path stays the default and trivially safe.
- `create_site` grows `kind` + a multi-file project payload; MCP surfaces
  quota errors ("bucket quota exceeded") as first-class, actionable
  messages.
- Running user-provided code on the host is contained by rootless podman
  + network isolation + the S3 egress path only.
- The object store becomes a new platform component with its own
  hardening surface (per-user credentials, bucket policies).

## Kind conversion (decided 2026-10-30)

Sites convert **in place** between kinds — no delete/recreate:

- **static → app** (upgrade): requires `files` (Dockerfile contract);
  the HTML is replaced by sources + container. Full rollback (original
  page and meta restored) if the build fails.
- **app → static** (downgrade): requires `html`; container, image and
  sources are removed, the port is freed. **Buckets are kept** — data
  belongs to the user, not the site.
- URL, visibility, shares, icon and creation date survive: it is the
  same site changing nature.

Rationale: agents should right-size deployments. Static is the default
(fast, cheap, no attack surface); apps only when logic/persistence is
needed. A convert tool (REST + MCP) lets the agent upgrade or downgrade
as requirements evolve instead of guessing upfront.

Security note (same-session audit): build logs returned to the agent
are framed as UNTRUSTED OUTPUT (prompt-injection defense); dangling
images are pruned after each build.
