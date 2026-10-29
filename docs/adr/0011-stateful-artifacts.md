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

## Storage backends (decided 2026-10-29)

The object storage is **self-hosted on the platform host by default**
(Garage on the default VPS environment, driven over SSH — store
credentials never transit the platform). An **external object storage**
(a remote S3-compatible endpoint) is a supported *configuration option*:

- `storage.backend = "hosted"` (default): Garage on the host, native
  per-bucket quotas, full lifecycle managed by the platform.
- `storage.backend = "external"`: a remote endpoint (e.g. a managed S3
  service, or a remote Garage). Not implemented yet; the boot refuses
  it explicitly rather than silently ignoring it. When it lands, it
  will drive the Garage admin API over HTTP (same operations) or fall
  back to platform-side quota tracking for vanilla S3 (degraded:
  quotas reported, not enforced).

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
