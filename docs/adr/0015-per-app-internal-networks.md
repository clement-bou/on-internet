---
date: 2026-10-31
author: clement-bou
status: accepted
---

# ADR-0015: Per-app internal networks — zero runtime egress, no host loopback

## Status

Accepted (2026-10-31) — implemented on `vps-ovh`, verified in production

## Context

The stateful runtime (ADR-0011) originally ran app containers with
`--network pasta:--map-host-loopback=10.0.2.2` so they could reach Garage
(Garage listened on the host's `127.0.0.1:3900`). The security audit
(2026-10-30, findings F1/F2/F5) verified empirically that this also gave
every container:

- **app-to-app access** to every other app's published port (bypassing
  private-site auth entirely — any app could read/write any other user's
  app data);
- **host loopback access**: sshd (:22) and the platform API (:8180);
- **unrestricted internet egress**, so hostile app code could exfiltrate
  the injected `S3_SECRET_KEY`.

The product accepts arbitrary code by design, so the network layer must
assume hostile tenants.

## Decision

1. **Per-app internal network.** Each app runs on its own netavark
   bridge created with `podman network create --internal oi-net-<user>-<name>`:
   - no uplink → **zero runtime egress** (egress stays available only
     during `podman build`, where package managers must download);
   - bridges are not routed between each other → apps cannot reach other
     apps, whatever their owner;
   - no host access at all → sshd, the platform API and host loopback are
     unreachable from any container.
2. **Storage is a container on the same network.** Garage moves from a
   host binary to a rootless container (`oi-garage`, image
   `oi-garage-img` built `FROM scratch` with the static garage binary),
   attached to every per-app network at deploy time. Apps reach S3 at
   `http://oi-garage.dns.podman:3900` (netavark DNS), authenticated with
   the user's S3 key. The platform reaches Garage via its published ports
   on `127.0.0.1:3900/3901` (rootless port forward), and the host-side
   `garage.toml` is unchanged, so the CLI and storage.rs keep working.
3. **Published ports move to a dedicated loopback alias.** App containers
   publish on `127.0.0.2:<port>` (not `127.0.0.1`), and the generated
   nginx app map proxies to `127.0.0.2:<port>`. Defense in depth: even if
   a future runtime mode reintroduces host-loopback mapping, the mapping
   only translates to `127.0.0.1`, where no app port listens anymore.
4. **Lifecycle.** The network is created (or reused) right before
   `podman run`; preview containers share their app's network (same
   trust domain — same owner). `delete_app` and app→static conversion
   remove the network (`podman network rm -f`, idempotent). A failed
   first build rolls the network back with the sources.
5. **Build logs stay framed as untrusted** (F4): the tail returned to the
   agent is ANSI-stripped, capped at 4 KiB on a UTF-8 boundary, and
   explicitly framed as data, never instructions.

## Consequences

- Apps that legitimately need external APIs at **runtime** cannot call
  out. When that requirement surfaces, the escape hatch is an explicit
  per-app egress opt-in (its own ADR), not a blanket re-opening.
- Garage must be running for a deployed app to reach storage; a deploy
  while Garage is down produces an app with dead S3 (best-effort
  `network connect`), fixed on the next deploy. Documented operational
  coupling: `oi-garage.service` (systemd, `User=deploy`) must be active.
- Old containers (pre-ADR-0015) keep their pasta network until they are
  redeployed or re-run; the migration is a one-off ops task.
- `app_s3_endpoint` in the config becomes
  `http://oi-garage.dns.podman:3900` (rootless podman DNS domain).
- F3 (per-app S3 keys instead of per-user keys) is the natural next
  step: with per-app networks, a key scoped to one app and its buckets
  closes the last storage lateral-move path. **Implemented 2026-10-31:**
  buckets carry a `site` link (create/patch), each app gets a garage key
  `oi-app-<owner>-<site>` granted only on its site's buckets, injected as
  `S3_*` env; the user keeps a master key for management. App deletion
  or app->static conversion revokes the key (with retry: `podman network
  rm -f` flaps the garage rootlessport for ~5 s).
