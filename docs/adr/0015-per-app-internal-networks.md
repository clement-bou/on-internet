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

## Amendment 2026-12-31 — previews on their own network; isolation state per slot (#152 E7-S1a)

**Status**: proposed (spec phase; applied with story E7-S1a)

**Decision (reverses item 4's shared-network clause).**

1. **Preview on its OWN network, under a fixed-prefix name, with the
   `-pv` AND `-lake` suffixes RESERVED for new names and a non-colliding
   source dir.**
   The name suffixes `-pv` and `-lake` are RESERVED for NEW names: create
   and rename TARGETS refuse any site/app name ending in `-pv` or
   `-lake` ONLY via
   `validate_site_name` (src/domain.rs:181-187 — create src/deploy.rs:183,
   rename target src/deploy.rs:914 — plus the early pre-quota checks REST
   src/api/sites.rs:227, MCP src/mcp.rs:790) on ALL channels (REST, MCP,
   panel — the panel calls the same REST API). Restoring an archived site
   whose name ends in `-pv`/`-lake` (create_site from the archive,
   git.rs:686 to deploy.rs:183) is refused with a CLEAR message (the name
   is reserved) AND a manual recovery note — the archive is untouched and
   the owner recovers the content manually under a new, non-reserved
   name. `validate_name`
   (src/domain.rs:229-251), `validate_ns_legacy` (vps.rs:994-1005),
   `check_ns` (vps.rs:338-341), `page_names` (src/access.rs:216-231), the
   regen_app_map filters (vps.rs:2336-2338) and `validate_username`
   (domain.rs:220-226) are UNCHANGED — usernames are NOT restricted, and
   pre-existing `-pv` sites stay readable, access-checked, mapped,
   deletable and renamable FROM. Therefore, for every name that can still
   be created, `"<name>-pv"` — in the URL, in the
   apps-map key (`{page}-pv`, vps.rs:2348-2353) and in any `-pv` suffix —
   ALWAYS denotes the preview slot of `"<name>"`. A preview container
   runs on network `oi-pvnet-<user>.<name>` with container name
   `oi-pvapp-<env_salt>-<user>.<name>` — env_salt is the per-environment
   FNV-1a webroot hash (vps.rs:1044-1050) formatted `{:08x}` exactly as
   app_container_name (vps.rs:1095-1097; legacy :1100-1101); a unit pin
   asserts no `oi-pvapp-`/`oi-pvnet-` name matches an `oi-app-`/`oi-net-`
   form — NOT on the live app's network
   (`oi-net-<user>.<name>`, src/providers/vps.rs:1113-1114). Every real
   app network starts with `oi-net-` (app_network_name
   `oi-net-{user}.{name}` :1113-1114, legacy `oi-net-{user}-{name}`
   :1118-1119) and every app container with `oi-app-` (:1095-1096,
   legacy :1100-1101); `oi-pvnet-`/`oi-pvapp-` differ from those
   prefixes at index 3, so the preview-name sets are disjoint from
   EVERY real or legacy name by construction. The preview SOURCE dir is
   `<previews_root>/<env_salt>/<user>/<name>` (env_salt the per-env
   FNV-1a webroot hash formatted `{:08x}` as in the container names) — a
   NEW Environment field `previews_root`
   (an Option RESOLVED to `<apps_root>/../previews` at use — it cannot be
   a serde default fn depending on another field), next to
   apps_root (src/store.rs:701-704).
   ROOT REFUSAL (round-8 DS1 HIGH — only with this refusal is the
   collision proof below true): `Config::load` (or first use) REFUSES
   any resolved `previews_root` EQUAL to, INSIDE, or CONTAINING any
   env's `apps_root` — boot aborts with a clear error, unit pin — and
   the resolved `isolation_store` path likewise SHALL NOT lie under any
   apps_root. The comparison is COMPONENT-WISE after LEXICAL
   NORMALIZATION (`.` and `..` segments resolved, trailing slashes
   stripped), not textual equality — an `apps_root` written with a
   trailing slash or a `..` segment must not make the DEFAULT
   `<apps_root>/../previews` test as inside and abort boot on a valid
   config; UNIT PIN (rev 10.1, round-9): the default
   `<apps_root>/../previews` is ACCEPTED, `<apps_root>/x` is REFUSED.
   The SERVER creates `<previews_root>` and the env subdir
   `<previews_root>/<env_salt>` itself, 0750, at boot or first use,
   idempotently, surfacing a failure (round-8 DS2); deploy/install.sh
   creation stays as a convenience. With the refusal in force the root
   is a different root from every app_dir (`<apps_root>/<user>/<name>`,
   vps.rs:1073-1076); since validate_name admits only `[a-z0-9-]` (no
   `/`, no `..`), no app dir can equal a preview dir — this fixes the
   old pv_app_dir(u,foo) == app_dir(u,"foo-pv") collision
   (vps.rs:1121-1126) whose `rm -rf {pd}` (:1960) wiped a real app
   foo-pv's sources. Old `<name>-pv` source dirs under apps_root are left
   in place (inert: apps_root is outside the webroot and never served,
   in place (inert: apps_root is outside the webroot and never served,
   store.rs:701-702). A preview BUILT BEFORE this change still has its
   sources in that old dir: publish_preview (vps.rs:1989) SHALL detect
   it and REFUSE with a clear "rebuild the preview" message — it SHALL
   NEVER move the old dir when a site `<name>-pv` exists (that dir may be
   a real legacy site's sources). On rename, rename_dirs (vps.rs:658-660)
   SHALL use the new preview path and create the destination parent
   (round-8 Sonnet 4). LAKE DIRS STAY AT THEIR CURRENT PATHS:
   `lake_host_dir` is UNCHANGED —
   live `<apps_root>/<user>/<name>-lake`, preview
   `<apps_root>/<user>/<name>-pv-lake` (lake_runtime.rs:194-197) — this
   amendment does not move, migrate or newly delete any lake dir;
   existing removals (remove_lake_host_dirs, vps.rs:3132-3153, ac221,
   reached from delete/convert/rename and discard_preview :2035) are
   unchanged.
   The new preview SOURCE dir above does not touch lake data (the lake
   dirs are separate paths, unchanged). Each lake dir remains equal to
   the app_dir of an app literally named `<name>-lake` / `<name>-pv-lake`
   (vps.rs:1073-1076) — the `-lake` collision, a PRE-EXISTING bug
   unrelated to network isolation (owner decision 2027-01-01): this
   amendment keeps ONLY (i) the suffix `-lake` RESERVED for NEW names and
   rename targets exactly like `-pv` (above / ac289), so no NEW collision
   can be created; the detection, listing and destructive/write-path
   guard of EXISTING `-lake` collisions is SPLIT OUT into the follow-up
   story "E7-LAKE collision guard" (own spec, own reviews — spec OQ6;
   starting input: round-7 Sonnet findings 1-4).
   The old `-pv`
   container suffix is retired
   (pv_container(u,foo) == app_container_name(u,"foo-pv"),
   vps.rs:1128-1129): with `-pv` reserved it cannot be recreated; sweeps
   of OLD `-pv` containers still skip `<name>-pv` whenever a legacy site
   literally named `<name>-pv` exists (boot detection below). Every
   lifecycle path maintains the separation: build (build_run_app +
   ensure_net, vps.rs:1683-1799/:1736-1741), rerun (:1409-1497), rename
   (rename_container :842-968), discard (discard_preview :2021-2050),
   delete (delete_app :2246-2330), preview build/recreation
   (update_app_preview :1938-1984). EXISTING `-pv` sites (any
   kind — the discovery scans ALL site metas, not only the kind=app grep
   of vps.rs:2325): detected at boot AND re-detected in the isolation
   reconcile (item 5), listed in the admin panel AND via the ops
   notification (OpsConfig.notify_email, src/store.rs:108-117) as "needs
   rename by the owner"; (existing `-lake` sites are NOT detected or
   listed here — split out, spec OQ6)
   NOTHING is auto-renamed or deleted, the site keeps
   serving (readable, access-checked, mapped, deletable, renamable
   FROM) and NO identity is emitted for it (ADR-0013 rev 7 gate 2);
   while any `-pv`-suffixed site (any kind) exists for user U,
   regen_app_map SKIPS every
   preview entry of U (`{page}-pv` keys, vps.rs:2347-2353) WHATEVER
   preview_port says — pinned by a unit test — and the owner-run
   "migrate all" does NOT recreate those suppressed previews. A
   suppressed preview slot is NEVER re-run on ANY path — the secrets
   rollout (src/deploy.rs:1732/:1750) included — and no inspect or rm of
   the `<name>-pv` name is performed for it (round-8 Sonnet 2).
2. **Network removal rules — no `network rm -f`, ever; check before
   disconnect.** No code path uses `podman network rm -f` (today: rename
   vps.rs:915-916, rerun :1483, build :1772/:1776, create_app rollback
   :1887, convert_app_to_static :2165, delete_app :2299 — local podman
   6.2.1 experiment: plain `rm` refuses while containers are attached,
   `rm -f` DELETES them, app and oi-garage both). The peer check runs
   FIRST: the attached set is `podman ps -a --format '{{.Names}}'`
   intersected with each listed container's own `podman inspect -f
   '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' <ctr>`
   (per-container inspect of networks — not `ps --filter` semantics
   alone); `ps -a --filter network=<net>` is EXACT match on podman
   6.2.1 (a container on `foo-bar` is NOT listed by `network=foo`;
   pinned in the stateful fake by foo vs foo-bar), lists running AND
   stopped containers and is kept as FAST PATH only; if ANY container
   other than oi-garage and other
   than the slot's own container is attached, NEITHER
   disconnect NOR rm is attempted (on a shared legacy net the other app
   must not lose storage); a "not connected" / "no such network" answer
   from `network disconnect` (rc 125) counts as success. A network is
   removed ONLY after disconnecting oi-garage AND only when no other
   container is attached; otherwise it is LEFT in place and the
   condition surfaced (log + audit event + site status). Removal order
   is always containers before their network, and every cleanup is
   verified (exit status checked), never best-effort-suppressed with
   `|| true`.
3. **Every run path creates the slot's network and connects oi-garage
   BEFORE removing the old container; legacy networks AND live-net
   previews migrate automatically on the app's next run path, plus an
   owner-run "migrate all".** Build, rerun (incl. the secrets rollout,
   src/deploy.rs:1732/:1750), rename and preview build SHALL create the
   slot's network (`--internal`) and connect oi-garage to it before the
   old container is removed (today rerun :1483 runs on a missing network,
   so a secrets rollout downs a legacy app). "Needs migration" = any
   slot container not alone on its own network — an app on a legacy
   `-`-joined network OR a preview container still attached to its
   app's LIVE net (today the preview runs on app_network_name, rerun
   :1409-1497 / ensure_net :1736-1741). Migration from a legacy
   `-`-joined network happens automatically on the app's next run path:
   create new net → connect oi-garage → connect the old container to
   the new net (connect/disconnect work on a live container, no stop) →
   rm old container → run the new container on the new net → disconnect
   oi-garage from the legacy net → remove the legacy net when empty (per
   2): no extra downtime beyond today's container replace. PREVIEW
   migration: the live run paths and "migrate all" also move the
   preview — create `oi-pvnet-<user>.<name>`, connect oi-garage, READ the
   old preview container's image (`podman inspect -f '{{.ImageName}}'
   <old>`) and TAG it for the new `oi-pvapp-` image name (`podman tag`,
   round-8 Sonnet 3 — the migrated preview reuses the already-present
   image), REMOVE
   the old `-pv`/live-net preview container FIRST (it still holds
   preview_port; the port is freed BEFORE the new run, else the new
   `oi-pvapp-` container fails to bind), then run the new preview container
   on `oi-pvnet-` publishing `-p 127.0.0.2:<preview_port>:8080`;
   afterwards the containers attached to the live net are exactly {live
   container, oi-garage}. An explicit
   owner-runnable "migrate all" admin action migrates every app (and
   preview) still on a legacy or shared network without waiting for a
   redeploy. Blast radius, stated: per app exactly one container
   replace (the standard deploy downtime) and one network flap without
   restart, plus the preview's own replace during its migration;
   oi-garage is disconnected from each legacy network before its
   removal (per the check-first rule of 2); no other app is touched;
   until migrated an app KEEPS SERVING but receives no identity headers
   (see 5).
4. **oi-garage stays the only platform peer, with forwarding disabled;
   the self-heal loop covers preview nets too.** `ensure_net` connects
   oi-garage to every app/preview network and nothing else does; no
   container but oi-garage may join two app networks. The self-heal glob
   is `grep -E '^oi-(net|pvnet)-'` (today `grep '^oi-net-'` in BRE,
   vps.rs:1739, so a recreated garage never rejoined preview nets). The
   containers attached to a slot's
   network must be exactly {the slot's own container, oi-garage}
   (peer set per item 2: `ps -a --format '{{.Names}}'` ∩ each container's
   inspect networks; `--filter network=` EXACT match as fast path only).
   Garage runs with `net.ipv4.ip_forward=0`: the
   owner step recreating oi-garage with
   `--sysctl net.ipv4.ip_forward=0` is a documented RUNBOOK step with
   its downtime (Garage storage unavailable during the recreate — a
   container's ip_forward defaults to 1); UNTIL it is done every
   isolation flag stays false and NO identity is emitted platform-wide
   (ADR-0013 rev 7 gate 4), and the validation lane must check a
   positive case (flag true ⇒ identity emitted), else INCOMPLETE.
   scripts/dev-stack.sh:176-180 and the e2e garage (tests/e2e.rs:12525-12535)
   pass the sysctl; scripts/dev-stack.sh's teardown (:366-376) SHALL also
   remove `oi-pvapp-<env_salt>-*` containers and `oi-pvnet-*` networks
   (round-8 Sonnet 6). The flag is READ via
   `podman unshare nsenter -t <pid> -n cat /proc/sys/net/ipv4/ip_forward`
   (`podman inspect` exposes no Sysctls field and the garage image is
   FROM scratch, so no `exec cat`); absence of oi-garage means the flag
   is false, never a failed deploy.
5. **Isolation state is per slot, keyed (env, user, name, slot), stored
   OUTSIDE the site meta in ONE FILE PER ENV, and reconciled on its own
   task.** The auth
   endpoints see no podman state (all podman operations go over SSH;
   per-request inspection is rejected), so a per-slot record (slot ∈
   {live, preview}) with default FALSE lives in its OWN small store —
   the named Environment fields `isolation_store` (an Option RESOLVED at
   use to `<previews_root>/<env_salt>/isolation.json`, i.e. default
   `<apps_root>/../previews/<env_salt>/isolation.json` — ONE FILE PER
   ENV, chosen over one env-keyed file: each env's file has the single
   writer that is that env's reconcile, under the one in-process lock,
   so no cross-env whole-file merge exists; env_salt `{:08x}` as in the
   container names) and
   `isolation_interval_secs`
   (default 300 s, 0 = deploy/boot only); the SERVER creates
   `<previews_root>` and the env subdir itself, 0750, at boot or first
   use, idempotently, surfacing a failure (round-8 DS2), and writes the
   store LOCALLY on its own filesystem — atomic
   tmp+rename at 0600, NEVER over SSH (server state
   like the config; the file is only the boot-load mirror); install.sh
   creation stays as a convenience and SHALL NEVER truncate an existing
   isolation file — an EMPTY or UNPARSABLE file loads as ALL FLAGS
   FALSE and boot does NOT abort (round-8 Sonnet 5); a REMOTE-SSH env
   SHALL set an explicit `isolation_store` (the default describes the
   local host only) — and the
   auth endpoints read the
   IN-PROCESS snapshot under the one lock, loaded at boot from this file
   and refreshed
   by the reconcile — keyed
   by the TUPLE (env, user, name, slot) — never a `-pv`-suffixed name.
   ENV RESOLUTION AT THE ENDPOINTS (rev 9, tightened rev 10 / round-8
   DS4, rev 10.1 round-9): the endpoint does not know
   the env today — for the ACCESS decision it keeps the existing
   short-circuit first-Some rule over cfg.environments
   (src/access.rs:178-207 in site_access_allowed; the expose_mcp probe
   src/api/sites.rs:885-900 breaks at the first env with a meta), and
   that decision is UNCHANGED and never falls to the no-meta default
   (src/access.rs:206-211) because of the ambiguity rule — pinned for
   IDENTITY ONLY: resolve ALL envs holding a meta for (user, name) — NOT
   the short-circuit first-Some of access.rs:178-207 — and read ONLY the
   record of the env that served the request; TWO OR MORE envs holding
   (user, name) ⇒ the resolution yields None ⇒ NO identity — fail closed
   on ambiguity; the reconcile iterates
   the envs of kind vps ONLY — skip any env whose type is not vps or
   whose host is empty (the src/api/sites.rs:883 filter; round-8 DS3) —
   and its probes and flag writes use the same env —
   with
   atomic tmp+rename writes (the secrets.rs:523-533 precedent); the site
   meta's read-modify-write over SSH cannot hold two slots safely. The
   store is guarded by ONE in-process lock (an atomic rename does not
   stop a reconcile from overwriting a newer deploy result): the slot is
   set FALSE before ANY lifecycle mutation touches it, delete/rename
   drop the record, and a FAILED store write sets the flag false and is
   surfaced. The record is refreshed by its OWN reconcile task that runs
   REGARDLESS of ops.enabled (the ops periodic task is gated on
   ops.enabled, src/ops.rs:366-383) — the `isolation_interval_secs`
   interval (default 300 s, 0 meaning deploy/boot only) — and at every
   interval (default 300 s, 0 meaning deploy/boot only) — and at every
   deploy and at
   boot; a failure sets false and is surfaced, NEVER aborts boot. At
   reconcile, per slot (all probes through the seam, see 6): the slot's
   container is attached ONLY to its own network — probed per container
   with `podman inspect -f
   '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' <ctr>`
   (the stateful fake answers this format from its attachment tracking
   plus `network ls`, see 6); the containers attached to that
   network are exactly {the slot's own container, oi-garage}
   (peer set per item 2: `ps -a --format '{{.Names}}'` ∩ each container's
   inspect networks; `--filter network=` EXACT match as fast path);
   oi-garage's ip_forward == 0 (see 4);
   AND the port rule — the slot is FALSE unless its own container
   publishes `127.0.0.2:<its meta port>` (app_port / preview_port) and
   no other meta claims that port (this meta scan runs in the RECONCILE
   only; the auth endpoint reads port uniqueness through this flag —
   ADR-0013 rev 7 gates 3/4). The reconcile also re-runs the `-pv`
   detection of item 1 and refreshes the owner list (admin
   panel + ops notification); the `-lake` collision detection is NOT part
   of this amendment (split out — spec OQ6). An extra peer, a wrong-network
   attachment, forwarding enabled, or a port conflict flips the record
   to false and is surfaced (site status, log, audit event). Failure
   mode: record absent or false ⇒ the platform emits NO identity for
   that slot (fail closed for the app; the request is still proxied).
6. **All podman calls go through the podman_bin seam — lifecycle AND
   reconcile probes — and the e2e fake is stateful.** Every podman
   invocation in the app lifecycle AND in the isolation
   reconcile/boot/deploy probes (`ps -a --filter network=<net>`,
   `inspect` — incl. the `-f
   '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' <ctr>`
   wrong-network probe of 5 — and `unshare nsenter`) goes through `pb(env)` /
   `env.podman_bin` (vps.rs:1143-1145) so the e2e fake observes it; the
   literal `podman` sites are converted: ensure_net vps.rs:1736-1741,
   app_running `podman ps` :1822, create_app rollback :1887,
   convert_static_to_app rollback :2091, update_app_preview cleanup
   :1975, discard_preview bare `podman rm -f` :2038, prepare_lake_run
   `podman unshare chown` :2599. write_fake_podman (tests/e2e.rs:6760)
   models podman STATEFULLY: attach on `run --network <net>`, detach on
   container `rm`, `ps -a --filter network=<net>` (EXACT-match semantics
   — podman 6.2.1: `network=foo` does not match `foo-bar`, pinned by
   foo vs foo-bar — running AND stopped) as FAST PATH, answer
   `ps -a --format '{{.Names}}'` and pin the item 2 peer-set
   intersection (ps names ∩ per-container inspect networks), a seeded
   `oi-garage` container,
   `inspect -f
   '{{.State.Pid}}'` and the published ports, `inspect -f
   '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' <ctr>`
   answered with the container's attached networks plus `network ls`
   enumeration, `unshare nsenter ...
   cat /proc/sys/net/ipv4/ip_forward` answered from its state, record
   `podman tag <src> <new>` (image aliasing — item 3's preview migration)
   and answer `inspect -f '{{.ImageName}}'` with the container's current,
   possibly re-tagged image name (rev 10.1, round-9), and the
   `network` sub-commands with attachment tracking and `rm` REFUSING
   while any container is attached (real podman behavior).
7. **Port allocation counts both port fields.** `allocate_app_port`
   (vps.rs:1516-1527) greps only `"app_port"` (:1519) — a pre-existing
   bug: a preview_port (written at :1953-1958) can be handed a second
   time. Allocation SHALL count `app_port` AND `preview_port` of ALL
   metas and SHALL be serialized with the meta write (a port is claimed
   only when the meta carrying it is written).

**Consequences.** Cross-app reach (one container opening a TCP
connection to another app's container IP:8080) is removed for apps and
previews alike — pinned by a real-podman e2e (from one app container,
connecting to the other container's IP:8080 must fail; pattern
tests/e2e.rs:11548-11575). The identity contract of ADR-0013 rev 7
(E7-S1c) reads this per-slot record as emission gate 4. Spec:
target/vibe/E7-kind-mcp.new.md E7-S1 rev 10, story E7-S1a
(ACs ac280-ac289).
