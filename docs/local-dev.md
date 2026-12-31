# Local dev stack (#29)

One command starts a disposable local stack — rootless podman garage (S3), the
on-internet binary with a generated dev config, and an SMTP sink — so app
deploys and storage paths can be exercised without touching the production
VPS. Loopback only, synthetic secrets, all data under `/tmp/oi-dev-stack`.

```console
$ scripts/dev-stack.sh start
dev-stack: garage.toml written (synthetic secrets, 0600)
dev-stack: garage S3 up on 127.0.0.1:3900 (anonymous probe: 403)
dev-stack: garage layout bootstrapped (node <id>, zone dc1, 1G)
dev-stack: config.yaml written (storage armed at the local garage)
dev-stack: on-internet up on http://127.0.0.1:8181 (healthz ok)
dev-stack: stack is up (all loopback, data in /tmp/oi-dev-stack):
dev-stack:   panel:          http://127.0.0.1:8181
dev-stack:   bootstrap token:  cat /tmp/oi-dev-stack/config.yaml.bootstrap-token
...
```

`scripts/dev-stack.sh --help` lists every subcommand, port and caveat.

## What runs where

| Piece | Address | Notes |
| --- | --- | --- |
| platform (panel/API/MCP) | `http://127.0.0.1:8181` | built from this checkout |
| garage S3 (host view) | `http://127.0.0.1:3900` | container `oi-garage`, v2.1.0 |
| garage S3 (app view) | `http://oi-garage.dns.podman:3900` | ADR-0015 path, per-app internal networks |
| SMTP sink | `127.0.0.1:1025` | mail captured under `/tmp/oi-dev-stack/mail` |

The platform's "VPS" is `ssh 127.0.0.1` — the same seam the e2e harness uses —
so static deploys write the real webroot and `kind=app` deploys run real
rootless-podman builds. `storage.garage_bin` points at a shim that execs the
garage CLI inside the container, so bucket/key/grant/quota verbs go through
the production SSH + CLI path verbatim.

## Exercise it

```console
$ scripts/dev-stack.sh start
$ curl -s http://127.0.0.1:8181/healthz
$ TOKEN=$(cat /tmp/oi-dev-stack/config.yaml.bootstrap-token)
$ curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8181/sites
# ... log into the panel with the bootstrap password (forced change),
# deploy a kind=app site, link a bucket, watch /tmp/oi-dev-stack/mail for links
$ podman exec oi-garage /garage -c /etc/garage/garage.toml bucket list
```

Deployed app containers are visible under `podman ps` (name
`oi-app-<salt>-<user>.<app>`, published on `127.0.0.2`), their per-app
`oi-net-*` networks carry `oi-garage`, and their `S3_*` env points at the
local garage.

## Teardown

```console
$ scripts/dev-stack.sh stop    # server + sink + garage + every app artifact of this stack
$ podman ps -a | grep oi-      # empty (no orphans)
$ scripts/dev-stack.sh clean   # additionally wipe /tmp/oi-dev-stack
```

`stop` is idempotent and scoped: it prunes exactly the containers, images and
networks this stack's webroot salt tags (the e2e harness `prune_instance_podman`
logic), never a parallel e2e run's artifacts. State (users, sites, buckets)
survives a restart and is kept after `stop`; only `clean` wipes it. Deployed
app containers are removed by `stop` — after a restart, bring one back with
`POST /sites/<name>/redeploy`.

## Iterate an app (#30)

`scripts/dev-app.sh` closes the iteration loop on the running stack —
deploy a local project folder, verify the result, repeat after every edit:
seconds per cycle, zero production contact.

```console
$ scripts/dev-app.sh deploy todo-app ~/code/todo-app   # folder -> kind=app site
dev-app: site exists — replacing its sources (full replacement)
dev-app: deploy ok (HTTP 204) in 4.2s
dev-app: container: oi-app-65081f7f-admin.todo-app Up 2 seconds
dev-app: check: HTTP 200 on http://127.0.0.2:22167/todo-app/ — first bytes of the body:
...edit the sources, then...
$ scripts/dev-app.sh deploy todo-app ~/code/todo-app   # replaces, same port
$ scripts/dev-app.sh logs todo-app                      # crash? platform-redacted tail
$ scripts/dev-app.sh promote todo-app                   # prints the manual prod path
```

- The deploy drives the platform's real seams — the REST contract
  (`POST /sites` / `PUT /sites/<name>`), the stack's bootstrap token, the
  podman build+run pipeline — the same contract the panel, the MCP tools
  and the e2e harness drive. No parallel deploy path exists.
- A redeploy REPLACES: one container per app on the same allocated port,
  previous image tag overwritten, idempotent across repetitions.
- The check is honest: the platform URL is not served locally (no nginx
  layer), so it probes the direct container URL
  `http://127.0.0.2:<port>/<name>/` — byte-for-byte the request production
  nginx forwards (site path prefix included).
- `promote` automates nothing toward production: it prints the owner-gated
  path (deploy the same folder through the normal prod seams; the `cd`
  workflow in clement-bou/on-internet-ops is workflow_dispatch). The stack
  holds no production credential, so nothing here can reach the VPS.
- Warm redeploys are seconds to tens of seconds; the first deploy of a
  project pulls its base image (a one-off cost).

## Restore an E4 snapshot with a lake app running (ac244)

The E4 snapshot copies the Garage data dir — lake buckets included — but a
LIVE lake app must never be running while its snapshot is restored. The app
container's Litestream process keeps replicating the catalog to
`s3://<lake-bucket>/catalog-replica` every sync interval; restored-old,
replicated-new means the replica silently overwrites the restore within
seconds. The stop-first order is the guard:

```console
$ podman stop oi-app-<salt>-<user>.<app>     # 1. STOP the app container first
$ <E4 restore per the backup runbook>       # 2. restore the Garage data dir
$ podman start oi-app-<salt>-<user>.<app>   # 3. start: the wrapper restores
                                             #    the OLD replica at boot
```

On start the lake wrapper (`oi-lake-entrypoint.sh`) restores the catalog
from the replica it just found in the restored data dir, so the app reads
the pre-snapshot rows back — that is the restore working, not a bug.

Before the restore, check the snapshot manifest against the bucket
registry: its `lakes:` section (one row per lake bucket: `full_name`,
`owner`, `site`, `kind`, `slot`, `size_bytes`) is written from the same
registry the server holds, so any difference means the snapshot is older
than the registry — restore the bucket names the manifest carries, then
reconcile the registry, never the other way round. Lake rows never appear
in the manifest's plain `buckets:` section.

## Limits

- Static sites deploy to the webroot but are not served by the platform —
  serving is nginx's job in production; the local nginx layer (and with it
  the browser-based visual check of an iterated app) remains future work,
  deferred again after #30 — apps are checked via the direct container
  URL (`scripts/dev-app.sh check`).
- The e2e suite does not run against this stack; it keeps its own throwaway
  instances.
- Do not run an e2e pass with `OI_E2E_PRUNE_ORPHANS=1` while this stack holds
  state you care about (that sweep removes every `oi-app-*` container).
