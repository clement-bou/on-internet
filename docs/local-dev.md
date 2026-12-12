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

## Limits

- Static sites deploy to the webroot but are not served by the platform —
  serving is nginx's job in production; the optional local nginx layer is
  future work (#30).
- The e2e suite does not run against this stack; it keeps its own throwaway
  instances.
- Do not run an e2e pass with `OI_E2E_PRUNE_ORPHANS=1` while this stack holds
  state you care about (that sweep removes every `oi-app-*` container).
