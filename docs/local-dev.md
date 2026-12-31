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

## Query a lake app over MCP (E5, increment 3)

On the running stack, once a lake app is deployed (enable the lake, then
redeploy the app so the pinned runtime mounts), the platform `/mcp` exposes
two agent tools that exec the pinned duckdb inside the app's LIVE container
as the query uid:

```console
$ TOKEN=$(cat /tmp/oi-dev-stack/config.yaml.bootstrap-token)
$ curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    http://127.0.0.1:8181/mcp -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
      "params":{"name":"lake_query","arguments":{"site":"todo-app",
        "sql":"SELECT * FROM lake.rows ORDER BY id"}}}'
# lake_execute runs one INSERT/UPDATE/DELETE/CREATE/ALTER free; a DROP needs
# "proof": {"password": "..."} (or a TOTP code) in the same call.
```

One statement per call (multi-statement is refused even with a proof),
timeout 10 s, row cap 1,000, result cap 64 KiB (`truncated: true`); the
platform reads at most 256 KiB of duckdb output (4x the result cap — duckdb
runs with `.mode jsonlines`, one row object per line, set by a dot command
in the preamble only; on reaching the read cap the exec is killed and the
complete lines are returned with `truncated: true`); error text is capped
at 4 KiB. Results are DATA only. A SELECT is wrapped with `LIMIT 1001` inside
duckdb, the statement runs as the cleaned statement followed by `;` (CR/LF
outside string literals are blanked; inside a literal they stay byte-exact,
and a literal line that would start with `.` is refused — no user text can
start a dot-command line), with the duckdb ENGINE LOCKED DOWN after the
ATTACH and before the statement: `SET temp_directory='/lake/.tmp';` then
`SET allowed_paths=['/lake/catalog.ducklake', '/lake/catalog.ducklake-wal',
'/lake/catalog.ducklake-journal', '/lake/catalog.ducklake-shm'];` (the exact
catalog files the ATTACH uses) then
`SET allowed_directories=['/lake/.tmp/', 's3://<the app's own lake bucket>/data/'];`
then `SET enable_external_access=false;` (every other local file — /tmp and
the other files under /lake/ included — every other bucket, URL and glob
scan is refused by duckdb itself) and finally
`SET lock_configuration=true;` — no `SET` can follow. The preamble starts
with `.bail on` so a failed preamble line aborts the run, and a non-empty
stderr is treated as a failure. `disabled_filesystems` stays off because
DuckLake's sqlite catalog commit goes through LocalFileSystem, so
disabling it breaks every lake write (ac223/ac225/ac228) — the
allowed_paths + allowed_directories + enable_external_access lockdown
closes local file access instead, and the real e2e ac223/ac225/ac228 proves
commits + S3 reads still work under it. The classifier (`src/lake_sql.rs`)
is the SECOND net behind the engine lockdown (best-effort over DuckDB
grammar, not a proof).
Statements containing a backslash, a `$`, a backtick or an `E'..'`/`x'..'`/
`b'..'`/`U&'..'`-prefixed literal are refused outright, as are unbalanced
parentheses, any SHOW/DESCRIBE/SUMMARIZE/PRAGMA/PIVOT/... anywhere
(including inside subqueries), and keyword paren forms (LIMIT (...),
ROW(1,2), ANY (...)). Any function CALL (name followed by `(`) of
`query`/`query_table`, `glob`/`getenv`/`which_secret`, `current_setting`,
the DuckLake maintenance functions
(`expire_snapshots`/`cleanup_old_files`/`delete_orphaned_files`/
`merge_adjacent_files`/`rewrite_data_files`/`set_option`/
`flush_inlined_data`), every `read_`/`ducklake_`/`duckdb_`/`sqlite_`/
`parquet_`/`pragma_` name and every `*_scan` name is refused (a plain
identifier with one of those names stays usable as a column or alias),
as is ANY qualified call `<ident>.<fn>(...)`. A word followed by `(`
after ON/IN/EXISTS/... is a call too — `ON getenv('HOME')` is refused.
Any non-ASCII character outside a string literal or quoted identifier is
refused naming its code point (duckdb lexes U+200B/U+2060/U+FEFF/U+00A0 as
token separators — Unicode inside literals and quoted identifiers is fine
data), and so is any identifier starting with `__ducklake` anywhere, or with
`ducklake_` in a table position, as a qualified part or as a function name
(the DuckLake metadata catalog is never exposed, reads and writes alike;
a bare `ducklake_id` column is fine). A string literal in a table position
(FROM/JOIN/comma-in-FROM/LATERAL/ONLY/INTO/...) is refused outright and a
quoted identifier there carrying a path/glob/URL shape (a `/`, `..`,
`://`, a glob char together with a `.`, or a file-extension-looking suffix)
is refused — duckdb replacement-scans those as files; everywhere else a
literal is plain data (`'bob@example.com'`, `'1.25'`, `'12/31/2026'`,
`'text/plain'` are fine). Engine introspection views as table references
(sqlite_master, the duckdb_* views, pragma_database_list,
information_schema.* except .tables/.columns) are refused naming the
view. `ALTER TABLE` is Ddl only for the ADD/RENAME verbs (IF EXISTS
included).
An app without a lake runtime answers an error naming `enable_lake` +
redeploy.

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
