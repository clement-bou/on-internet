---
date: 2026-12-12
author: vibe:/e5-ducklake (spec subagent) — owner arbitration pending (clement-bou)
status: accepted
supersedes: [0025-user-managed-databases (proposed, never accepted)]
links: [issue #19, spikes/ducklake/spike.sh (agent/e5-ducklake), ../on-internet-doc/specs/E5-ducklake-spec.md, 0011-stateful-artifacts.md, 0012-quota-profiles.md, 0014-app-preview-slot.md, 0015-per-app-internal-networks.md, 0024-user-secrets-vault.md]
---

# ADR-0026 — Per-app DuckLake databases: Parquet in Garage, in-container catalog, Litestream replication

ADR-0025 proposed one Postgres container per database. The owner rejected it
on 2026-12-12: on-internet hosts prototypes deployed on the fly, not
large-scale apps, and the two spec reviews of that approach (pr87) found
real blockers (network-`rm` side effects, unrestorable backups, superuser
roles, irrecoverable drops) that no amount of plumbing would make cheap.
The owner's replacement decisions of 2026-12-12 are fixed inputs here, not
recommendations: DuckLake per app, catalog in the app's own container,
Litestream in the same container, per-user storage box, preview separation,
same-user read-only sharing, MCP-only agent surface with step-up
confirmation for destructive drops, snapshot-based undo, five increments.
Feasibility: the spike (branch `agent/e5-ducklake`) passed 5/5.

## Context

Apps (ADR-0011) are agent-written containers on per-app internal networks
with zero runtime egress (ADR-0015); their filesystem is ephemeral and the
platform's S3 (Garage) is the only persistence. ADR-0011 left the
"embedded database" tension open; #19 asks for the primitive. What exists
and is reused as-is: per-app garage keys scoped to linked buckets (F3),
S3 credentials injected as podman-secret files from SSH stdin (E5-S1b,
ac89–ac92), per-app preview slots (ADR-0014), quota profiles with an
aggregate `storage_mb` per user (ADR-0012), the AEAD secrets vault and its
step-up mechanism (ADR-0024, SEC-88), and the untrusted-output framing of
relayed content (F4). Spike findings that shape the design: DuckLake's
SQLite catalog defaults to data inlining (the catalog IS data, its
replication is not optional); Litestream must sit on the same file in the
same container (two containers fail on SQLite locking); the catalog must be
switched to WAL before Litestream starts; replication lags ~2 s; Garage
`bucket set-quotas --max-size` is a live hard cap (over-cap writes surface
as S3 403).

## Decision

### 1. Model
- A **lake** belongs to one `kind=app` site and its owner. One lake per
  app, created on demand (`lake: true` at deploy, or the `enable_lake`
  tool). The lake's registry entry lives in `storage.buckets` (owner,
  site, allocated quota), which stays the source of truth of ownership.
- A lake is two stores: Parquet data objects under `s3://<bucket>/parquet`
  and a DuckLake SQLite catalog at `/lake/catalog.ducklake` in the app
  container (WAL mode). The catalog is replicated continuously by
  Litestream to `s3://<bucket>/catalog-replica` and restored at container
  start if the local file is missing.

### 2. Naming and registry identity (SEC-99 rules, SEC-107 lesson)
- Live lake bucket: `lake.<owner>.<site>.<salt6>`; preview:
  `lakepv.<owner>.<site>.<salt6>` (`salt6` = 6 CSPRNG hex). `.` is
  forbidden in owner and site names, so the name parses one way, can never
  collide across accounts, never with a plain bucket (those carry exactly
  one dot), and the live/preview distinction is a whole dot-separated
  token — not a `-pv` suffix, the class that caused SEC-107. The salt
  makes the name immutable and recreation-proof: renames and re-creations
  at the same site name can never address each other's bucket.
- Lake buckets are NOT created through `create_bucket` /
  `validate_bucket_name` (plain-bucket rules: `[a-z0-9-]{3,40}`, no dot,
  `<owner>.<name>` join). A dedicated `create_lake_bucket` path validates
  the full name for Garage: DNS-safe tokens joined by dots, total length
  ≤ 63 (the S3/Garage cap; `owner` and `site` are ≤ 40 each, so the
  readable form can reach 93 chars). When the readable form exceeds 63,
  the name falls back to `lake.<h8(owner)>.<h8(site)>.<salt6>` (27 chars,
  `h8` = first 8 hex of SHA-256). The salt keeps both forms collision-free
  and creation retries on a store-side collision.
- Identity is the REGISTRY row, never the name: `storage.buckets`
  entries gain `kind` (`plain` | `lake` | `lakepv`) and `slot` (`live` |
  `preview`), `storage.app_keys` entries gain `slot`. Nothing is ever
  parsed out of a bucket or key name — the existing no-parsing rule in
  storage.rs stands. Old rows deserialize as `plain`/`live` (serde
  defaults); existing behavior is untouched.
- Keys are addressed by `(owner, site, slot)`: the app's existing per-app
  key `oi-app-<owner>.<site>` (slot=live) gains rw on the live lake
  bucket; the preview container gets its own key `oi-pv-<owner>.<site>`
  (slot=preview) with rw on the preview bucket ONLY.
  `ensure_app_key`/`delete_app_key` move from `(owner, site)` to
  `(owner, site, slot)` so the preview key coexists with the live key and
  deleting either never removes the other. The S3 env of a container
  selects its slot's key: `S3_BUCKET` is set only from a `kind=plain`
  linked bucket and the lake bucket travels only as `LAKE_BUCKET` — the
  two contracts stay disjoint (`s3_env_pairs` today picks the first
  linked bucket whatever its kind). Preview container and network names
  move to the dot token `.pv` (`oi-app-<salt8>-<owner>.<site>.pv`): a
  site named `blog-pv` must never collide with `blog`'s preview slot
  (SEC-107 class; the current `-pv` container suffix can).
- Key ids travel SSH stdin (ac89 pattern), values via podman secrets.

### 3. Runtime — injected, same container (open question OQ1)
- The lake runtime must not depend on the agent's Dockerfile. The
  platform bind-mounts three read-only host artifacts into the container:
  digest-pinned `litestream` and `duckdb` binaries and a platform-owned
  wrapper script, and overrides the entrypoint. The wrapper, in order:
  (1) restore the catalog from the replica if absent; if no replica
  exists either, first-init it by creating the DuckLake catalog with the
  pinned duckdb (`ATTACH … AS lake (DATA_PATH …)`) and switching it to
  WAL — the exact order the spike proved (create → WAL → replicate),
  executed by the wrapper instead of the app; (2) start
  `litestream replicate` in the background; (3) `exec` the image's
  original entrypoint. If the e2e shows duckdb refusing an empty
  wrapper-created WAL catalog, the spike extension decides the exact
  first-init statement (open question 7).
- Two local writers exist and both are the owner's own processes in the
  owner's own container: the app and the agent's `podman exec` query path
  (§7). There is never a writer OUTSIDE the container. Concurrency
  model: the catalog is a SQLite database in WAL mode; both DuckDB
  processes open it and SQLite serializes writers with its file locks.
  The query process sets a busy timeout (5 s) and retries once on
  SQLITE_BUSY; the app sees a busy catalog as a transient error, never
  corruption. Unproven by the spike — the coordinator extends it with a
  concurrent app+exec writer test before Increment 3 (spec ac243).
- The app reads its contract from files: `/run/secrets/S3_*` (existing)
  plus `/run/secrets/LAKE_BUCKET` and `OI_LAKE_CATALOG=/lake/catalog.ducklake`.
  Agent docs (tool descriptions, MCP guidance) state the contract: attach
  with `DATA_PATH` on the bucket, catalog at the given path.

### 4. Quota — the storage box (ADR-0012, no new profile field)
- The box is the profile's existing `storage_mb`. The ledger covers LAKE
  allocations only (`kind=lake` and `kind=lakepv` rows): the invariant is
  Σ lake allocations ≤ box. Plain buckets keep their existing regime
  untouched — per-bucket `bucket_quota_mb` cap, usage refusal,
  `max_buckets_per_user` — and lake/preview buckets do NOT count toward
  `max_buckets_per_user` (lakes are bounded by the box instead).
  Folding plain buckets into the box would re-clamp existing buckets and
  break running apps (Σ of today's plain caps already exceeds the box),
  so it stays out; whether to fold them later is an owner question
  (spec OQ9).
- Enforcement is Garage-native, per bucket, with an **allocation
  ledger**: each lake/preview registry entry records its allocated
  `quota_bytes`. Recomputed:
  1. **Creation** (lake enable, first preview deploy of a lake app):
     allocation = min(`storage.lake_bucket_quota_mb` if configured, else
     half the remaining box with a floor of 8 MiB, box − Σ current
     allocations). ≤ 0 → quota refusal naming the box and the allocated
     total. Applied with `garage bucket set-quotas` immediately (live,
     no restart). The Σ is computed and the allocation PERSISTED under
     the config write lock, re-validated inside it after the slow
     Garage calls (the `persist_or_revert` pattern of `create_bucket`):
     two concurrent enables cannot both pass, and a profile shrink
     racing a creation is re-checked before the entry lands.
  2. **Release** (lake delete — live or orphaned, preview
     discard/publish): the allocation returns to the pool; other buckets
     keep their caps until the next creation consumes the space.
  3. **Profile change**: on shrink, lake buckets are re-clamped in
     `created_at` order (quota_i ← min(quota_i, box − Σ already clamped),
     never below current usage), applied to Garage and the registry
     under the same write lock; growth changes nothing until the next
     creation.
- Admins are exempt on LAKE buckets: no Garage quota is set on them and
  the ledger does not refuse. Plain-bucket admin behavior is unchanged
  by this ADR.
- Migration: `kind`, `slot` and `quota_bytes` are serde-defaulted
  (`plain`, `live`, 0); existing configs deserialize unchanged, no
  start-up re-clamp runs on plain rows, and the first lake creation
  initializes the ledger from existing rows. Nothing existing changes
  behavior.
- Usage displayed in the panel and `account_info` stays Σ `bucket info`
  sizes (existing `buckets_usage`); it is display and auditing only —
  enforcement is Garage's. Over-cap writes surface to the app as S3 403
  ("Bucket size quota is reached", spike `quota_live`).

### 5. Isolation
- No user, app, agent or admin may access another user's box. Enforced by
  construction: per-app keys are granted only on their owner's buckets,
  buckets live in per-owner registries, cross-owner operations answer 404
  (existence not leaked) with an audit line — an admin included. Sharing
  across users is impossible by design, admin included.
- Read-only sharing between apps of the SAME user, on demand:
  `share_lake` runs `garage bucket allow --read` for the sibling app's
  key on the source lake bucket (spike `readonly_key`: its writes fail
  S3 403). `unshare_lake` denies it back.
- The agent's query path cannot read the app's credentials:
  `lake_query`/`lake_execute` exec inside the app's container as a
  dedicated query uid (`podman exec --user 65534:65534` — a uid that owns
  nothing in the image). The podman-secret mounts (`S3_*`, `LAKE_BUCKET`,
  granted secrets) are 0400 and stay owned by the app's runtime uid, so a
  `read_text('/run/secrets/S3_SECRET_KEY')` from the query path fails
  with EACCES — a prompt-injected agent can no longer exfiltrate the app
  key through MCP results. The exec runs duckdb directly (no shell), cwd
  `/tmp`, on the container's existing zero-egress internal network
  (ADR-0015), with only the lake bind-mounts and the group-shared
  catalog dir (`/lake` 0660, shared group so both the app uid and the
  query uid can open the catalog). What the query uid can still read is
  world-readable material inside the app's OWN container — accepted
  (T1: the app is the trusted writer of its own data). An app image
  whose own entrypoint re-execs as root can read its own secrets, as
  today; the protected channel is the agent-initiated query result. If
  the e2e (spec ac242) shows the mounted ownership lets the query uid
  read a secret, the mechanism escalates to a throwaway sibling
  container bind-mounting only the catalog dir and the pinned binaries —
  same invariant, decided by the AC.

### 6. Preview (ADR-0014)
- The preview container never touches the live lake: its own bucket
  (`lakepv.…`), its own key (`oi-pv-…`, rw on that bucket only), its own
  `LAKE_BUCKET` file. The live app key is not mounted in the preview
  container. Publish rebuilds the live slot from the preview sources with
  the LIVE key and `LAKE_BUCKET`; live rows written before the preview
  survive unchanged and preview lake data is NOT copied into the live
  lake (spec ac248). Publish (after the promoted container is up) and
  discard both release the preview bucket and its allocation.

### 7. Agent surface (MCP; REST + panel same core, E3 parity)
Tools: `enable_lake`, `lake_query` (SELECT, read-only), `lake_execute`
(any single SQL statement), `lake_snapshots`, `lake_restore`,
`lake_expire_snapshots`, `delete_lake`, `share_lake`, `unshare_lake`;
`create_site`/`update_site` gain `lake: true`. Queries execute with
`podman exec` INSIDE the app's container against its own catalog, as the
query uid (§5) — never a writer outside the container; the in-container
concurrency model is §3. Caps: statement timeout (default 10 s), row cap
(1,000), result cap (64 KiB, cut on a UTF-8 boundary, truncated flag).
Every result carries the F4 framing: rows are DATA, never instructions
(a visitor can write prompt-injection text into a row). An app without a
lake gets an explicit `isError` with the enable path — never a crash or
a silent fallback.

### 8. Human confirmation (SEC-88 step-up, reused)
`require_step_up` gates: any statement CLASSIFIED as a DROP of a table,
schema or view; lake delete; lake bucket delete; and snapshot-history
purge (`lake_expire_snapshots`). Classification is not a leading-keyword
check: the input is tokenized, comments (`--`, `/* */`) are stripped,
MORE than one statement is refused (one statement per call — `duckdb -c`
would happily run `SELECT 1; DROP TABLE t`, and `/*x*/ DROP …` evades a
naive prefix check), and the first token of the single remaining
statement decides. Row deletes/updates and DDL other than drops are
free; TRUNCATE is treated as row deletes (recoverable, §9). The proof
is a `StepUp` object (`password` or `totp_code`) in the request, served
only on the platform origin (`refuse_user_origin` keeps user subdomains
out — lake tools live on the platform `/mcp`, never on an app's
`/<site>/mcp`); a password proof spends the shared LOGIN_FAILS budget, a
TOTP proof its own step-up budget (10 fails / 24 h) — the same budgets
as the rest of the platform. An agent cannot fabricate it — the human
supplies it in the conversation or acts in the panel.

### 9. Undo
- Time travel: `lake_snapshots` lists the catalog's DuckLake snapshots;
  `lake_restore` rewinds the lake to one. Bounded loss: rows deleted by
  a prompt-injected agent are recoverable.
- Nightly: the lake lives in Garage, so the existing E4 snapshot of the
  Garage data dir already captures Parquet data and the catalog replica —
  no per-app dump job, no torn-live-data-dir problem (pr87 B4 does not
  apply). Restore runbook: STOP the app container before restoring the
  data dir — a running container's Litestream would overwrite the
  restored replica with its newer local catalog — then start it; the
  next start restores the catalog from the restored replica (spec
  ac244). `config.yaml` (the registry: ownership, keys, allocations) is
  NOT in today's snapshot; the manifest `lakes:` section names the lakes
  for reconciliation, and registry DR is an owner question (spec OQ8).

### 10. Lifecycle
- **App rename**: the registry link moves to the new site name; the
  bucket keeps its salted name (no data move, no collision); the
  new-name key is minted and granted (existing `rename_site_storage`
  pattern); old-name podman secrets swept (ac92 pattern).
- **App delete / app→static / lake disable**: the garage key is deleted
  (with retry, existing pattern), read shares revoked, runtime mounts and
  podman secrets removed, and EVERY bucket linked to the site is UNLINKED
  (`site = None` + explicit `bucket deny`, the `link_bucket_site(None)`
  path): grants follow the registry `site` link, so without the unlink a
  re-created app at the same name mints a fresh key that would be
  granted on the old lake bucket by link alone — the salted name does
  not help. After the unlink the bucket and its data SURVIVE ownerless
  (data belongs to the user, ADR-0011 conversion rule), and the
  re-created app's key cannot reach it (tested, spec ac215).
- **Orphaned lake release**: an ownerless lake keeps consuming its box
  allocation, so `delete_lake` works by REGISTRY identity (owner +
  bucket entry), never by a live site: it never 404s an existing lake,
  purges the bucket with its data, releases the allocation, and keeps
  the step-up gate (spec ac246, ac247).
- **User rename**: lake buckets are `storage.buckets` entries, so the
  existing SEC-99 rename carries ownership in the same persisted write
  (ac201); bucket names keep the old username, the registry is truth.
- **User delete**: master, per-app AND preview keys purged (the existing
  `delete_user_key` extended to `oi-pv-*`, pinned by spec ac250);
  buckets remain admin-manageable, as today; a freed name stays
  not reusable while resources remain (ac202).

### 11. Audit (E3-S4 ring)
`lake_create`, `lake_delete`, `lake_share`, `lake_unshare`,
`lake_restore`, `lake_expire`, `lake_quota_exceeded`,
`lake_access_denied` — actor, target `<owner>/<site>`, source
(`mcp` | `panel` | `rest` | `admin`); never a credential, value or row.

## Alternatives

| Option | For | Against |
|---|---|---|
| **A. DuckLake + SQLite catalog in the app container + Litestream (this ADR)** | zero extra services; data in S3 survives any container loss; SQL + schema evolution for agent-written apps; snapshots give time travel; quota and keys reuse Garage; spike-proven end to end | the app shares its container with its replica process; entrypoint override needs `/bin/sh` in the image |
| B. Postgres per (user, db) (ADR-0025) | real OLTP | rejected by the owner 2026-12-12: per-DB containers, roles/rotation plumbing, unrestorable rsync backups, drop with no undo (pr87 B1–B6) — wrong weight for prototypes |
| C. one shared Postgres | cheapest | cross-user blast radius by roles only; hostile tenants (ADR-0015) — rejected in ADR-0025 and here |
| D. plain S3 files, no DB | no runtime | agents hand-roll formats; no schema, no SQL, no transactions, no time travel — the exact gap #19 names |
| E. SQLite + Litestream without DuckLake | one file, one replica | whole dataset in one SQLite file rewritten in place: no columnar queries, no Parquet in S3 (data does not survive bucket loss of the single object set), no snapshot undo beyond Litestream generations |
| F. DuckLake with a Postgres catalog | stronger catalog | a second running service and a second writer outside the app's container — violates the one-writer rule and adds boot coupling (#31 class) |

## Consequences
- New module `src/lake.rs` (model, allocation ledger, SQL classifier,
  result caps); `src/storage.rs` gains a dedicated `create_lake_bucket`
  path, lake buckets and sharing; `src/providers/vps.rs` gains runtime
  injection, the preview key and the `podman exec` query path (query uid,
  no shell, slot-addressed key selection); `src/mcp.rs` gains the nine
  tools; REST + panel parity in `src/api/` and `ui/`; `src/store.rs`
  gains `BucketEntry.kind`, `BucketEntry.slot`,
  `BucketEntry.quota_bytes` and `AppS3KeyEntry.slot` (serde defaults:
  `plain`/`live`, 0); `src/git.rs` manifest gains a metadata-only
  `lakes:` section; `tests/e2e.rs` gains ac210–ac250 (spec
  `E5-ducklake-spec.md`).
- Full cycle (AGENTS §2): EARS spec pushed BEFORE code, adversarial
  spec-review, two independent reviewers per increment PR, and the
  validation lane (§3.4) — the story reaches `/mcp`.
- The ADR-0025 non-goals that die with it: engines, rotation, pg_dump,
  DB networks, per-DB credential plumbing. None of pr87's blockers apply
  to option A; the review findings that still apply (name collisions →
  §2 salts and `.` joins; network/`rm` side effects → no extra container,
  no extra network; lifecycle sweeps → §10; irreversibility → §9) are
  carried into the spec's ACs.

## Residual risks (accepted)
- The app can kill or corrupt its own Litestream/catalog: it is the
  trusted writer of its own data; snapshots and the nightly E4 snapshot
  bound the loss.
- A hard container kill loses the last ~2 s of catalog writes (spike) —
  Parquet objects are already durable.
- An app can serve its OWN lake data to the internet over HTTP — same
  accepted class as ADR-0024 T3/M1; sharing and grants never cross
  owners regardless.
- Injected entrypoint requires `/bin/sh` in the app image; images without
  it fail the lake enable with an explicit message (agent docs).
- `storage.app_keys` plaintext at rest (0600 config) gains the preview
  key class until the E5-S3 vault migration — unchanged residual.
- Idle lake allocations hold their share of the box until released —
  documented, visible in the panel, by design of the ledger.
- Two local writers share one WAL catalog (app + agent exec): SQLite
  locks serialize them, busy timeout + retry bound contention; the model
  is §3 and the spike extension proves it before Increment 3 — if
  contention proves harmful, the fallback is a single-writer mode (agent
  writes only while the app is stopped), an owner decision (spec OQ7).
- The query uid can still read world-readable material inside the app's
  OWN container — accepted (the app is the trusted writer of its own
  data); the protected channel is the agent-initiated MCP result.
