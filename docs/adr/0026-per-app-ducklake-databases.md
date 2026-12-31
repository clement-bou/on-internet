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
  the step-up gate (§8; the spec's delete_lake step-up ACs — the ids
  ac246/ac247 now belong to the increment-3 anti-injection guardrail
  below).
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

## Amendment 2026-12-15 — S3 credentials on the agent query path (owner decision)

Increment 3 showed that the query uid cannot work without the app's S3
key: rows beyond data inlining live as Parquet in the lake bucket, and
even an `UPDATE` writes a new Parquet file. Without the key, `lake_query`
sees only inlined rows and most `lake_execute` writes fail.

Decision (owner, 2026-12-15): the query process receives the app's S3 key
as a temporary in-process DuckDB secret, sent on the exec's stdin (never
argv, env or a file the query uid can read). §5 changes accordingly: the
query uid still cannot read `/run/secrets/*`, but the key is present in
the memory of the duckdb process that runs the agent's statement.

Why it is acceptable: the caller is the owner's own agent, acting with
the owner's rights, and every MCP call is approved by the owner; the key
opens only this app's buckets, which the same tools already read and
write. The residual threat is prompt injection through visitor-written
rows that steers the agent into printing the key. Three layers stand
against it: (1) the statement classifier refuses every secret or setting
reader (`duckdb_secrets()`, `which_secret()`, `duckdb_settings()`,
`current_setting('s3_…')`, `getenv()`, SECRET statements, file and URL
readers); (2) every result and error is sealed before it leaves the
platform — the app's own key id and secret in every derived form
(lowercase, hex, base64, reversed, separators stripped), any
credential-shaped string (a `GK`+hex key id, a 64-hex secret, and in
error text the truncated fragments duckdb echoes there) is replaced
with `[redacted]` and the result carries `redacted: true` (spec ac246);
(3) instruction-shaped row text is flagged, never hidden — rows are
returned unchanged with `injection_suspects` (pattern ids from a pinned
table) and a spotlit `text_render` (spec ac247).

Follow-up (not in this increment): a throwaway Garage key per statement,
created for the app's bucket and deleted right after, so a leaked key is
dead within seconds.

## Amendment 2026-12-16 — engine lockdown + allow-list hardening (increment 3, review round 3)

Two independent adversarial reviews of the increment-3 agent surface
(a Sonnet red-team with payloads verified against the pinned duckdb
1.5.0, and a static DeepSeek pass) found bypasses of the classifier-only
defense: replacement-scan file reads through string literals and quoted
identifiers in table positions (`FROM '/etc/passw[.csv?d]'`,
`FROM "https://evil.example/x.csv"`), a function-call bypass after the
ON/IN/EXISTS keywords (`ON getenv('HOME')`, `IN main.getenv(...)`),
a too-wide `ALTER TABLE` (any verb classed as Ddl), unbalanced
parentheses, and `SHOW` inside a subquery.

Decision: two nets, engine first.

1. ENGINE LOCKDOWN (primary): the exec preamble (`vps::lake_exec_script`)
   now emits, after the ATTACH and before `SET lock_configuration=true;`,
   `SET allowed_directories=['/lake/', '/tmp/', 's3://<the app's own lake
   bucket>/'];` then `SET enable_external_access=false;`. With external
   access off, duckdb only opens paths under the allowed directories: the
   sqlite catalog and its WAL side files under /lake/, the exec workdir
   /tmp/ (duckdb's temp/spill directory), and the app's own lake bucket in
   S3. Every other local file, other bucket, URL and glob replacement scan
   is refused by duckdb itself. `disabled_filesystems` stays OFF (it broke
   every DuckLake commit — the catalog commit goes through
   LocalFileSystem); the lockdown pair does not. The real e2e
   (ac223/ac225/ac228) is the arbiter that commits and S3 reads still work
   under the pair; the tail order is unit-pinned (ATTACH <
   allowed_directories < enable_external_access < lock_configuration <
   user statement).
2. CLASSIFIER (second net, `src/lake_sql.rs`): the keyword-paren skip now
   applies only to a real table-name column list (`INSERT INTO <name>(`,
   `CREATE TABLE|VIEW <name>(`); a word followed by `(` after any other
   keyword is a call and the deny-list runs first on every call. Every
   string literal and quoted identifier is scanned for a path/glob/URL
   shape anywhere (`/`, `..`, `://`, a glob char with a `.`, an
   extension-looking suffix), and a string literal in any table position is
   refused outright. `ALTER TABLE` is Ddl only for ADD/RENAME (DROP stays
   Drop-class, anything else Forbidden); unbalanced parentheses are
   refused; SHOW/DESCRIBE/SUMMARIZE/PRAGMA/PIVOT/... are refused anywhere,
   including subqueries; keyword paren forms (LIMIT (...), ROW(...)) name
   the keyword in the refusal. The exec path also hardened: `.bail on`
   first in the preamble, non-empty stderr is a failure, the script builder
   re-asserts the dot-command invariant, and the ssh exec runs under a
   host-side wall-clock with keepalive probes.

## Amendment 2026-12-17 — round-4 hardening of the classifier and exec path (increment 3, review round 2 reports)

The second adversarial round (a Sonnet red-team whose payloads were run
against the pinned duckdb 1.5.0 with a local DuckLake extension and sqlite
catalog, plus a static DeepSeek pass) found four bypass classes of the
round-3 classifier and one over-refusal class. The engine lockdown above
stays the primary net for files/URLs (verified); the classifier is the
second net and must stop what the engine cannot — functions that act
inside the allowed lake (`expire_snapshots`, `cleanup_old_files`,
`query()`, `range()` DoS, metadata-catalog writes, Drop-class) — without
refusing ordinary agent SQL.

- N1 (HIGH): zero-width/format characters (U+200B, U+2060, U+FEFF,
  U+00A0) between a function name and `(` are token separators for duckdb
  but not for the classifier's lexer, so `repeat<ZWSP>('A',20)`,
  `range<ZWSP>(3)`, `duckdb_secrets<ZWSP>()`, `query<ZWSP>('...')` and
  `ducklake_expire_snapshots<ZWSP>(...)` all classified as Select and ran
  under the lockdown. Decision: any non-ASCII character outside a string
  literal or quoted identifier (comments are blanked first) is refused
  naming its code point; any ASCII control char other than tab/CR/LF
  outside literals likewise. Unicode inside literals and quoted
  identifiers remains byte-exact data; a quoted identifier used as a call
  name (`"repeat"(`) is still checked as a call.
- N2 (HIGH) / DS11: writes to the DuckLake metadata catalog —
  `DELETE FROM __ducklake_metadata_lake.ducklake_snapshot` (also the quoted
  `"__ducklake_metadata_lake".main.` form), `UPDATE ... SET end_snapshot`,
  `INSERT INTO lake.ducklake_data_file(...)` — bricked the lake
  ("No snapshot found") and bypassed the Drop step-up. Decision: any
  identifier (Word or Quoted, any qualification part, case-insensitive)
  starting with `__ducklake` or `ducklake_` is refused in any position,
  reads and writes alike; the catalog is only ever touched through the
  ATTACH.
- N3 / DS8 (MEDIUM, over-refusal): with the engine lockdown in place, the
  path/glob/URL literal rules were scoped to TABLE position only (a string
  literal there is refused outright; a quoted identifier there must not
  carry a path shape) — everywhere else a literal is plain data
  ('bob@example.com', '1.25', '12/31/2026', 'text/plain', '%d/%m/%Y' are
  accepted). Type names followed by `(` in a type position (DECIMAL(10,2)
  in a column definition, `cast(x AS decimal(10,2))`, `x::varchar(10)`),
  clause/operator keywords followed by `(` (THEN/WHEN/ELSE/CASE/LIKE/
  ILIKE/SIMILAR/BETWEEN/IS/LATERAL, AND/OR/NOT) and the `* EXCLUDE (...)` /
  `* REPLACE (...)` star modifiers are not calls; `* COLUMNS (...)` stays
  refused. `from` in `IS [NOT] DISTINCT FROM` and in `substring(x FROM y)`
  / `extract(x FROM y)` / `trim(... FROM y)` is not a table position;
  `ALTER TABLE IF EXISTS t ADD|RENAME ...` is Ddl; the anywhere keyword ban
  dropped the words that cannot start a nested statement inside a single
  SELECT (LOAD/COPY/USE/BEGIN/COMMIT/ROLLBACK/MERGE/TRANSACTION/SECRET —
  refused at statement start instead), so a column named `secret` works.
- N4 / DS9 (LOW): FROM-list table position is no longer lost after
  ON/USING when a comma or LATERAL/ONLY follows.
- DS10 / N4 (LOW): `SET temp_directory='/lake/.tmp';` is emitted before the
  lockdown and `/tmp/` left `allowed_directories` — the code comment that
  added it said it was there only as duckdb's default temp/spill
  directory. The real e2e (ac223/ac225/ac228) is the arbiter that spilling
  and DuckLake commits still work under it; if duckdb needs /tmp for
  anything else, the entry goes back in.
- DS5 (partial): the host-side wall-clock around the ssh exec kills only
  the local ssh client; the in-container `timeout -k` bounds duckdb. The
  remote lake command is now additionally wrapped in a VPS-side
  `timeout -k 2 <secs+margin> sh -c '...'` at the same deadline, so a
  wedged transport cannot leave the podman exec running past it on the
  VPS either.

## Amendment 2026-12-31 — pass-4 fix of the table-position rule (increment 3, review round 3 reports)

The third adversarial round (a Sonnet red-team whose payloads were run
against the pinned duckdb 1.5.0, plus a static DeepSeek pass) found that
the round-4 table-position rule was still TWO passes: `from_depths` was
built over all tokens first and then read at the END state, so a trailing
WHERE/ORDER erased the FROM list (string literals and path-shaped quoted
names in table position were accepted and replacement-scanned —
`FROM lake.rows, '/lake/../etc/passwd' WHERE true`, the `FROM a: '...'`
prefix alias, `... ON CASE WHEN ... END, '/lake/x.csv'`) while a closed
subquery leaked its FROM state and ordinary SQL was refused. Decision:
ONE forward pass with a per-paren-depth stack (`in_from_list` /
`expect_table`, pushed on `(`, popped on `)`), clearing words that end
the FROM list at their own depth (not when/then/else/end/on/using, and
not when preceded by `.`), and a single `:` after a table-position
identifier treated as a duckdb prefix alias. Also in this pass: type
names after `schema.name(` are types (`CREATE TABLE lake.d (a
DECIMAL(10,2))` is Ddl), `ALTER ... ADD COLUMN IF NOT EXISTS c
varchar(10)` is a type position, the `ducklake_*` refusal is scoped to
table position / qualified parts / function names (`__ducklake*` stays
refused everywhere; a bare `ducklake_id` column is allowed), engine
introspection views (the sqlite_master family, the duckdb_* views,
pragma_database_list, information_schema.* except .tables/.columns —
own-catalog object names only) are refused as table references, and the
VPS-side timeout wrap runs +2 s over the in-container one with exit 124
mapped to the friendly timeout refusal. The engine lockdown above stays
the primary net for files/URLs; the real e2e (ac223/ac225/ac228, ac245)
is the arbiter.

## Amendment 2026-12-31 — pass-5: exact engine boundary + the reported classifier shapes (increment 3, review round 4 reports)

The fourth adversarial round (a Sonnet red-team whose payloads were run
against the pinned duckdb 1.5.0, plus a static DeepSeek pass) found that
the classifier's table-position tracker keeps being bypassed by grammar it
does not model — parenthesized FROM groups (`FROM (F CROSS JOIN t)`,
POSITIONAL JOIN, `JOIN (F ...) ON true`, `INSERT ... FROM (F ...)`,
`FROM ('/lake/x.csv')`), `distinct` used as an alias, `set`/`values` as
aliases clearing the FROM list, a table named like a string function
(`INSERT INTO lake.trim (FROM F)`), IF/EXISTS taking the table position,
and only the first part of a qualified name being checked. Every bypass is
bounded by the engine lockdown to the app's own /lake dir and own bucket,
so this pass tightens the ENGINE boundary (primary) and closes the reported
classifier shapes (secondary).

1. ENGINE (primary): the lockdown is now EXACT. After the ATTACH and
   before `SET lock_configuration=true;` the preamble emits
   `SET allowed_paths=['/lake/catalog.ducklake', '/lake/catalog.ducklake-wal',
   '/lake/catalog.ducklake-journal', '/lake/catalog.ducklake-shm'];` (the
   sqlite catalog file the ATTACH uses plus its side files — named as
   exact paths), then
   `SET allowed_directories=['/lake/.tmp/', 's3://<bucket>/data/'];` (the
   spill dir and the app's own lake bucket DATA_PATH — the same value the
   ATTACH's DATA_PATH uses), then `SET enable_external_access=false;`.
   With external access off, duckdb opens only those exact files and those
   two directory prefixes: every other file (anywhere, other files under
   /lake/ included), other buckets and URLs are refused by the engine
   itself. Verified on duckdb 1.5.0 (INSERT into the attached catalog works;
   another file in the same dir is refused with "file system operations
   are disabled by configuration"); the real e2e (ac223/ac225/ac228/ac243)
   decides that DuckLake commits + S3 reads still work under it. Tail
   order unit-pinned and pinned by ac248: ATTACH < temp_directory <
   allowed_paths < allowed_directories < enable_external_access <
   lock_configuration < user statement.
2. CLASSIFIER (second net — documented here as BEST-EFFORT over DuckDB
   grammar, not a proof; the engine boundary above is the real net for
   files/URLs): the reported shapes are closed — a `(` that is itself in
   table position keeps the consumed flag (parenthesized FROM groups are
   table positions; `ON a IN ('x','y')` and `substring(x FROM 1)` still
   start clean because their `(` is not in table position); `from` is
   suppressed only for the unquoted Word sequence IS [NOT] DISTINCT FROM
   (one parenthesized group allowed), never for an alias or quoted
   `distinct`; `set`/`values` no longer clear the FROM list (legal aliases);
   the substring/extract/trim FROM exemption no longer applies when the word
   before the paren is a table name after INTO/TABLE/VIEW or when `from`
   directly follows the `(`; IF/NOT/EXISTS pass a pending table
   expectation through to the real object name; every part of a qualified
   table name gets the literal/path check; every `duckdb_*` / `sqlite_*` /
   `pragma_*` table reference is refused by prefix
   (information_schema.tables/.columns stay allowed — own-catalog object
   names only; the __ducklake_metadata_* names they list are refused by name
   in any position). `ALTER TABLE ... ADD c varchar(10)` (COLUMN omitted)
   is Ddl; one timeout text covers both deadlines (in-container and
   host-side wall-clock).

## Amendment 2026-12-31 — pass-6: allowed_directories does not confine s3 URLs; the URL-literal refusal is the control (increment 3, review round 5 reports)

The fifth adversarial round (a Sonnet red-team whose payloads were RUN
against the pinned duckdb 1.5.0 with a fake S3 on 127.0.0.1, plus a static
DeepSeek pass) established, at the engine level:

- the `s3` entry of `allowed_directories` is only a TEXTUAL PREFIX check:
  a query parameter overrides the endpoint
  (`s3://bkt/data/a.csv?s3_endpoint=HOST:PORT` sends the request to any
  host and returns its response; `s3_url_style` and the credential
  parameters are accepted the same way), and dot segments are normalised
  on the wire AFTER the check (`s3://bkt/data/../../other/x.csv` sends
  `GET /other/x.csv`; COPY to `s3://bkt/data/../planted.csv` sends
  `PUT /bkt/planted.csv`). So `allowed_directories` does NOT confine s3
  URLs to the own bucket `data/` prefix. (SigV4 signs the NON-normalised
  path, so real Garage should 403 the `..` cross-bucket form — inferred,
  not run against Garage; app networks are `--internal`, so residual reach
  is the oi-garage network (incl. other ports), not the internet.)
- the classifier had an end-to-end bypass on top (HIGH-2):
  `INSERT INTO lake.s AS trim (SELECT * FROM 's3://bkt/data/../../other/x.csv?s3_endpoint=...')`
  was accepted and executed — `from_in_fn_call` treated `AS trim (` as a
  function call, so the inner FROM was not seen as a table position (also
  with substring/extract/date_part as the alias, a quoted-identifier URL,
  and as a comma join).

Decisions this pass:

1. CLASSIFIER (the control for s3 URLs): ANY string literal or quoted
   identifier, in ANY position, whose content contains (case-insensitive)
   `s3://`, `s3a://`, `s3n://`, `gcs://`, `gs://`, `r2://`, `az://`,
   `abfss://`, `hf://`, `http://`, `https://`, `/lake/` or `s3_endpoint`
   is refused — DuckDB only opens remote/lake storage through a constant
   literal table reference or a table function; table functions are refused
   in table position and file/URL table functions are not allow-listed;
   computed values never become paths through plain SQL (subquery, CTE,
   view, column) — verified on duckdb 1.5.0 — and table-position tracking
   is best-effort. This intentionally
   refuses URL-shaped DATA too: an agent storing 'https://example.com' as
   a value must use a different representation or ask the owner (the
   refusal message and the tool descriptions say so).
2. CLASSIFIER (root cause of HIGH-2): the substring/extract/date_part/trim
   FROM exemption no longer applies when the word before the function name
   is `as` (an ALIAS — the `(` then opens a parenthesized source query)
   or when the `(` is followed by select/with/values/from (a subquery).
   The redundant `table_arg` clause inside the exemption walk was dropped
   (a `from` inside a table/DDL argument list always directly follows the
   `(`, which the next-token check already refuses).
3. CLASSIFIER (regression fix): a `(` in table position followed by
   VALUES/SELECT/WITH/FROM opens a subquery and pushes a clean scope, so
   `SELECT * FROM (VALUES (1,'a'),(2,'b')) v` is accepted again; only a
   `(` in table position NOT followed by those keywords is a join-tree
   group (the round-4 A1 forms stay refused).
4. ENGINE (unchanged, and now documented as NOT confining s3 URLs): the
   preamble still emits `allowed_paths` = the exact catalog files,
   `allowed_directories` = ['/lake/.tmp/', 's3://<bucket>/data/'],
   `enable_external_access=false`. Residual reach of a URL literal that
   somehow still reached the engine is bounded by the app's `--internal`
   network (oi-garage only) and Garage SigV4 path signing.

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
