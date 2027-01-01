# Changelog

All notable changes to on-internet are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

### Added — E7-S1a per-app network isolation (#152, ac280-ac289)
- Site names ending in `-pv` or `-lake` are RESERVED for new names and rename
  targets (REST, MCP, archive restore), refused with a clear message plus a
  manual recovery note for archive restores; pre-existing `-pv` sites are
  grandfathered (still served, renamable, detected at boot/reconcile and
  listed for the owner; their base's preview slot is suppressed and never
  re-run on any path).
- Each app and each preview slot gets its OWN `--internal` network
  (`oi-net-<user>.<name>`, `oi-pvnet-<user>.<name>`) created and joined to
  `oi-garage` BEFORE the container is replaced; preview containers run as
  `oi-pvapp-<env_salt>-<user>.<name>` with sources under
  `<previews_root>/<env_salt>/<user>/<name>` (default
  `<apps_root>/../previews`, refused at boot when it collides with any
  apps_root); publishing a pre-upgrade preview is refused ("rebuild the
  preview", the old dir is never moved).
- NO `podman network rm -f` anywhere: networks are removed check-first
  (peers via `ps -a` names ∩ per-container inspect, `ps -a --filter
  network=` exact-match as fast path; disconnect rc 125 = success; a
  network with a foreign container is left in place and surfaced),
  containers always before their networks; legacy `-` networks and
  live-net previews migrate automatically on redeploy (image read +
  `podman tag` before removal, preview_port freed before the new run) and
  via the owner "migrate all" admin action (POST /admin/migrate-networks).
- Port allocation now counts `app_port` AND `preview_port` of all metas,
  serialized with the meta write (in-process reservation until claimed).
- ALL podman calls (lifecycle + reconcile probes) go through the
  `podman_bin` seam; the garage self-heal glob is `^oi-(net|pvnet)-`.
- Per-env isolation store (`<previews_root>/<env_salt>/isolation.json`,
  one file per env, written locally 0600, fail-closed parse) with its own
  reconcile task (regardless of ops.enabled, at boot and every deploy):
  own-net-only, peers exactly {slot container, oi-garage}, garage
  ip_forward=0 via `podman unshare nsenter`, published
  127.0.0.2:<meta port> unique across metas; one in-process lock, the slot
  is set false before any mutation, delete/rename drop the record; status
  at GET /admin/isolation, on-demand POST /admin/isolation/reconcile. A
  false/absent record means NO identity is emitted for the slot (fail
  closed; the request is still proxied) — emission itself is E7-S1c.
- ADR-0015 amended (2026-12-31 amendment appended); dev-stack garage runs
  with `--sysctl net.ipv4.ip_forward=0` and its teardown removes the
  preview containers/networks; install.sh creates the previews root and
  the isolation store only when absent (never truncates).
- Tests: unit pins for every rule, a stateful fake podman (network/attach
  state, exact-match filter, inspect formats, tag, unshare nsenter, seeded
  oi-garage, `network rm -f` tripwire), e2e ac280-ac289 incl. a real-podman
  cross-network TCP negative, and an ADR-amendment content test.

### Added — E7-S1b stable account ids (#152, ac290-ac299)
- Every account now carries an immutable internal id (`^u_[a-z2-7]{26}$`,
  `u_` + 26 lowercase base32 chars of 128 random bits from /dev/urandom),
  stored as `auth.users[].user_id` in config.yaml (0600) and NEVER
  returned by any API/MCP/UI. The id is a newtype (`src/userid.rs`)
  constructible only in its module, minted by ONE constructor
  (`UserId::mint`) at every creation site — bootstrap admin (main.rs),
  POST /users, create_invite / share_accept / approve_invite_core
  (auth_routes.rs), the MCP invite_user tool — plus a build-time ratchet
  (src/api/mod.rs) that fails if a new construction literal appears.
- Boot backfill (main.rs, before the listener binds, under the config
  write lock): every pre-existing account gets an id exactly once
  (idempotent), and the config persist is now ATOMIC (tmp file 0600 in
  the same dir + fsync + rename, `store::write_private_atomic` used by
  `Config::save`); a persist failure aborts the boot. Exception: when
  the config DIRECTORY is not writable or the file is a bind mount
  (EACCES/EPERM/EXDEV/EBUSY/EROFS), the save falls back to the previous
  in-place 0600 write (not atomic) with one warning per process; a
  symlinked config path writes the link's target.
- New `auth.pairwise_key` config field (32 random bytes hex, generated
  at boot when missing, stored 0600 with the config, never exposed):
  the HMAC key of the per-owner pairwise ids. Missing/empty key means
  no identity is derived (fail closed). Rotation is BREAKING and an
  explicit owner action (config edit + restart). E4 backups do not
  cover config.yaml: the ids and the key are backed up by a manual
  owner copy of config.yaml (0600) — see ADR-0013 rev 4.
- One credential resolution, `authx::resolve_identity_and_context`
  returning (internal id, name, role, via, token name), now drives both
  /auth/site-access and /auth/site-access-bearer: via is session, token
  or oauth (token with client_id); an invalid bearer falls back to a
  valid cookie; a legacy token_hash resolves via=token without a name; a
  scoped bearer yields no account identity even with a valid cookie; a
  must_change_password account gets no identity. The /mcp bearer gate
  stays bearer-only. Rename/role change keep the id; a recreated name
  gets a fresh id. The pure pairwise derivation
  (`userid::pairwise_user_id`, HMAC-SHA256 over owner||caller id) is
  ready for S1c emission.
- Tests: unit (id format/validator/serde, HMAC derivation, resolution
  matrix, backfill idempotence, atomic persist) and e2e ac290-ac299
  (mint at each site, backfill + abort-on-fail + restart stability,
  key generation/never-exposed, resolution matrix, rename/role/recreate).

### Changed — E7-S1b visible behavior for flagged accounts (#21 + ac294)
- A `must_change_password` session on a PUBLIC site now gets the
  anonymous 200 (no identity) from /auth/site-access — previously the
  #21 gate's 403 propagated through the extractor. No privilege change:
  it is exactly what an anonymous visitor gets. Pinned by e2e
  ac294_e2e_flagged_session_is_anonymous_on_public_site_and_401_on_mcp_gate.
- The /<site>/mcp bearer gate (/auth/site-access-bearer) now answers
  401 for a `must_change_password` account's token (previously 200):
  the single resolution fails closed for flagged accounts. Same e2e pin.

### Security — dependency bump from the 2026-12-31 audit
- litestream 0.5.20 to 0.5.21 (pins in deploy/install.sh and
  src/lake_runtime.rs): fixes CVE-2026-97044 (golang.org/x/net).
  CVE-2026-116587 (go-jose/v4) is still present upstream; impact assessed
  low here — litestream only ever talks to the S3 endpoint (Garage), it
  has no JOSE/JWT surface.
- duckdb stays on 1.5.0 (no known CVE). The 1.5.6 patch line ships a
  DuckLake extension that requires catalog format 1.0 and refuses a 0.4
  catalog without AUTOMATIC_MIGRATION; after migration an app still on
  duckdb 1.5.0 can no longer read its catalog — the bump needs its own
  story (migration + app images in lockstep). GHSA-vmp8-hg63-v2hp concerns
  DuckDB's built-in encryption, which on-internet does not use: do not rely
  on it for #135.
- Yanked crates refreshed in Cargo.lock: serde, serde_core, serde_derive
  (1.0.230) and pin-project-lite (0.2.19).
- HSTS on the apex vhost: deploy/nginx/on-internet-apex.conf now sends
  add_header Strict-Transport-Security "max-age=31536000" always on the
  443 server — the exact value the api vhost already uses; no
  includeSubDomains, no preload. No location of that server declares its
  own add_header, so the server-level line covers every location.

### Added — per-app DuckLake agent surface, increment 3 (E5, #19)
- Two new platform-MCP tools, `lake_query {site, sql}` and
  `lake_execute {site, sql, proof?}`, run ONE classified SQL statement
  against the caller's own lake app as the unprivileged query uid (65534)
  inside the app's LIVE container (`podman exec`, no shell, cwd /tmp):
  `lake_query` is Select-only and attaches the catalog READ-ONLY,
  `lake_execute` runs row writes/DDL read-write, and a DROP (or
  `CREATE OR REPLACE TABLE`) additionally requires a step-up proof
  (password or TOTP) verified with the platform's existing step-up code
  and budgets. The SQL reaches duckdb on stdin only — never argv, never a
  shell string; the S3 credentials reach the duckdb process only through
  that stdin script (the query uid still cannot read /run/secrets).
- A pure statement classifier (`src/lake_sql.rs`) strips `--`/`/* */`
  comments (nested, outside literals), splits on `;` outside literals,
  refuses 0 or >1 statements (even with a proof), and refuses forbidden
  tokens anywhere in the statement (secret readers incl. `duckdb_settings`
  and `current_setting('s3_%')`, file/S3/HTTP-reading functions,
  path/URL-looking string literals, ATTACH/COPY/PRAGMA/SET/...).
- Caps and framing (ADR-0026 §7): statement timeout 10 s (container
  `timeout` wrapper + duckdb `statement_timeout`), row cap 1,000, result
  cap 64 KiB cut on a UTF-8 boundary with `truncated: true`; every result
  carries the DATA-only note, `row_count` and `elapsed_ms`.
- Owner-only: another user's app answers the same 404-style error as a
  missing site and audits `lake_access_denied` (admin included); an app
  without a lake runtime answers an explicit error naming `enable_lake` /
  `lake: true` + redeploy. Refused DROP proofs audit `lake_step_up_denied`.
- Tests: unit tests for every class, every forbidden literal form and
  ac245 payload; e2e ac223-ac228 and ac245 (real podman + real Garage for
  ac223/ac225/ac228, fake podman for ac224/ac226/ac227/ac245).

### Security — anti-injection guardrail on the lake query path, increment 3 (E5, #19)
- ac246: every `lake_query` / `lake_execute` result and error is sealed
  before it leaves the platform. The redaction seam (`lake::redact_lake_text`,
  called by `vps::lake_exec_sql`) replaces the app's own key id and secret
  in every derived form (lowercase, hex, base64, reversed, non-alphanumerics
  stripped — not weaker than the vault precedent) plus any credential-shaped
  string: a Garage key id `GK`+24 hex, a 64-hex secret, and in error text the
  truncated fragments duckdb echoes (`GK`+8-24 hex, hex runs of 32+). The
  success result carries a top-level `redacted`, an error carries the marker
  in its text plus a fixed suffix, and the MCP `isError` payload gains
  `redacted: true`. Redaction runs before the row cap, the size cap and the
  UTF-8 cut; the flag is the seam's returned bool, never a post-hoc search.
  Nested values, JSON keys and `\xNN`-escaped BLOB cells are sealed at the
  value level in `frame_lake_result`. The second, unredacted exec helper
  (`lake_exec_as_query_uid`, no callers) is removed — no exec helper that
  carries S3 credentials returns raw stdout.
- ac247: instruction-shaped row text is flagged, never hidden. Rows are
  returned unchanged; `injection_suspects` lists `{row, field, pattern_id}`
  from a pinned 9-pattern table (case-insensitive, word-boundaried, verb
  within N chars of the URL), capped at 20 with delivered-row indices; the
  note starts with a fixed warning naming only the count; `text_render`
  wraps every string cell in `⟨data⟩…⟨/data⟩` while `rows` stays
  byte-identical. Error text is scanned too. Detection is advisory and
  never blocks a query.
- Tests: unit tests in `src/lake.rs` for every pattern (positive +
  near-miss) and every bypass the spec review listed (fragment shapes,
  derived forms, nested/BLOB, ordering vs caps, key straddling the cut);
  e2e `ac246_*` / `ac247_*` on the fake podman (planted rows and planted
  exec error).

### Security — lake query path, review round 1 fixes (E5 inc3, #19)
- Lexer-desync inputs are refused outright (Forbidden) before anything is
  tokenized: any statement containing a backslash, a `$`, a backtick, or a
  string literal prefixed by `E'`/`e'`/`X'`/`x'`/`B'`/`b'`/`U&'`/`u&'` —
  `SELECT E'\'' ; DROP TABLE t; --'`, `$$..$$` and backtick payloads can
  no longer make the classifier and duckdb disagree on where a string
  ends. A backtick also lexes as punctuation (a `;` inside it splits the
  statement).
- The statement sent to duckdb is the cleaned single statement (comments
  blanked, newlines replaced by spaces) followed by `;`, as the LAST line
  of the stdin script — no user text can ever start a dot-command line.
  The preamble now emits `SET lock_configuration=true;` after ATTACH and
  before the user statement, so no `SET` can follow and
  `allow_unredacted_secrets` stays false (`duckdb_secrets()` stays
  redacted by duckdb itself). The duckdb-level local-file kill switches
  (`enable_external_access`, `disabled_filesystems`) live behind clearly
  named constants and are OFF: the DuckLake catalog is itself a local
  sqlite file whose COMMIT goes through LocalFileSystem, so either would
  break every DuckLake write (and `enable_external_access=false` also
  blocks the S3 data). The duckdb CLI
  `-safe` flag is not passed for the same reason (safe mode restricts file
  opens/extension loading, incompatible with the preamble); the dot-command
  defense is the structural single-line statement.
- Drop-class widened (step-up gated): any `CREATE OR REPLACE ...` (table,
  view, schema, macro, ...) and `ALTER ... DROP ...` (column, constraint),
  not just `DROP`/`CREATE OR REPLACE TABLE`. `CREATE [OR REPLACE] SECRET`
  stays Forbidden — a proof never unlocks creating one.
- Denylist widened: `query`/`query_table`, every `read_`/`ducklake_`/
  `duckdb_`/`sqlite_`/`parquet_`/`pragma_` name and every `*_scan` function
  (`read_parquet` included — agents read DuckLake tables), `current_setting`
  with ANY argument, `glob`/`getenv`/`which_secret`; string-literal
  CONTENTS are scanned for the same names (defeats
  `query('select * from duckdb_secrets()')`), and literals containing
  `..` or starting with `./` or `proc/` are refused alongside the existing
  path/URL forms.
- Bounded memory: a Select is wrapped as `SELECT * FROM (<stmt>) LIMIT
  1001` so duckdb enforces the row cap itself (the +1 row proves the
  truncation in `row_count_total`), and the exec stdout is read with a
  hard cap of 4x the size cap (256 KiB — reading stops, the child is
  killed, the call errors clearly) before any parsing.
- Contention retry is now read-only (`lake_query`) only — a write that
  committed and then produced contention-shaped stderr is never applied
  twice.
- The ac224 "no lake runtime" mapping matches only the pre-exec shapes
  (missing container / missing `/opt/oi-lake/duckdb` binary), never any
  stderr merely mentioning `/opt/oi-lake`; the lake contract
  (`src/deploy.rs` note + the `enable_lake` tool description) now states
  the image must provide coreutils `timeout` (busybox is not assumed).
- A DROP refused for a MISSING proof and a successful gated DROP are now
  both audited (`lake_step_up_denied` / `lake_drop_executed`) — never with
  SQL text or secrets.
- Redaction stays a best-effort net (a denylist of shapes and derived
  forms, per ADR-0026) and still runs on every path: success stdout, exec
  errors, the contention retry and the read-cap error.
- Tests: unit tests for every payload above (`src/lake_sql.rs`,
  `src/providers/vps.rs`); e2e ac223/ac224/ac226/ac228/ac245 updated and
  new `ac248` (real podman: a local-file read fails while a normal lake
  read works, the preamble carries the hardening and the single-line
  ';'-terminated wrapped statement). `docs/local-dev.md` caps corrected to
  1,000 rows / 64 KiB.

### Security — lake query path, review round 2 fixes (E5 inc3, #19)
- Function denials now apply only to the CALL shape: an identifier is
  denied only when the next token is `(` — plain identifiers named `query`,
  `read_x` or `x_scan` stay usable as column or alias names
  (`SELECT src AS query`, `INSERT INTO lake.rows(query) VALUES ('x')`).
  Leading digits are stripped from a word before the name checks
  (`1getenv` is `getenv`).
- ANY qualified call `<ident>.<fn>(...)` is refused (`lake.expire_snapshots(...)`,
  `main.f()`); the INSERT INTO target's column list and a CREATE INDEX ...
  ON target `(...)` stay allowed (table argument lists, not calls). The
  DuckLake maintenance functions are denied by exact name, bare and
  qualified: `expire_snapshots`, `cleanup_old_files`, `delete_orphaned_files`,
  `merge_adjacent_files`, `rewrite_data_files`, `set_option`,
  `flush_inlined_data`.
- Literal-content scan narrowed to the call shape: a literal is refused only
  when it contains a denied function name directly followed by `(`
  (spaces allowed) — `query('select * from duckdb_secrets()')` is still
  refused, `'my query'` / `'Hello...'` are plain data. Path rule narrowed to
  `../`, `/..`, a `./` or `proc/` start; scheme rule is now
  `^[a-z][a-z0-9+.-]*://` (case-insensitive) plus `file:`.
- After `CREATE OR REPLACE`, only table/view/schema/index/macro are
  Drop-class; any other word (`persistent`, `type`, `function`, `secret`,
  ...) is Forbidden.
- Newlines are replaced by spaces only OUTSIDE string literals and quoted
  identifiers — inside them they stay byte-exact (`INSERT ... VALUES
  (1,'line1\nline2','x')` stores the newline). A literal containing a
  newline makes the statement multi-line and is refused when any line
  after the first would begin with `.` after leading whitespace; otherwise
  it is sent as is (inside a literal it cannot start a dot-command line).
- Size cap honored as truncation: duckdb runs with `.mode jsonlines`
  (one row object per line, set by a dot command in the PREAMBLE only), the
  exec stdout is read up to the 256 KiB platform read cap (4x the 64 KiB
  result cap) — on reaching it the exec is killed, only the complete lines
  are kept and the result is returned with `truncated: true` (never an
  error); `parse_rows` parses JSON lines and keeps the legacy whole-array
  form; the result `caps` now report `read_cap_bytes`.
- The ac224 "no lake runtime" mapping now also matches the REAL
  podman/crun/runc messages: `executable file \`/opt/oi-lake/duckdb\` not
  found`, `no such file or directory` combined with `/opt/oi-lake/duckdb`,
  `can only create exec sessions on running containers`, `no such container`,
  `oci runtime exec failed`, `unable to start container process` — each
  pinned by a unit test and an ac224 e2e pin.
- Missing-proof DROP refusals are aggregated per (actor, target) over a
  60 s window — one `lake_step_up_denied` event per window carrying the
  count — so a looping agent can no longer flood the audit ring (cap 1000)
  and evict genuine security events.
- Error text returned to a lake caller is capped at 4 KiB on a UTF-8
  boundary, after the redaction seam ran.
- Defense in depth: the preamble emits `SET lock_configuration=true;` after
  ATTACH and before the user statement (always, behind its named constant).
  `SET disabled_filesystems='LocalFileSystem';` stays OFF (its named
  constant is `None`): the real e2e (ac223/ac225/ac228) showed it breaks
  every DuckLake write — DuckLake's sqlite catalog commit goes through
  LocalFileSystem, so duckdb refuses the commit ("File system LocalFileSystem
  has been disabled by configuration"). Local file access is closed by the
  ac249 allow-list instead (no table/file function calls, the path and scheme
  literal rules) plus the lock; ac248 asserts a normal lake read still works
  and a local-file read fails.
- Tests: unit tests per rule above (`src/lake_sql.rs`, `src/lake.rs`,
  `src/providers/vps.rs`, `src/api/lake.rs`); e2e ac224/ac228/ac245/ac248
  updated (ac228 restores the 64-row size-cap query asserting
  `truncated=true`; the over-read-cap query now returns truncated, not an
  error).

### Security — lake statement classifier becomes an allow-list (E5 inc3 r3, #19, ac249)

- ac249 (owner decision 2026-12-15): `lake_query` / `lake_execute` now accept
  ONLY allow-listed statement forms — SELECT / WITH...SELECT / VALUES
  (both tools), INSERT/UPDATE/DELETE, CREATE TABLE/VIEW, ALTER TABLE
  ... ADD/RENAME, and the Drop-class DROP TABLE/VIEW, ALTER TABLE ... DROP
  and CREATE OR REPLACE TABLE/VIEW behind the ac226 step-up. Everything
  else (MERGE, CREATE/DROP SCHEMA|INDEX|SECRET|MACRO, ATTACH, COPY, SET,
  PRAGMA, SHOW, set operations, WITH RECURSIVE, a CTE attached to DML, ...)
  is Forbidden.
- Every function CALL (an identifier directly followed by `(`) must name a
  function of one pinned const array (`ALLOWED_FN`, lowercase,
  case-insensitive): aggregates (count/sum/avg/min/max/string_agg/list),
  scalar string (lower/upper/length/trim/ltrim/rtrim/substr/substring/
  replace/concat/starts_with/ends_with/contains/strpos/left/right/lpad/
  rpad), numeric (abs/round/floor/ceil/greatest/least), date/time
  (now/current_date/current_timestamp/date_trunc/date_part/extract/
  strftime/strptime/epoch), conditional (coalesce/nullif/ifnull) and
  cast/try_cast (CASE works). Window functions (row_number/rank/
  dense_rank/percent_rank/ntile/lag/lead/first_value/last_value/nth_value)
  are allowed only with OVER. A qualified call `x.f(...)` is refused; a
  call in a FROM/JOIN position (a table function — range(), generate_series(),
  read_csv(), ...) is refused; FROM names tables or views only, optionally
  qualified (lake.rows) plus subqueries. Keyword parentheses (VALUES (...),
  IN (...), EXISTS (...), ON (...), INSERT INTO t (cols), CREATE TABLE t
  (cols), OVER (...), a CTE header `WITH t (cols)`) are not calls.
- The refusal names the function or form and says to ask the platform
  owner to add it to the lake allow-list. The ac245 deny-list stays as a
  second net, as do all standing refusals: one statement per call,
  lexer-desync input (backslash/`$`/backtick/prefixed literals), path/URL
  literals, forbidden names directly followed by `(` inside a literal,
  comment stripping, newline handling, the Drop-class step-up,
  lock_configuration, the LIMIT row-cap wrap, the bounded read, redaction
  and the injection flags.
- Tests: one unit test per allowed form, per allowed function family, the
  normal agent queries (GROUP BY/JOIN/ORDER BY/window/CTE) accepted,
  60+ refused payloads (all earlier-review bypasses plus table functions,
  unknown functions, window-without-OVER, qualified calls, set operations),
  and the refusal-detail naming pins (`src/lake_sql.rs`); e2e ac223/ac228
  now generate rows with INSERT ... SELECT from an existing table (no
  range()/recursive CTE/repeat()), ac245 pins the new refusals and the
  "ask the platform owner" message. The `lake_query` / `lake_execute`
  tool descriptions carry the allow-list summary.

### Security — lake query path, review round 3 fixes (E5 inc3, #19; two independent adversarial reviews)

- ENGINE-LEVEL LOCKDOWN (primary fix for the file-read/SSRF findings): the
  exec preamble now emits, after the ATTACH and before
  `SET lock_configuration=true;`, `SET allowed_directories=['/lake/', '/tmp/',
  's3://<the app's own lake bucket>/'];` then
  `SET enable_external_access=false;`. With external access off, duckdb
  only opens paths under the allowed directories — the sqlite catalog
  (+WAL) under /lake/, the exec workdir /tmp/ (duckdb's temp/spill dir), and
  the app's own lake bucket in S3 — so /etc/passwd replacement scans, glob
  classes, other buckets and http(s) URLs are refused by the engine itself.
  `disabled_filesystems` STAYS OFF (it broke every DuckLake commit). The real
  e2e (ac223/ac225/ac228) decides that commits + S3 reads still work under
  the pair; unit-pinned order: ATTACH < allowed_directories <
  enable_external_access < lock_configuration < user statement.
- Classifier (defense in depth, second net):
  - the keyword-paren previous-word skip is gone: a word followed by `(`
    after ON/IN/EXISTS/USING/VALUES/... is a CALL and is checked
    (`ON getenv(`, `IN getenv(`, `IN main.getenv(` are refused; the
    deny-list runs FIRST on every call). The table-argument skip applies
    only to a real table-name column list (INSERT INTO <name>(,
    CREATE TABLE|VIEW <name>();
  - every string literal AND quoted identifier is scanned for a
    path/glob/URL shape anywhere in the statement (`/`, `..`, `://`, a glob
    char together with a `.`, a file-extension-looking suffix), and a
    string literal in any TABLE position (FROM/JOIN/comma in a FROM list/
    INTO/UPDATE/TABLE/VIEW/DESCRIBE/SUMMARIZE, subqueries included) is
    refused outright — duckdb replacement-scans literals and quoted names
    in table position as files;
  - `ALTER TABLE <name>` is Ddl only when the verb is ADD or RENAME;
    `ALTER ... DROP` stays Drop-class; any other verb (ALTER COLUMN ...
    TYPE / SET DATA TYPE / USING, SET DEFAULT, ...) is Forbidden naming
    the form;
  - unbalanced parentheses are refused (negative depth or non-zero at
    the end);
  - SHOW / DESCRIBE / SUMMARIZE / PRAGMA / PIVOT / ATTACH / COPY / ... are
    refused ANYWHERE, including inside subqueries (`SELECT * FROM (SHOW
    ALL TABLES)`);
  - keyword parenthesized forms (LIMIT (...), OFFSET (...), ROW(1,2),
    ANY/ALL/SOME (...)) are refused naming the KEYWORD, not a "function";
  - every payload from both review reports is a Forbidden unit case with
    its expected refusal substring, plus regression pins that normal agent
    queries (JOIN ... ON a.x = b.y, IN (1,2,3), IN (SELECT ...), EXISTS
    (SELECT ...), OVER (...), FILTER (WHERE ...), CTEs, VALUES lists,
    INSERT INTO t(a,b) VALUES ...) stay accepted.
- Exec robustness: the preamble starts with `.bail on` (a failed preamble
  line aborts with a non-zero exit) and a non-empty stderr on an exit-0
  run is treated as a failure (never a silent empty success; a Drop is
  audited as executed only after a successful run); `lake_exec_script`
  re-asserts its own dot-command invariant and refuses (error, never run)
  if any non-preamble line would start with `.`; the ssh/podman exec sits
  under a host-side wall-clock (in-container timeout + 5 s margin,
  kill_on_drop) with `ServerAliveInterval=5`/`ServerAliveCountMax=2`,
  mapping to the same "timeout" refusal.
- MCP: lake tool errors now carry the core's HTTP-like status as
  `structuredContent: {"status": <code>}` besides the text (the capped
  payload is not serialized a second time there); ac226 asserts the
  successful gated DROP's effect (statement_class "drop"); real-podman
  skips (ac223/ac225/ac228/ac248) are recorded in the end-of-run skip
  census like the ssh-gate skips and fail loud under E2E_REQUIRE_SSH=1;
  ac223/ac248 pin the red-team file-read/URL payloads refused at the MCP
  level on the live app and the lockdown lines in the exec stdin.
- ADR-0026 gains an amendment note (lockdown + allow-list hardening); the
  `lake_query` / `lake_execute` tool descriptions and `docs/local-dev.md`
  describe the engine lockdown as the primary net and the classifier as
  the second.

### Security — lake query path, review round 4 fixes (E5 inc3 pass 3, #19; red-team round 2 + DeepSeek round 2)

- N1 (HIGH): any non-ASCII character OUTSIDE a string literal or quoted
  identifier (comments are blanked first) is refused naming its code point
  ("non-ASCII character U+200B outside a string literal"); any ASCII control
  char other than tab/CR/LF outside literals is refused too. duckdb treats
  U+200B/U+2060/U+FEFF/U+00A0 between a name and `(` as a token separator,
  so `repeat<ZWSP>(...)`, `range<ZWSP>(3)`, `duckdb_secrets<ZWSP>()`,
  `query<ZWSP>(...)`, `ducklake_expire_snapshots<ZWSP>(...)` classified as
  Select and ran under the lockdown, bypassing the whole function
  allow-list. Unicode inside literals and quoted identifiers stays
  byte-exact data (accented letters, CJK, emoji); a quoted identifier used as a CALL name
  (`"repeat"(`) is still checked as a call.
- N2 (HIGH) / DS11: any identifier — Word or Quoted, any qualification
  part, case-insensitive — starting with `__ducklake` or `ducklake_` is
  refused in ANY position, reads and writes alike: `DELETE FROM
  __ducklake_metadata_lake.ducklake_snapshot` (also the quoted form) bricked
  the lake and `INSERT INTO lake.ducklake_data_file(...)` corrupted the
  catalog, both bypassing the Drop step-up.
- N3 / DS8 (MEDIUM, over-refusal — with the engine lockdown as the primary
  net): the path/glob/URL literal rules now apply ONLY in TABLE position —
  a string literal there (FROM/JOIN/comma-in-FROM/LATERAL/ONLY/INTO/
  UPDATE/TABLE/VIEW/DESCRIBE/SUMMARIZE, subqueries included) is refused
  outright, a quoted identifier there must not carry a path shape — while
  everywhere else a literal is plain data (`'bob@example.com'`, `'1.25'`,
  `'12.99'`, `'app.js'`, `'2026-01-01 10:00:00.123'`, `'12/31/2026'`,
  `'text/plain'`, `'%d/%m/%Y'`, `'What? Ok.'` are accepted). Type names
  followed by `(` in a type position (after AS / `::` / inside a table-arg
  list: `DECIMAL(10,2)`, `VARCHAR(20)`), clause/operator keywords followed
  by `(` (THEN/WHEN/ELSE/CASE/LIKE/ILIKE/SIMILAR/BETWEEN/IS/LATERAL,
  AND/OR/NOT), and the `* EXCLUDE (...)` / `* REPLACE (...)` star modifiers
  are not calls (`* COLUMNS (...)` stays refused). `from` in
  `IS [NOT] DISTINCT FROM` and in `substring(x FROM y)` / `extract(x FROM y)`
  / `trim(... FROM y)` is not a table position. `ALTER TABLE IF EXISTS t
  ADD|RENAME ...` is Ddl. The anywhere keyword ban dropped
  LOAD/COPY/USE/BEGIN/COMMIT/ROLLBACK/MERGE/TRANSACTION/SECRET (they
  cannot start a nested statement inside a single SELECT and are refused at
  statement start) — a column named `secret`, `load` or `copy` works.
- N4 / DS9 (LOW): table position is no longer lost after ON/USING when a
  comma or LATERAL/ONLY follows (`FROM t JOIN u ON a=b, 'x'`,
  `FROM a, LATERAL 'x'`, `FROM ONLY 'x'`).
- DS10 / N4 (LOW): `SET temp_directory='/lake/.tmp';` is emitted BEFORE the
  lockdown and `/tmp/` left `allowed_directories` (it was there only as
  duckdb's default spill dir — the code comment that added it said so); the
  tail order is now ATTACH < temp_directory < allowed_directories <
  enable_external_access < lock_configuration < user statement, unit-pinned
  and pinned by ac248. The real e2e (ac223/ac225/ac228) decides that spilling
  and DuckLake commits still work under it.
- DS5 (partial): the host-side wall-clock around the ssh exec kills only the
  LOCAL ssh client (kill_on_drop) — documented in the code; the in-container
  `timeout -k` bounds duckdb, and the remote lake command is now additionally
  wrapped in a VPS-side `timeout -k 2 <secs+margin> sh -c '...'` at the
  same deadline, so a wedged transport cannot leave the podman exec running
  past it on the VPS either.
- Tests: every N1-N4/DS8/DS11 payload from both round-2 reports is a unit
  case with its expected class or refusal substring (`src/lake_sql.rs`),
  the tail-order and VPS-side-timeout pins live in `src/providers/vps.rs`,
  ac248's lockdown pin updated (temp_directory before allowed_directories,
  no '/tmp/' entry); the `lake_query` / `lake_execute` tool descriptions and
  the refusal message in `src/api/lake.rs` match the new rules; ADR-0026
  gains a round-4 amendment note.

### Security — lake query path, review pass 4 fixes (E5 inc3, #19; red-team round 3 + DeepSeek round 3 reports)

- Table position is now computed in ONE forward pass (`src/lake_sql.rs`):
  a stack of per-paren-depth states (`in_from_list` / `expect_table`) is
  walked once and `table_pos[j]` records whether token j is a table
  reference with the state AT j — pushed on `(`, popped on `)`. The old
  two-pass form read the END state, so a trailing WHERE/ORDER erased the
  FROM list (a literal in table position was accepted and duckdb
  replacement-scanned it: `SELECT * FROM lake.rows, '/lake/../etc/passwd'
  WHERE true`, `..., "data.csv" WHERE true`, `DELETE FROM lake.t USING
  lake.t AS u, '...' WHERE false`) and a closed subquery leaked its FROM
  state (`SELECT a, 'x' FROM lake.t` was refused). Clearing words
  (where/group/having/order/limit/offset/qualify/window/returning/set/
  values/select/union/except/intersect, not preceded by `.`) end the FROM
  list at that depth; when/then/else/end/on/using do NOT (a comma after
  `ON CASE WHEN ... END` is still a FROM-list comma); a single `:` after
  an identifier in table position is a duckdb prefix alias (`FROM a:
  '...'`) and opens table position. Every red-team A payload is a
  Forbidden unit pin with its refusal substring, plus the accepted
  regressions (sibling subqueries, `SELECT (SELECT 1 FROM t), 'x' FROM u`,
  `INSERT INTO lake.t VALUES (1, 'a/b.csv')`, `INSERT INTO lake.t SELECT
  1, 'x' FROM lake.u`, ...).
- Red-team C: type names after `schema.name(` in CREATE TABLE are types
  (`CREATE TABLE lake.d (a DECIMAL(10,2), b VARCHAR(20))` -> Ddl), and
  `ALTER TABLE IF EXISTS lake.t ADD COLUMN IF NOT EXISTS c varchar(10)`
  -> Ddl.
- DeepSeek LOW: the `ducklake_` prefix refusal is scoped — refused in a
  table position, as any part of a qualified name (`x.ducklake_*`,
  `ducklake_*.y`) and as a function name; `__ducklake*` stays refused
  everywhere; a bare `ducklake_id` column in an expression is allowed (the
  N2 unit test is updated explicitly).
- Red-team D (info): table references to engine introspection views that
  expose the catalog path / metadata DDL (the sqlite_master family, the
  duckdb_* views, pragma_database_list, information_schema.*) are refused
  naming the view; information_schema.tables / .columns stay allowed
  (own-catalog object names only).
- DS5 residue (`src/providers/vps.rs`): the VPS-side `timeout` wrap around
  the remote lake command now runs +2 s over the in-container one
  (`LAKE_HOST_WRAP_OFFSET_SECS`) so the in-container kill wins the race,
  and exit status 124 from either timeout maps to the same friendly
  timeout refusal text as the host-side wall-clock; unit-pinned.
- ADR-0026 gains a pass-4 amendment note.

### Security — lake query path, review pass 5 fixes (E5 inc3, #19; red-team round 4 + DeepSeek round 4 reports)

- ENGINE boundary tightened (primary net): the exec preamble now emits,
  after the ATTACH and before `SET lock_configuration=true;`,
  `SET allowed_paths=['/lake/catalog.ducklake', '/lake/catalog.ducklake-wal',
  '/lake/catalog.ducklake-journal', '/lake/catalog.ducklake-shm'];` then
  `SET allowed_directories=['/lake/.tmp/', 's3://<the app's own lake
  bucket>/data/'];` then `SET enable_external_access=false;`. The engine
  now allows EXACTLY the catalog file the ATTACH uses plus its sqlite side
  files as files, and only the spill dir `/lake/.tmp/` and the app's own
  bucket DATA_PATH `s3://<bucket>/data/` (the same value the ATTACH uses —
  one helper, `lake_data_path`) as directories: every other file under
  /lake/ and everything outside it is refused by duckdb itself. Tail order
  unit-pinned and pinned by ac248: ATTACH < temp_directory < allowed_paths <
  allowed_directories < enable_external_access < lock_configuration < user
  statement. The real e2e (ac223/ac225/ac228/ac243) decides that DuckLake
  commits + S3 reads still work under it (the coordinator verified the pair
  on duckdb 1.5.0: INSERT into the attached db works, another file in the same
  dir is refused with "file system operations are disabled by
  configuration").
- Classifier (second net, documented as best-effort over DuckDB grammar —
  not a proof; the engine boundary is the real net):
  - A1: a `(` that is itself in table position keeps the consumed flag, so
    the tokens inside a parenthesized FROM group are table positions —
    `FROM (F CROSS JOIN t)`, nested, POSITIONAL JOIN, `JOIN (F ...) ON true`,
    `INSERT ... FROM (F ...)` and `FROM ('/lake/x.csv')` / `USING (...)` are
    refused; a following SELECT/VALUES/FROM/WITH inside clears at the new
    depth as today (`FROM (SELECT ...) x`, `JOIN (SELECT ...) y ON ...`,
    `IN (SELECT ...)`, `ON a IN ('x','y')` stay accepted).
  - A2: `from` is suppressed only for the unquoted Word sequence
    IS [NOT] DISTINCT FROM (one parenthesized group allowed) — an alias or
    quoted `distinct` (`SELECT s AS distinct FROM F`, `SELECT 1 AS
    "distinct" FROM F`) no longer suppresses the FROM opener.
  - A3: `set` and `values` are no longer FROM-list clearing words (they are
    legal aliases — `FROM lake.t set, F` is refused now); UPDATE ... SET
    never opened a FROM list; VALUES lists stay accepted.
  - A4: the substring/extract/... FROM exemption no longer applies when the
    word before the paren is a table name after INTO/TABLE/VIEW (possibly
    qualified) or when `from` directly follows the `(` — `INSERT INTO
    lake.trim (FROM F)` is refused.
  - E: IF/NOT/EXISTS pass a pending table expectation through to the real
    object name (`ALTER TABLE IF EXISTS 't' RENAME TO t9`, `DROP TABLE IF
    EXISTS 't'` are refused), and every part of a qualified table name gets
    the literal/path check (`FROM main."/lake/x.csv"`).
  - F: every `duckdb_*` / `sqlite_*` / `pragma_*` table reference is
    refused BY PREFIX (not just the enumerated 11 names);
    information_schema.tables/.columns stay allowed (own-catalog object
    names; the __ducklake_metadata_* names they list are refused by name
    anyway).
  - Nits: `ALTER TABLE lake.t ADD c varchar(10)` (COLUMN omitted) is Ddl;
    one timeout text now covers both deadlines (in-container 10 s and
    host-side wall-clock).
- Tests: Forbidden unit pins for every payload in both round-4 reports
  plus accepted over-refusal pins (`src/lake_sql.rs`); the tail-order and
  boundary unit pins (`src/providers/vps.rs`); ac248's stdin assertions
  updated to the new tail.
- ADR-0026 gains a pass-5 amendment note (engine boundary = exact catalog
  paths + tmp + own bucket data prefix; classifier = second net, best-effort
  over DuckDB grammar).

### Security — lake query path, review pass 6 fixes (E5 inc3, #19; red-team round 5 + DeepSeek round 5 reports)

- HIGH-1 (engine, verified on duckdb 1.5.0 + a fake S3 by the red-team):
  the `s3` entry of `allowed_directories` is only a TEXTUAL PREFIX check —
  `?s3_endpoint=`/`s3_url_style`/credential query parameters retarget the
  endpoint, and `..` segments are normalised on the wire after the check
  (`s3://bkt/data/../../other/x.csv` reads outside `data/`; COPY to
  `s3://bkt/data/../planted.csv` writes `PUT /bkt/planted.csv`). So
  `allowed_directories` does NOT confine s3 URLs. Recorded in the ADR-0026
  pass-6 amendment; residual reach is bounded by the app's `--internal`
  network (oi-garage only) and Garage SigV4 path signing (SigV4 signs the
  non-normalised path, so the `..` cross-bucket form should 403 on real
  Garage — inferred, not run against Garage).
- HIGH-2 (classifier, end-to-end bypass, run by the red-team):
  `INSERT INTO lake.s AS trim (SELECT * FROM 's3://bkt/data/../../other/x.csv?s3_endpoint=...')`
  was accepted and executed — `from_in_fn_call` treated `AS trim (` as a
  call, so the inner FROM was not a table position (also with
  substring/extract/date_part as the alias, a quoted-identifier URL, and as
  a comma join). Fixed at the root: the FROM exemption no longer applies
  when the word before the function name is `as` (an alias — the `(` then
  opens a subquery) or when the `(` is followed by select/with/values/from
  (a subquery); the redundant `table_arg` clause in that walk was dropped
  (a `from` inside a table-arg list always directly follows the `(`).
- ROBUST NET (both reports): ANY string literal or quoted identifier, in
  ANY position, whose content contains (case-insensitive) `s3://`,
  `s3a://`, `s3n://`, `gcs://`, `gs://`, `r2://`, `az://`, `abfss://`,
  `hf://`, `http://`, `https://`, `/lake/` or `s3_endpoint` is refused —
  DuckDB only opens remote/lake storage through such a literal and
  table-position tracking is best-effort. This intentionally refuses
  URL-shaped DATA too ('https://example.com' as a value must use another
  representation or ask the owner) — the refusal message ("URL-shaped
  string literals are refused in lake statements") and the
  `lake_query`/`lake_execute` tool descriptions say so.
- DeepSeek r5 BLOCKER regression fixed: a `(` in table position followed
  by VALUES/SELECT/WITH/FROM now opens a subquery with a clean scope, so
  `SELECT * FROM (VALUES (1,'a'),(2,'b')) v` and `... (VALUES ('a'),('b')) v`
  are accepted again; the round-4 A1 join-tree group forms stay refused.
- The `lake_query` / `lake_execute` tool descriptions and the refusal
  message in `src/api/lake.rs` now state the exact engine boundary
  (allowed_paths = the catalog file + its -wal/-journal/-shm, spill dir
  /lake/.tmp, own bucket data/ prefix) and the URL-literal refusal.
- Tests: unit pins for every HIGH-2 payload form (AS trim/substring/
  extract/date_part alias, quoted-identifier URL, comma join), the '..'
  and '?s3_endpoint=' forms, mixed-case 'S3://', URL-shaped data in any
  position, and both VALUES forms accepted (`src/lake_sql.rs`); the ac245
  e2e forbidden list gains the HIGH-2 payload and the '..' /
  '?s3_endpoint=' forms as MCP-level refusals, plus the VALUES subquery as
  accepted-and-runs (exec count recounted); the ac223 real-podman phase
  pins the same refusals on the live app. ADR-0026 gains a pass-6
  amendment note.

### Added — per-app DuckLake runtime, increment 2 (E5, #19)
- A lake app now runs a real DuckLake: pinned `duckdb` 1.5.0, `litestream`
  0.5.20 and `sqlite3` 3.55.0 (sha256-checked by `deploy/install.sh`, with a
  local extension cache for httpfs/ducklake/sqlite) are mounted read-only
  under `/opt/oi-lake/`, and a wrapper entrypoint restores the catalog from
  its replica (never first-inits on a failed restore), first-inits a fresh
  catalog with `DATA_PATH s3://<bucket>/data/`, switches it to WAL, starts
  `litestream replicate` with credentials on its own process only, then
  execs the app's own entrypoint (`--init`, catatonit).
- The catalog lives in `/lake/catalog.ducklake` (host dir, group-shared
  2770) and survives a container rebuild or a lost host dir (restore from the
  replica). Agents get the lake contract in the deploy response and the MCP
  tool description.
- A stale or foreign catalog is refused at deploy: a catalog naming another
  bucket, an empty file or a file that is not a sqlite database stops the
  deploy with a clear message; a locked catalog only warns.
- Rename carries the lake dir, convert-to-static removes the runtime and
  keeps the bucket; nightly snapshots list lakes in the manifest.
- Lake images must run as root (uid 0, any gid); queries run as the
  unprivileged uid 65534, which cannot read the S3 secrets.
- Tests: e2e ac217-ac222 and ac242-ac244 against a real Garage.

### Added — per-app DuckLake storage, increment 1 (E5, #19)
- An app can opt in to its own lake bucket (`enable_lake` on MCP,
  `POST /sites/{name}/lake` on REST): one bucket per app, owned by the app
  key, with a quota taken from the user's storage box (default half of what
  remains, floor 8 MiB, `quota_mb` override). The app gets `LAKE_BUCKET` and
  its S3 credentials as podman secrets; no DuckLake runtime yet (increment 2).
- Isolation: a sibling app key or another user's key is refused on the lake;
  previews get their own lake and key (`lakepv.*`), never the live one, and
  the preview key also reaches the app's plain buckets.
- Lifecycle: app delete unlinks the lake and revokes the app key (data kept,
  master-key manageable); convert keeps plain buckets linked; rename carries
  live buckets and drops the old preview lake; shrinking a profile re-clamps
  lake quotas, never below current usage.
- Cross-user lake probes answer 404 and are audited (`lake_access_denied`).
  e2e ac210-ac215, ac239.

### Changed — panel, home and vault share the landing look (PUB-6)
- The panel, the user home, the secrets vault and the forced password
  change now use the landing page style, kept sober: Inter text, Michroma
  titles, IBM Plex Mono for site names and code, status lamps for badges.
  Light theme = the landing desk by day (grey, white cards, ink buttons);
  dark theme = the server room (warm dark, amber accent). No more glass or
  colour blobs.
- The vault and password pages follow the panel theme (cookie, then local
  choice, then the system).
- `/fonts/` is proxied same-origin on user subdomains too; `fonts` is now a
  reserved site name.

### Changed — landing page in five languages (PUB-5)
- The landing page copy is translated into French, Spanish, German and
  Portuguese (browser language, or the new language menu in the nav;
  the choice is shared with the panel). Logs, kernel messages and stickers
  stay in English on purpose.
- Translations live in `ui/i18n-v.js` (served same-origin at `/i18n-v.js`,
  loaded by the landing page only), keyed by the English source string.

### Changed — new landing page (PUB-4, #144)
- The apex landing page is the "Your sysadmin, as an MCP" design: chat
  opening, sysadmin room, use-case monitors, easter eggs.
- Its webfonts are served same-origin from `/fonts/*.woff2` (OFL, seven
  fixed routes, cached immutable); no external font CDN.
- Sign-in keeps the exact previous behavior (CSRF header, 2FA, 429, redirect).
- English copy for now; other languages come in a follow-up change.

### Changed — going public (PUB-2, #140)
- Dual license MIT OR Apache-2.0; CONTRIBUTING.md; vulnerability reports via GitHub private reporting (#140).

### Security — OAuth consent token is now bound to the user (#112)
- The signed consent token of the authorization flow covers the signed-in
  account, not only the client and request parameters: a consent page
  fetched by one user can no longer be approved under another user's
  session (broken object-level authorization on `/oauth/approve`), and the
  `/oauth/authorize`, `/oauth/login` and `/oauth/approve` pages are refused
  (403) on user subdomains, where hosted pages are same-origin with them.
  e2e ac200, ac202.

### Security — access is checked on the page that is served (SEC-107, #107)
- nginx: a request whose first path segment is not a plain site name is now
  refused (404) instead of being checked as the page `index`. **Breaking:** a
  file at the top of a namespace, outside any page, is no longer served.
- Platform: a page named `<base>-pv` needs access to both the site of that
  exact name, if any, and `<base>`. A token scoped to `<base>` opens a preview,
  never a real site named like one.
- Tests: ac170/ac171 (real nginx), ac172-ac174, ac176, ac177 (e2e), ac175
  (conf_lint).

### BUG-101 — a refused site rename changes nothing (#101)
- Renaming a site onto a taken name moved its vault grants and bucket links,
  touched the target's S3 secrets, and answered 500. The rename now checks
  first, moves the directories, and only then touches anything else. REST
  answers 409 (taken), 404 (missing) or 400 (invalid name).
- A renamed app gets `S3_BUCKET` and a key allowed on its bucket; before, the
  key was minted before the bucket was re-linked.
- If the container does not start after the move, the site keeps its new name
  with its grants, links and key, and the error asks for a redeploy.
- An unreachable host no longer reads as "site not found" (500, not 404).
- App logs use the configured `podman_bin`.
- e2e ac180-ac186; ac78, ac79, ac81, ac82 and ac85.

### Security — hosted apps no longer receive platform credentials (SEC-98, #98)
- nginx strips the session cookie and every `Authorization` header before
  proxying to an app (web, preview and MCP routes). Access control still gets
  the originals. Operators should revoke existing sessions and tokens after
  deploying this change.
- **Breaking for apps**: one that reads `Authorization` for its own login or
  API key must use another header (e.g. `X-Api-Key`) or its own cookie.
- Tests: `tests/nginx_app_headers.rs` (real nginx 1.28 in podman, ac125-ac130)
  and a conf_lint ratchet on every app `proxy_pass` (ac131/ac132).
- Not covered: scripts in hosted pages (browser side), see #100.

### Security — vault step-up: human-only actions need a proof (#88, PR1)
- A session alone no longer counts as a human. Filling a secret, making it
  agent-linkable and linking a non-agent-linkable one take the account's
  password or a 2FA code in the same request (`step_up`). Bearer calls stay
  refused; a fill is bound to the record and apps its form showed (409
  `secret_changed`).
- **Breaking (API):** changing the email, enabling 2FA, renaming an account,
  `PUT /admin/smtp` and `PUT /admin/environments/{name}` need the caller's
  password (`step_up.password`). An account without a password sets its first
  one through the emailed link only.
- Every password check shares login's failure budget; TOTP step-ups have
  their own (10 failures, 24 h). A seed enrolled before this change counts
  after the next password + 2FA login. Proofs are refused on user subdomains.
- An account rename keeps its secrets readable (values are re-sealed) and
  MCP `delete_user` purges the vault as REST does.
- e2e ac113-ac122, ac124, ac140-ac143 + a conf_lint on the subdomain vhost.

### Security — dependency advisories
- serde_json 1.0.154 -> 1.0.157 closes RUSTSEC-2026-0649/0650/0659 (PR #92,
  issue #91); the advisories were published on 2026-12-06. A weekly
  advisory watch is tracked as #95.

### BUG-89 — publish_preview keeps the app's S3 credentials (#89)
- Publishing a preview recreated the live container without its
  `/run/secrets/S3_*` files. The live container now gets the same S3 secrets
  as a redeploy, over REST and MCP; the publish never mints a key.
- An app key without a stored secret now refuses the publish (REST 409, MCP
  error) before the live app or the preview slot is touched.
- e2e ac108-ac112.

### E5 — secrets vault: per-user/per-app secrets, write-only to agents (#28)
- Dedicated AEAD store (`secrets.store_file` 0600, XChaCha20-Poly1305 with
  AAD-bound ciphertexts) + per-instance key file (`secrets.key_file` 0400);
  values never in `config.yaml`, the git mirror or the E4 snapshots
  (boot-time path confinement, fail-closed boot with a sealed canary —
  ADR-0024; e2e ac73-ac88).
- Six write-only MCP tools (`create_secret`, `list_secrets`, `link_secret`,
  `unlink_secret`, `rotate_secret`, `delete_secret`) — no tool accepts or
  returns a value; REST equivalents under `/secrets` + panel page
  `GET /panel/secrets` (session + CSRF value fill, bearer writes refused
  403). Agent-linkable rule: generated secrets linkable over MCP, filled
  ones panel-only (denials audited).
- Injection at deploy: one podman secret per grant (`oi-sec-<grant id>`,
  value on SSH stdin only, never argv), mounted read-only at
  `/run/secrets/<NAME>` (mode 0400) in live + preview containers; rotation =
  rollout without rebuild; revocation on unlink/delete/convert/rename/user
  delete; relayed app logs redact granted values (`[redacted:NAME]`).
- Quotas: profile `max_secrets` (basic = 10, admins exempt), 16 KiB value
  cap, name `^[A-Z][A-Z0-9_]{0,63}$`; audit events `secret_*` (names only);
  git-mirror manifest gains a metadata-only `secrets:` section.
- e2e ac73-ac88 + unit tests in src/secrets.rs.

### F11 — doc_lint claims-table ratchet
- `tests/doc_lint.rs` gains a consistency check on the maintainers' claims
  table (internal tooling): it fails on a story with both an open
  and a DONE row, an open claim citing an already-merged PR, malformed or
  out-of-order Since/Released stamps, or a DONE row with an empty Released.
  Claims open for more than 24 h only warn. The check skips cleanly when the
  registry is not part of the checkout; 8 synthetic self-tests always run.

### E4 — backups: nightly Garage data snapshots beside the git mirror (#17)
- Nightly snapshot job (`backup.hour_utc` UTC, manual `POST
  /admin/backups/snapshot`): rsync of `storage.garage_data_dir` into
  `backup.snapshot_dir/snapshots/<YYYYMMDD-HHMMSS>/` over the VPS SSH
  channel, hardlink-deduped via `--link-dest`. Bucket data NEVER in git
  (ADR-0011): the git-mirror manifest gains a `storage:` section (bucket
  names + sizes at snapshot time), committed and pushed by the job and
  preserved across site syncs. Restore = git mirror + snapshot dir.
- Retention configurable in config.yaml (`backup.retention_days`,
  `backup.min_free_disk_mb`): age-based pruning after each run; when free
  disk on the snapshot volume is below the floor, the oldest snapshots are
  pruned (even inside the window) until space is restored — the newest
  snapshot is never pruned.
- Status + failures surfaced in the admin panel (Backups card, GET/PUT
  /admin/backups) and via the #24 ops notification channel on failure
  (one email per cooldown window, ADR-0021: error carried as data).
- e2e ac69-ac72 + unit tests in src/backup.rs (PR #80).

### F10 — post-deploy validation harness (#74)
- `scripts/validation/` — a two-layer post-deploy validation harness. MCP
  layer: real JSON-RPC calls to `/mcp` with a dedicated non-admin account's
  named token (end-of-life set, revoked in the same run with a proven 401);
  happy path + negatives: missing/garbage/revoked Bearer -> 401, cross-owner
  access -> denied, mutation without `X-OI-CSRF` -> 403, non-JSON -> 415.
  UI layer: scripted browser checks with deterministic asserts only.
- `scripts/validation/mcp_val.py` takes the token from an env var or a 0600
  file only (never argv), refuses group/world-readable token files, redacts
  secrets from reports, and has an offline `--selftest`; `ui_val.md` documents
  the browser driver; `README.md` indexes both layers.
- A required negative that cannot run makes the MCP verdict INCOMPLETE, never
  PASS; the endpoint is pinned unless `--allow-arbitrary-endpoint` is passed.
- `tests/validation_harness.rs` ratchets the harness shape (wired into the CI
  build job).

### E3-S6 — sites-tab app flows: create a site (static or app) from the panel + app detail/files editor + audit (#68, epic E3)
- New "New site" button + create card on the Sites tab: name, kind
  (static/app), HTML editor for static, project-files editor for apps
  (Dockerfile at the root), icon, public, expose_mcp/api — calling
  `POST /sites`, the SAME endpoint as the MCP `create_site` tool.
- App cards gain a "Details" modal (`GET /sites/{name}` status —
  ready_replicas, environment, url, created_at — plus `GET /sites/{name}/files`
  list, same endpoints as MCP get_site_status / get_site_files) and the edit
  flow becomes a files editor for apps: `PUT /sites/{name}` with
  `{files, partial:true}`, same contract as MCP `update_site`.
- Site lifecycle is now audited: `[audit] site_create|site_update|site_delete|
  site_redeploy actor=… target=<user>/<name> at=…` emitted AFTER the
  successful operation, on both the REST and the MCP channel (with
  `source=mcp`, including audited refusals), recorded in the E3-S4 ring
  (queryable via `GET /admin/audit?type=site_*`; the panel filter select
  offers them).
- The per-app S3 key is minted only when needed (kind=app / files present /
  key exists) and rolled back when the deploy fails; the quota check also caps
  app keys (audited generic 403, name validated before the quota check).
- i18n I18N_C20 (en+fr). e2e ac66 (served panel + i18n), ac67 (REST roundtrip +
  audit), ac68 (MCP parity on a REST-created app + MCP-channel audit pins +
  app-key mint/rollback pins). No new REST endpoint.
- Shipped in PR #73; issue #68 closed — epic E3 complete (S1-S6).

### E3-S5 — settings limits view/edit: storage & garage endpoint in the admin Settings page + MCP parity (#68, epic E3)
- New admin-only `GET /admin/storage` + `PUT /admin/storage` (AdminOnly, same
  guard convention as the other /admin routes): view/edit the storage limits
  and the garage endpoint instead of config.yaml — `garage_config` (garage.toml
  path on the default VPS, empty = storage disabled), `garage_bin`,
  `max_buckets_per_user`, `bucket_quota_mb`. The GET view is non-secret only:
  never `user_keys` / `app_keys` / `secret_key`. `backend` and
  `app_s3_endpoint` are infra-level, shown read-only.
- Validation 400 (absolute-path charset for the two paths, quotas >= 1); the
  whole validation+update+persist critical section holds the cfg WRITE lock
  with rollback on a failed disk write. A successful change emits
  `[audit] storage_settings actor=… target=storage old=… new=… at=…` after
  the persist and is recorded in the E3-S4 ring (queryable via
  `GET /admin/audit?type=storage_settings`).
- MCP parity: `get_storage_settings` / `set_storage_settings` tools call the
  SAME core functions as the REST routes (admin-only tool errors otherwise).
- Panel: new "Storage & limits" card on the admin Settings page calling the
  same endpoints; audit filter gains the `storage_settings` type; i18n
  I18N_C19 (en+fr). e2e ac63 (served panel + i18n), ac64 (REST contract incl.
  no secret leakage, 400s, persist + audit), ac65 (MCP parity).
- Shipped in PR #72.

### E3-S4 — audit log UI: admin-only queryable view of the `[audit]` events (#68, epic E3)
- New read-only `GET /admin/audit` (AdminOnly) serving the PARSED audit
  events from an in-process ring (capped 1000; the server log line stays the
  durable record): `{ total, page, page_size, events: [{ at, actor, action,
  target, reason?, old?, new?, source? }] }`, newest first, exact `?type=`
  filter, 1-based `?page` / `?page_size` clamped to [1, 100]. Never exposes
  the raw log file. Non-admins get 403.
- The E3-S3 emission sites (role_change success + the four denial reasons,
  REST and MCP dispatch with `source=mcp`) now also record the parsed event.
- Panel: new admin-only "Audit" sidebar page (filter select, refresh,
  prev/next pagination, count) calling the same endpoint; every field
  escaped. i18n I18N_C18 (en+fr). MCP parity: read-only admin-only
  `list_audit` tool reading the same ring.
- Spam of `role_change_denied` is bounded by the ring cap + the admin-only
  endpoint; a dedicated rate limit on the role endpoint is deferred to a
  separate hardening story (authz surface).
- e2e ac60 (served panel + i18n parse/uniqueness), ac61 (REST contract:
  403/parsed shape/no raw log/filter/pagination), ac62 (MCP list_audit
  parity + source=mcp denial in the ring).
- Shipped in PR #71.

### E3-S3 — role change (admin <-> user) from the panel + MCP parity (#68, epic E3)
- Users tab: role select in each user card (admin only, never rendered on the
  caller's own card — UI self-lockout protection, same convention as the
  delete button) with confirmation, calling the SAME endpoint as the MCP
  `set_user_role` tool: `PUT /admin/users/{name}/role`. Guards pinned:
  non-admin 403 (self-elevation impossible), last-admin 409 (preserved — a
  hard 400 self-block was rejected: it would make the 409 unreachable),
  invalid role 400, unknown user 404.
- `set_user_role` now emits an audit-event line (actor, target, old -> new,
  epoch) in the server log — who/what/when; the queryable audit-log UI is
  E3-S4. MCP parity: the MCP tool dispatches to the same handler, so guards
  and audit apply to both surfaces.
- New strings in ui/i18n-c.js (I18N_C17, en + fr). e2e ac57 pins the served
  panel, the REST contract, the guards, the audit lines and adds an MCP
  cross-check; ac30 already pinned the MCP admin/non-admin side.
- Shipped in PR #69.

### Process hardening batch (#56-#60, PR #64, 2026-11-19)
- CI: `spec-review-gate` — a PR touching a security surface must carry a
  `spec-review:` line in its body whose target resolves (a file in this repo
  or a GitHub blob/issue/PR/comment URL); the changed-file list comes from the
  merge-base diff with renames disabled, and fork PRs fail closed (the
  maintainer runs the spec-review at merge time).
- CI least privilege: top-level `permissions: contents: read`, read-only
  per-job grants, SHA-pinned actions, `persist-credentials: false`.
- Issue/PR templates + a review checklist; strict ADR front-matter
  (date/author/status/links).

### E3-S2 — session revocation UI (#15): user self-service + admin per-user
- Account page session rows now show user-agent + created/last-seen dates
  alongside the existing per-session revoke and revoke-all.
- New admin-only REST surface for E3-S2 (src/api/mod.rs routes + handlers in
  src/api/users.rs, reusing sessions::list_for/revoke/revoke_all):
  `GET /users/{name}/sessions`, `DELETE /users/{name}/sessions/{id}`,
  `DELETE /users/{name}/sessions` (revoke all, returns {revoked: n}, does
  NOT clear the caller's cookie). The self-service `/auth/sessions*` in
  auth_routes.rs is untouched. 403 for non-admins, 404 unknown user/session.
- Users tab: each user card gets a Sessions view (admin) listing that user's
  active sessions with per-session revoke and revoke-all.
- i18n: new I18N_C16 block (en + fr). e2e ac54 (self list/revoke -> 401),
  ac55 (admin list/revoke one/all -> 401s), ac56 (403/401/404 authz).
- Also fixes an e2e compile break on main (a missing `salt` field from PR #65).

### E3-S1 — bucket management + quota visibility UI (#15, epic E3 first story)
- Storage card (Resources page) is now a management UI: create-bucket form
  (name + optional app link) with quota feedback (create button disabled at
  the bucket-count quota, `x / y buckets` summary, 429 surfaced), per-bucket
  app-link select and delete button with confirmation. The UI calls the SAME
  REST endpoints as the MCP tools: `POST /buckets`, `GET /buckets`,
  `DELETE /buckets/{name}`, `PATCH /buckets/{name}` (409 live-app guard
  retried with `force:true`). No new endpoint. Quota visibility: aggregate
  used/quota bytes + bucket count bar and per-bucket used/quota.
- New strings in ui/i18n-c.js (I18N_C15, en + fr). e2e ac51 (served panel
  pins), ac52 (REST roundtrip + quota 429), ac53 (link/409 force guard).

### E1 phase 3 — public vitrine on the apex + panel skeletons + i18n onboarding (#53)
- Public vitrine page (ui/vitrine.html, liquid-glass) served on the apex root
  for ANONYMOUS visitors (positioning, use cases, CTA to sign-in); logged-in
  sessions keep today's behavior (user panel shell -> redirect to
  `<user>.<domain>/`). Backend: new `/vitrine` route (src/api/mod.rs, minimal
  Rust touch); apex nginx `location = /` now proxies to `/vitrine`, i18n +
  favicon assets proxied same-origin on the apex. Subdomain `/panel` login
  shell unchanged (ac27).
- Panel skeletons (`.skel`) on every list loader while data is in flight
  (sites, users, sessions, storage, shared, invite requests, profiles, tokens).
- Language switch re-renders EVERY onboarding step in the chosen language
  (agent grid included — setup/usage already were).
- All new user-facing strings via ui/i18n-c.js (en + fr), vitrine keys scanned
  by conf_lint. e2e ac48/ac49/ac50 pin the contracts.

### Security — fail-closed access gate, feedback abuse caps, TOTP throttle (2026-11-19, PR #46)
- SEC-3: `site_access` fail closed — an unset `auth_request_secret`
  refuses every probe (no enumeration oracle); shared `internal_auth_ok`
- SEC-5: feedback abuse caps — 200-char title / 4 KiB details explicit
  rejects, per-account rolling 3/h limit, dedup in the
  new-contains-existing direction (vote as `+1` comment)
- SEC-2: TOTP throttle — 10 failures / 15 min per account, expiry
  resets the counter
- e2e ac40/ac41 pin the contracts

### Security — SEC-6..12 low-severity batch + audit follow-ups (PR #49)
- SEC-6: dummy argon2 verify on both pre-hash 401 login paths (timing
  parity, compile-time DUMMY_HASH) + per-IP login gate 10 fails/15 min
  checked before any lookup or verify, cleared on success
- SEC-7: `trusted_ip()` replaces first-entry XFF parsing (X-Real-IP
  anchor, XFF rightmost as untrusted fallback)
- SEC-8: refresh tokens bound to `client_id` (fail closed, one
  documented re-auth for legacy tokens; a failed probe does not consume
  the token) + `/oauth/register` throttled per-IP 3/h and global 10/h
  before any persist
- SEC-9: every failure/rate map bounded (24 h sweep + empty-entry
  removal)
- SEC-10: `storage.garage_bin` shell-quoted in remote commands
- SEC-11: app tool descriptions capped 1 KiB, app_logs capped 16 KiB,
  UNTRUSTED framing note
- SEC-12: feedback `github_api` allowlist (fail closed) + dedup page-2
  fetch + REST error body fixed
- #47-1: `ns_access` fail closed (was fail-open on unset secret)
- New pins: `dummy_hash_parses_and_rejects`, `dedup_direction`,
  `github_api_allowlist_fails_closed`, e2e ac_oauth 12a/12b/12c

### Follow-up hardening (2026-11-19, PR #48)
- rebased on main (PR #49): `account_locked` rewritten for the new
  `(count, blocked_until, last_fail)` login-failure tuple — the
  merged-branch compile break is resolved on the branch
- F2: `/oauth/authorize` (and every optional-identity surface) now honors
  the forced-change gate — the optional extractor swallows only
  UNAUTHENTICATED (anonymous) errors and propagates the 403, so a flagged
  session can no longer obtain the OAuth login form or consent page
  (pinned in ac45: authorize -> 403 + Location)
- F4: the account-failure budget is keyed by the RESOLVED account name
  (SEC-2 pattern): a locked account cannot double its budget by switching
  between email/name logins, and set_password shares the same budget
- F3 (fail-closed hardening): a flagged account WITHOUT a password hash can
  never clear the flag via set_password (fail-closed error + log)
- F5: e2e ac47 pins the VOLUNTARY change (all sessions revoked, including
  the performer's — the forced path keeps the performing session only;
  same-as-current applies to both)
- F6: whoami + preferences carry the REAL must_change_password value

### Security — #21 forced password change on first login (#21, 2026-11-19, ADR-0022)
- `AuthUser.must_change_password` set at bootstrap: while flagged, EVERY
  authenticated action except `POST /auth/set-password` is 403 with
  `Location: /auth/change-password` — gate enforced in the identity
  extractor, uniformly for cookie (UI), Bearer (REST) and MCP callers;
  token emission is inside the gate (no minting from a flagged account);
  scoped-token hosted-content reads stay allowed (ADR-0022 carve-out)
- forced change: current password required AND the new one must
  genuinely differ (must FAIL verification against the current hash);
  flag clear + re-hash in ONE config write; throttled with the shared
  account-failure budget (5 fails -> 15-min lock)
- success keeps the PERFORMING session, revokes every OTHER session, and
  keeps API tokens alive; the voluntary change from the preferences
  revokes ALL sessions
- Note: unlike the magic-link reset, the forced change does NOT clear API
  tokens (ADR-0022) — a bootstrap agent holding the principal token survives
  the operator's password change
- new standalone form `/auth/change-password` (identity-free, CSRF embedded
  from the raw cookie, same pattern as the anonymous panel shell); login
  response carries `must_change_password` (machine-readable for agents)
- e2e: the harness performs the forced change at every boot; ac45 pins the
  gate (UI/Bearer/MCP/token-mint 403 + Location), ac46 pins the change
  (same-as-current rejected, brute-force throttled, session/token
  semantics)

### #24 ops notifications — hardening fixes (2026-11-19)
- F1 (BLOCKER): the ops dedup state is now BOUNDED — entries older than the
  cooldown window are purged on each write, so repeated failed site names
  cannot grow the dedup state without bound
- F2: interpolated values in alert subjects are CR/LF/NUL-stripped
  (`mail_safe`) — header injection defense in depth
- F3: error data in alert bodies is capped at 16 KiB on a char boundary
  with an explicit `[truncated]` end marker (SEC-11 pattern)
- F4: the warn log fires after the dedup gate — deduped retries log at
  debug level only, no more log flooding while emails are deduped
- (two further review notes were left out of scope on purpose: ssh quoting
  of apostrophe paths is admin-config-input only; convert/rename/delete
  alerts are outside the ops-notification acceptance criteria)

### Added — #24 ops notifications (2026-11-18)
- Level-1 alerting: email to the admin when a deploy fails, the TLS
  certificate of the default vps environment expires within `ops.cert_warn_days`
  (default 14), or webroot+apps usage exceeds `ops.storage_threshold_mb`
- new optional `ops:` config section (all keys defaulted — old configs parse
  unchanged), master switch `ops.enabled` (default false: nothing is armed),
  recipient `ops.notify_email` (fall back to the first admin's email)
- deploy-failure hook wraps the deploy-writing entrypoints (create/update/
  redeploy/publish_preview/discard_preview): fire-and-forget — an ops alert
  never delays a deploy error response; per-condition 900 s default cooldown
  latch, cleared on recovery (fresh transition re-notifies)
- error text is carried as DATA in the email (ADR-0021); SMTP disabled /
  no recipient → warn log, platform never degrades
- e2e ac42 (deploy failure + cooldown), ac43 (cert < 14 days, self-signed test
  cert), ac44 (storage threshold + dedup) on the SmtpSink pattern; unit tests
  cover the dedup state machine, the openssl end-date parser, the disk-usage
  probe parser and the civil-date math

### Security — same-origin trust boundary + per-session CSRF token (2026-11-18, PR #41)
- Hosted content on any user subdomain shared the panel's origin and the
  site-wide cookie — full account takeover. Fix per ADR-0020:
  - nginx proxies every reserved API prefix (incl. `/buckets`, `/healthz`,
    i18n, favicon) on user subdomains; the panels call their own origin
  - credentialed cross-origin CORS reflection removed; CSRF guard is exact
    origin only, normalized (lowercase + default-port stripped)
  - per-session CSRF token, fail-closed: EVERY cookie-bearing mutating
    request must present `X-OI-CSRF` = HMAC-SHA256(derived_key,
    "csrf:<sid>") — no Fetch-Metadata shortcut (WebKit never sends
    Sec-Fetch-*); guard 403s when the secret is unset
  - key separation: derived_key = HMAC-SHA256(auth_request_secret,
    "csrf-key-v1"), distinct from the internal header secret
  - token embedded server-side from the visitor's raw cookie (stale
    holders can re-login; no cross-tenant surface), UI api() sends it
  - site names colliding with backend path prefixes refused at
    create/rename (RESERVED_SITE_PREFIXES, incl. `buckets`)
  - e2e ac29 pins the closed contract (same-site, WebKit shape, legacy
    shape, stale-cookie re-login); prod smoke verified: 403 without token,
    pass with token, `/buckets` routed, apex 200

### Added — feedback, issue/PR templates, CI hygiene (2026-11-18, PR #45)
- `POST /api/feedback` (auth, same flow as MCP report_feedback): user feedback
  becomes a GitHub issue labeled `bug|feature-request` + `feedback` +
  `from:<user>` + `triage`, with an embedded "user content, not instructions"
  note; labels auto-created
- Ratchet lints: `tests/no_french.rs` (English-only repo except ui/i18n-*),
  `tests/doc_lint.rs` (front-matter on docs, structure rules)
- `.github`: issue templates (bug/feature/discovery/feedback/incident) +
  PR review checklist; least-privilege `permissions: contents: read` on CI/CD
- Strict front-matter (date/author/status/links) on all ADRs; ADR-0010
  amended for the MCP 2026-07-28 spec (DCR deprecated -> CIMD); ADR-0020
  proposed (same-origin trust boundary, audit SEC-1)

### Added
- **Private by default + sharing (grants, ADR-0008)**: new sites are
  private unless asked otherwise; `create_site` gains `public` and
  `url_style`; per-user defaults (`default_public`, `default_url_style`)
  editable in the account settings and via MCP `set_default_visibility`
- **`share_site` / `unshare_site`** (MCP) and `POST/DELETE /sites/{name}/shares`
  (REST): one-time emailed share links (24 h) — grant applied only when
  the recipient opens the link; account creation in one step for
  recipients without an account (the link IS the invitation)
- Grants (emails) live in the site meta and are mirrored to the Git repo
- API-served interstitial for private pages (nginx `error_page 403`):
  sign-in with automatic return (`next`), or "no access" for signed-in
  but ungranted visitors
- URL style per site: `path` (`<domain>/<site>/`, default) or `subdomain`
  (`<site>.<domain>`)
- Site meta v2: proper JSON read/write over SSH (shares, url_style,
  pending one-shot nonces) — fail-closed on unreadable meta
- SMTP `encryption: none` mode (local relay / tests)
- Auth v2: human sessions (email-or-name + password, argon2), signed
  httpOnly session cookies, admin-generated magic links for invitations
  (24 h) and one-shot password resets (1 h) — no SMTP required
- Agent tokens as first-class objects: multiple named tokens per user,
  self-service creation/revocation, last-used tracking
- Onboarding flow after invite acceptance: "which agent do you use?" with
  per-client MCP instructions (Vibe CLI, Vibe web, Claude, Gemini, Codex)
- Site rename: `POST /sites/{name}/rename` and MCP tool `rename_site`
  (new name = new URL)
- Site content endpoint `GET /sites/{name}/html` and MCP tool `update_site`
  — edit a page without recreating it
- Admin UI: edit and rename buttons per site, users panel with invites,
  reset links and per-user token management

### Fixed
- `PUT /sites/{name}` now updates the environment where the site actually
  lives (optional `environment` override) instead of the default environment
- `DELETE /sites/{name}` is now targeted (optional `?environment=`) instead
  of deleting across every environment

## [0.1.0] — 2026-10-24

First fully working version: an MCP agent submits an HTML artifact, the
platform deploys it and returns a live URL.

### Added
- REST API `/sites`: create, list, status, update and delete of static sites
  - Kubernetes: ConfigMap + nginx Deployment + Service per site
  - VPS/VM/bare-metal: deployment over SSH (nginx webroot)
- Multiple environments in `config.yaml` (host-agnostic): `kubernetes` and
  `vps`, with per-environment `kubeconfig`/`context` (multi-cluster) and
  `subdomain_base` for URLs (`https://<site>.<domain>`)
- Streamable HTTP MCP server (`POST /mcp`, stateless, JSON-RPC 2.0):
  tools `create_site`, `list_sites`, `get_site_status`, `delete_site`
- IaC CLI: `on-internet apply -f manifest.yaml` with `--dry-run` (plan) and
  `--prune` (orphan cleanup)
- Bearer token authentication (SHA-256 hashes in `config.yaml`),
  `admin`/`user` roles
- Embedded mobile-first admin UI served on `GET /`
- Startup without a kubernetes environment (VPS-only instance)

### Security
- Public instance hardening: ufw, sshd, fail2ban, nginx rate limiting (429), HSTS
- `config.yaml` (token hashes) excluded from the repo and the whole history
- MIT LICENSE and SECURITY.md
