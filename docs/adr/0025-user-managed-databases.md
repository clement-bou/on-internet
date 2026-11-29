---
date: 2026-11-29
author: vibe:/e5-s2-spec (spec subagent) — owner arbitration pending (clement-bou)
status: proposed
supersedes: []
links: [issue #19, issue #28, issue #83, ../on-internet-doc/specs/E5-managed-dbs.md, ../on-internet-doc/specs/E5-secrets-db.md, ../on-internet-doc/handoffs/2026-11-29-e5-s2-spec.md, ../on-internet-doc/handoffs/2026-11-29-e5-s3-creds.md, 0011-stateful-artifacts.md, 0012-quota-profiles.md, 0014-app-preview-slot.md, 0015-per-app-internal-networks.md, 0024-user-secrets-vault.md]
---

# ADR-0025 — User-managed databases: per-(user,db) Postgres container, vault credentials, internal-network-only

Proposed 2026-11-29 for issue #19 (databases chantier), spec phase only
(ADR + EARS, no code). Builds on the merged E5-S1 vault (ADR-0024, PR #84)
and E5-S1b S3 confinement (PR #86, ac89-ac92). Every point marked
**[OWNER]** is a recommendation awaiting owner arbitration; the matching
question lives in `specs/E5-managed-dbs.md` ("Open questions for the
owner"). Acceptance criteria: ac93-ac107 in the same spec.

## Context
Apps (ADR-0011) are arbitrary agent-written code in rootless podman
containers on per-app internal networks with zero runtime egress
(ADR-0015). Their filesystem is ephemeral/derived and object storage is
all they persist (ADR-0011), so an embedded SQLite inside an app container
is not a database — it dies with the container and cannot be backed up,
quoted or shared. Issue #19 asks for platform-managed databases as a
primitive. Two lessons from the secrets chantier apply verbatim:

- **Never in env/argv** (#83, PR #86): a value on an SSH or podman argv is
  visible in `ps` on both hosts and persisted in `podman inspect`
  (`Config.Env`) and `/proc/1/environ`. Credentials travel **stdin →
  podman secret → read-only file mount** only (ADR-0024 §3, ac89-ac92).
- **Vault at rest** (#28, PR #84): credentials are sealed in the AEAD
  store (XChaCha20-Poly1305, per-instance key) and never appear in
  `config.yaml`, logs, the audit ring, the git mirror or E4 snapshots
  (ac76, ac86, ac87).

The residual from PR #86's redteam review is in scope: at user-rename the
at-rest `oi-s3-<olduser>-*` podman secrets are not swept — ADR-0025 §6
closes it (spec ac103).

## Decision

### 1. Model
- A **database** belongs to one user (owner), has a `name`
  (`^[a-z][a-z0-9-]{0,31}$`), an `engine` (`postgres` only in v1, field
  reserved), a `state` (`creating` | `running` | `stopped` | `quota_exceeded`),
  a data-dir size, a credential `version`, timestamps and a grant list.
- A **grant** links a database to one `kind=app` site of the SAME owner
  (site-linked like secrets and buckets, ADR-0024 §1). Cross-owner grants
  are impossible, admin included (404 + audit, ac96).
- The preview container of a granted app shares the grants (same trust
  domain, ADR-0014/ADR-0015 §4, ac98).

### 2. Runtime — one Postgres container per (user, db) **[OWNER]**
- Rootless podman container `oi-db-<user>-<name>` from a pinned postgres
  image (digest-pinned in config, like `oi-garage-img`), data dir
  `<db.data_dir>/<user>/<name>/data` (default
  `/var/lib/on-internet/db`, 0700 deploy user), run with
  `--restart` policy off (platform-managed lifecycle, like apps).
- **No published host port, ever.** The DB is reachable ONLY from granted
  apps' containers, on their per-app `--internal` networks
  (ADR-0015): at grant time the DB container is attached to
  `oi-net-<user>-<site>` and resolves as `oi-db-<user>-<db>.dns.podman:5432`
  from those networks only (ac97). `podman inspect` shows no port bindings.
- Alternatives weighed:

| Option | For | Against |
|---|---|---|
| **A. one Postgres container per (user, db)** | hard isolation per DB (separate network attachments, per-DB quota on the data dir, drop = one container); creds per DB; simple lifecycle | more containers (bounded by `max_dbs`, small default) |
| B. one Postgres per user, several databases inside | fewer containers | cross-DB isolation inside one container is weak (roles/passwords shared blast radius); quota per DB needs in-DB accounting; drop = in-DB DDL |
| C. one shared Postgres for all users | cheapest | cross-user isolation by roles only — unacceptable with hostile tenants (ADR-0015); one misconfig leaks everything |
| D. SQLite embedded in the app | zero ops | ephemeral fs under all-object-storage (ADR-0011); no backup/quota/sharing — the exact tension #19 resolves |
| E. DB per app | isolation | waste; an app suite needs a shared DB; no user-level primitive |
| F. external managed DB (RDS-class) | no ops | violates self-hosted-first (ADR-0007), needs egress (ADR-0015 forbids it), cost, data off-host |

**Recommendation: A.** B/C fail the hostile-tenant assumption; D/E are what
#19 explicitly rejects; F violates ADR-0007/ADR-0015.

### 3. Credentials — vault + podman secrets, files only
- At creation the platform generates the DB credentials (CSPRNG password,
  32 bytes base64url; user/db names derived from the owner+name) and seals
  them as a `generated` secret record in the E5-S1 vault (ADR-0024 §2) —
  `agent_linkable = true` by design: the agent must write the app's
  connection code, so DB credentials are in the same accepted class as
  generated secrets (ADR-0024 T3, spec T3).
- Injection (ADR-0024 §3, ac89-ac92 pattern): one podman secret per field —
  `oi-db-<user>-<db>-DB_HOST|DB_PORT|DB_NAME|DB_USER|DB_PASSWORD` —
  created with `podman secret create <id> -` (value on SSH **stdin** only,
  never argv), mounted read-only at `/run/secrets/<FIELD>` (mode 0400) in
  every granted app container (live + preview). No `--env DB_*`, no env
  shim; the only pointer env is the non-secret `OI_SECRETS_DIR=/run/secrets`.
  `podman build` never receives them (ac95). Real-podman pins: `podman
  inspect` and `/proc/1/environ` contain no canary; the mount equals it.
- MCP surface is **write-only/meta-only** like E5-S1 (ADR-0013): tools
  `create_database`, `list_databases`, `grant_database`, `revoke_database`,
  `rotate_database_credentials`, `drop_database`; no tool takes or returns
  a credential, length or hash (ac94, ac107). REST `GET/POST /databases`,
  `POST /databases/{name}/grant|revoke|rotate`, `DELETE /databases/{name}`
  and a panel Databases tab expose the same operations on the same core
  (E3 parity, ac107). Admin = metadata + delete only, audited (ac107).
- Rotation = rollout (ADR-0024 §5): new vault `version`, new podman secrets
  from stdin, granted containers re-run from their existing image, old
  podman secrets removed, fail-closed on re-run failure (ac101).

### 4. Quotas (ADR-0012 profiles) **[OWNER]**
- New profile fields `max_dbs` (count per owner; default `basic` = 2,
  boot-migrated like `max_secrets`) and `max_db_mb` (per-DB data-dir cap;
  default `basic` = 256 MB). Admins exempt, as for sites/secrets.
- Size is measured on the data dir (du) at every lifecycle operation and
  by a periodic sweep. Over cap → the DB container is STOPPED
  (fail-closed), `db_quota_exceeded` audited, #24 notification sent, and
  restarts are refused until the operator raises the quota or data is
  reduced (ac99). DB size counts toward the user's aggregate storage shown
  in the panel.

### 5. Connection contract for apps
- Apps read the connection from `/run/secrets/DB_*` files and connect to
  `oi-db-<user>-<db>.dns.podman:5432` — internal network only, zero egress
  (ADR-0015). MCP tool descriptions and panel text describe the file
  contract, not env vars (ac90 pattern).

### 6. Lifecycle
- **create** (ac93) → container up, creds sealed, metadata returned.
- **grant/revoke** (ac96) → attach/detach the DB container to the site's
  internal network + mount/unmount `DB_*` in live and preview containers,
  podman secrets created from stdin / removed.
- **site rename** (ac102) → grants carried to the new site name; the app
  re-runs with the same mounts; no stale site-named artifacts.
- **user rename** (ac103) → secrets/grants carried to the new namespace
  AND a sweep removes every at-rest podman secret `oi-s3-<olduser>-*`
  (redteam residual of PR #86) and `oi-db-<olduser>-*` on the VPS; audited
  `user_rename_secret_sweep` (count only). **[OWNER]** — this closes the
  hygiene hole at the rename path; the at-rest plaintext `storage.app_keys`
  migration into the AEAD vault remains a separate follow-up (E5-S3),
  answering the ADR-0024 OQ12 follow-up.
- **drop** (ac100) → detach, delete podman secrets, re-run granted apps
  without the mounts, destroy vault records, remove container, purge data
  dir (captured by the next E4 snapshot first when backups are enabled);
  404 on missing.
- **user delete** (ac104) → purge all the user's DBs (containers, data
  dirs, attachments), vault records, and podman secrets `oi-db-<user>-*`
  and `oi-s3-<user>-*`; audited counts.

### 7. Backup / restore via E4 (ADR + ac69-ac72 machinery)
- The E4 snapshot rsync gains the db data dirs:
  `backup.snapshot_dir/snapshots/<id>/db/<user>/<name>/data`
  (hardlink-deduped like the Garage data). The mirror manifest gains a
  `databases:` section with METADATA only (owner, name, engine, size,
  grants, version) — never credentials (ac105).
- Restore (operator-level in v1, E4 runbook): recreate the DB container
  from the snapshot, REGENERATE the credentials (same semantics as the
  ac87 generated-secret restore — apps re-read `/run/secrets/DB_*`),
  re-grant, audit `db_restore`.
- Path confinement: `db.data_dir` must NOT resolve inside `git.workdir`,
  `backup.snapshot_dir` or `storage.garage_data_dir` (same boot check as
  ac77) — the vault store/key rules of ADR-0024 §2 are untouched, and DB
  data dirs contain no plaintext credential (the password lives only in
  the AEAD vault and in postgres' own hashed shadow).

### 8. Audit (E3-S4 ring)
`db_create`, `db_drop`, `db_grant`, `db_revoke`, `db_rotate`, `db_restore`,
`db_quota_exceeded`, `db_access_denied`, `user_rename_secret_sweep` —
actor, target `<owner>/<name>`, source (`mcp` | `panel` | `rest` |
`admin`); never a credential, length or hash (ac106).

### 9. Relayed-output redaction
`app_logs` and deploy-failure tails redact every current granted value —
including `DB_*` credentials — raw and base64 (ac85 applies unchanged).

## Non-goals (v1)
- Engines other than Postgres; cross-user shared databases; external or
  managed DB services (ADR-0007); read replicas / PITR beyond E4 snapshots;
  restore-in-place GUI; runtime egress for apps (ADR-0015 unchanged);
  migration of `storage.app_keys` into the vault (follow-up E5-S3).

## Consequences
- New module `src/databases.rs`; provider functions in
  `src/providers/vps.rs` (DB container lifecycle, `oi-db-*` secret
  materialization via stdin, user-rename sweep incl. `oi-s3-<olduser>-*`);
  six MCP tools in `src/mcp.rs`; REST + panel in `src/api/` + `ui/`;
  `databases:` manifest section in `src/git.rs`; E4 rsync scope in
  `src/backup.rs`; audit callers; e2e ac93-ac107 appended to
  `tests/e2e.rs` (fake-podman argv/stdin harness + real-podman pins).
- Two formal APPROVE reviews required at implementation (security surface,
  AGENTS.md §3.3), plus the F7 adversarial spec-review of
  `specs/E5-managed-dbs.md` BEFORE the first code commit — this ADR + spec
  branch carries no code on purpose.
- Residual risks accepted: full host compromise reveals everything (key on
  the same host, ADR-0024 §2); the runtime host holds materialized podman
  secrets of live grants (ADR-0024 §3 residual); an agent can expose DB
  credentials through an app it controls (by design — they protect nothing
  outside the owner's apps, spec T3).
