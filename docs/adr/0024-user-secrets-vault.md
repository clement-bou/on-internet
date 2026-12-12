---
date: 2026-11-26
author: claude:/e5-spec (spec subagent) — owner arbitration pending (clement-bou)
status: accepted (access model arbitrated by the owner 2026-12-12; the open
        point below is the only one left)
supersedes: []
links: [issue #28, issue #19, ../on-internet-doc/specs/E5-secrets-db.md, ../on-internet-doc/handoffs/2026-11-26-e5-secrets-spec.md, 0003-auth-backends-seam.md, 0007-self-hosted-first.md, 0011-stateful-artifacts.md, 0012-quota-profiles.md, 0013-apps-expose-api-mcp.md, 0015-per-app-internal-networks.md, 0020-same-origin-trust-boundary.md]
---

# ADR-0024 — User secrets vault: per-app grants, write-only agent surface, file injection

Proposed 2026-11-26 for issue #28 (secrets chantier). Prerequisite for #19
(managed databases). Every point marked **[OWNER]** is a recommendation
awaiting owner arbitration; the matching question lives in the spec
(`specs/E5-secrets-db.md`, "Open questions for the owner").

## Context
Apps (ADR-0011) are arbitrary, agent-written code running in rootless
podman containers on per-app internal networks with zero runtime egress
(ADR-0015). The only credential an app receives today is its per-app S3
key (F3), injected as `--env S3_*` and kept in `config.yaml` (0600). ADR-0011
deferred "secrets"; ADR-0013 set the rule that no token ever lands in an
MCP/REST result read by an agent.

Users now need app-private secrets (session signing keys, JWT keys, app
admin passwords, inbound webhook secrets) and, later, database credentials
(#19) and third-party credentials. Three hostile parties must be assumed:

1. the app itself (arbitrary code, possibly hostile — ADR-0015);
2. the agent driving the MCP, which may be prompt-injected through any
   untrusted content it reads (AGENTS.md §0b, audit 2026-10-30);
3. any reader of an operational artifact: service logs, the audit ring,
   the git mirror, E4 snapshots, `config.yaml` copies.

Two facts observed in the current code shape the decision:
- `podman run --env K=V` puts the value on the SSH command line (visible in
  `ps` on both the platform host and the VPS for the command's lifetime)
  and in `podman inspect` (`Config.Env`) forever; env is also readable
  through `/proc/<pid>/environ` and inherited by every child process.
- The git mirror snapshots the full app SOURCE directory (`app_files`) and
  E4 rsyncs the Garage data dir: anything written under either is
  exported off-host.

## Decision

### 1. Model
- A **secret** belongs to one user (owner), has a NAME
  (`^[A-Z][A-Z0-9_]{0,63}$`), a kind (`generated` | `filled`), a state
  (`unset` | `set`), a monotonically increasing `version`, timestamps and
  an `agent_linkable` flag. One current value at most — no history.
- A **grant** links a secret to one `kind=app` site of the SAME owner
  (site-linked like buckets, F3). Cross-owner grants are impossible, admin
  included. The preview container of an app shares its app's grants (same
  trust domain, ADR-0015 §4).
- An app sees exactly its granted secrets, never the vault.

### 2. Storage at rest (builtin backend) — dedicated encrypted store **[OWNER]**
Options weighed:

| Option | For | Against |
|---|---|---|
| A. `config.yaml` 0600 class (today's S3 keys) | zero new code | admin config grows with user data; `Config` is cloned into every handler and derives `Debug` (one stray `{:?}` logs every value); the file is rewritten by every admin setting change and copied around by ops; one leak = every value in clear |
| **B. dedicated encrypted store + per-instance key** | values never in clear on disk platform-side; leak of the store alone, of `config.yaml` or of a backup of either reveals nothing; small, testable, no new service | key lives on the same host: does not resist full host compromise (no builtin option does) |
| C. vault container on an internal network | real secret manager semantics | new long-running service, unseal ops, boot coupling (like `oi-garage`, #31 incident), large scope — this is what the EXTERNAL adapter (§9) is for |

**Recommendation: B.**
- Store file `secrets.store_file` (default `/var/lib/on-internet/secrets.json`,
  0600): metadata + one AEAD ciphertext per value. Key file
  `secrets.key_file` (default `/var/lib/on-internet/secrets.key`, 32 random
  bytes generated at first use, 0400). `config.yaml` carries only the two
  paths, the backend name and nothing else.
- Cipher: XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`), random 24-byte
  nonce per seal, AAD = `oi-secret-v1|<owner>|<secret_id>|<version>` so a
  ciphertext moved to another record fails to open.
- In memory, a value is a `SecretValue` newtype: redacted `Debug`/`Display`
  (`[redacted]`), no `Serialize`, zeroized on drop; decrypted only on the
  injection path, never cached in `Config`/`AppState`.
- Fail closed: a non-empty store with a missing or wrong key (checked via a
  sealed canary record) refuses the boot with an explicit error. Neither
  path may live inside `git.workdir`, `backup.snapshot_dir` or
  `storage.garage_data_dir` (refused at boot) — a `git add -A` or an rsync
  must never carry them off-host. Key and store must be backed up
  SEPARATELY by the operator (documented, not automated in v1).

### 3. Injection — files via podman secrets, no env **[OWNER]**
- Each grant materializes as one podman secret named `oi-sec-<grant_id>`
  (`grant_id` = 16 random hex, mapped in the store: no ambiguous
  `<owner>-<site>` parsing). Created with `podman secret create <id> -`:
  the value travels on the SSH **stdin** only, never on any argv.
- The container runs with `--secret oi-sec-<grant_id>,type=mount,target=/run/secrets/<NAME>,mode=0400`:
  the app reads `/run/secrets/<NAME>`. Nothing appears in `podman inspect`
  env, `/proc/*/environ`, or the app source dir (so never in the git
  mirror). The platform also sets the non-secret pointer
  `OI_SECRETS_DIR=/run/secrets` (the `*_FILE` convention covers most
  frameworks).
- `podman build` never receives secrets: build-time logs (returned to the
  agent, F4) cannot contain them.
- Env-var injection (`type=env`) is NOT offered in v1 (#28 leans files;
  env leaks through `/proc` and child processes). A per-grant env opt-in can
  be added later without changing the model.
- **RESOLVED (E5-S1b, #83, 2026-11-29 — open question 12):** the pre-existing
  per-app S3 keys (`storage.app_keys`) follow the SAME path — one podman
  secret `oi-s3-<user>-<site>-<S3_KEY>` per `S3_*` variable, created from
  stdin, mounted ro at `/run/secrets/S3_*`; NO `--env S3_*` flag remains
  anywhere (`rename_app`, `rerun_app_container`, `build_run_app` in
  `src/providers/vps.rs`). File contract only, no env shim (spec ac89-ac92).
  The at-rest plaintext in `config.yaml` (0600) migrates to the AEAD store
  later (E5-S2+ follow-up).
- Residual, accepted: on the runtime host the podman file driver keeps the
  materialized value in clear (0600, deploy user, outside the Garage data
  dir and the mirror). A container needs plaintext; minimisation = one
  podman secret per live grant, removed on unlink/rotate/delete.

### 4. Agent surface (MCP) — write-only, no value ever crosses it
Tools: `create_secret`, `list_secrets`, `link_secret`, `unlink_secret`,
`rotate_secret`, `delete_secret`.
- No tool accepts a value argument, no tool returns a value, a length, a
  hash or a ciphertext. `list_secrets` returns metadata only.
- Values enter the vault two ways only:
  - `generated`: the platform draws N random bytes (CSPRNG, 16..64,
    encoding hex | base64url) — the value never exists outside the
    platform and the app;
  - `filled`: `create_secret` without `generate` creates an `unset` slot
    and returns a panel deep link; the HUMAN types the value in the panel
    (session cookie + CSRF, ADR-0020). REST value writes with a bearer
    token are refused, so an agent-held token cannot write values either.
  **[OWNER]** (alternative: accept a `value` argument from the agent —
  rejected in this draft: it puts the value in the LLM context by
  construction and trains agents to paste credentials).
- **Agent-linkable rule** (the core anti-exfiltration control): a
  prompt-injected agent that can redeploy app code can make an app expose
  any value granted to it (HTTP response, logs in a transformed encoding).
  The platform therefore lets the agent LINK only secrets that are safe to
  expose to agent-written code: `agent_linkable = true` by default for
  `generated` secrets, `false` for `filled` ones. A `filled` slot may be
  pre-linked to ONE app at `create_secret` time (the human sees that grant
  on the fill form before typing the value). Any further link of a
  non-agent-linkable secret goes through the panel; toggling the flag is
  panel-only. Denials are audited. **[OWNER]**
- **Amended 2026-12-09 (SEC-88, #88) — step-up:** "panel" never meant
  "human": an agent can open a web session. Fill, agent-linkable ON and a
  link of a non-agent-linkable secret also need, in the same request, the
  account's password or a TOTP code; nothing is remembered on the session.
  A fill is bound to the record and the apps its form showed. Proofs are
  refused on user subdomains, which share their origin with user apps.
  Spec: `specs/SEC-88-vault-step-up.md`.
- **B3, accepted:** whoever can deploy an app can read every secret granted
  to that app, human-filled ones included.
- Owner reveal policy: **none** in v1 (injection-only), panel included —
  the panel shows name, kind, state, version, grants, dates. A human who
  needs to know a value fills it themselves. **[OWNER]**
- Admin visibility: an admin sees other users' secret METADATA (names,
  grants, counts) and may delete a secret (incident response, audited);
  an admin never fills, links, toggles or reveals another user's secret.
  **[OWNER]**

### 5. Rotation = rollout
- `rotate_secret` (generated) draws a new value; a new fill in the panel
  (filled) replaces it. Either way: `version += 1`, the new ciphertext
  replaces the old one (no history), and every granted container (live +
  preview) is re-run from its existing image (no rebuild) with a new
  podman secret, then the previous podman secret is removed.
- The previous value is revoked immediately, even if a re-run fails: the
  result lists the per-app outcome and a failure is reported like a deploy
  failure. **[OWNER]** (alternative: keep the old value on failed apps —
  rejected: contradicts #28 "previous revoked immediately").
- Rotation inside the platform does not revoke a credential at a third
  party; for `filled` secrets the human rotates upstream first.

### 6. Revocation
- `unlink_secret` → grant removed, container re-run without the file,
  podman secret removed.
- App delete or app→static conversion → all its grants removed and their
  podman secrets deleted (like per-app S3 keys); the secret itself
  survives (owned by the user, like buckets). Site rename and namespace
  rename carry grants over.
- `delete_secret` → every grant revoked (rollout) then the ciphertext is
  destroyed. User deletion purges all of that user's secrets.

### 7. Quotas (ADR-0012 profiles)
- New profile field `max_secrets` (count per owner; default `basic` = 10,
  boot-migrated like `max_apps`); admins exempt as for sites.
- Hard limit on value size: 16 KiB. Grants are bounded by
  `max_apps × max_secrets` and need no separate quota.

### 8. Audit (E3-S4 ring)
Actions `secret_create`, `secret_fill`, `secret_rotate`, `secret_link`,
`secret_unlink`, `secret_delete`, `secret_link_denied`,
`secret_agent_linkable`. Fields: actor, target `<owner>/<NAME>`, `new` =
site or version, `source` = `mcp` | `panel` | `rest` | `admin`. A value,
ciphertext, length or hash is NEVER part of an audit line or ring entry.

### 9. Backend seam — builtin only in v1
- `secrets.backend` config key, default `builtin`; any other value refuses
  the boot with an explicit error (ADR-0003 pattern).
- Internally a `SecretBackend` trait: `seal(owner, id, version, value)`,
  `open(entry) -> SecretValue`, `destroy(entry)`. A later external adapter
  stores a REFERENCE (e.g. a KV path) in the entry and fetches the value at
  injection time; grants, injection, rollout, audit and the MCP surface
  are backend-independent. ONE external adapter later, to validate the
  seam — recommended OpenBao / HashiCorp Vault KV v2 (self-hosted first,
  ADR-0007). **[OWNER]**

### 10. Egress (ADR-0015) — external connections out of scope for v1
Apps have zero runtime egress, so a third-party credential is useless at
runtime today. v1 therefore targets app-internal secrets (and #19 DB
credentials, reachable on the per-app network). "External connections"
are sequenced AFTER a dedicated per-app egress opt-in ADR; the vault model
needs no change for them.

### 11. Backups and the git mirror
- Values never enter the git mirror or an E4 snapshot (store and key paths
  are confined, §2; podman secrets live outside the Garage data dir).
- The mirror manifest gains a `secrets:` section with metadata only
  (owner, NAME, kind, version, grants) so a restore recreates the grants;
  restored `filled` secrets come back `unset`, restored `generated` ones
  are regenerated on first deploy. **[OWNER]**

## Non-goals (v1)
- External secret manager adapters (seam only).
- External connections / runtime egress (separate ADR).
- Env-var injection; build-time secrets.
- Sharing secrets between users; cross-owner grants.
- Value history, scheduled automatic rotation, reveal in any surface.
- Migrating today's per-app S3 keys out of `config.yaml` / `--env` —
  **argv/env part RESOLVED by E5-S1b (#83, ac89-ac92)**: S3_* now travel
  stdin → podman secret → `/run/secrets/S3_*` ro mount, no `--env S3_*`.
  Remaining follow-up: at-rest migration of `storage.app_keys` into the
  AEAD store (E5-S2+).
- Managed databases (#19) — they reuse §1 grants, §3 injection, `generated`
  values, §7 quotas and §8 audit.

## Consequences
- New module `src/secrets.rs` (store, crypto, backend trait, grants),
  extra `--secret` flags in `build_run_app` and the rename/re-run paths of
  `src/providers/vps.rs`, six MCP tools, REST + panel surfaces, lifecycle
  hooks in delete/convert/rename/user-delete, a `secrets:` manifest
  section, redaction of relayed app output.
- Defense in depth on relayed app output: `app_logs` and deploy-failure log
  tails replace any current value granted to that app (raw and base64)
  with `[redacted:<NAME>]`. Best effort — an app can encode a value; the
  agent-linkable rule (§4) is the real control.
- Residual risks accepted: full compromise of the platform host reveals
  every value (key on the same host); the runtime host holds materialized
  values of live grants; an agent can expose any agent-linkable value it
  grants to an app it controls (by design: those values protect nothing
  outside that app).
- Discovery #83 CLOSED by E5-S1b: today's `S3_SECRET_KEY` used to cross the
  SSH argv (`ps` on both hosts) and sit in `podman inspect` / `/proc/1/environ`
  via `--env S3_*`; since E5-S1b the §3 stdin + podman-secret path applies to
  S3_* too (`oi-s3-*` secrets, `/run/secrets/S3_*`, ac89-ac92).
- Suggested split: E5-S1 store + crypto + surfaces + quotas + audit +
  manifest; E5-S2 injection + rollout + lifecycle + redaction. Both touch
  the security surface: two APPROVE reviews each (AGENTS.md §3.3).

## Owner arbitration (2026-12-12) — the access model

Two invariants, stated by the owner as non-negotiable; both verified
against the shipped code the same day:

1. **Only the user consults their vault.** Values are write-only for
   everyone — no read path exists, the owner included; a secret is
   created, filled, rotated, linked, never read back. Metadata is visible
   to its owner alone; a cross-owner probe is a silent 404 for a user
   plus an audit line. The one existing operator carve-out — an admin may
   LIST another user's secret metadata and DELETE it, never
   fill/link/rotate/toggle — stays until the owner settles it: it is
   the single open point of this model.
2. **A shared or public app exposes the app, never the vault.** Access to
   the app is the owner's decision; grants never cross owners (enforced
   by construction, pinned ac79). The container holds exactly what its
   owner linked to it; the platform's only duty on that surface is to
   keep the app's own credentials out of the operational artifacts it
   returns — see issue #130 (app logs), queued.
