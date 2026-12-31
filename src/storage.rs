//! Object storage (ADR-0011 phase 3): S3 buckets per user.
//!
//! Garage (S3-compatible, self-hosting-oriented) runs on the
//! VPS of the default environment. The platform drives the garage CLI
//! over SSH: neither the store's admin credentials nor the rpc_secret
//! ever transit through the process — they live in garage.toml on
//! the VPS (0600), read by the remote CLI.
//!
//! The `storage.buckets` registry of the config is the source of truth for
//! OWNERSHIP (the <user>- prefix of the full name would be ambiguous to
//! parse: usernames contain '-'). The S3 store remains the source of
//! truth for the DATA; a divergence is reconciled at deletion
//! (bucket absent -> entry purged).

use anyhow::{anyhow, Context, Result};

use crate::store::{AppState, BucketEntry, BucketKind, BucketSlot, Config, Environment, S3KeyEntry};

/// Is storage active on this instance? Requires a default VPS
/// environment + a configured garage.toml.
pub fn storage_env(cfg: &Config) -> Result<&Environment> {
    let name = cfg
        .default_environment
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if name.is_empty() {
        return Err(anyhow!("storage: no default environment"));
    }
    let env = cfg
        .environments
        .get(&name)
        .ok_or_else(|| anyhow!("storage: unknown environment {name}"))?;
    if env.type_ != "vps" || env.host.is_empty() {
        return Err(anyhow!("storage: requires a VPS environment"));
    }
    if cfg.storage.garage_config.as_deref().unwrap_or("").is_empty() {
        return Err(anyhow!(
            "storage disabled: set storage.garage_config (path of garage.toml on the VPS)"
        ));
    }
    Ok(env)
}

/// Short bucket name: DNS-safe, distinct from the user namespace.
pub fn validate_bucket_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name.len() >= 3
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(anyhow!("invalid bucket name: 3-40 characters [a-z0-9-]"))
    }
}

/// Remote garage command: the binary + garage.toml live on the VPS.
async fn garage(
    env: &Environment,
    cfg: &Config,
    args: &str,
) -> Result<String> {
    // SEC-10: garage_bin is operator config and lands at the head of a
    // remote shell command — wrap it like garage_config below so a value
    // containing shell metacharacters cannot inject.
    let bin = crate::providers::vps::shq(&cfg.storage.garage_bin);
    let toml = cfg.storage.garage_config.as_deref().unwrap_or_default();
    let remote = format!("{bin} -c {} {}", crate::providers::vps::shq(toml), args);
    crate::providers::vps::run_ssh(env, &remote, None)
        .await
        .with_context(|| format!("garage {args}"))
}

/// E5-S1b (#83, ac89): garage command carrying a credential (a key id) —
/// the credential travels on SSH STDIN only (`k=$(cat); ... --key "$k"`),
/// never in the ssh argv (visible in `ps` on the platform host and to the
/// auditd root-command rules). `args` must reference it as `"$k"`.
async fn garage_cred(env: &Environment, cfg: &Config, args: &str, cred: &str) -> Result<String> {
    let bin = crate::providers::vps::shq(&cfg.storage.garage_bin);
    let toml = cfg.storage.garage_config.as_deref().unwrap_or_default();
    let remote = format!(
        "k=$(cat); {bin} -c {} {args}",
        crate::providers::vps::shq(toml)
    );
    crate::providers::vps::run_ssh_bytes(env, &remote, Some(cred.as_bytes()))
        .await
        .with_context(|| format!("garage {args}"))
}

/// r3 (ac108 regression): short backoff between Garage retries. The r2
/// 3-second sleeps could hold an HTTP response for 9-36 s across a key
/// sweep; the retry window is now bounded to ~1.75 s per resource and the
/// orphan-key reconciliation sweep catches anything the short window
/// misses (a missed delete is logged as an orphan, purge by hand).
fn garage_retry_sleep(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis(250u64 << attempt)
}

/// E5 (#19, r1 review finding 2): the plain-bucket count behind the
/// `max_buckets_per_user` gate — lakes are a separate registry class and
/// never consume a plain-bucket slot (owner answer Q9: the box is
/// lake-only, the plain regime untouched by lakes).
fn plain_bucket_count(cfg: &Config, owner: &str) -> usize {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner && b.kind == BucketKind::Plain)
        .count()
}

/// Creates a bucket for a user: NUMBER quota first, then the
/// S3 bucket with its SIZE quota (hard limit on the store side, default 100 MB).
/// `site` links the bucket to an app: the per-app key (F3, ADR-0015) only
/// opens the buckets linked to its site; the user's master key keeps access.
pub async fn create_bucket(
    state: &AppState,
    owner: &str,
    name: &str,
    site: Option<&str>,
) -> Result<BucketEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    validate_bucket_name(name)?;
    if let Some(s) = site {
        crate::domain::validate_name(s)?;
    }
    let owned = plain_bucket_count(&cfg0, owner);
    if owned >= cfg0.storage.max_buckets_per_user {
        return Err(anyhow!(
            "bucket quota reached ({}/{}) — delete one first",
            owned,
            cfg0.storage.max_buckets_per_user
        ));
    }
    // SEC-99 (#99, ac199): `.` join — the garage bucket name is unambiguous
    // across accounts (a pre-SEC-99 bucket name contains no dot, so a new
    // name can never collide with an existing one either).
    let full_name = format!("{owner}.{name}");
    if cfg0.storage.buckets.iter().any(|b| b.full_name == full_name) {
        return Err(anyhow!("this bucket already exists"));
    }
    // AGGREGATE quota per user derived from the PROFILE (ADR-0012): each bucket
    // gets min(per-bucket cap, the user's remaining space) — the sum of
    // writes is thus hard-bounded by the profile quota.
    // E5 (#19, r1 finding 2): lakes are double-counted nowhere — their
    // bytes belong to the lake box (lake_allocated_bytes), never to the
    // plain-bucket profile cap.
    let cap_bytes = cfg0.storage.bucket_quota_mb * 1024 * 1024;
    let mut quota_bytes = cap_bytes;
    if let Some(user_quota) = cfg0
        .auth
        .users
        .iter()
        .find(|u| u.name == owner)
        .and_then(|u| crate::store::effective_storage_quota_bytes(&cfg0, u))
    {
        let usage = buckets_usage(&cfg0).await.unwrap_or_default();
        let used: u64 = cfg0
            .storage
            .buckets
            .iter()
            .filter(|b| b.owner == owner && b.kind == BucketKind::Plain)
            .filter_map(|b| usage.get(&b.full_name).copied())
            .sum();
        if used >= user_quota {
            return Err(anyhow!(
                "storage quota reached ({} / {} MB, profile) — free up space or change profile",
                used / (1024 * 1024),
                user_quota / (1024 * 1024)
            ));
        }
        quota_bytes = quota_bytes.min(user_quota - used);
    }
    garage(env, &cfg0, &format!("bucket create {}", crate::providers::vps::shq(&full_name))).await?;
    // #14: the user's master S3 key (created on demand) accesses THEIR
    // bucket; the per-app key too, if the bucket is linked to its site and
    // the key already exists (otherwise it will be at its creation, F3).
    ensure_user_key(state, owner).await?;
    allow_key_on_bucket(state, owner, &full_name).await?;
    if let Some(s) = site {
        let _ = allow_app_key_on_bucket(state, owner, s, &full_name).await;
    }
    garage(
        env,
        &cfg0,
        &format!(
            "bucket set-quotas {} --max-size {quota_bytes} --max-objects none",
            crate::providers::vps::shq(&full_name)
        ),
    )
    .await?;
    let entry = BucketEntry {
        full_name,
        name: name.to_string(),
        owner: owner.to_string(),
        created_at: crate::authx::now_epoch(),
        site: site.map(str::to_string),
        // E5 (#19, ac236): plain buckets are registered with their registry
        // identity — kind/slot are fields, never parsed from the name.
        kind: BucketKind::Plain,
        slot: BucketSlot::Live,
        quota_bytes: 0,
    };
    // PR #69 round-2 fix (R1/N1): register the bucket under the WRITE lock,
    // RE-validated after the slow Garage steps (which run WITHOUT the lock);
    // a failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if cfg.storage.buckets.iter().any(|b| b.full_name == entry.full_name) {
            return Err(anyhow!("this bucket already exists"));
        }
        cfg.storage.buckets.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.buckets.retain(|b| b.full_name != entry.full_name);
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    Ok(entry)
}

// ---------- Lakes (E5 #19, ADR-0026) ----------

/// Metadata-only answer of enable_lake (ac210): bucket name, allocation,
/// state — NEVER a credential or key value.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LakeInfo {
    pub site: String,
    pub owner: String,
    pub bucket: String,
    pub kind: BucketKind,
    pub slot: BucketSlot,
    /// Allocation held against the owner's box, in bytes. 0 = no Garage
    /// quota (admins, box-less profiles — ac241).
    pub quota_bytes: u64,
    pub state: String,
}

impl LakeInfo {
    fn of(e: &BucketEntry) -> Self {
        Self {
            site: e.site.clone().unwrap_or_default(),
            owner: e.owner.clone(),
            bucket: e.full_name.clone(),
            kind: e.kind,
            slot: e.slot,
            quota_bytes: e.quota_bytes,
            state: "enabled".to_string(),
        }
    }
}

/// Enables the live lake of a kind=app site (ac210, ADR-0026 §1/§2).
/// Dedicated lake path — NEVER create_bucket / validate_bucket_name
/// (ac237): the salted `lake.<owner>.<site>.<salt6>` name comes from
/// lake::lake_bucket_name. The Garage bucket is created, the app's
/// per-app key (and only it) is granted rw, and the allocation is
/// decided AND persisted under the config WRITE lock — revalidated after
/// the slow Garage calls, persist-or-revert (ac216/ac238). Idempotent: a
/// site that already has a live lake returns the existing entry.
pub async fn enable_lake(
    state: &AppState,
    owner: &str,
    site: &str,
    quota_mb: Option<u64>,
) -> Result<(LakeInfo, bool), anyhow::Error> {
    crate::domain::validate_name(owner)?;
    crate::domain::validate_name(site)?;
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if let Some(e) = crate::lake::live_lake(&cfg0, owner, site) {
        return Ok((LakeInfo::of(e), false));
    }
    let env = storage_env(&cfg0)?;
    // ac237: the lake name grammar is its own — never validate_bucket_name.
    // The salt makes the name recreation-proof; a store-side collision with
    // an existing registry row retries with a fresh salt.
    let mut full_name = String::new();
    for _ in 0..5 {
        let candidate = crate::lake::lake_bucket_name(
            BucketSlot::Live,
            owner,
            site,
            &crate::lake::salt6(),
        );
        if !cfg0.storage.buckets.iter().any(|b| b.full_name == candidate) {
            full_name = candidate;
            break;
        }
    }
    if full_name.is_empty() {
        return Err(anyhow!("lake: could not mint a free bucket name"));
    }
    garage(
        env,
        &cfg0,
        &format!("bucket create {}", crate::providers::vps::shq(&full_name)),
    )
    .await?;
    // ac210: rw for the app's per-app key ONLY (never another key class).
    // sec review 2: any failure AFTER `bucket create` releases the bucket
    // (and a key minted by THIS call) — no orphaned, unquota'd Garage
    // resource may survive a failed enable.
    let pre_key = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Live)
        .map(|k| k.access_key.clone());
    let key = match ensure_app_key(state, owner, site).await {
        Ok(k) => k,
        Err(e) => {
            let _ = garage(
                env,
                &cfg0,
                &format!("bucket delete --yes {}", crate::providers::vps::shq(&full_name)),
            )
            .await;
            return Err(e);
        }
    };
    let minted = pre_key.as_deref() != Some(key.access_key.as_str());
    if let Err(e) = garage_cred(
        env,
        &cfg0,
        &format!(
            "bucket allow --read --write {} --key \"$k\"",
            crate::providers::vps::shq(&full_name)
        ),
        &key.access_key,
    )
    .await
    {
        let _ = garage(
            env,
            &cfg0,
            &format!("bucket delete --yes {}", crate::providers::vps::shq(&full_name)),
        )
        .await;
        if minted {
            // The minted key dies with the failed call — the Garage key
            // and its registry row (delete_app_key_if_minted revalidates
            // the access_key, so a concurrent winner is never touched).
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &key.access_key).await;
            delete_app_key_if_minted(state, owner, site, &key.access_key).await;
        }
        return Err(e);
    }
    // r3 (bug review MED): the owner's MASTER key is granted on their lake
    // bucket exactly like create_bucket grants it on a plain bucket —
    // ac211 ("the user's master key alone manages it") and ac215/ac221
    // (an ownerless lake stays master-key-manageable). A lake reachable
    // only by the per-app key locks the owner out of their own data (403).
    // A failure here releases the bucket (and a key minted by THIS call),
    // like the app-key grant failure above.
    if let Err(e) = async {
        ensure_user_key(state, owner).await?;
        allow_key_on_bucket(state, owner, &full_name).await
    }
    .await
    {
        let _ = garage(
            env,
            &cfg0,
            &format!("bucket delete --yes {}", crate::providers::vps::shq(&full_name)),
        )
        .await;
        if minted {
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &key.access_key).await;
            delete_app_key_if_minted(state, owner, site, &key.access_key).await;
        }
        return Err(e);
    }
    // ac216/ac238: the allocation is decided and PERSISTED under the WRITE
    // lock, revalidated after the slow Garage calls above (persist-or-
    // revert) — two concurrent enables cannot both land at full box.
    // `quota: None` is the ledger's EXPLICIT no-quota marker (admins,
    // box-less profiles — ac241); a boxed user always gets Some(bytes) > 0.
    enum Locked {
        Registered {
            entry: BucketEntry,
            quota: Option<u64>,
        },
        Existing(BucketEntry),
        Refused(anyhow::Error),
    }
    let locked = {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(e) = crate::lake::live_lake(&cfg, owner, site).cloned() {
            // A concurrent enable won the registration: its entry answers.
            Locked::Existing(e)
        } else {
            match crate::lake::decide_lake_allocation(&cfg, owner, quota_mb) {
                Ok(quota) => {
                    let entry = BucketEntry {
                        full_name: full_name.clone(),
                        name: site.to_string(),
                        owner: owner.to_string(),
                        created_at: crate::authx::now_epoch(),
                        site: Some(site.to_string()),
                        kind: BucketKind::Lake,
                        slot: BucketSlot::Live,
                        quota_bytes: quota.unwrap_or(0),
                    };
                    cfg.storage.buckets.push(entry.clone());
                    match crate::store::persist_or_revert(state, &mut cfg, |c| {
                        c.storage.buckets.retain(|b| b.full_name != entry.full_name);
                    }) {
                        Ok(()) => Locked::Registered { entry, quota },
                        Err(e) => Locked::Refused(anyhow!("persisting the lake entry: {e}")),
                    }
                }
                // The refusal travels as its TYPE (LakeRefusal) so the API
                // maps it by downcast, never by message substrings.
                Err(e) => Locked::Refused(anyhow::Error::new(e)),
            }
        }
    };
    match locked {
        Locked::Existing(e) => {
            // Our bucket lost the race: release it — UNLESS both racers
            // drew the same 24-bit salt (then this name IS the winner's
            // registered bucket; r1 review finding 6).
            if e.full_name != full_name {
                let _ = garage(
                    env,
                    &cfg0,
                    &format!(
                        "bucket delete --yes {}",
                        crate::providers::vps::shq(&full_name)
                    ),
                )
                .await;
            }
            Ok((LakeInfo::of(&e), false))
        }
        Locked::Refused(e) => {
            // The box refused (ac216): the bucket we created is released.
            let _ = garage(
                env,
                &cfg0,
                &format!(
                    "bucket delete --yes {}",
                    crate::providers::vps::shq(&full_name)
                ),
            )
            .await;
            Err(e)
        }
        Locked::Registered { entry, quota } => {
            // ac241: the explicit no-quota marker skips the Garage hard
            // quota; every other lake gets one.
            if let Some(quota_bytes) = quota {
                if let Err(e) = garage(
                    env,
                    &cfg0,
                    &format!(
                        "bucket set-quotas {} --max-size {quota_bytes} --max-objects none",
                        crate::providers::vps::shq(&full_name)
                    ),
                )
                .await
                {
                    // The registry is the truth: revert the entry (memory
                    // == disk). The raw Garage stderr never reaches the
                    // client (r1 finding 4) — it stays in the log.
                    tracing::warn!("enable_lake: applying the quota on {full_name}: {e:#}");
                    // The bucket is released ONLY if the removal persisted:
                    // a failed persist leaves disk holding the row, and a
                    // registered lake must never point at a deleted bucket
                    // (r1 finding 7).
                    let removal_persisted = {
                        let mut cfg = state.cfg.write().expect("lock config");
                        cfg.storage.buckets.retain(|b| b.full_name != full_name);
                        crate::store::persist_or_revert(state, &mut cfg, |c| {
                            c.storage.buckets.push(entry.clone());
                        })
                        .is_ok()
                    };
                    if removal_persisted {
                        let _ = garage(
                            env,
                            &cfg0,
                            &format!(
                                "bucket delete --yes {}",
                                crate::providers::vps::shq(&full_name)
                            ),
                        )
                        .await;
                    }
                    return Err(anyhow!("internal error: the lake quota could not be applied"));
                }
            }
            tracing::info!("lake enabled for {owner}/{site}");
            Ok((LakeInfo::of(&entry), true))
        }
    }
}

// ---------- ac240: re-clamp the lakes after a profile change ----------

/// ac240 (pure): the re-clamp plan of an owner's lakes against the CURRENT
/// box — (bucket full name, new quota) pairs, empty when the owner is
/// exempt (admin, box-less profile — ac241, the ledger's own exemptions)
/// or no cap changes. Pure over one snapshot; the registry update runs
/// under the caller's config WRITE lock, the Garage re-apply after the
/// guard is dropped.
/// r3 (bug review MED): the caller passes the CURRENT Garage usage per
/// bucket name (lake_usage_snapshot, one `bucket info` pass read BEFORE
/// the lock) — a cap never cuts below current usage (spec ac239: the
/// data stays, writes keep working), and a computed 0-byte cap is
/// REFUSED (the lake keeps its cap; `--max-size 0` is not a clamp, it
/// collides with the "no quota" marker). The next profile edit retries.
pub fn plan_reclamp_lakes(
    cfg: &Config,
    owner: &str,
    usage: &std::collections::BTreeMap<String, u64>,
) -> Vec<(String, u64)> {
    let user = cfg.auth.users.iter().find(|u| u.name == owner);
    if user.map(|u| u.role == "admin").unwrap_or(false) {
        return Vec::new();
    }
    let Some(box_bytes) = user.and_then(|u| crate::store::effective_storage_quota_bytes(cfg, u))
    else {
        return Vec::new();
    };
    let rows: Vec<(String, i64, u64)> = cfg
        .storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner && b.kind != BucketKind::Plain)
        .map(|b| (b.full_name.clone(), b.created_at, b.quota_bytes))
        .collect();
    let caps = crate::lake::reclamp_lakes(
        rows.iter()
            .map(|(name, created_at, quota)| {
                (*created_at, *quota, usage.get(name).copied().unwrap_or(0))
            })
            .collect(),
        box_bytes,
    );
    rows.into_iter()
        .zip(caps)
        // A 0-byte cap is never applied: the shrink of THAT lake is
        // refused (its data and cap stay, the next edit retries).
        .filter(|((_, _, old), new)| old != new && *new > 0)
        .map(|((name, _, _), new)| (name, new))
        .collect()
}

/// r3 (bug review MED, ac240): current Garage usage (bytes) per bucket
/// name — ONE `bucket info` SSH pass, read BEFORE the config write lock
/// (no SSH under a std lock). Empty when the registry holds no lake at
/// all (no SSH pass) or when usage is unreadable (best effort — answers
/// 0, the pre-r3 behavior).
pub async fn lake_usage_snapshot(
    state: &AppState,
) -> std::collections::BTreeMap<String, u64> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.storage.buckets.iter().any(|b| b.kind != BucketKind::Plain) {
        return std::collections::BTreeMap::new();
    }
    buckets_usage(&cfg).await.unwrap_or_default()
}

/// ac240: apply the plan to the REGISTRY under the caller's config WRITE
/// lock (persist-or-revert, memory == disk) and return the pairs to
/// re-apply on Garage AFTER the guard is dropped (no await under a std
/// lock). A failed persist reverts the caps and answers an empty plan.
/// r3: the caller passes the usage snapshot the plan was computed from.
pub fn reclamp_lakes_under_lock(
    state: &AppState,
    cfg: &mut Config,
    owner: &str,
    usage: &std::collections::BTreeMap<String, u64>,
) -> Vec<(String, u64)> {
    let plan = plan_reclamp_lakes(cfg, owner, usage);
    if plan.is_empty() {
        return plan;
    }
    let old: Vec<(String, u64)> = plan
        .iter()
        .filter_map(|(name, _)| {
            cfg.storage
                .buckets
                .iter()
                .find(|b| &b.full_name == name)
                .map(|b| (name.clone(), b.quota_bytes))
        })
        .collect();
    for (name, quota) in &plan {
        if let Some(b) = cfg
            .storage
            .buckets
            .iter_mut()
            .find(|b| &b.full_name == name)
        {
            b.quota_bytes = *quota;
        }
    }
    if crate::store::persist_or_revert(state, cfg, |c| {
        for (name, quota) in &old {
            if let Some(b) = c
                .storage
                .buckets
                .iter_mut()
                .find(|b| &b.full_name == name)
            {
                b.quota_bytes = *quota;
            }
        }
    })
    .is_err()
    {
        tracing::warn!("ac240: persisting the re-clamped lake caps of {owner} failed — registry unchanged");
        return Vec::new();
    }
    plan
}

/// ac240: re-apply the re-clamped caps to Garage live (set-quotas). Best
/// effort — the registry is the truth, a failed re-apply is logged and the
/// next profile edit retries it.
pub async fn apply_lake_quotas(state: &AppState, plan: &[(String, u64)]) {
    if plan.is_empty() {
        return;
    }
    let cfg = state.cfg.read().expect("lock config").clone();
    let Ok(env) = storage_env(&cfg) else {
        return;
    };
    for (full_name, quota_bytes) in plan {
        if let Err(e) = garage(
            &env,
            &cfg,
            &format!(
                "bucket set-quotas {} --max-size {quota_bytes} --max-objects none",
                crate::providers::vps::shq(full_name)
            ),
        )
        .await
        {
            tracing::warn!("ac240: re-applying the quota on {full_name}: {e:#}");
        }
    }
}


/// A user's buckets (all when `None`), read from the registry. E5 (#19, r1
/// review finding 3): PLAIN buckets only — lakes are a separate registry
/// class with their own surface; listing them here would dress them as
/// ordinary buckets (wrong quota, deletable-looking) while `delete_bucket`
/// refuses them.
pub fn list_buckets(cfg: &Config, owner: Option<&str>) -> Vec<BucketEntry> {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| b.kind == BucketKind::Plain && owner.map_or(true, |o| b.owner == o))
        .cloned()
        .collect()
}

/// Links (or unlinks) a bucket to a site/app (F3, ADR-0015): registry +
/// grant/deny of the per-app key on the garage side. `site = None` unlinks AND
/// revokes the per-app key's access (explicit deny).
/// #34 — Guardrail (incident 2026-11-01): moving or unlinking a bucket
/// of a LIVE app breaks its storage — its S3 key is denied in passing and
/// its container writes into the void. Pure decision matrix,
/// unit-tested; moving a dangling link (site deleted)
/// stays free: that is the reconciliation.
pub fn bucket_move_requires_force(
    old_site: Option<&str>,
    new_site: Option<&str>,
    old_site_live: bool,
) -> bool {
    if old_site == new_site {
        return false; // identical re-link: safe no-op
    }
    old_site.is_some() && old_site_live
}

pub async fn link_bucket_site(
    state: &AppState,
    owner: &str,
    name: &str,
    site: Option<&str>,
    force: bool,
) -> Result<BucketEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    if let Some(s) = site {
        crate::domain::validate_name(s)?;
    }
    // SEC-99 (#99): buckets are looked up by (owner, name), never by a
    // derived full_name — pre-SEC-99 buckets wear the `-` join, new ones
    // the `.` join; the registry pair is the identity either way.
    // E5 (#19, ac236): lake buckets are a separate registry class — the
    // plain-bucket link path never touches them (identity is the row).
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name && b.kind == BucketKind::Plain)
        .cloned()
    else {
        return Err(anyhow!("bucket not found"));
    };
    if entry.owner != owner {
        return Err(anyhow!("access denied: bucket of another user"));
    }
    let full_name = entry.full_name.clone();
    let old_site = entry.site.clone();
    // #34 — an agent that "borrows" an already-linked bucket breaks the
    // owning app without noticing: refusal without explicit force.
    let old_live = match old_site.as_deref() {
        Some(old) if old != site.unwrap_or("") => crate::providers::vps::site_meta(env, owner, old)
            .await
            .ok()
            .flatten()
            .is_some(),
        _ => false,
    };
    if !force && bucket_move_requires_force(old_site.as_deref(), site, old_live) {
        let old = old_site.unwrap_or_default();
        return Err(anyhow!(
            "this bucket is linked to the app \"{old}\" — pass force:true to move it (app \"{old}\" loses its S3 access)"
        ));
    }
    // Revoke the old link (explicit deny: the old site's per-app key
    // must no longer open this bucket).
    if let Some(old) = old_site.as_deref() {
        if old != site.unwrap_or("") {
            if let Some(k) = cfg0
                .storage
                .app_keys
                .iter()
                .find(|k| k.owner == owner && k.site == old)
            {
                // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
                let _ = garage_cred(
                    env,
                    &cfg0,
                    &format!("bucket deny --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
                    &k.access_key,
                )
                .await;
            }
        }
    }
    // PR #69 round-2 fix (R1/N1): re-link the bucket under the WRITE lock,
    // RE-validated after the slow Garage steps (which run WITHOUT the lock);
    // a failed disk write reverts the in-memory link (memory == disk).
    let entry = {
        let mut cfg = state.cfg.write().expect("lock config");
        let b = match cfg
            .storage
            .buckets
            .iter_mut()
            .find(|b| b.full_name == full_name)
        {
            Some(b) => b,
            None => return Err(anyhow!("bucket not found")),
        };
        let old_link = b.site.clone();
        b.site = site.map(str::to_string);
        let entry = b.clone();
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            if let Some(b) = c.storage.buckets.iter_mut().find(|b| b.full_name == full_name) {
                b.site = old_link;
            }
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
        entry
    };
    // New link: grant the per-app key if it already exists (otherwise
    // it will be at its creation).
    if let Some(s) = site {
        let _ = allow_app_key_on_bucket(state, owner, s, &full_name).await;
    }
    Ok(entry)
}

/// Deletes a bucket: the store first (data), then the registry.
/// If the bucket has already disappeared from the store, the entry is purged
/// anyway (reconciliation) — deletion stays idempotent.
pub async fn delete_bucket(state: &AppState, owner: &str, name: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    // SEC-99 (#99): lookup by (owner, name) — see link_bucket_site.
    // E5 (#19, ac236): lakes are out of the plain delete path (their
    // gated delete is delete_lake, increment 4) — identity is the row.
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name && b.kind == BucketKind::Plain)
        .cloned()
    else {
        return Err(anyhow!("bucket not found"));
    };
    if entry.owner != owner {
        return Err(anyhow!("access denied: bucket of another user"));
    }
    let full_name = entry.full_name.clone();
    garage(
        env,
        &cfg0,
        &format!(
            "bucket delete --yes {}",
            crate::providers::vps::shq(&full_name)
        ),
    )
    .await?;
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage delete, which runs WITHOUT the lock); a failed
    // disk write restores the in-memory entry (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage.buckets.retain(|b| b.full_name != full_name);
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.buckets.push(entry);
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PR #73 round-2 redteam LOW race: the conditional-rollback predicate
    /// keeps the WINNER's key when a loser rolls back.
    #[test]
    fn app_key_is_matches_only_the_minted_key() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        let mk = |ak: &str| crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: ak.into(),
            secret_key: None,
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        };
        // loser minted GK_loser first, then the winner minted GK_winner for
        // the same (owner, site) after the loser's 409
        cfg.storage.app_keys.push(mk("GK_loser"));
        cfg.storage.app_keys.retain(|k| k.access_key != "GK_loser"); // loser rolled back conditionally
        cfg.storage.app_keys.push(mk("GK_winner"));
        assert!(!app_key_is(&cfg, "mia", "todo", "GK_loser"), "loser's key is gone");
        assert!(app_key_is(&cfg, "mia", "todo", "GK_winner"), "winner's key survives the loser's rollback");
        assert!(!app_key_is(&cfg, "mia", "todo", "GK_other"));
        assert!(!app_key_is(&cfg, "admin", "todo", "GK_winner"), "owner-scoped");
        assert!(!app_key_is(&cfg, "mia", "other", "GK_winner"), "site-scoped");
    }

    /// BUG-89 (#89): the read-only resolver — off / no key / no secret / ok.
    #[test]
    fn existing_app_s3_env_is_read_only_and_fails_on_a_missing_secret() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK_mia".into(),
            secret_key: None,
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        });
        assert!(existing_app_s3_env(&cfg, "mia", "todo").unwrap().is_none(), "storage off");
        cfg.default_environment = "v".into();
        cfg.environments.insert("v".into(), serde_yaml::from_str("type: vps\nhost: 127.0.0.1\n").unwrap());
        cfg.storage.garage_config = Some("/x/garage.toml".into());
        assert!(existing_app_s3_env(&cfg, "mia", "other").unwrap().is_none(), "no key for the site");
        assert!(existing_app_s3_env(&cfg, "admin", "todo").unwrap().is_none(), "no key for the owner");
        assert!(existing_app_s3_env(&cfg, "mia", "todo").is_err(), "key without a secret");
        cfg.storage.app_keys[0].secret_key = Some("sec".into());
        let env = existing_app_s3_env(&cfg, "mia", "todo").unwrap().unwrap();
        assert!(env.contains(&("S3_ACCESS_KEY".into(), "GK_mia".into())));
        assert!(env.contains(&("S3_SECRET_KEY".into(), "sec".into())));
        assert_eq!(cfg.storage.app_keys.len(), 1);
    }

    /// E5 (#19, ac236): S3_BUCKET is injected ONLY from a plain bucket —
    /// a lake linked to the same site never leaks into the plain S3
    /// contract (the lake travels as LAKE_BUCKET from increment 2 on).
    #[test]
    fn s3_bucket_env_comes_only_from_a_plain_bucket() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.default_environment = "v".into();
        cfg.environments.insert("v".into(), serde_yaml::from_str("type: vps\nhost: 127.0.0.1\n").unwrap());
        cfg.storage.garage_config = Some("/x/garage.toml".into());
        let key = crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK_mia".into(),
            secret_key: Some("sec".into()),
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        };
        // A lake bucket alone linked to the site: NO S3_BUCKET pair.
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lake.mia.todo.a1b2c3".into(),
            name: "todo".into(),
            owner: "mia".into(),
            created_at: 1,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::Lake,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 8 * 1024 * 1024,
        });
        let env = s3_env_pairs(&cfg, &key).unwrap();
        assert!(
            !env.iter().any(|(k, _)| k == "S3_BUCKET"),
            "a lake bucket must never become S3_BUCKET: {env:?}"
        );
        // A plain bucket linked to the same site: S3_BUCKET = the plain one.
        cfg.storage.buckets.insert(
            0,
            crate::store::BucketEntry {
                full_name: "mia.data".into(),
                name: "data".into(),
                owner: "mia".into(),
                created_at: 0,
                site: Some("todo".into()),
                kind: crate::store::BucketKind::Plain,
                slot: crate::store::BucketSlot::Live,
                quota_bytes: 0,
            },
        );
        let env = s3_env_pairs(&cfg, &key).unwrap();
        assert!(
            env.iter().any(|(k, v)| k == "S3_BUCKET" && v == "mia.data"),
            "the plain bucket is the S3_BUCKET: {env:?}"
        );
    }

    #[test]
    fn app_key_names_are_deterministic_dnn_safe_and_unambiguous() {
        assert_eq!(app_key_name("clement", "todo"), "oi-app-clement.todo");
        // SEC-99 (#99, ac199): two accounts whose `-` joins collide get
        // DISTINCT garage key aliases (and can never grant through or
        // revoke each other's key).
        assert_ne!(app_key_name("mia", "blog-x"), app_key_name("mia-blog", "x"));
        // owner/site are validated DNS-safe before the call: a hostile name
        // cannot inject garage CLI arguments.
        assert!(crate::domain::validate_name("bad name").is_err());
        assert!(crate::domain::validate_name("../x").is_err());
    }

    #[test]
    fn legacy_config_without_app_keys_deserializes() {
        // F3: pre-existing configs (without app_keys) stay readable.
        let cfg: crate::store::Config =
            serde_yaml::from_str(include_str!("../config.yaml.example")).unwrap();
        assert!(cfg.storage.app_keys.is_empty());
    }

    #[test]
    fn legacy_bucket_entry_without_site_deserializes() {
        // F3: a pre-F3 bucket has no site field -> None (managed
        // by the master key only).
        let e: crate::store::BucketEntry = serde_yaml::from_str(
            "full_name: clement-todo-data\nname: todo-data\nowner: clement\ncreated_at: 1\n",
        )
        .unwrap();
        assert_eq!(e.site, None);
    }

    /// #34 — guardrail matrix: only moving/unlinking a bucket linked
    /// to a LIVE app requires force. Identical re-link and
    /// dangling link (site deleted) pass freely (reconciliation).
    #[test]
    fn bucket_move_requires_force_matrix() {
        // Identical re-link: never any force.
        assert!(!bucket_move_requires_force(Some("todo"), Some("todo"), true));
        assert!(!bucket_move_requires_force(None, None, false));
        // Moving/unlinking from a live app: force required.
        assert!(bucket_move_requires_force(Some("todo"), Some("autre"), true));
        assert!(bucket_move_requires_force(Some("todo"), None, true));
        // Dangling link (site deleted): free reconciliation.
        assert!(!bucket_move_requires_force(Some("mort"), Some("todo"), false));
        assert!(!bucket_move_requires_force(Some("mort"), None, false));
        // Never-linked bucket: free.
        assert!(!bucket_move_requires_force(None, Some("todo"), false));
    }

    #[test]
    fn bucket_names_validated() {
        assert!(validate_bucket_name("todo-data").is_ok());
        assert!(validate_bucket_name("ab").is_err(), "too short");
        assert!(validate_bucket_name("a-b-c").is_ok());
        assert!(validate_bucket_name("UPPER").is_err(), "lowercase only");
        assert!(validate_bucket_name("-abc").is_err(), "leading dash");
        assert!(validate_bucket_name("abc-").is_err(), "trailing dash");
        assert!(validate_bucket_name("a b").is_err(), "no space");
        assert!(validate_bucket_name(&"x".repeat(41)).is_err(), "too long");
        assert!(validate_bucket_name("../etc").is_err(), "no traversal");
    }

    #[test]
    fn human_sizes_parsed() {
        assert_eq!(parse_human_size("Size:            0 B (0 B)"), 0);
        assert_eq!(parse_human_size("Size:            1.2 kB (1.2 kB)"), 1200);
        assert_eq!(parse_human_size("Size:            12.3 MB (12.9 MB)"), 12_300_000);
        assert_eq!(parse_human_size("Size:            2.0 GB (2.1 GB)"), 2_000_000_000);
    }

    /// E5 (#19, r1 review finding 5): with a PREVIEW key present for the
    /// same (owner, site), every live lookup selects the LIVE key — the
    /// preview key is never handed out as the live S3 contract — and each
    /// key's env pairs its OWN lake bucket (never the other slot's).
    #[test]
    fn live_lookups_select_the_live_key_when_a_preview_key_exists() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.default_environment = "v".into();
        cfg.environments.insert("v".into(), serde_yaml::from_str("type: vps\nhost: 127.0.0.1\n").unwrap());
        cfg.storage.garage_config = Some("/x/garage.toml".into());
        let live_key = crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK_live".into(),
            secret_key: Some("sec_live".into()),
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        };
        let pv_key = crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "oi-pv-mia.todo".into(),
            secret_key: Some("sec_pv".into()),
            created_at: 1,
            slot: crate::store::BucketSlot::Preview,
        };
        // The preview key is registered FIRST: a (owner, site)-only
        // lookup would hand it out as the live one.
        cfg.storage.app_keys.push(pv_key.clone());
        cfg.storage.app_keys.push(live_key.clone());
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lake.mia.todo.a1b2c3".into(),
            name: "todo".into(),
            owner: "mia".into(),
            created_at: 0,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::Lake,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 8 * 1024 * 1024,
        });
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lakepv.mia.todo.a1b2c3".into(),
            name: "todo-pv".into(),
            owner: "mia".into(),
            created_at: 1,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::LakePv,
            slot: crate::store::BucketSlot::Preview,
            quota_bytes: 8 * 1024 * 1024,
        });
        // The live env: the LIVE key and the LIVE lake bucket.
        let env = existing_app_s3_env(&cfg, "mia", "todo").unwrap().unwrap();
        assert!(
            env.contains(&("S3_ACCESS_KEY".into(), "GK_live".into())),
            "the live key is selected even with a preview key present: {env:?}"
        );
        assert!(
            env.contains(&("LAKE_BUCKET".into(), "lake.mia.todo.a1b2c3".into())),
            "the live env exposes the LIVE lake: {env:?}"
        );
        // The preview env: the PREVIEW key and the PREVIEW lake bucket.
        let pv_env = s3_env_pairs(&cfg, &pv_key).unwrap();
        assert!(pv_env.contains(&("S3_ACCESS_KEY".into(), "oi-pv-mia.todo".into())));
        assert!(pv_env.contains(&("LAKE_BUCKET".into(), "lakepv.mia.todo.a1b2c3".into())));
        assert!(!pv_env.contains(&("LAKE_BUCKET".into(), "lake.mia.todo.a1b2c3".into())));
    }

    /// E5 (#19, r1 review findings 2/3): lakes are invisible to every
    /// plain-bucket count and list — they never consume a
    /// `max_buckets_per_user` slot and never surface on the plain-bucket
    /// UI/API (a lake dressed as a plain bucket would show a wrong quota
    /// and a delete that can only 404).
    #[test]
    fn lakes_stay_out_of_the_plain_bucket_counts_and_lists() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "mia.data".into(),
            name: "data".into(),
            owner: "mia".into(),
            created_at: 0,
            site: None,
            kind: crate::store::BucketKind::Plain,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 0,
        });
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lake.mia.todo.a1b2c3".into(),
            name: "todo".into(),
            owner: "mia".into(),
            created_at: 1,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::Lake,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 8 * 1024 * 1024,
        });
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lakepv.mia.todo.a1b2c3".into(),
            name: "todo-pv".into(),
            owner: "mia".into(),
            created_at: 2,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::LakePv,
            slot: crate::store::BucketSlot::Preview,
            quota_bytes: 8 * 1024 * 1024,
        });
        assert_eq!(plain_bucket_count(&cfg, "mia"), 1, "lakes never consume a plain-bucket slot");
        assert_eq!(plain_bucket_count(&cfg, "other"), 0);
        let listed = list_buckets(&cfg, Some("mia"));
        assert_eq!(listed.len(), 1, "list_buckets surfaces plain buckets only");
        assert_eq!(listed[0].full_name, "mia.data");
        assert!(
            list_buckets(&cfg, None).iter().all(|b| b.kind == crate::store::BucketKind::Plain),
            "the admin (owner=None) list stays plain-only too"
        );
    }

    /// ac240 wiring (r2 reviews), PURE level: the plan re-clamps the
    /// owner's lakes to the CURRENT box in created_at order — admins and
    /// box-less profiles answer an empty plan (no Garage call), and a
    /// growth changes nothing (min never raises a quota).
    #[test]
    fn plan_reclamp_lakes_follows_the_profile_shrink() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.auth.users.push(crate::authx::AuthUser {
            name: "mia".into(),
            user_id: Some(crate::userid::UserId::mint()),
            email: None,
            role: "user".into(),
            password_hash: None,
            tokens: vec![],
            token_hash: None,
            reset_token_hash: None,
            mcp_login_hash: None,
            max_sites: None,
            profile: Some("p".into()),
            totp_secret: None,
            totp_pending_secret: None,
            totp_recovery: vec![],
            required_totp: false,
            must_change_password: false,
            totp_last_counter: None,
            totp_step_up: false,
            invited_by: None,
            default_public: false,
        });
        cfg.auth.profiles.push(crate::store::Profile {
            name: "p".into(),
            max_sites_static: None,
            max_apps: None,
            // The profile SHRANK: 50 -> 10 MB.
            storage_mb: Some(10),
            max_secrets: None,
        });
        let mb = |n: u64| n * 1024 * 1024;
        let lake = |full: &str, quota: u64, created: i64| crate::store::BucketEntry {
            full_name: full.into(),
            name: "todo".into(),
            owner: "mia".into(),
            created_at: created,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::Lake,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: quota,
        };
        cfg.storage.buckets.push(lake("lake.mia.todo.aaa", mb(30), 1));
        cfg.storage
            .buckets
            .push(crate::store::BucketEntry { full_name: "lakepv.mia.todo.bbb".into(), kind: crate::store::BucketKind::LakePv, slot: crate::store::BucketSlot::Preview, quota_bytes: mb(10), ..lake("x", 0, 2) });
        // Older lake 30 MB + younger preview lake 10 MB against a 10 MB box:
        // the oldest keeps 10 MB; the youngest would clamp to 0 — a 0-byte
        // cap is REFUSED (r3: that lake keeps its cap, never applied).
        let no_usage = std::collections::BTreeMap::new();
        assert_eq!(
            plan_reclamp_lakes(&cfg, "mia", &no_usage),
            vec![("lake.mia.todo.aaa".to_string(), mb(10))],
            "the shrink re-clamps in created_at order; a 0-byte cap is refused"
        );
        // r3 (bug review MED): a cap never cuts below current usage — the
        // youngest lake holding 5 MB keeps at least its 5 MB even after
        // the oldest lake's clamp exhausted the budget.
        let mut usage = std::collections::BTreeMap::new();
        usage.insert("lakepv.mia.todo.bbb".to_string(), mb(5));
        assert_eq!(
            plan_reclamp_lakes(&cfg, "mia", &usage),
            vec![
                ("lake.mia.todo.aaa".to_string(), mb(10)),
                ("lakepv.mia.todo.bbb".to_string(), mb(5))
            ],
            "a cap never cuts below current usage"
        );
        // A growth (box 100 MB) changes nothing: min never raises a quota.
        cfg.auth.profiles.iter_mut().find(|p| p.name == "p").unwrap().storage_mb = Some(100);
        assert!(plan_reclamp_lakes(&cfg, "mia", &no_usage).is_empty(), "growth changes no cap");
        // Admins are exempt (ac241): empty plan, no Garage call.
        cfg.auth.users[0].role = "admin".into();
        assert!(plan_reclamp_lakes(&cfg, "mia", &no_usage).is_empty(), "admins hold no-quota lakes");
        // Box-less profile: nothing to enforce.
        cfg.auth.users[0].role = "user".into();
        cfg.auth.profiles.iter_mut().find(|p| p.name == "p").unwrap().storage_mb = None;
        assert!(plan_reclamp_lakes(&cfg, "mia", &no_usage).is_empty(), "no box, no clamp");
    }

    /// r2 reviews (both), findings 1/4: the preview env is the PREVIEW
    /// key's `s3_env_pairs` — the PREVIEW lake as LAKE_BUCKET, the linked
    /// plain bucket KEPT as S3_BUCKET, and never the live key or live
    /// lake. The read-only resolver (rollout path) follows the same
    /// contract and NEVER falls back to the live env.
    #[test]
    fn preview_env_carries_the_preview_lake_and_keeps_the_plain_bucket() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.default_environment = "v".into();
        cfg.environments.insert("v".into(), serde_yaml::from_str("type: vps\nhost: 127.0.0.1\n").unwrap());
        cfg.storage.garage_config = Some("/x/garage.toml".into());
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK_live".into(),
            secret_key: Some("sec_live".into()),
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        });
        let pv_key = crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "oi-pv-mia.todo".into(),
            secret_key: Some("sec_pv".into()),
            created_at: 1,
            slot: crate::store::BucketSlot::Preview,
        };
        let bucket = |full: &str, kind: crate::store::BucketKind, slot: crate::store::BucketSlot| crate::store::BucketEntry {
            full_name: full.into(),
            name: "todo".into(),
            owner: "mia".into(),
            created_at: 0,
            site: Some("todo".into()),
            kind,
            slot,
            quota_bytes: 0,
        };
        cfg.storage.buckets.push(bucket("mia.data", crate::store::BucketKind::Plain, crate::store::BucketSlot::Live));
        cfg.storage.buckets.push(bucket("lake.mia.todo.a1b2c3", crate::store::BucketKind::Lake, crate::store::BucketSlot::Live));
        cfg.storage.buckets.push(bucket("lakepv.mia.todo.a1b2c3", crate::store::BucketKind::LakePv, crate::store::BucketSlot::Preview));
        // The FIRST preview deploy sees the lakepv row (fresh snapshot):
        // the preview env already carries LAKE_BUCKET.
        let env = s3_env_pairs(&cfg, &pv_key).unwrap();
        assert!(env.contains(&("S3_ACCESS_KEY".into(), "oi-pv-mia.todo".into())), "{env:?}");
        assert!(env.contains(&("S3_SECRET_KEY".into(), "sec_pv".into())), "{env:?}");
        assert!(env.contains(&("LAKE_BUCKET".into(), "lakepv.mia.todo.a1b2c3".into())), "the preview lake is the LAKE_BUCKET: {env:?}");
        assert!(env.contains(&("S3_BUCKET".into(), "mia.data".into())), "a linked plain bucket keeps its S3_BUCKET: {env:?}");
        assert!(
            !env.iter().any(|(_, v)| v == "lake.mia.todo.a1b2c3" || v == "GK_live" || v == "sec_live"),
            "the live lake and the live key never appear in the preview env: {env:?}"
        );
        // The read-only resolver answers the same contract.
        cfg.storage.app_keys.push(pv_key.clone());
        let ro = existing_preview_app_s3_env(&cfg, "mia", "todo").unwrap().unwrap();
        assert!(ro.contains(&("LAKE_BUCKET".into(), "lakepv.mia.todo.a1b2c3".into())));
        // No preview key: Ok(None) — NEVER the live env.
        cfg.storage.app_keys.retain(|k| k.slot != crate::store::BucketSlot::Preview);
        assert!(existing_preview_app_s3_env(&cfg, "mia", "todo").unwrap().is_none());
        // A preview key without a stored secret: Err (fail closed).
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry { secret_key: None, ..pv_key });
        assert!(existing_preview_app_s3_env(&cfg, "mia", "todo").is_err());
    }

    /// r2 reviews: the preview key alias is its own — deterministic,
    /// distinct from the live alias and unambiguous across accounts.
    #[test]
    fn preview_key_name_is_deterministic_and_distinct_from_live() {
        assert_eq!(preview_app_key_name("clement", "todo"), "oi-pv-clement.todo");
        assert_ne!(preview_app_key_name("mia", "todo"), app_key_name("mia", "todo"));
        assert_ne!(preview_app_key_name("mia", "blog-x"), preview_app_key_name("mia-blog", "x"));
    }

    /// r4 (bug review findings 1/3, ac220): the rename carries the
    /// LIVE-slot buckets only — the site's live key is never granted on
    /// the preview lake (ac212/T4) — and the preview-slot bucket is
    /// SWEPT, not carried: the preview lake never travels, the rename
    /// deletes it (bucket + registry row, like discard_preview_lake —
    /// r5 bug review MED: an unlinked row would leak its quota forever)
    /// and the next preview of the new name lazily creates a fresh one.
    #[test]
    fn rename_split_carries_live_slots_and_sweeps_the_preview_lake() {
        let bucket = |full: &str, kind: crate::store::BucketKind, slot: crate::store::BucketSlot, owner: &str, site: Option<&str>| crate::store::BucketEntry {
            full_name: full.into(),
            name: "b".into(),
            owner: owner.into(),
            created_at: 0,
            site: site.map(str::to_string),
            kind,
            slot,
            quota_bytes: 0,
        };
        let buckets = vec![
            bucket("mia.data", crate::store::BucketKind::Plain, crate::store::BucketSlot::Live, "mia", Some("todo")),
            bucket("lake.mia.todo.aaa", crate::store::BucketKind::Lake, crate::store::BucketSlot::Live, "mia", Some("todo")),
            bucket("lakepv.mia.todo.bbb", crate::store::BucketKind::LakePv, crate::store::BucketSlot::Preview, "mia", Some("todo")),
            // Another owner's bucket linked to a same-named site: not ours.
            bucket("ben.data", crate::store::BucketKind::Plain, crate::store::BucketSlot::Live, "ben", Some("todo")),
            // An unlinked bucket of the owner: not part of the site.
            bucket("mia.old", crate::store::BucketKind::Plain, crate::store::BucketSlot::Live, "mia", None),
        ];
        let (carried, swept) = rename_bucket_split(&buckets, "mia", "todo");
        assert_eq!(
            carried,
            vec!["mia.data".to_string(), "lake.mia.todo.aaa".to_string()],
            "the live-slot buckets (plain + live lake) travel and take the grant"
        );
        assert_eq!(
            swept,
            vec!["lakepv.mia.todo.bbb".to_string()],
            "the preview lake is swept by the rename (bucket deleted, row purged), never granted the live key"
        );
        // A site without a preview lake: everything carried, nothing swept.
        let (carried, swept) = rename_bucket_split(&buckets[..2], "mia", "todo");
        assert_eq!(carried.len(), 2);
        assert!(swept.is_empty());
    }

    /// r4 (bug review MED): the preview key's plain-bucket grant list —
    /// the site's linked PLAIN buckets ONLY (the preview env carries
    /// S3_BUCKET for each of them, so each must be granted at mint time).
    #[test]
    fn plain_linked_buckets_lists_only_the_sites_linked_plain_buckets() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        let bucket = |full: &str, kind: crate::store::BucketKind, owner: &str, site: Option<&str>| crate::store::BucketEntry {
            full_name: full.into(),
            name: "b".into(),
            owner: owner.into(),
            created_at: 0,
            site: site.map(str::to_string),
            kind,
            slot: if kind == crate::store::BucketKind::LakePv { crate::store::BucketSlot::Preview } else { crate::store::BucketSlot::Live },
            quota_bytes: 0,
        };
        cfg.storage.buckets.push(bucket("mia.data", crate::store::BucketKind::Plain, "mia", Some("todo")));
        cfg.storage.buckets.push(bucket("mia.other", crate::store::BucketKind::Plain, "mia", Some("blog")));
        cfg.storage.buckets.push(bucket("mia.free", crate::store::BucketKind::Plain, "mia", None));
        cfg.storage.buckets.push(bucket("lake.mia.todo.aaa", crate::store::BucketKind::Lake, "mia", Some("todo")));
        cfg.storage.buckets.push(bucket("lakepv.mia.todo.bbb", crate::store::BucketKind::LakePv, "mia", Some("todo")));
        cfg.storage.buckets.push(bucket("ben.data", crate::store::BucketKind::Plain, "ben", Some("todo")));
        assert_eq!(
            plain_linked_buckets(&cfg, "mia", "todo"),
            vec!["mia.data".to_string()],
            "only the site's linked plain buckets — never lakes, previews, other sites or owners"
        );
        assert!(plain_linked_buckets(&cfg, "mia", "nope").is_empty());
        assert_eq!(plain_linked_buckets(&cfg, "ben", "todo"), vec!["ben.data".to_string()]);
    }
}

/// Actual usage (bytes) of EVERY bucket in the registry — a single SSH
/// pass over the garage CLI (bucket info per bucket). Garage sizes are in
/// decimal units: "12.3 MB" = 12.3e6 bytes.
pub async fn buckets_usage(cfg: &Config) -> Result<std::collections::BTreeMap<String, u64>> {
    use std::collections::BTreeMap;
    let env = storage_env(cfg)?;
    if cfg.storage.buckets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let names: Vec<String> = cfg
        .storage
        .buckets
        .iter()
        .map(|b| b.full_name.clone())
        .collect();
    let script = names
        .iter()
        .map(|n| {
            format!(
                "{b} -c {c} bucket info {q} 2>/dev/null | grep '^Size:' | head -1",
                b = crate::providers::vps::shq(cfg.storage.garage_bin.as_str()),
                c = crate::providers::vps::shq(cfg.storage.garage_config.as_deref().unwrap_or_default()),
                q = crate::providers::vps::shq(n)
            )
        })
        .collect::<Vec<_>>()
        .join("; echo '---'; ");
    let out = crate::providers::vps::run_ssh(env, &script, None).await?;
    let mut map = BTreeMap::new();
    for (chunk, name) in out.split("---").zip(names.iter()) {
        map.insert(name.clone(), parse_human_size(chunk));
    }
    Ok(map)
}

/// "Size: 12.3 MB (12.9 MB)" -> 12.3e6 bytes. Garage displays
/// carry the decimal value then the binary one in parentheses — we only
/// keep the first value+unit pair.
pub fn parse_human_size(text: &str) -> u64 {
    let mut value = 0.0f64;
    let mut unit = 1u64;
    for tok in text.split_whitespace() {
        if tok.starts_with('(') {
            break;
        }
        if let Ok(n) = tok.parse::<f64>() {
            value = n;
            continue;
        }
        // Only real unit tokens count ("kB", "MB"...) —
        // "Size:" and other labels are ignored.
        let u = tok.strip_suffix('B').unwrap_or(tok);
        let next = match u {
            "K" | "k" => Some(1_000u64),
            "M" | "m" => Some(1_000_000),
            "G" | "g" => Some(1_000_000_000),
            "T" | "t" => Some(1_000_000_000_000),
            "" => Some(1), // « B » nu (octets)
            _ => None,
        };
        if let Some(u) = next {
            unit = u;
            break;
        }
    }
    (value * unit as f64) as u64
}

/// TOTAL storage quota of a user: max_buckets * bucket_quota_mb.
pub fn user_storage_quota(cfg: &Config) -> u64 {
    cfg.storage.max_buckets_per_user as u64 * cfg.storage.bucket_quota_mb * 1024 * 1024
}

// ---------- S3 keys per user (#14) ----------
//
// VPS standalone mode option: if storage is configured
// (storage.garage_config), EVERY app receives its owner's S3 credentials
// in its environment (S3_ENDPOINT/S3_ACCESS_KEY/S3_SECRET_KEY
// [+S3_BUCKET_NAME? no: the app lists its buckets]). Without storage
// configured, no injection — the option is OFF by default.

/// A user's S3 key (reused), created at the first app if they
/// have none. Output of `garage key create`:
///   Key ID:       GKxxxxxxxx
///   Secret key:   <hex>
pub async fn ensure_user_key(state: &AppState, owner: &str) -> Result<S3KeyEntry> {
    crate::domain::validate_name(owner)?;
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if let Some(entry) = cfg0.storage.user_keys.iter().find(|k| k.owner == owner) {
        return Ok(entry.clone());
    }
    let env = storage_env(&cfg0)?;
    let out = garage(env, &cfg0, &format!("key create {}", crate::providers::vps::shq(owner))).await?;
    let access = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key ID:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create: Key ID not found"))?
        .to_string();
    let secret = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Secret key:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create: Secret key not found"))?
        .to_string();
    let entry = S3KeyEntry {
        owner: owner.to_string(),
        access_key: access.clone(),
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
    };
    // The key is NEW: Garage scopes permissions PER BUCKET, but the
    // buckets already created by this user reference the old key. Without this
    // re-grant, a recreated key (audit, rotation) cuts S3 access for ALL
    // existing apps (seen in prod: PutObject AccessDenied).
    let owned: Vec<String> = cfg0
        .storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner)
        .map(|b| b.full_name.clone())
        .collect();
    for full_name in owned {
        // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
        garage_cred(
            env,
            &cfg0,
            &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
            &access,
        )
        .await?;
    }
    // PR #69 round-2 fix (R1/N1): register the key under the WRITE lock,
    // RE-validated after the slow Garage steps (no lock held there); a
    // failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg.storage.user_keys.iter().find(|k| k.owner == owner).cloned() {
            // a concurrent request created the key first — keep that entry
            return Ok(existing);
        }
        cfg.storage.user_keys.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.user_keys.retain(|k| k.access_key != entry.access_key);
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    tracing::info!("S3 key created for {owner}");
    Ok(entry)
}

/// Grants the user's key on their new bucket (read + write) — Garage
/// scopes keys PER BUCKET, not by prefix.
pub async fn allow_key_on_bucket(state: &AppState, owner: &str, full_name: &str) -> Result<()> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let entry = cfg
        .storage
        .user_keys
        .iter()
        .find(|k| k.owner == owner)
        .ok_or_else(|| anyhow!("S3 key missing for {owner}"))?;
    let env = storage_env(&cfg)?;
    // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
    garage_cred(
        env,
        &cfg,
        &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(full_name)),
        &entry.access_key,
    )
    .await?;
    Ok(())
}

// ---------- S3 keys PER APP (F3, audit 2026-10-30 / ADR-0015) ----------
//
// An app must only open the buckets LINKED to its site. Each app
// gets its own garage key `oi-app-<owner>-<site>`, granted read/write
// on the owner's buckets with `site == Some(site)`. The user's master key
// (user_keys) remains for management (panel, other buckets). The two
// grant paths overlap without racing:
// - key created AFTER buckets: grant on the site's existing buckets ;
// - bucket created AFTER the key: grant in create_bucket.

/// Garage name of an app's key.
/// SEC-99 (#99, ac199): `.` join — owner and site are both `[a-z0-9-]`, so
/// the `.` separator makes the name unambiguous: two accounts whose
/// (owner, site) pairs join to the same `-` string can never mint the same
/// garage key alias. Existing registry entries keep their stored access
/// keys — the alias is only derived at creation.
pub fn app_key_name(owner: &str, site: &str) -> String {
    format!("oi-app-{owner}.{site}")
}

/// An app's S3 key (reused), created at the first request.
fn parse_key_output(out: &str) -> Result<(String, String)> {
    let access = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key ID:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create: Key ID not found"))?
        .to_string();
    let secret = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Secret key:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create: Secret key not found"))?
        .to_string();
    Ok((access, secret))
}

pub async fn ensure_app_key(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Result<crate::store::AppS3KeyEntry> {
    crate::domain::validate_name(owner)?;
    crate::domain::validate_name(site)?;
    let cfg0 = state.cfg.read().expect("lock config").clone();
    // E5 (#19, r1 review finding 5): keys are addressed by (owner, site,
    // SLOT) — once a preview key exists for the same site, a (owner, site)
    // lookup could hand the preview key out as the live one.
    if let Some(entry) = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Live)
    {
        return Ok(entry.clone());
    }
    let env = storage_env(&cfg0)?;
    let out = garage(
        env,
        &cfg0,
        &format!(
            "key create {}",
            crate::providers::vps::shq(&app_key_name(owner, site))
        ),
    )
    .await?;
    let (access, secret) = parse_key_output(&out)?;
    let entry = crate::store::AppS3KeyEntry {
        owner: owner.to_string(),
        site: site.to_string(),
        access_key: access.clone(),
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
        // E5 (#19, ac236): the app's own key serves the live slot; the
        // preview key of the same (owner, site) is a separate entry.
        slot: BucketSlot::Live,
    };
    // PR #69 round-2 fix (R1/N1) + r2 sec review finding 9 (TOCTOU): the
    // key is registered under the WRITE lock, re-validated after the slow
    // Garage steps — and the GRANT LIST is computed under that same lock,
    // from the guarded config: a concurrent delete_site_lake (unlink) is
    // visible here, so the fresh key is never granted on a bucket the
    // registry no longer links to the site. The grants themselves run
    // AFTER the guard is dropped (no await under a std lock).
    // r1 finding 5 / T4: the LIVE key is granted on live-slot buckets only
    // (plain + live lake) — never on a LakePv preview bucket — and never
    // on an unlinked bucket (site = None, ac215).
    enum Locked {
        Registered(Vec<String>),
        Existing(crate::store::AppS3KeyEntry),
        PersistFailed(anyhow::Error),
    }
    let locked = {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Live)
            .cloned()
        {
            // a concurrent request created the key first — keep that entry
            Locked::Existing(existing)
        } else {
            cfg.storage.app_keys.push(entry.clone());
            match crate::store::persist_or_revert(state, &mut cfg, |c| {
                c.storage.app_keys.retain(|k| k.access_key != entry.access_key);
            }) {
                Ok(()) => {
                    // grant list computed UNDER the lock (r2 finding 9)
                    let linked: Vec<String> = cfg
                        .storage
                        .buckets
                        .iter()
                        .filter(|b| {
                            b.owner == owner
                                && b.site.as_deref() == Some(site)
                                && b.slot == BucketSlot::Live
                                && b.kind != BucketKind::LakePv
                        })
                        .map(|b| b.full_name.clone())
                        .collect();
                    Locked::Registered(linked)
                }
                Err(e) => Locked::PersistFailed(anyhow!("config persist: {e}")),
            }
        }
    };
    match locked {
        Locked::Existing(existing) => {
            // our minted Garage key lost the race — it dies with this call
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &access).await;
            Ok(existing)
        }
        Locked::PersistFailed(e) => {
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &access).await;
            Err(e)
        }
        Locked::Registered(linked) => {
            for full_name in linked {
                // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
                garage_cred(
                    env,
                    &cfg0,
                    &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
                    &access,
                )
                .await?;
            }
            tracing::info!("per-app S3 key created for {owner}/{site}");
            Ok(entry)
        }
    }
}

/// Grants an app's key on a linked bucket (if the key already exists).
/// Best effort: the key will be created (and granted) at the app's next
/// deploy if it does not exist yet.
pub async fn allow_app_key_on_bucket(
    state: &AppState,
    owner: &str,
    site: &str,
    full_name: &str,
) -> Result<()> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // r1 finding 5: the LIVE key of (owner, site) — never the preview one.
    let Some(entry) = cfg
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Live)
    else {
        return Ok(()); // no key yet: nothing to do
    };
    // ac215: never grant on a bucket whose site link was removed (site=None)
    let bucket = cfg.storage.buckets.iter().find(|b| b.full_name == full_name);
    if let Some(b) = bucket {
        if b.site.as_deref() != Some(site) {
            // Bucket is not linked to this site anymore — refuse the grant
            return Ok(());
        }
    }
    let env = storage_env(&cfg)?;
    // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
    garage_cred(
        env,
        &cfg,
        &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(full_name)),
        &entry.access_key,
    )
    .await?;
    Ok(())
}

/// S3 variables for an app's container (VPS standalone mode + storage
/// configured). None = option OFF. F3: the key is the APP's key (scope:
/// buckets linked to `site`), never the user's master key. Since E5-S1b
/// (#83, ac89/ac90) the provider materializes these pairs as podman secrets
/// (value on SSH stdin) mounted read-only at /run/secrets/S3_* — they are
/// NEVER `--env` flags anymore, so they never reach an argv, podman inspect
/// or /proc/*/environ.
pub async fn app_s3_env(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Option<Vec<(String, String)>> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg).is_err() {
        return None;
    }
    let entry = ensure_app_key(state, owner, site).await.ok()?;
    s3_env_pairs(&cfg, &entry)
}

/// r4 (bug review findings 1/3, ac220/ac212): the rename split of a
/// site's linked buckets. CARRIED: live-slot buckets (slot == Live &&
/// kind != LakePv — exactly ensure_app_key's grant list) — the registry
/// link travels to the new name and the site's live key is granted on
/// them; the live key never reaches a preview lake bucket. SWEPT:
/// preview-slot buckets (the preview lake) — they never travel: the
/// rename DELETES the preview lake (Garage bucket delete + registry row
/// purge, like discard_preview_lake — r5 bug review MED: a mere unlink
/// (site = None) would charge its quota_bytes to the owner's box forever,
/// nothing resolving a lake by a former site name) and the next preview
/// of the new name lazily creates a fresh preview lake (owner answer Q6).
/// Pure over one snapshot — unit-tested below.
fn rename_bucket_split(
    buckets: &[BucketEntry],
    owner: &str,
    from: &str,
) -> (Vec<String>, Vec<String>) {
    let mut carried = Vec::new();
    let mut swept = Vec::new();
    for b in buckets {
        if b.owner != owner || b.site.as_deref() != Some(from) {
            continue;
        }
        if b.slot == BucketSlot::Preview {
            swept.push(b.full_name.clone());
        } else if b.slot == BucketSlot::Live && b.kind != BucketKind::LakePv {
            carried.push(b.full_name.clone());
        }
        // Any other row (never produced by the creation paths) keeps its
        // link untouched: neither moved nor granted.
    }
    (carried, swept)
}

/// BUG-101: after a rename, re-link the site's buckets to the new name, then
/// mint that name's key if the old one had a key. In this order: Garage allows
/// a new key only on the buckets already linked. Returns the app's S3 env.
/// r4 (bug review findings 1/3): the grants run over the live-slot subset
/// ONLY (never a preview lake — the LIVE key must not reach `lakepv.*`),
/// and the OLD name's preview-slot resources are swept with the rename:
/// its preview key dies in Garage (best effort) and its registry row is
/// purged — the `oi-pv-<owner>.<old>` alias frees up with the name — and
/// its preview lake is DELETED, like discard_preview_lake: Garage
/// `bucket delete --yes` (best effort, retry pattern, logged) after the
/// write lock drops, its registry row purged under the lock (revert
/// restores it), so its quota_bytes stops counting (r5 bug review MED —
/// a mere unlink leaked the quota forever). The preview lake of the NEW
/// name is created lazily at its next preview.
pub async fn rename_site_storage(
    state: &AppState,
    owner: &str,
    from: &str,
    to: &str,
) -> Result<Option<Vec<(String, String)>>> {
    let mut linked: Vec<String> = Vec::new();
    let mut swept_preview: Vec<String> = Vec::new();
    let mut old_preview_key: Option<crate::store::AppS3KeyEntry> = None;
    let (had_key, enabled) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let (carried, swept) = rename_bucket_split(&cfg.storage.buckets, owner, from);
        // r5 (bug review MED): the old name's preview lake is PURGED, not
        // unlinked — a site = None row keeps charging its quota_bytes to
        // the owner's box forever, and nothing resolves a lake by a former
        // site name, so no API could ever release it. The rows are
        // captured here for the revert below; the Garage bucket delete
        // runs after the write lock drops.
        let old_preview_lakes: Vec<crate::store::BucketEntry> = cfg
            .storage
            .buckets
            .iter()
            .filter(|b| swept.contains(&b.full_name))
            .cloned()
            .collect();
        for b in cfg.storage.buckets.iter_mut() {
            if carried.contains(&b.full_name) {
                b.site = Some(to.to_string());
            }
        }
        cfg.storage
            .buckets
            .retain(|b| !swept.contains(&b.full_name));
        linked = carried;
        swept_preview = swept;
        old_preview_key = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == from && k.slot == BucketSlot::Preview)
            .cloned();
        if old_preview_key.is_some() {
            cfg.storage.app_keys.retain(|k| {
                !(k.owner == owner && k.site == from && k.slot == BucketSlot::Preview)
            });
        }
        if !linked.is_empty() || !swept_preview.is_empty() || old_preview_key.is_some() {
            crate::store::persist_or_revert(state, &mut cfg, |c| {
                for b in c.storage.buckets.iter_mut() {
                    if linked.contains(&b.full_name) {
                        b.site = Some(from.to_string());
                    }
                }
                for b in &old_preview_lakes {
                    c.storage.buckets.push(b.clone());
                }
                if let Some(k) = &old_preview_key {
                    c.storage.app_keys.push(k.clone());
                }
            })
            .map_err(|e| anyhow!("saving the bucket links: {e}"))?;
        }
        (
            cfg.storage.app_keys.iter().any(|k| k.owner == owner && k.site == from),
            storage_env(&cfg).is_ok(),
        )
    };
    // The old name's preview key dies with the rename — best effort, like
    // every other key sweep here: a delete missed in the short retry
    // window is logged as an orphan and purged by hand.
    if let Some(key) = &old_preview_key {
        let cfg0 = state.cfg.read().expect("lock config").clone();
        if let Ok(env) = storage_env(&cfg0) {
            let mut last_err = None;
            for attempt in 0..4u32 {
                match garage_cred(env, &cfg0, "key delete --yes \"$k\"", &key.access_key).await {
                    Ok(_) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "preview key delete garage attempt {attempt} failed ({owner}/{from}): {e:#}"
                        );
                        last_err = Some(e);
                        tokio::time::sleep(garage_retry_sleep(attempt)).await;
                    }
                }
            }
            if last_err.is_some() {
                tracing::warn!(
                    "preview key delete garage failed for good ({owner}/{from}) — orphan key, purge by hand"
                );
            }
        }
    }
    // r5 (bug review MED): the old name's preview lake dies with the
    // rename too — the same sweep as discard_preview_lake: Garage
    // `bucket delete --yes`, best effort with the short retry pattern,
    // logged (the registry row is already purged above, so its quota no
    // longer counts). A delete missed in the retry window is logged as an
    // orphan and purged by hand. The next preview of the new name lazily
    // creates a fresh one.
    if !swept_preview.is_empty() {
        let cfg0 = state.cfg.read().expect("lock config").clone();
        if let Ok(env) = storage_env(&cfg0) {
            for full_name in &swept_preview {
                let mut last_err = None;
                for attempt in 0..4u32 {
                    match garage(
                        env,
                        &cfg0,
                        &format!(
                            "bucket delete --yes {}",
                            crate::providers::vps::shq(full_name)
                        ),
                    )
                    .await
                    {
                        Ok(_) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "preview lake bucket delete garage attempt {attempt} failed ({owner}/{from}): {e:#}"
                            );
                            last_err = Some(e);
                            tokio::time::sleep(garage_retry_sleep(attempt)).await;
                        }
                    }
                }
                if last_err.is_some() {
                    tracing::warn!(
                        "preview lake bucket delete garage failed for good ({owner}/{from}/{full_name}) — orphan bucket, purge by hand"
                    );
                }
            }
        }
    }
    if !had_key || !enabled {
        return Ok(None);
    }
    ensure_app_key(state, owner, to).await?;
    // A key that already existed for this name was never allowed on them.
    for full_name in &linked {
        allow_app_key_on_bucket(state, owner, to, full_name).await?;
    }
    let cfg = state.cfg.read().expect("lock config").clone();
    existing_app_s3_env(&cfg, owner, to)
}

/// Read-only twin of `app_s3_env` (BUG-89, #89), over one config snapshot:
/// same values, but no Garage call and no key minting. `Ok(None)` = storage
/// off or the app holds no key; `Err` = its key has no stored secret.
pub fn existing_app_s3_env(
    cfg: &Config,
    owner: &str,
    site: &str,
) -> Result<Option<Vec<(String, String)>>> {
    if storage_env(cfg).is_err() {
        return Ok(None);
    }
    // r1 finding 5: the LIVE key only — a preview key of the same
    // (owner, site) must never be handed out as the live S3 contract.
    let Some(entry) = cfg
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Live)
    else {
        return Ok(None);
    };
    s3_env_pairs(cfg, entry)
        .map(Some)
        .ok_or_else(|| anyhow!("the S3 key of {owner}/{site} has no stored secret: the app's storage credentials cannot be restored"))
}

/// Read-only twin of `preview_app_s3_env` (BUG-90 rollout): the PREVIEW
/// key's env over one config snapshot — no Garage call, no minting — and
/// NEVER the live env (r2 reviews finding 1: a re-run of the preview
/// container mounts the preview key's contract or nothing). `Ok(None)` =
/// storage off or the preview holds no key; `Err` = its key has no stored
/// secret (fail closed — the container is not re-run without its env).
pub fn existing_preview_app_s3_env(
    cfg: &Config,
    owner: &str,
    site: &str,
) -> Result<Option<Vec<(String, String)>>> {
    if storage_env(cfg).is_err() {
        return Ok(None);
    }
    let Some(entry) = cfg
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Preview)
    else {
        return Ok(None);
    };
    s3_env_pairs(cfg, entry).map(Some).ok_or_else(|| {
        anyhow!("the preview S3 key of {owner}/{site} has no stored secret: the preview container cannot be re-run")
    })
}

/// The S3_* pairs of an app key. None = the key has no stored secret.
fn s3_env_pairs(
    cfg: &Config,
    entry: &crate::store::AppS3KeyEntry,
) -> Option<Vec<(String, String)>> {
    let secret = entry.secret_key.clone()?;
    let mut env = vec![
        ("S3_ENDPOINT".into(), cfg.storage.app_s3_endpoint.clone()),
        ("S3_ACCESS_KEY".into(), entry.access_key.clone()),
        ("S3_SECRET_KEY".into(), secret),
        ("S3_REGION".into(), "on-internet".into()),
    ];
    // Bucket linked to the site -> S3_BUCKET (full name <user>-<name>). Avoids the
    // guessed-name trap: without it, apps invent a bucket name
    // and fall into NoSuchBucket (seen on the todo app, 2026-11-01).
    // E5 (#19, ac236): S3_BUCKET comes ONLY from a plain bucket — a lake
    // bucket must never leak into the plain S3 contract (it travels only
    // as LAKE_BUCKET from increment 2 on; the two contracts stay disjoint).
    if let Some(b) = cfg
        .storage
        .buckets
        .iter()
        .find(|b| {
            b.kind == BucketKind::Plain
                && b.owner == entry.owner
                && b.site.as_deref() == Some(entry.site.as_str())
        })
    {
        env.push(("S3_BUCKET".into(), b.full_name.clone()));
    }
    // E5 (#19, ac212): inject LAKE_BUCKET for live and preview lake buckets.
    // The lake travels separately from S3_BUCKET. The key's slot determines
    // which lake bucket to expose: live key -> live lake, preview key -> preview lake.
    if let Some(b) = cfg
        .storage
        .buckets
        .iter()
        .find(|b| {
            (b.kind == BucketKind::Lake || b.kind == BucketKind::LakePv)
                && b.owner == entry.owner
                && b.site.as_deref() == Some(entry.site.as_str())
                && b.slot == entry.slot
        })
    {
        env.push(("LAKE_BUCKET".into(), b.full_name.clone()));
        // E5 increment 2 (ac217): a lake app also gets the catalog PATH as a
        // PLAIN environment variable (never a secret — it holds no
        // credential) plus the platform wrapper and bind-mounts at deploy
        // time. `OI_*` pairs are materialized as `--env` by providers::vps,
        // never as podman secrets.
        env.push((
            "OI_LAKE_CATALOG".into(),
            crate::lake_runtime::LAKE_CATALOG_PATH.to_string(),
        ));
    }
    Some(env)
}

/// r4 (bug review MED): the site's linked PLAIN bucket names — the
/// PREVIEW key of a lake app is granted rw on them at mint time, so the
/// S3_BUCKET pair `s3_env_pairs` emits for that key is actually usable
/// (pre-E5 the preview reached the plain bucket through the live key; a
/// key handed S3_BUCKET without the grant answers 403 on every access).
/// Pure over one snapshot — unit-tested below.
fn plain_linked_buckets(cfg: &Config, owner: &str, site: &str) -> Vec<String> {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| {
            b.kind == BucketKind::Plain
                && b.owner == owner
                && b.site.as_deref() == Some(site)
        })
        .map(|b| b.full_name.clone())
        .collect()
}

/// Prepare the preview lake and return the S3 env of the PREVIEW slot
/// (ac212). Lazily creates the preview lake bucket and its `oi-pv-*` key
/// when the site holds a live lake; the preview key is granted rw on the
/// preview bucket and the site's linked plain buckets (r4: its S3_BUCKET
/// pair must be usable) and explicitly denied (`--read --write`) on the
/// live lake.
///
/// r2 reviews (both), finding 1: a preview of a LAKE app NEVER mounts the
/// LIVE env — it gets the preview lake's own key or nothing (any
/// preview-lake failure answers None, the error is reported in the log).
/// r3 (bug review HIGH): a site WITHOUT a live lake has no lake contract
/// to mirror — its preview keeps the pre-E5 PLAIN contract (live key +
/// S3_BUCKET via `app_s3_env`): a plain data bucket stays reachable from
/// the preview slot. The env itself is derived from ONE
/// FRESH config snapshot via `s3_env_pairs`, so the FIRST preview deploy
/// already carries LAKE_BUCKET (the lakepv row registered one step
/// above) and a linked plain bucket keeps its S3_BUCKET.
pub async fn preview_app_s3_env(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Option<Vec<(String, String)>> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg0).is_err() {
        return None;
    }
    // No live lake: the plain contract — the preview deploys exactly like
    // the live slot of a non-lake app (its own key + S3_BUCKET).
    if crate::lake::live_lake(&cfg0, owner, site).is_none() {
        return app_s3_env(state, owner, site).await;
    }
    match ensure_preview_lake_and_key(state, owner, site).await {
        Ok(pv_key) => {
            // Re-read the config AFTER the ensure call: the lakepv row it
            // registered is invisible in the caller's handler-start
            // snapshot (r2 bug review — the first preview deploy must
            // carry LAKE_BUCKET).
            let fresh = state.cfg.read().expect("lock config").clone();
            // A preview key without a stored secret has no usable S3
            // contract: no env (the fn returns Option).
            s3_env_pairs(&fresh, &pv_key)
        }
        Err(e) => {
            tracing::warn!(
                "preview lake for {owner}/{site} could not be prepared — the preview deploys WITHOUT any S3/lake env: {e:#}"
            );
            None
        }
    }
}

/// ac212: the garage alias of a site's PREVIEW key — `oi-pv-<owner>.<site>`
/// (SEC-99 `.` join, distinct from the live `oi-app-<owner>.<site>`).
/// Pure — unit-tested alongside app_key_name.
pub fn preview_app_key_name(owner: &str, site: &str) -> String {
    format!("oi-pv-{owner}.{site}")
}

/// Ensure preview lake and preview key exist for a lake-enabled site (ac212).
/// When the preview lake exists but its key is missing, the key alone is
/// minted (the allocation was decided at the lake's registration). The key
/// is granted rw on the preview bucket and the site's linked plain buckets
/// (r4: the S3_BUCKET pair must be usable), denied (`--read --write`, r2
/// finding 7) on the live lake, and registered under the config WRITE lock
/// with revalidation — a racing mint answers with its own entry, a failed
/// persist releases the Garage key. No std lock is held across an await.
async fn ensure_preview_lake_and_key(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Result<crate::store::AppS3KeyEntry> {
    crate::domain::validate_name(owner)?;
    crate::domain::validate_name(site)?;
    // Fast path: both the preview lake and its key are already registered.
    {
        let cfg = state.cfg.read().expect("lock config");
        if crate::lake::preview_lake(&cfg, owner, site).is_some() {
            if let Some(entry) = cfg
                .storage
                .app_keys
                .iter()
                .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Preview)
            {
                return Ok(entry.clone());
            }
        }
    }
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    let Some(pv_bucket) = crate::lake::preview_lake(&cfg0, owner, site).cloned() else {
        // No preview lake at all: the full creation path.
        return create_preview_lake_internal(state, owner, site).await;
    };
    // The preview lake exists, its key does not: mint the key.
    // r3 (bug review HIGH): the alias is only the key NAME — the real
    // credentials come from `key create`'s output, parsed exactly like
    // ensure_app_key (parse_key_output). A locally generated secret never
    // reaches the registry: every S3 call of the preview container would
    // fail InvalidAccessKeyId on a real Garage.
    let alias = preview_app_key_name(owner, site);
    let out = garage(
        &env,
        &cfg0,
        &format!("key create {}", crate::providers::vps::shq(&alias)),
    )
    .await?;
    let (access, secret) = parse_key_output(&out)?;
    let key_entry = crate::store::AppS3KeyEntry {
        owner: owner.to_string(),
        site: site.to_string(),
        access_key: access.clone(),
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
        slot: BucketSlot::Preview,
    };
    // Grant rw on the preview bucket, refuse on the live lake, then grant
    // the linked plain buckets below. Any failure from here releases the
    // minted key (the registry never held it).
    if let Err(e) = garage_cred(
        &env,
        &cfg0,
        &format!(
            "bucket allow --read --write {} --key \"$k\"",
            crate::providers::vps::shq(&pv_bucket.full_name)
        ),
        &access,
    )
    .await
    {
        let _ = garage_cred(&env, &cfg0, "key delete --yes \"$k\"", &access).await;
        return Err(e);
    }
    if let Some(live_bucket) = crate::lake::live_lake(&cfg0, owner, site) {
        if let Err(e) = garage_cred(
            &env,
            &cfg0,
            &format!(
                "bucket deny --read --write {} --key \"$k\"",
                crate::providers::vps::shq(&live_bucket.full_name)
            ),
            &access,
        )
        .await
        {
            let _ = garage_cred(&env, &cfg0, "key delete --yes \"$k\"", &access).await;
            return Err(e);
        }
    }
    // r4 (bug review MED): the site's linked PLAIN buckets too — the
    // preview env carries S3_BUCKET for them, and without the grant
    // every access there answers 403 (pre-E5 the preview reached the
    // plain bucket through the live key). Same release-on-failure
    // discipline: any failure releases the freshly minted key.
    for plain_name in plain_linked_buckets(&cfg0, owner, site) {
        if let Err(e) = garage_cred(
            &env,
            &cfg0,
            &format!(
                "bucket allow --read --write {} --key \"$k\"",
                crate::providers::vps::shq(&plain_name)
            ),
            &access,
        )
        .await
        {
            let _ = garage_cred(&env, &cfg0, "key delete --yes \"$k\"", &access).await;
            return Err(e);
        }
    }
    // Register the key under the WRITE lock, revalidated after the slow
    // Garage steps (persist-or-revert, memory == disk).
    enum Locked {
        Registered,
        Existing(crate::store::AppS3KeyEntry),
        PersistFailed(anyhow::Error),
    }
    let locked = {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Preview)
            .cloned()
        {
            // a concurrent request minted the key first — keep that entry
            Locked::Existing(existing)
        } else {
            cfg.storage.app_keys.push(key_entry.clone());
            match crate::store::persist_or_revert(state, &mut cfg, |c| {
                c.storage.app_keys.retain(|k| k.access_key != key_entry.access_key);
            }) {
                Ok(()) => Locked::Registered,
                Err(e) => Locked::PersistFailed(anyhow!("persisting the preview key: {e}")),
            }
        }
    };
    match locked {
        Locked::Registered => Ok(key_entry),
        Locked::Existing(existing) => {
            // our minted key lost the race — it dies with this call
            let _ = garage_cred(&env, &cfg0, "key delete --yes \"$k\"", &access).await;
            Ok(existing)
        }
        Locked::PersistFailed(e) => {
            let _ = garage_cred(&env, &cfg0, "key delete --yes \"$k\"", &access).await;
            Err(e)
        }
    }
}

/// Create the preview lake AND its key for a lake-enabled site (ac212) —
/// mirrors enable_lake's discipline (r2 reviews, findings 3/4): the
/// allocation is decided BEFORE any Garage resource is minted (fast
/// refusal) and decided AND persisted again under ONE config WRITE lock
/// at the registration, revalidated after the slow Garage calls
/// (persist-or-revert — two racing preview deploys can never both land
/// on the same snapshot, ac238); every failure after `bucket create`
/// releases the bucket and any key THIS call minted; a set-quotas failure
/// reverts the registration like enable_lake. No std lock is held across
/// an await.
async fn create_preview_lake_internal(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Result<crate::store::AppS3KeyEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    // Check live lake exists
    let live_bucket = crate::lake::live_lake(&cfg0, owner, site)
        .ok_or_else(|| anyhow!("no live lake for {owner}/{site}"))?
        .clone();
    // Fast refusal BEFORE any Garage resource is minted — the authoritative
    // decision runs again under the WRITE lock below, on a fresh snapshot.
    if let Err(e) = crate::lake::decide_lake_allocation(&cfg0, owner, None) {
        return Err(anyhow::Error::new(e).context("preview lake"));
    }
    // Mint the salted preview bucket name (ac237 grammar).
    let mut full_name = String::new();
    for _ in 0..5 {
        let candidate = crate::lake::lake_bucket_name(
            BucketSlot::Preview,
            owner,
            site,
            &crate::lake::salt6(),
        );
        if !cfg0.storage.buckets.iter().any(|b| b.full_name == candidate) {
            full_name = candidate;
            break;
        }
    }
    if full_name.is_empty() {
        return Err(anyhow!("preview lake: could not mint a free bucket name"));
    }
    garage(
        &env,
        &cfg0,
        &format!("bucket create {}", crate::providers::vps::shq(&full_name)),
    )
    .await?;
    // The bucket is LIVE in Garage: from here every failure releases it and
    // any key THIS call minted (r2 finding 4 — no orphaned, unquota'd
    // resource may survive a failed creation).
    // r3 (bug review HIGH): the alias is only the key NAME; the real
    // credentials are parsed from `key create`'s output (parse_key_output,
    // like ensure_app_key) — never invented locally.
    let alias = preview_app_key_name(owner, site);
    async fn release_minted(
        env: &Environment,
        cfg: &Config,
        bucket: Option<&str>,
        key: Option<&str>,
    ) {
        if let Some(b) = bucket {
            let _ = garage(env, cfg, &format!("bucket delete --yes {}", crate::providers::vps::shq(b))).await;
        }
        if let Some(k) = key {
            let _ = garage_cred(env, cfg, "key delete --yes \"$k\"", k).await;
        }
    }
    // Create the key in Garage (an orphaned key of the same alias fails
    // here: the bucket above is released, the preview gets no env).
    let key_res = garage(
        &env,
        &cfg0,
        &format!("key create {}", crate::providers::vps::shq(&alias)),
    )
    .await
    .and_then(|out| parse_key_output(&out));
    let (access, secret) = match key_res {
        Ok(pair) => pair,
        Err(e) => {
            release_minted(&env, &cfg0, Some(&full_name), None).await;
            return Err(e);
        }
    };
    let key_entry = crate::store::AppS3KeyEntry {
        owner: owner.to_string(),
        site: site.to_string(),
        access_key: access.clone(),
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
        slot: BucketSlot::Preview,
    };
    // Grant rw on the preview bucket
    if let Err(e) = garage_cred(
        &env,
        &cfg0,
        &format!(
            "bucket allow --read --write {} --key \"$k\"",
            crate::providers::vps::shq(&full_name)
        ),
        &access,
    )
    .await
    {
        release_minted(&env, &cfg0, Some(&full_name), Some(&access)).await;
        return Err(e);
    }
    // ac212 (r2 finding 7): the refusal on the live lake is EXPLICIT —
    // `--read --write`, like every other deny in the repo.
    if let Err(e) = garage_cred(
        &env,
        &cfg0,
        &format!(
            "bucket deny --read --write {} --key \"$k\"",
            crate::providers::vps::shq(&live_bucket.full_name)
        ),
        &access,
    )
    .await
    {
        release_minted(&env, &cfg0, Some(&full_name), Some(&access)).await;
        return Err(e);
    }
    // r4 (bug review MED): the site's linked PLAIN buckets too — the
    // preview env carries S3_BUCKET for them, and without the grant
    // every access there answers 403 (pre-E5 the preview reached the
    // plain bucket through the live key). Same release-on-failure
    // discipline as the grants above (`plain_name` never shadows the
    // minted preview bucket's name).
    for plain_name in plain_linked_buckets(&cfg0, owner, site) {
        if let Err(e) = garage_cred(
            &env,
            &cfg0,
            &format!(
                "bucket allow --read --write {} --key \"$k\"",
                crate::providers::vps::shq(&plain_name)
            ),
            &access,
        )
        .await
        {
            release_minted(&env, &cfg0, Some(&full_name), Some(&access)).await;
            return Err(e);
        }
    }
    // ac238 (r2 finding 3): the allocation is decided AND persisted under
    // ONE config WRITE lock, revalidated after the slow Garage calls —
    // the same Locked pattern as enable_lake.
    enum Locked {
        Registered {
            entry: BucketEntry,
            quota: Option<u64>,
        },
        Existing {
            bucket: BucketEntry,
            key: Option<crate::store::AppS3KeyEntry>,
        },
        Refused(anyhow::Error),
    }
    let locked = {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(pv) = crate::lake::preview_lake(&cfg, owner, site).cloned() {
            // A concurrent preview deploy won the registration: its rows
            // answer.
            let key = cfg
                .storage
                .app_keys
                .iter()
                .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Preview)
                .cloned();
            Locked::Existing { bucket: pv, key }
        } else {
            match crate::lake::decide_lake_allocation(&cfg, owner, None) {
                Ok(quota) => {
                    let entry = BucketEntry {
                        full_name: full_name.clone(),
                        name: format!("{site}-pv"),
                        owner: owner.to_string(),
                        created_at: crate::authx::now_epoch(),
                        site: Some(site.to_string()),
                        kind: BucketKind::LakePv,
                        slot: BucketSlot::Preview,
                        quota_bytes: quota.unwrap_or(0),
                    };
                    cfg.storage.buckets.push(entry.clone());
                    cfg.storage.app_keys.push(key_entry.clone());
                    match crate::store::persist_or_revert(state, &mut cfg, |c| {
                        c.storage.buckets.retain(|b| b.full_name != entry.full_name);
                        c.storage.app_keys.retain(|k| k.access_key != key_entry.access_key);
                    }) {
                        Ok(()) => Locked::Registered { entry, quota },
                        Err(e) => {
                            Locked::Refused(anyhow!("persisting the preview lake/key: {e}"))
                        }
                    }
                }
                Err(e) => Locked::Refused(anyhow::Error::new(e).context("preview lake")),
            }
        }
    };
    match locked {
        Locked::Existing { bucket, key } => {
            // Our bucket lost the race: release it — UNLESS both racers
            // drew the same 24-bit salt (then this name IS the winner's
            // registered bucket, enable_lake's r1 finding 6). Our minted
            // key dies with this call either way (the registry never
            // held it).
            if bucket.full_name != full_name {
                release_minted(&env, &cfg0, Some(&full_name), None).await;
            }
            release_minted(&env, &cfg0, None, Some(&access)).await;
            match key {
                Some(k) => Ok(k),
                None => Err(anyhow!(
                    "preview lake exists without a preview key — retry the preview deploy"
                )),
            }
        }
        Locked::Refused(e) => {
            // The box refused (or the persist failed): the bucket and the
            // key this call minted are released.
            release_minted(&env, &cfg0, Some(&full_name), Some(&access)).await;
            Err(e)
        }
        Locked::Registered { entry, quota } => {
            // ac241/ac239: a quota'd preview lake gets its Garage hard
            // quota; a failure reverts the registration like enable_lake
            // (r2 finding 4: `let _ =` left an unquota'd allocation).
            if let Some(quota_bytes) = quota {
                if let Err(e) = garage(
                    &env,
                    &cfg0,
                    &format!(
                        "bucket set-quotas {} --max-size {quota_bytes} --max-objects none",
                        crate::providers::vps::shq(&full_name)
                    ),
                )
                .await
                {
                    tracing::warn!("preview lake: applying the quota on {full_name}: {e:#}");
                    // The registry is the truth: revert BOTH rows — but
                    // only release the Garage resources if the removal
                    // PERSISTED (a registered lake must never point at a
                    // deleted bucket, r1 finding 7).
                    let removal_persisted = {
                        let mut cfg = state.cfg.write().expect("lock config");
                        cfg.storage.buckets.retain(|b| b.full_name != full_name);
                        cfg.storage
                            .app_keys
                            .retain(|k| k.access_key != access);
                        crate::store::persist_or_revert(state, &mut cfg, |c| {
                            c.storage.buckets.push(entry.clone());
                            c.storage.app_keys.push(key_entry.clone());
                        })
                        .is_ok()
                    };
                    if removal_persisted {
                        release_minted(&env, &cfg0, Some(&full_name), Some(&access)).await;
                    }
                    return Err(anyhow!(
                        "internal error: the preview lake quota could not be applied"
                    ));
                }
            }
            tracing::info!("preview lake enabled for {owner}/{site}");
            Ok(key_entry)
        }
    }
}

/// ac212: discard preview lake - release the preview bucket, key and allocation
/// WITHOUT touching the live lake.
/// r3 (ac108 regression): an app WITHOUT a preview lake and WITHOUT a
/// preview key does NO lake work at all — the registry check runs before
/// any storage-env resolution, so the publish path of a plain app never
/// pays for the lake machinery. The Garage delete retries use a SHORT
/// backoff (garage_retry_sleep): no cleanup loop may hold an HTTP
/// response for seconds.
pub async fn discard_preview_lake(state: &AppState, owner: &str, site: &str) -> Result<()> {
    // Fast no-op over one registry snapshot: nothing to release.
    let (preview_bucket, preview_key) = {
        let cfg = state.cfg.read().expect("lock config");
        let bucket = crate::lake::preview_lake(&cfg, owner, site).cloned();
        let key = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == site && k.slot == BucketSlot::Preview)
            .cloned();
        (bucket, key)
    };
    if preview_bucket.is_none() && preview_key.is_none() {
        return Ok(());
    }
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg0).is_err() {
        return Ok(()); // storage not configured
    }
    let env = storage_env(&cfg0)?;
    // Delete preview key from Garage with retry pattern
    if let Some(ref key) = preview_key {
        let mut last_err = None;
        for attempt in 0..4u32 {
            match garage_cred(
                env,
                &cfg0,
                "key delete --yes \"$k\"",
                &key.access_key,
            )
            .await
            {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    tracing::warn!("preview key delete garage attempt {attempt} failed ({owner}/{site}): {e:#}");
                    last_err = Some(e);
                    tokio::time::sleep(garage_retry_sleep(attempt)).await;
                }
            }
        }
        if last_err.is_some() {
            tracing::warn!("preview key delete garage failed for good ({owner}/{site}) — orphan key, purge by hand");
        }
        // Purge registry entry
        {
            let mut cfg = state.cfg.write().expect("lock config");
            cfg.storage
                .app_keys
                .retain(|k| !(k.owner == owner && k.site == site && k.slot == BucketSlot::Preview));
            let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
                c.storage.app_keys.push(key.clone());
            });
        }
    }
    // Delete preview bucket from Garage
    if let Some(pv_bucket) = preview_bucket {
        let mut last_err = None;
        for attempt in 0..4u32 {
            match garage(
                env,
                &cfg0,
                &format!("bucket delete --yes {}", crate::providers::vps::shq(&pv_bucket.full_name)),
            )
            .await
            {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    tracing::warn!("preview bucket delete garage attempt {attempt} failed ({owner}/{site}): {e:#}");
                    last_err = Some(e);
                    tokio::time::sleep(garage_retry_sleep(attempt)).await;
                }
            }
        }
        if last_err.is_some() {
            tracing::warn!("preview bucket delete garage failed for good ({owner}/{site}) — orphan bucket, purge by hand");
        }
        // Purge registry entry
        {
            let mut cfg = state.cfg.write().expect("lock config");
            cfg.storage
                .buckets
                .retain(|b| !(b.owner == owner && b.site.as_deref() == Some(site) && b.slot == BucketSlot::Preview));
            let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
                c.storage.buckets.push(pv_bucket.clone());
            });
        }
    }
    tracing::info!("preview lake discarded for {owner}/{site}");
    Ok(())
}

/// ac215: delete site lake resources — delete garage keys (live and preview),
/// UNLINK every bucket linked to the site (site=None + explicit bucket deny),
/// keep lake buckets and data ownerless. A re-created app gets a new salted
/// bucket and its fresh key is never granted on the old one.
/// r3 (bug review MED): `include_plain` — the site DELETE unlinks EVERY
/// bucket (plain included, ac215); the CONVERT path (app -> static)
/// unlinks LAKE buckets only: the app's PLAIN data bucket keeps its link
/// (S3_BUCKET) — a static round trip must not look like the app's data
/// bucket vanished.
pub async fn delete_site_lake(
    state: &AppState,
    owner: &str,
    site: &str,
    include_plain: bool,
) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg0).is_err() {
        return Ok(()); // storage not configured
    }
    let env = storage_env(&cfg0)?;
    // Find all app keys for this site (live and preview slots)
    let site_keys: Vec<crate::store::AppS3KeyEntry> = cfg0
        .storage
        .app_keys
        .iter()
        .filter(|k| k.owner == owner && k.site == site)
        .cloned()
        .collect();
    // Delete each key from Garage with retry pattern (same as delete_app_key)
    for key_entry in &site_keys {
        let mut last_err = None;
        for attempt in 0..4u32 {
            match garage_cred(
                env,
                &cfg0,
                "key delete --yes \"$k\"",
                &key_entry.access_key,
            )
            .await
            {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    tracing::warn!("lake key delete garage attempt {attempt} failed ({owner}/{site}, slot={:?}): {e:#}", key_entry.slot);
                    last_err = Some(e);
                    tokio::time::sleep(garage_retry_sleep(attempt)).await;
                }
            }
        }
        if last_err.is_some() {
            tracing::warn!("lake key delete garage failed for good ({owner}/{site}, slot={:?}) — orphan key, purge by hand", key_entry.slot);
        }
    }
    // UNLINK the site's buckets (lake and — on the delete path — plain):
    // set site=None + explicit deny for the deleted keys
    // Keep the buckets and data ownerless (do NOT delete them)
    let unlinked_buckets: Vec<BucketEntry> = cfg0
        .storage
        .buckets
        .iter()
        .filter(|b| {
            b.owner == owner
                && b.site.as_deref() == Some(site)
                && (include_plain || b.kind != BucketKind::Plain)
        })
        .cloned()
        .collect();
    {
        let mut cfg = state.cfg.write().expect("lock config");
        for bucket in cfg.storage.buckets.iter_mut() {
            if bucket.owner == owner
                && bucket.site.as_deref() == Some(site)
                && (include_plain || bucket.kind != BucketKind::Plain)
            {
                // UNLINK: set site to None (but keep the bucket)
                bucket.site = None;
            }
        }
        // Persist the unlinked buckets
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            for bucket in &unlinked_buckets {
                if let Some(idx) = c.storage.buckets.iter_mut().find(|b| b.full_name == bucket.full_name) {
                    idx.site = Some(site.to_string());
                }
            }
        }) {
            tracing::warn!("failed to persist unlinked buckets: {e}");
        }
    }
    // r4 (bug review LOW): belt-and-braces BEFORE the key rows vanish —
    // the key delete above can miss inside the documented flap window,
    // and a survivor key would keep rw on the now ownerless bucket with
    // no row left to find it. One explicit `bucket deny --read --write`
    // per (unlinked lake bucket x site key) pair — best effort, logged
    // (the unlink stays the primary mechanism, ac215).
    for bucket in unlinked_buckets.iter().filter(|b| b.kind != BucketKind::Plain) {
        for key in &site_keys {
            if let Err(e) = garage_cred(
                env,
                &cfg0,
                &format!(
                    "bucket deny --read --write {} --key \"$k\"",
                    crate::providers::vps::shq(&bucket.full_name)
                ),
                &key.access_key,
            )
            .await
            {
                tracing::warn!(
                    "lake cleanup: deny of the site key on unlinked bucket {} failed ({owner}/{site}): {e:#}",
                    bucket.full_name
                );
            }
        }
    }
    // Purge the registry entries for the site's keys
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage
            .app_keys
            .retain(|k| !(k.owner == owner && k.site == site));
        let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
            for k in &site_keys {
                c.storage.app_keys.push(k.clone());
            }
        });
    }
    tracing::info!("lake cleanup for deleted site {owner}/{site}");
    Ok(())
}

/// Revokes an app's S3 keys (site delete, conversion to
/// static, rename-away): the store, then the registry. Idempotent. Best
/// effort: a garage key lost from the store is purged by manual reconciliation.
/// r2 bug review: SLOT-AWARE — a site that ever held a preview owns up to
/// TWO Garage keys (live + preview). Every one of them is deleted from
/// Garage here, so the registry purge below cannot strand the other slot's
/// key (which the following delete_site_lake sweep would then find
/// nothing to delete — an orphan with rw on the preview bucket).
pub async fn delete_app_key(state: &AppState, owner: &str, site: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let entries: Vec<crate::store::AppS3KeyEntry> = cfg0
        .storage
        .app_keys
        .iter()
        .filter(|k| k.owner == owner && k.site == site)
        .cloned()
        .collect();
    if entries.is_empty() {
        return Ok(());
    }
    if let Ok(env) = storage_env(&cfg0) {
        for entry in &entries {
            // `podman network rm -f` (run just before, when the site is deleted)
            // makes oi-garage's published rootlessport flap for ~5 s:
            // retry with backoff instead of leaving an orphan key.
            // r3: the backoff is SHORT (garage_retry_sleep) — no retry loop
            // may hold the response for seconds; a delete missed in the
            // short window is logged as an orphan and purged by hand.
            let mut last_err = None;
            for attempt in 0..4u32 {
                // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
                match garage_cred(
                    env,
                    &cfg0,
                    "key delete --yes \"$k\"",
                    &entry.access_key,
                )
                .await
                {
                    Ok(_) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!("key delete garage attempt {attempt} failed ({owner}/{site}, slot={:?}): {e:#}", entry.slot);
                        last_err = Some(e);
                        tokio::time::sleep(garage_retry_sleep(attempt)).await;
                    }
                }
            }
            if last_err.is_some() {
                tracing::warn!("key delete garage failed for good ({owner}/{site}, slot={:?}) — orphan key, purge by hand", entry.slot);
            }
        }
    }
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage key deletes, no lock held there); a failed disk
    // write restores the in-memory entries (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage
            .app_keys
            .retain(|k| !(k.owner == owner && k.site == site));
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            for e in &entries {
                c.storage.app_keys.push(e.clone());
            }
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    Ok(())
}

/// PR #73 round-2 redteam LOW: is the app key for (owner, site) the one with
/// this access_key? Pure predicate — unit-tested below.
pub fn app_key_is(cfg: &Config, owner: &str, site: &str, access_key: &str) -> bool {
    cfg.storage
        .app_keys
        .iter()
        .any(|k| k.owner == owner && k.site == site && k.access_key == access_key)
}

/// PR #73 round-2 redteam LOW race: CONDITIONAL rollback of a freshly minted
/// app key — remove the registry entry for (owner, site) ONLY if it is still
/// the one THIS call minted (access_key match), so a losing concurrent op
/// (e.g. create 409) cannot delete the WINNER's key. Write-locked with
/// persist_or_revert (memory == disk). Garage-side key delete is skipped:
/// the minted key is rolled back at the registry (source of truth for the
/// app_keys quota cap); the garage key itself is inert without a site.
pub async fn delete_app_key_if_minted(
    state: &AppState,
    owner: &str,
    site: &str,
    access_key: &str,
) -> bool {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !app_key_is(&cfg, owner, site, access_key) {
            return false;
        }
    }
    let mut cfg = state.cfg.write().expect("lock config");
    if !app_key_is(&cfg, owner, site, access_key) {
        return false;
    }
    let old = cfg.storage.app_keys.clone();
    // r3 (sec review LOW 2): the retain matches the access_key too —
    // only the row THIS call minted is rolled back. A (owner, site)
    // retain would drop a sibling-slot row (live next to preview) while
    // its Garage key and grant survive.
    cfg.storage
        .app_keys
        .retain(|k| !(k.owner == owner && k.site == site && k.access_key == access_key));
    let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
        c.storage.app_keys = old.clone();
    });
    true
}

/// Deletes a user's S3 key (account deletion): the store then
/// the registry — master key AND per-app keys. Idempotent.
pub async fn delete_user_key(state: &AppState, owner: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg0.storage.user_keys.iter().find(|k| k.owner == owner).cloned() else {
        return Ok(());
    };
    if let Ok(env) = storage_env(&cfg0) {
        // E5-S1b (#83): the key ids go via stdin, never the ssh argv.
        let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &entry.access_key).await;
        for app_key in cfg0.storage.app_keys.iter().filter(|k| k.owner == owner) {
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &app_key.access_key).await;
        }
    }
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage key deletes, no lock held there); a failed disk
    // write restores the in-memory entries (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let removed_apps: Vec<crate::store::AppS3KeyEntry> = cfg
            .storage
            .app_keys
            .iter()
            .filter(|k| k.owner == owner)
            .cloned()
            .collect();
        cfg.storage.user_keys.retain(|k| k.owner != owner);
        cfg.storage.app_keys.retain(|k| k.owner != owner);
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.user_keys.push(entry);
            for k in removed_apps {
                c.storage.app_keys.push(k);
            }
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    Ok(())
}
