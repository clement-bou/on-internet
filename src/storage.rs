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

use crate::store::{AppState, BucketEntry, Config, Environment, S3KeyEntry};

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
    let owned = cfg0.storage.buckets.iter().filter(|b| b.owner == owner).count();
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
            .filter(|b| b.owner == owner)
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

/// A user's buckets (all if `None`) — registry read.
pub fn list_buckets(cfg: &Config, owner: Option<&str>) -> Vec<BucketEntry> {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| owner.map_or(true, |o| b.owner == o))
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
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name)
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
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name)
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
    if let Some(entry) = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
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
    // The key is NEW: grant on the site's already-existing buckets.
    let linked: Vec<String> = cfg0
        .storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner && b.site.as_deref() == Some(site))
        .map(|b| b.full_name.clone())
        .collect();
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
    let entry = crate::store::AppS3KeyEntry {
        owner: owner.to_string(),
        site: site.to_string(),
        access_key: access,
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
    };
    // PR #69 round-2 fix (R1/N1): register the key under the WRITE lock,
    // RE-validated after the slow Garage steps (no lock held there); a
    // failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == site)
            .cloned()
        {
            // a concurrent request created the key first — keep that entry
            return Ok(existing);
        }
        cfg.storage.app_keys.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.app_keys.retain(|k| k.access_key != entry.access_key);
        }) {
            return Err(anyhow!("config persist: {e}"));
        }
    }
    tracing::info!("per-app S3 key created for {owner}/{site}");
    Ok(entry)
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
    let Some(entry) = cfg
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
    else {
        return Ok(()); // no key yet: nothing to do
    };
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

/// BUG-101: after a rename, re-link the site's buckets to the new name, then
/// mint that name's key if the old one had a key. In this order: Garage allows
/// a new key only on the buckets already linked. Returns the app's S3 env.
pub async fn rename_site_storage(
    state: &AppState,
    owner: &str,
    from: &str,
    to: &str,
) -> Result<Option<Vec<(String, String)>>> {
    let mut linked: Vec<String> = Vec::new();
    let (had_key, enabled) = {
        let mut cfg = state.cfg.write().expect("lock config");
        for b in cfg.storage.buckets.iter_mut() {
            if b.owner == owner && b.site.as_deref() == Some(from) {
                b.site = Some(to.to_string());
                linked.push(b.full_name.clone());
            }
        }
        if !linked.is_empty() {
            crate::store::persist_or_revert(state, &mut cfg, |c| {
                for b in c.storage.buckets.iter_mut().filter(|b| linked.contains(&b.full_name)) {
                    b.site = Some(from.to_string());
                }
            })
            .map_err(|e| anyhow!("saving the bucket links: {e}"))?;
        }
        (
            cfg.storage.app_keys.iter().any(|k| k.owner == owner && k.site == from),
            storage_env(&cfg).is_ok(),
        )
    };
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
    let Some(entry) = cfg.storage.app_keys.iter().find(|k| k.owner == owner && k.site == site) else {
        return Ok(None);
    };
    s3_env_pairs(cfg, entry)
        .map(Some)
        .ok_or_else(|| anyhow!("the S3 key of {owner}/{site} has no stored secret: the app's storage credentials cannot be restored"))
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
    if let Some(b) = cfg
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == entry.owner && b.site.as_deref() == Some(entry.site.as_str()))
    {
        env.push(("S3_BUCKET".into(), b.full_name.clone()));
    }
    Some(env)
}

/// Revokes an app's S3 key (site deletion, conversion to
/// static): the store then the registry. Idempotent. Best effort — the
/// garage key lost from the store will be purged by manual reconciliation.
pub async fn delete_app_key(state: &AppState, owner: &str, site: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
        .cloned()
    else {
        return Ok(());
    };
    if let Ok(env) = storage_env(&cfg0) {
        // `podman network rm -f` (run just before, at site deletion)
        // flaps oi-garage's published rootlessport for ~5 s:
        // we retry with backoff instead of leaving an orphan key.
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
                    tracing::warn!("garage key delete attempt {attempt} failed ({owner}/{site}): {e:#}");
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
            }
        }
        if last_err.is_some() {
            tracing::warn!("garage key delete permanently failed ({owner}/{site}) — orphaned key to purge manually");
        }
    }
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage key delete, no lock held there); a failed disk
    // write restores the in-memory entry (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage
            .app_keys
            .retain(|k| !(k.owner == owner && k.site == site));
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.app_keys.push(entry);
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
    cfg.storage
        .app_keys
        .retain(|k| !(k.owner == owner && k.site == site));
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
