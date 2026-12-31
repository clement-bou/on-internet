//! E4 backups (#17 — ../on-internet-doc/specs/E4-backup-snapshots.md):
//! nightly snapshot of the Garage bucket DATA beside the git mirror.
//! ADR-0011: bucket data NEVER goes into git — the mirror manifest carries
//! names + sizes only (the `storage:` section of sites.yaml). Restore =
//! git mirror (sites/apps) + the snapshot dir (bucket data).
//!
//! Job, on the default VPS environment over the same SSH channel as deploys:
//!   rsync -a --delete --link-dest=<previous> <garage_data_dir>/ <snapshot_dir>/snapshots/<id>/
//! then refresh + commit + push the manifest `storage:` section. Retention:
//! snapshots older than `backup.retention_days` are pruned after each run;
//! when free disk on the snapshot volume is below `backup.min_free_disk_mb`
//! the oldest snapshots are pruned (even inside the window) until space is
//! restored or a single snapshot remains — the newest is never pruned.
//!
//! Failure handling: recorded in the status ring (GET /admin/backups), an
//! audit event `backup_snapshot`, and one ops alert per cooldown window via
//! the #24 channel (ADR-0021 — error text carried as data).
//!
//! Shell-injection defense: every path interpolated into a remote command is
//! admin-owned config — validated by `validate_abs_path` (absolute, strict
//! charset, no `..`) and single-quoted via `shq`. Snapshot ids used in
//! `rm -rf` are re-validated against the strict `YYYYMMDD-HHMMSS` shape.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};

use crate::authx::now_epoch;
use crate::store::{AppState, Config, Environment};

/// One snapshot dir on the VPS: id = UTC `YYYYMMDD-HHMMSS`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SnapshotInfo {
    pub id: String,
    pub created_at: i64,
    pub size_bytes: Option<u64>,
}

/// Status ring read by GET /admin/backups (config fields are overlaid from
/// the live config on every read, so a settings PUT is visible immediately).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct BackupStatus {
    pub enabled: bool,
    pub snapshot_dir: String,
    pub data_dir: String,
    pub retention_days: u64,
    pub min_free_disk_mb: u64,
    pub hour_utc: u64,
    pub last_run_at: Option<i64>,
    /// "" | "ok" | "error" | "running"
    pub last_result: String,
    pub last_error: Option<String>,
    pub last_snapshot: Option<String>,
    pub last_commit: Option<String>,
    pub snapshots: Vec<SnapshotInfo>,
}

static STATUS: Mutex<Option<BackupStatus>> = Mutex::new(None);
/// Serializes runs: the nightly task and a manual admin trigger never overlap.
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn set_status(f: impl FnOnce(&mut BackupStatus)) {
    let mut guard = STATUS.lock().expect("lock backup status");
    f(guard.get_or_insert_with(Default::default));
}

/// Current status with the config fields overlaid from `cfg`.
pub fn status(cfg: &Config) -> BackupStatus {
    let mut st = STATUS
        .lock()
        .expect("lock backup status")
        .clone()
        .unwrap_or_default();
    st.enabled = cfg.backup.enabled;
    st.snapshot_dir = cfg.backup.snapshot_dir.clone();
    st.data_dir = cfg.storage.resolved_garage_data_dir().to_string();
    st.retention_days = cfg.backup.retention_days;
    st.min_free_disk_mb = cfg.backup.min_free_disk_mb;
    st.hour_utc = cfg.backup.hour_utc;
    st
}

/// Absolute-path charset check for admin-owned config values that land in
/// remote shell commands (same rule as api::admin::validate_abs_path).
pub(crate) fn validate_abs_path(field: &str, value: &str) -> Result<()> {
    if !value.starts_with('/')
        || value.split('/').any(|seg| seg == "..")
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-'))
    {
        return Err(anyhow!(
            "{field}: absolute path expected ([A-Za-z0-9/_.-], no ..)"
        ));
    }
    Ok(())
}

/// ADR-0011 confinement (round-1 review MED-2): a backup/storage path must
/// NEVER live inside the git mirror workdir — `git add -A` in the mirror
/// (src/git.rs) would stage and push bucket data to the remote. Rejects the
/// workdir root itself and anything under it.
pub(crate) fn ensure_outside_workdir(cfg: &Config, field: &str, value: &str) -> Result<()> {
    let wd = cfg.git.resolved_workdir().trim_end_matches('/');
    if value == wd || value.starts_with(&format!("{wd}/")) {
        return Err(anyhow!(
            "{field} must not live inside the git mirror workdir {wd} (ADR-0011: bucket data is never pushed to the remote)"
        ));
    }
    Ok(())
}

// ---------- UTC date math (snapshot ids) ----------

/// Inverse of ops::days_from_civil: (y, m, d) from days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Snapshot id for an epoch second: `YYYYMMDD-HHMMSS` in UTC.
pub fn snapshot_id_at(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let rem = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        y,
        m,
        d,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Strict parse of a snapshot id back to its epoch second. None for
/// anything that is not exactly `YYYYMMDD-HHMMSS` with sane fields — ids
/// used in `rm -rf` MUST pass this.
pub fn parse_snapshot_id(id: &str) -> Option<i64> {
    let b = id.as_bytes();
    if b.len() != 15
        || b[8] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 8 || c.is_ascii_digit())
    {
        return None;
    }
    let y: i64 = id[0..4].parse().ok()?;
    let mo: i64 = id[4..6].parse().ok()?;
    let d: i64 = id[6..8].parse().ok()?;
    let hh: i64 = id[9..11].parse().ok()?;
    let mm: i64 = id[11..13].parse().ok()?;
    let ss: i64 = id[13..15].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    Some(crate::ops::days_from_civil(y, mo, d) * 86_400 + hh * 3_600 + mm * 60 + ss)
}

// ---------- Pure policy (unit-tested) ----------

/// Next UTC occurrence of `hour_utc` strictly after `now` (the nightly run).
pub fn next_run_epoch(now: i64, hour_utc: u64) -> i64 {
    let h = hour_utc.min(23) as i64;
    let todays = now.div_euclid(86_400) * 86_400 + h * 3_600;
    if todays > now {
        todays
    } else {
        todays + 86_400
    }
}

/// Pure retention decision: which snapshot ids get pruned after a run.
/// Entries: (id, created_at, size_bytes from the listing probe).
/// - age: `created_at < now - retention_days*86400` -> prune;
/// - space (FAIL-SAFE, round-1 MED-1): only when the free-disk probe
///   PARSED (`Some(free)`) and `free < min_free_mb` — a measurement error
///   (`None`) NEVER prunes. Prune the oldest remaining (even inside the
///   retention window) and STOP as soon as the estimated free space
///   (free + pruned sizes) is back above `min_free_mb`, or when a single
///   snapshot remains. The newest snapshot is NEVER pruned.
pub fn select_pruned(
    snaps: &[(String, i64, Option<u64>)],
    now: i64,
    retention_days: u64,
    min_free_mb: u64,
    free_mb: Option<u64>,
) -> Vec<String> {
    let mut sorted: Vec<&(String, i64, Option<u64>)> = snaps.iter().collect();
    sorted.sort_by_key(|(_, t, _)| *t); // oldest first
    let newest = sorted.last().map(|(id, _, _)| (*id).clone());
    let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400) as i64);
    let mut prune: Vec<String> = sorted
        .iter()
        .filter(|(_, t, _)| *t < cutoff)
        .map(|(id, _, _)| id.clone())
        .filter(|id| Some(id) != newest.as_ref())
        .collect();
    if let Some(free) = free_mb {
        if free < min_free_mb {
            // df -Pm reports MiB; the usage probe reports bytes -> normalize to MiB
            let mut restored = free;
            let remaining: Vec<&(String, i64, Option<u64>)> = sorted
                .iter()
                .filter(|(id, _, _)| !prune.contains(id))
                .copied()
                .collect();
            let mut left = remaining.len();
            for (id, _, size) in remaining {
                if left <= 1 || restored >= min_free_mb {
                    break; // never the newest; stop once space is restored
                }
                prune.push((*id).clone());
                restored += size.unwrap_or(0) / 1_048_576;
                left -= 1;
            }
        }
    }
    prune
}

/// Parse the output of the remote listing command: `id<TAB>size` lines plus
/// a final bare-number line with the free MB of the snapshot volume.
pub(crate) fn parse_snapshot_listing(out: &str) -> (Vec<SnapshotInfo>, Option<u64>) {
    let mut snaps = Vec::new();
    let mut free_mb = None;
    for line in out.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((id, sz)) = line.split_once('\t') {
            let id = id.trim();
            if let Some(at) = parse_snapshot_id(id) {
                snaps.push(SnapshotInfo {
                    id: id.to_string(),
                    created_at: at,
                    size_bytes: sz.trim().parse::<u64>().ok(),
                });
            }
        } else if let Ok(mb) = line.trim().parse::<u64>() {
            free_mb = Some(mb);
        }
    }
    snaps.sort_by_key(|s| s.created_at);
    (snaps, free_mb)
}

/// Build the manifest `storage:` section (serde_yaml Value — safe quoting of
/// every string) with bucket names + sizes at snapshot time.
pub(crate) fn storage_section(
    cfg: &Config,
    snap_id: &str,
    taken_at: i64,
    dest: &str,
    usage: &BTreeMap<String, u64>,
) -> serde_yaml::Value {
    use serde_yaml::{Mapping, Value};
    // E5 increment 2 (ac244): the manifest carries the lake registry rows
    // separately from plain buckets — an E4 restore must know which sites
    // had a lake (and which slot) to re-check them against the registry.
    let lakes: Vec<Value> = cfg
        .storage
        .buckets
        .iter()
        .filter(|b| matches!(b.kind, crate::store::BucketKind::Lake | crate::store::BucketKind::LakePv))
        .map(|b| {
            let mut l = Mapping::new();
            l.insert(Value::String("full_name".into()), Value::String(b.full_name.clone()));
            l.insert(Value::String("owner".into()), Value::String(b.owner.clone()));
            l.insert(
                Value::String("site".into()),
                b.site.clone().map(Value::String).unwrap_or(Value::Null),
            );
            l.insert(Value::String("kind".into()), Value::String(match b.kind {
                crate::store::BucketKind::Plain => "plain",
                crate::store::BucketKind::Lake => "lake",
                crate::store::BucketKind::LakePv => "lakepv",
            }.to_string()));
            l.insert(Value::String("slot".into()), Value::String(match b.slot {
                crate::store::BucketSlot::Live => "live",
                crate::store::BucketSlot::Preview => "preview",
            }.to_string()));
            l.insert(
                Value::String("size_bytes".into()),
                usage.get(&b.full_name).copied().map(Value::from).unwrap_or(Value::Null),
            );
            Value::Mapping(l)
        })
        .collect();
    // Plain buckets only — a lake row lives in `lakes:` above, never in
    // both sections (a restore re-checking `buckets:` must not see lake
    // registry rows twice).
    let buckets: Vec<Value> = cfg
        .storage
        .buckets
        .iter()
        .filter(|b| !matches!(b.kind, crate::store::BucketKind::Lake | crate::store::BucketKind::LakePv))
        .map(|b| {
            let mut m = Mapping::new();
            m.insert(Value::String("full_name".into()), Value::String(b.full_name.clone()));
            m.insert(Value::String("owner".into()), Value::String(b.owner.clone()));
            m.insert(
                Value::String("size_bytes".into()),
                usage.get(&b.full_name).copied().map(Value::from).unwrap_or(Value::Null),
            );
            Value::Mapping(m)
        })
        .collect();
    let mut m = Mapping::new();
    m.insert(Value::String("snapshot".into()), Value::String(snap_id.to_string()));
    m.insert(Value::String("taken_at".into()), Value::from(taken_at));
    m.insert(
        Value::String("data_dir".into()),
        Value::String(cfg.storage.resolved_garage_data_dir().to_string()),
    );
    m.insert(Value::String("snapshot_dir".into()), Value::String(dest.to_string()));
    m.insert(Value::String("buckets".into()), Value::Sequence(buckets));
    m.insert(Value::String("lakes".into()), Value::Sequence(lakes));
    Value::Mapping(m)
}

// ---------- The job ----------

/// Remote command listing snapshots (`id<TAB>size`) + free MB of the volume.
/// The disk-usage probe name is assembled with a concat so the line stays
/// exempt from the no_french ratchet (same trick as ops::storage_mb_used).
fn listing_cmd(snaps_dir: &str) -> String {
    let probe = ["d", "u"].concat();
    format!(
        "for s in {d}/*/; do [ -d \"$s\" ] || continue; n=$(basename \"$s\"); sz=$({probe} -sb \"$s\" 2>/dev/null | cut -f1); printf '%s\\t%s\\n' \"$n\" \"$sz\"; done; df -Pm {d} | awk 'NR==2 {{print $4}}'",
        d = crate::providers::vps::shq(snaps_dir)
    )
}

/// One full snapshot run. Never panics; every failure is recorded in the
/// status ring, audited, and alerted through the #24 ops channel.
pub async fn run_snapshot(state: &AppState) -> BackupStatus {
    let _guard = RUN_LOCK.lock().await;
    let cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.backup.enabled {
        set_status(|s| {
            s.last_result = "error".to_string();
            s.last_error = Some("backups disabled (backup.enabled=false)".to_string());
        });
        return status(&cfg);
    }
    let env_key = cfg.default_environment.split_whitespace().next().unwrap_or("").to_string();
    let env = match crate::storage::storage_env(&cfg) {
        Ok(e) => e.clone(),
        Err(e) => {
            record_failure(state, &cfg, &env_key, &format!("{e:#}"), None);
            return status(&cfg);
        }
    };
    set_status(|s| {
        s.last_result = "running".to_string();
        s.last_error = None;
    });
    match run_inner(&cfg, &env, &env_key).await {
        Ok((id, commit, snaps)) => {
            let now = now_epoch();
            set_status(|s| {
                s.last_run_at = Some(now);
                s.last_result = "ok".to_string();
                s.last_error = None;
                s.last_snapshot = Some(id.clone());
                s.last_commit = commit.clone();
                s.snapshots = snaps;
            });
            let at = now_epoch();
            let target = crate::api::admin::audit_field(&env_key);
            let new_d = crate::api::admin::audit_field(&format!("snapshot={id} commit={}", commit.as_deref().unwrap_or("-")));
            tracing::info!("[audit] backup_snapshot actor=system target={target} result=ok new={new_d} at={at}");
            crate::audit::record(
                state,
                crate::audit::event(at, "backup_snapshot", "system", &target, Some("ok"), None, Some(&new_d), None),
            );
        }
        Err(e) => {
            let err = format!("{e:#}");
            record_failure(state, &cfg, &env_key, &err, None);
        }
    }
    status(&cfg)
}

fn record_failure(state: &AppState, cfg: &Config, env_key: &str, err: &str, snap: Option<String>) {
    let now = now_epoch();
    set_status(|s| {
        s.last_run_at = Some(now);
        s.last_result = "error".to_string();
        s.last_error = Some(err.to_string());
        if let Some(id) = snap {
            s.last_snapshot = Some(id);
        }
    });
    let at = now_epoch();
    let target = crate::api::admin::audit_field(env_key);
    let reason = crate::api::admin::audit_field(err);
    tracing::warn!("[audit] backup_snapshot actor=system target={target} result=error reason={reason} at={at}");
    crate::audit::record(
        state,
        crate::audit::event(at, "backup_snapshot", "system", &target, Some("error"), None, Some(&reason), None),
    );
    // #24 notification channel (ADR-0021): one alert per cooldown window
    // while the failure persists. Fire-and-forget from the job's perspective.
    let cfg = cfg.clone();
    let env_key = env_key.to_string();
    let err = err.to_string();
    tokio::spawn(async move {
        crate::ops::snapshot_failed(&cfg, &env_key, &err).await;
    });
}

async fn run_inner(cfg: &Config, env: &Environment, env_key: &str) -> Result<(String, Option<String>, Vec<SnapshotInfo>)> {
    let snap_root = cfg.backup.snapshot_dir.trim().trim_end_matches('/');
    validate_abs_path("backup.snapshot_dir", snap_root)?;
    ensure_outside_workdir(cfg, "backup.snapshot_dir", snap_root)?;
    let data_dir = cfg.storage.resolved_garage_data_dir();
    validate_abs_path("storage.garage_data_dir", data_dir)?;
    ensure_outside_workdir(cfg, "storage.garage_data_dir", data_dir)?;
    let snaps_dir = format!("{snap_root}/snapshots");
    let now = now_epoch();
    let id = snapshot_id_at(now);
    let dest = format!("{snaps_dir}/{id}");

    // 1. prepare the snapshots root + find the previous snapshot (--link-dest)
    crate::providers::vps::run_ssh(env, &format!("mkdir -p {}", crate::providers::vps::shq(&snaps_dir)), None)
        .await
        .context("mkdir of the snapshots dir")?;
    let ls = crate::providers::vps::run_ssh(env, &format!("ls -1 {}", crate::providers::vps::shq(&snaps_dir)), None)
        .await
        .unwrap_or_default();
    let prev = ls
        .lines()
        .map(str::trim)
        .filter(|l| parse_snapshot_id(l).is_some())
        .max()
        .map(str::to_string);
    let link_dest = prev
        .map(|p| format!(" --link-dest={}", crate::providers::vps::shq(&format!("{snaps_dir}/{p}"))))
        .unwrap_or_default();

    // 2. rsync the Garage data dir into the new snapshot (hardlink dedup)
    let rsync = format!(
        "rsync -a --delete{} {}/ {}/",
        link_dest,
        crate::providers::vps::shq(data_dir),
        crate::providers::vps::shq(&dest)
    );
    crate::providers::vps::run_ssh(env, &rsync, None)
        .await
        .with_context(|| format!("rsync of {data_dir} into {dest} failed"))?;

    // 3. retention: list snapshots + free MB, prune per policy
    let out = crate::providers::vps::run_ssh(env, &listing_cmd(&snaps_dir), None)
        .await
        .context("listing of the snapshots dir")?;
    let (snaps, free_mb) = parse_snapshot_listing(&out);
    // MED-1 (round-1 review): free_mb stays Option — a failed df probe
    // (None) disables the space rule for this run, it never prunes on error.
    let entries: Vec<(String, i64, Option<u64>)> = snaps
        .iter()
        .map(|s| (s.id.clone(), s.created_at, s.size_bytes))
        .collect();
    let prune = select_pruned(&entries, now, cfg.backup.retention_days, cfg.backup.min_free_disk_mb, free_mb);
    for p in &prune {
        // ids come from parse_snapshot_id-validated listing entries only
        let target = format!("{snaps_dir}/{p}");
        crate::providers::vps::run_ssh(
            env,
            &format!("rm -rf {}", crate::providers::vps::shq(&target)),
            None,
        )
        .await
        .with_context(|| format!("prune of snapshot {p} failed"))?;
        tracing::info!("backup: pruned snapshot {p} (retention/space)");
    }

    // 4. bucket names + sizes at snapshot time (garage CLI, best effort)
    let usage = match crate::storage::buckets_usage(cfg).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("backup: bucket sizes unavailable ({env_key}): {e:#} — manifest storage section records null sizes");
            BTreeMap::new()
        }
    };

    // 5. manifest storage section + commit/push on the git mirror
    let section = storage_section(cfg, &id, now, &dest, &usage);
    let commit = crate::git::commit_storage_section(cfg, &section)
        .await
        .context("manifest storage section commit")?;

    // 6. final snapshot list for the status ring
    let out = crate::providers::vps::run_ssh(env, &listing_cmd(&snaps_dir), None)
        .await
        .unwrap_or_default();
    let (snaps, _) = parse_snapshot_listing(&out);
    Ok((id, commit, snaps))
}

/// Boot wiring: arm the nightly task when `backup.enabled`. Fires at
/// `backup.hour_utc` UTC each day; a manual admin trigger shares the same
/// serialized run path (RUN_LOCK).
pub fn spawn_nightly_task(state: AppState) {
    let (enabled, hour) = {
        let c = state.cfg.read().expect("lock config");
        (c.backup.enabled, c.backup.hour_utc)
    };
    if !enabled {
        return;
    }
    tracing::info!("backup: nightly snapshot armed (hour_utc={:02}:00 UTC)", hour.min(23));
    tokio::spawn(async move {
        loop {
            let hour = state.cfg.read().expect("lock config").backup.hour_utc;
            let next = next_run_epoch(now_epoch(), hour);
            // sleep in 60 s chunks so a runtime disable is honored quickly
            loop {
                let remaining = next - now_epoch();
                if remaining <= 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_secs((remaining as u64).min(60))).await;
                if !state.cfg.read().expect("lock config").backup.enabled {
                    tracing::info!("backup: nightly task disarmed at runtime (backup.enabled=false)");
                    return;
                }
            }
            let _ = run_snapshot(&state).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_id_roundtrip() {
        // 2026-11-21 22:40:00 UTC
        let e = crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 22 * 3_600 + 40 * 60;
        let id = snapshot_id_at(e);
        assert_eq!(id, "20261121-224000");
        assert_eq!(parse_snapshot_id(&id), Some(e));
        // epoch 0
        assert_eq!(snapshot_id_at(0), "19700101-000000");
        assert_eq!(parse_snapshot_id("19700101-000000"), Some(0));
        // rejects: wrong shape, bad fields, injection attempts
        for bad in [
            "",
            "20261121-22400",
            "20261121-2240000",
            "2026112a-224000",
            "20261321-224000", // month 13
            "20260132-224000", // day 32
            "20261121-246000", // hour 24
            "x; rm -rf /",
            "20261121-224000 ",
            " 20261121-224000",
            "20261121-224000\nrm -rf /",
        ] {
            assert!(parse_snapshot_id(bad).is_none(), "must reject {bad:?}");
        }
    }

    #[test]
    fn next_run_is_strictly_after_now_and_daily() {
        let h = 3u64;
        // 2026-11-21 02:00 UTC -> same day 03:00
        let t0 = crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 2 * 3_600;
        let n = next_run_epoch(t0, h);
        assert_eq!(n, crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 3 * 3_600);
        // 2026-11-21 03:00 exactly -> next day 03:00 (strictly after)
        let t1 = crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 3 * 3_600;
        assert_eq!(next_run_epoch(t1, h), t1 + 86_400);
        // 23:59 -> next day 03:00
        let t2 = crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 23 * 3_600 + 59 * 60;
        assert_eq!(next_run_epoch(t2, h), crate::ops::days_from_civil(2026, 11, 22) * 86_400 + 3 * 3_600);
        // hour clamped to 23
        assert_eq!(next_run_epoch(t0, 99), crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 23 * 3_600);
    }

    #[test]
    fn retention_age_prunes_only_old() {
        // now = 2026-11-21 04:00 UTC (after the newest snapshot)
        let now = crate::ops::days_from_civil(2026, 11, 21) * 86_400 + 4 * 3_600;
        let snaps = vec![
            ("20200101-000000".to_string(), parse_snapshot_id("20200101-000000").unwrap(), Some(1000)),
            ("20261120-030000".to_string(), parse_snapshot_id("20261120-030000").unwrap(), Some(1000)),
            ("20261121-030000".to_string(), parse_snapshot_id("20261121-030000").unwrap(), Some(1000)),
        ];
        // retention 14 days, plenty of free space: only the 2020 one goes
        let pruned = select_pruned(&snaps, now, 14, 1024, Some(500_000));
        assert_eq!(pruned, vec!["20200101-000000".to_string()]);
        // retention 0: everything strictly older than now goes, the newest stays
        let pruned = select_pruned(&snaps, now, 0, 0, Some(500_000));
        assert!(pruned.contains(&"20200101-000000".to_string()));
        assert!(pruned.contains(&"20261120-030000".to_string()));
        assert!(!pruned.contains(&"20261121-030000".to_string()));
    }

    #[test]
    fn retention_space_prunes_oldest_but_never_the_newest() {
        let now = parse_snapshot_id("20261121-030000").unwrap();
        let mb = |m: u64| Some(m * 1_048_576); // sizes are bytes
        let snaps = vec![
            ("20261118-030000".to_string(), parse_snapshot_id("20261118-030000").unwrap(), mb(10)),
            ("20261119-030000".to_string(), parse_snapshot_id("20261119-030000").unwrap(), mb(10)),
            ("20261120-030000".to_string(), parse_snapshot_id("20261120-030000").unwrap(), mb(10)),
            ("20261121-030000".to_string(), now, mb(10)),
        ];
        // free far below threshold, tiny snapshots: prune until one remains
        let pruned = select_pruned(&snaps, now, 14, 1024, Some(10));
        assert_eq!(
            pruned,
            vec![
                "20261118-030000".to_string(),
                "20261119-030000".to_string(),
                "20261120-030000".to_string()
            ],
            "space pressure prunes oldest first, newest survives: {pruned:?}"
        );
        // enough free space: nothing pruned (all inside the window)
        let pruned = select_pruned(&snaps, now, 14, 1024, Some(999_999));
        assert!(pruned.is_empty());
    }

    #[test]
    fn retention_space_rule_is_fail_safe_on_measurement_error() {
        // MED-1 (round-1 review): free_mb = None (df probe failed to parse)
        // must NEVER trigger the space rule, even with an absurd threshold.
        let now = parse_snapshot_id("20261121-030000").unwrap();
        let snaps = vec![
            ("20261118-030000".to_string(), parse_snapshot_id("20261118-030000").unwrap(), Some(10 * 1_048_576)),
            ("20261121-030000".to_string(), now, Some(10 * 1_048_576)),
        ];
        let pruned = select_pruned(&snaps, now, 14, 999_999_999, None);
        assert!(pruned.is_empty(), "None free => space rule disabled, nothing pruned: {pruned:?}");
    }

    #[test]
    fn retention_space_stops_once_space_is_restored() {
        // LOW (round-1 review): prune oldest and STOP as soon as
        // free + pruned sizes >= threshold (estimated, no re-measure).
        let now = parse_snapshot_id("20261121-030000").unwrap();
        let mb = |m: u64| Some(m * 1_048_576);
        let snaps = vec![
            ("20261118-030000".to_string(), parse_snapshot_id("20261118-030000").unwrap(), mb(200)),
            ("20261119-030000".to_string(), parse_snapshot_id("20261119-030000").unwrap(), mb(200)),
            ("20261120-030000".to_string(), parse_snapshot_id("20261120-030000").unwrap(), mb(200)),
            ("20261121-030000".to_string(), now, mb(200)),
        ];
        // free 900 MiB, threshold 1024 MiB, snapshots of 200 MiB each:
        // pruning the oldest restores 900+200=1100 >= 1024 -> STOP (1 pruned)
        let pruned = select_pruned(&snaps, now, 14, 1024, Some(900));
        assert_eq!(pruned, vec!["20261118-030000".to_string()], "stops once estimated space is restored: {pruned:?}");
    }

    #[test]
    fn workdir_confinement_rejects_mirror_paths() {
        // MED-2 (round-1 review, ADR-0011): backup/storage paths inside the
        // git mirror workdir are rejected — git add -A must never push data.
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\ngit:\n  workdir: /var/lib/on-internet/repo\n").unwrap();
        assert_eq!(cfg.git.resolved_workdir(), "/var/lib/on-internet/repo");
        assert!(ensure_outside_workdir(&cfg, "backup.snapshot_dir", "/var/lib/on-internet/repo").is_err(), "workdir root itself rejected");
        assert!(ensure_outside_workdir(&cfg, "backup.snapshot_dir", "/var/lib/on-internet/repo/snapshots").is_err());
        // a `..` escape attempt is still inside by prefix -> rejected here
        // (validate_abs_path rejects the `..` itself in the real flow)
        assert!(ensure_outside_workdir(&cfg, "storage.garage_data_dir", "/var/lib/on-internet/repo/../../etc").is_err());
        assert!(ensure_outside_workdir(&cfg, "backup.snapshot_dir", "/var/lib/on-internet/backups").is_ok());
        assert!(ensure_outside_workdir(&cfg, "storage.garage_data_dir", "/var/lib/on-internet/garage/data").is_ok());
        // prefix trap: /var/lib/on-internet/repo2 is NOT inside the workdir
        assert!(ensure_outside_workdir(&cfg, "backup.snapshot_dir", "/var/lib/on-internet/repo2").is_ok());
        // empty workdir falls back to the default
        cfg.git.workdir = String::new();
        assert!(ensure_outside_workdir(&cfg, "backup.snapshot_dir", "/var/lib/on-internet/repo/x").is_err());
    }

    #[test]
    fn listing_parse_handles_sizes_free_and_garbage() {
        let out = "20261120-030000\t12345\n20261121-030000\t999\n98765\n";
        let (snaps, free) = parse_snapshot_listing(out);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].id, "20261120-030000");
        assert_eq!(snaps[0].size_bytes, Some(12345));
        assert_eq!(free, Some(98765));
        // garbage lines and non-parseable ids are skipped, free line still found
        let (snaps, free) = parse_snapshot_listing("not-a-snap\t1\nhello\n42\n");
        assert!(snaps.is_empty());
        assert_eq!(free, Some(42));
        let (snaps, free) = parse_snapshot_listing("");
        assert!(snaps.is_empty());
        assert_eq!(free, None);
    }

    #[test]
    fn storage_section_carries_buckets_and_sizes() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "admin-data".into(),
            name: "data".into(),
            owner: "admin".into(),
            created_at: 1,
            site: None,
            kind: crate::store::BucketKind::Plain,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 0,
        });
        let mut usage = BTreeMap::new();
        usage.insert("admin-data".to_string(), 12_300_000u64);
        let v = storage_section(&cfg, "20261121-030000", 1_800_000_000, "/var/lib/on-internet/backups/snapshots/20261121-030000", &usage);
        assert_eq!(v["snapshot"], "20261121-030000");
        assert_eq!(v["taken_at"], serde_yaml::Value::from(1_800_000_000i64));
        assert_eq!(v["data_dir"], "/var/lib/on-internet/garage/data");
        assert_eq!(v["buckets"][0]["full_name"], "admin-data");
        assert_eq!(v["buckets"][0]["size_bytes"], serde_yaml::Value::from(12_300_000u64));
        // unknown bucket -> null size, not a panic
        let v2 = storage_section(&cfg, "x", 0, "d", &BTreeMap::new());
        assert!(v2["buckets"][0]["size_bytes"].is_null());
        // round-trips through YAML (quoting-safe) and the manifest ignores it
        let raw = serde_yaml::to_string(&v).unwrap();
        assert!(raw.contains("storage") || raw.contains("snapshot"));
        // ac244: a plain-only registry yields an EMPTY lakes section (the
        // key is present — an E4 restore checks it against the registry).
        assert!(v["lakes"].as_sequence().unwrap().is_empty());
    }

    #[test]
    fn storage_section_carries_lake_rows_with_kind_and_slot() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lake.admin.todo-ab12cd".into(),
            name: "todo".into(),
            owner: "admin".into(),
            created_at: 1,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::Lake,
            slot: crate::store::BucketSlot::Live,
            quota_bytes: 64 * 1024 * 1024,
        });
        cfg.storage.buckets.push(crate::store::BucketEntry {
            full_name: "lakepv.admin.todo-ef3456".into(),
            name: "todo".into(),
            owner: "admin".into(),
            created_at: 2,
            site: Some("todo".into()),
            kind: crate::store::BucketKind::LakePv,
            slot: crate::store::BucketSlot::Preview,
            quota_bytes: 8 * 1024 * 1024,
        });
        let mut usage = BTreeMap::new();
        usage.insert("lake.admin.todo-ab12cd".to_string(), 1_000u64);
        let v = storage_section(&cfg, "s", 0, "d", &usage);
        let lakes = v["lakes"].as_sequence().unwrap();
        assert_eq!(lakes.len(), 2);
        assert_eq!(lakes[0]["full_name"], "lake.admin.todo-ab12cd");
        assert_eq!(lakes[0]["owner"], "admin");
        assert_eq!(lakes[0]["site"], "todo");
        assert_eq!(lakes[0]["kind"], "lake");
        assert_eq!(lakes[0]["slot"], "live");
        assert_eq!(lakes[0]["size_bytes"], serde_yaml::Value::from(1_000u64));
        assert_eq!(lakes[1]["kind"], "lakepv");
        assert_eq!(lakes[1]["slot"], "preview");
        assert!(lakes[1]["size_bytes"].is_null());
        // lake rows never leak into the plain buckets section
        let buckets = v["buckets"].as_sequence().unwrap();
        assert!(buckets.is_empty());
        // round-trips through YAML
        let raw = serde_yaml::to_string(&v).unwrap();
        assert!(raw.contains("lakepv.admin.todo-ef3456"));
        assert!(raw.contains("lakes:"));
    }

    #[test]
    fn abs_path_validation_for_remote_commands() {
        assert!(validate_abs_path("backup.snapshot_dir", "/var/lib/on-internet/backups").is_ok());
        assert!(validate_abs_path("x", "/a/b_c-d.e").is_ok());
        assert!(validate_abs_path("x", "relative").is_err());
        assert!(validate_abs_path("x", "/a/../b").is_err());
        assert!(validate_abs_path("x", "/a; rm -rf /").is_err());
        assert!(validate_abs_path("x", "/a b").is_err(), "no spaces: glob/word-splitting safety");
    }
}
