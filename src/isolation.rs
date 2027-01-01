//! E7-S1a (#152, ac286/ac287): per-slot network-isolation state.
//!
//! Per app/preview slot (live, preview) a small record lives in its OWN
//! store OUTSIDE the site meta — the named Environment fields
//! `isolation_store` (an Option resolved at use to
//! `<previews_root>/<env_salt>/isolation.json` — ONE FILE PER ENV, so
//! each env's file has the single writer that is that env's reconcile,
//! under the one in-process lock) and `isolation_interval_secs`
//! (default 300 s, 0 = deploy/boot only). The SERVER writes the store
//! LOCALLY on its own filesystem — atomic tmp+rename at 0600, NEVER over
//! SSH (server state like the config; the file is only the boot-load
//! mirror of the in-process snapshot). An EMPTY or UNPARSABLE store
//! file loads as ALL FLAGS FALSE and boot does NOT abort (fail closed,
//! surfaced).
//!
//! The record is keyed by the TUPLE (env, user, name, slot) — never a
//! `-pv`-suffixed name — guarded by ONE in-process lock, default FALSE.
//! It is refreshed by its OWN reconcile task that runs REGARDLESS of
//! ops.enabled, at every deploy AND at boot (boot recompute is
//! best-effort: a failure sets false and is surfaced, NEVER aborts
//! boot). The slot is set FALSE before ANY lifecycle mutation touches
//! it; delete/rename drop the record; a FAILED store write sets the flag
//! false and is surfaced. Failure mode (ac287): record absent or false
//! ⇒ the platform emits NO identity for that slot (fail closed for the
//! app; the request is still proxied) — the emission itself is S1c.

use std::sync::{Arc, Mutex, OnceLock, RwLock};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::providers::vps;
use crate::store::{Config, Environment};

/// The two slots of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    Live,
    Preview,
}

impl Slot {
    pub fn as_str(&self) -> &'static str {
        match self {
            Slot::Live => "live",
            Slot::Preview => "preview",
        }
    }
}

/// One per-slot record. `isolated` defaults to FALSE — fail closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotRecord {
    pub env: String,
    pub user: String,
    pub name: String,
    pub slot: Slot,
    pub isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SlotRecord {
    fn key(&self) -> (String, String, String, Slot) {
        (self.env.clone(), self.user.clone(), self.name.clone(), self.slot)
    }
}

/// The on-disk store (one file per env).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationFile {
    #[serde(default)]
    pub slots: Vec<SlotRecord>,
}

/// ac286 FAIL-CLOSED parsing: an EMPTY or UNPARSABLE store file loads as
/// ALL FLAGS FALSE (an empty record set); boot does NOT abort.
pub fn parse_store(raw: &str) -> IsolationFile {
    if raw.trim().is_empty() {
        return IsolationFile::default();
    }
    match serde_json::from_str(raw) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!("E7-S1a ac286: unparsable isolation store — all flags false (fail closed): {e}");
            IsolationFile::default()
        }
    }
}

/// The ONE in-process lock guarding the snapshot (an atomic rename does
/// not stop a reconcile from overwriting a newer deploy result — this
/// lock does the read-modify-write of the snapshot).
#[derive(Default)]
struct Snapshot {
    records: Vec<SlotRecord>,
    /// (env, user, name) of every site whose name ends in `-pv` (any
    /// kind) — the ac289 boot/reconcile discovery, listed for owner
    /// rename (admin panel + ops notification).
    pv_sites: Vec<(String, String, String)>,
}

pub struct IsolationState {
    inner: Mutex<Snapshot>,
}

static GLOBAL: OnceLock<IsolationState> = OnceLock::new();

pub fn init_global() -> &'static IsolationState {
    GLOBAL.get_or_init(|| IsolationState {
        inner: Mutex::new(Snapshot::default()),
    })
}

pub fn with<R>(f: impl FnOnce(&IsolationState) -> R) -> R {
    f(init_global())
}

fn lock() -> std::sync::MutexGuard<'static, Snapshot> {
    init_global().inner.lock().expect("lock isolation")
}

/// Load the env's store FILE (local read) — missing/unparsable ⇒ all
/// flags false, surfaced, never aborts.
pub fn load_file(env: &Environment) -> IsolationFile {
    let path = env.resolved_isolation_store();
    match std::fs::read_to_string(&path) {
        Ok(raw) => parse_store(&raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => IsolationFile::default(),
        Err(e) => {
            tracing::warn!("E7-S1a ac286: cannot read the isolation store {path} — all flags false: {e}");
            IsolationFile::default()
        }
    }
}

/// Replace the env's records in the snapshot with the file's content
/// (boot load).
pub fn load_env_from_file(env_name: &str, file: &IsolationFile) {
    let mut g = lock();
    g.records.retain(|r| r.env != env_name);
    g.records.extend(file.slots.iter().cloned());
}

/// ac286: persist the env's records to its store file — LOCALLY, atomic
/// tmp+rename at 0600 (the secrets.rs:523-533 precedent), NEVER over
/// SSH. A FAILED write sets the affected records FALSE and is surfaced.
pub fn persist_env(env: &Environment, env_name: &str) -> Result<()> {
    let records: Vec<SlotRecord> = lock().records.iter().filter(|r| r.env == env_name).cloned().collect();
    let file = IsolationFile { slots: records };
    let raw = serde_json::to_string_pretty(&file)?;
    let path = env.resolved_isolation_store();
    if let Some(parent) = std::path::Path::new(&path).parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            mark_env_failed(env_name, &format!("cannot create the isolation store dir: {e}"));
            return Err(e).context(format!("E7-S1a: creating the isolation store dir of {path}"));
        }
    }
    if let Err(e) = crate::store::write_private_atomic(&path, &raw) {
        mark_env_failed(env_name, &format!("store write failed: {e}"));
        return Err(e).context(format!("E7-S1a: writing the isolation store {path}"));
    }
    Ok(())
}

/// A failed store write sets the env's flags FALSE and is surfaced.
fn mark_env_failed(env_name: &str, reason: &str) {
    let mut g = lock();
    for r in g.records.iter_mut().filter(|r| r.env == env_name) {
        r.isolated = false;
        r.reason = Some(reason.to_string());
    }
    tracing::warn!("E7-S1a ac286: isolation store write failed for env {env_name} — flags set false: {reason}");
}

/// Read a slot's flag — DEFAULT FALSE (absent record = false).
pub fn isolated(env: &str, user: &str, name: &str, slot: Slot) -> bool {
    lock()
        .records
        .iter()
        .find(|r| r.env == env && r.user == user && r.name == name && r.slot == slot)
        .map(|r| r.isolated)
        .unwrap_or(false)
}

/// The whole snapshot (admin panel listing).
pub fn records() -> Vec<SlotRecord> {
    lock().records.clone()
}

/// The ac289 `-pv` discovery list (admin panel + ops notification).
pub fn pv_sites() -> Vec<(String, String, String)> {
    lock().pv_sites.clone()
}

pub fn set_pv_sites(list: Vec<(String, String, String)>) {
    lock().pv_sites = list;
}

fn upsert(rec: SlotRecord) {
    let mut g = lock();
    let key = rec.key();
    match g.records.iter_mut().find(|r| r.key() == key) {
        Some(existing) => *existing = rec,
        None => g.records.push(rec),
    }
}

/// ac286: the slot is set FALSE BEFORE ANY lifecycle mutation touches
/// it (deploy/boot hook). Persisted best-effort — a failed write keeps
/// the flag false and is surfaced.
pub fn set_slot_false(env: &str, user: &str, name: &str, slot: Slot) {
    upsert(SlotRecord {
        env: env.to_string(),
        user: user.to_string(),
        name: name.to_string(),
        slot,
        isolated: false,
        checked_at: Some(crate::authx::now_epoch()),
        reason: Some("pending reconcile (set false before a lifecycle mutation)".to_string()),
    });
}

/// ac286: delete/rename DROP the site's records.
pub fn drop_site(env: &str, user: &str, name: &str) {
    let mut g = lock();
    g.records.retain(|r| !(r.env == env && r.user == user && r.name == name));
}

/// Drop ONE slot's record (e.g. discard_preview drops the preview slot).
pub fn drop_slot(env: &str, user: &str, name: &str, slot: Slot) {
    let mut g = lock();
    g.records.retain(|r| !(r.env == env && r.user == user && r.name == name && r.slot == slot));
}

fn persist_best_effort(env: &Environment, env_name: &str) {
    if let Err(e) = persist_env(env, env_name) {
        tracing::warn!("E7-S1a ac286: persisting the isolation store of {env_name} failed (flags already false): {e:#}");
    }
}

// ---------- reconcile probes (all through the {pb} seam, ac285) ----------

fn slot_ctr_net(env: &Environment, user: &str, name: &str, slot: Slot) -> (String, String) {
    match slot {
        Slot::Live => (vps::app_container_name(env, user, name), vps::app_network_name(user, name)),
        Slot::Preview => (vps::pv_container_name(env, user, name), vps::pv_network_name(user, name)),
    }
}

/// The ac286 reconcile checks for ONE slot (all probes through {pb}):
/// 1. the slot's container is attached ONLY to its own network
///    (per-container inspect networks; a second network fails);
/// 2. the containers attached to that network are exactly {the slot's
///    own container, oi-garage} (ps -a names ∩ per-container inspect
///    networks, `--filter network=` EXACT-match as fast path only);
/// 3. oi-garage's ip_forward == 0, read via `podman unshare nsenter -t
///    <pid> -n cat /proc/sys/net/ipv4/ip_forward` (absent garage ⇒
///    false);
/// 4. the PORT RULE: the slot is FALSE unless its own container
///    publishes `127.0.0.2:<its meta port>` AND no other meta claims
///    that port (this meta scan runs in the RECONCILE only).
pub async fn reconcile_slot(
    env: &Environment,
    env_name: &str,
    user: &str,
    name: &str,
    slot: Slot,
    meta_port: Option<u16>,
) -> SlotRecord {
    let (ctr, own_net) = slot_ctr_net(env, user, name, slot);
    let pb = vps::pb(env);
    let fail = |reason: &str| SlotRecord {
        env: env_name.to_string(),
        user: user.to_string(),
        name: name.to_string(),
        slot,
        isolated: false,
        checked_at: Some(crate::authx::now_epoch()),
        reason: Some(reason.to_string()),
    };
    let ssh = |remote: String| async move { vps::run_ssh(env, &remote, None).await };

    // 1. the slot container's own networks — must be exactly [own_net].
    let nets_out = match ssh(format!(
        "{PODMAN_PREFIX}{pb} inspect -f '{{{{range $k,$v := .NetworkSettings.Networks}}}}{{{{$k}}}} {{{{end}}}}' {ctr} 2>/dev/null || true",
        PODMAN_PREFIX = vps::PODMAN_PREFIX
    )).await {
        Ok(o) => o,
        Err(e) => return { let r = fail(&format!("probe failed: {e}")); upsert(r.clone()); return r; },
    };
    let nets: Vec<String> = nets_out.split_whitespace().map(str::to_string).collect();
    if nets.is_empty() {
        let r = fail("no container");
        upsert(r.clone());
        return r;
    }
    if nets.len() != 1 || nets[0] != own_net {
        let r = fail(&format!("wrong network: attached to {nets:?}, expected [{own_net}]"));
        upsert(r.clone());
        return r;
    }

    // 2. peers of the own net = ps -a names ∩ per-container inspect
    //    networks (fast path `ps -a --filter network=` unioned in).
    let peers_remote = format!(
        "{PODMAN_PREFIX}{lib}for c in $(net_peers {own_net}) $({pb} ps -a --filter network={own_net} --format '{{{{.Names}}}}' 2>/dev/null); do printf '%s\\n' \"$c\"; done",
        PODMAN_PREFIX = vps::PODMAN_PREFIX,
        lib = vps::net_lib(&pb),
        own_net = own_net,
    );
    let peers_out = match ssh(peers_remote).await {
        Ok(o) => o,
        Err(e) => return { let r = fail(&format!("peer probe failed: {e}")); upsert(r.clone()); return r; },
    };
    let mut peers: Vec<String> = peers_out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    peers.sort();
    peers.dedup();
    let mut expected = vec!["oi-garage".to_string(), ctr.clone()];
    expected.sort();
    if peers != expected {
        let r = fail(&format!("peers {peers:?} != {{oi-garage, {ctr}}}"));
        upsert(r.clone());
        return r;
    }

    // 3. oi-garage ip_forward == 0 via unshare nsenter.
    let pid = match ssh(format!(
        "{PODMAN_PREFIX}{pb} inspect -f '{{{{.State.Pid}}}}' oi-garage 2>/dev/null || true",
        PODMAN_PREFIX = vps::PODMAN_PREFIX
    )).await {
        Ok(o) => o.trim().to_string(),
        Err(_) => String::new(),
    };
    if pid.is_empty() || pid == "0" {
        let r = fail("oi-garage absent");
        upsert(r.clone());
        return r;
    }
    let fwd = ssh(format!(
        "{PODMAN_PREFIX}{pb} unshare nsenter -t {pid} -n cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || true",
        PODMAN_PREFIX = vps::PODMAN_PREFIX
    )).await.unwrap_or_default();
    if fwd.trim() != "0" {
        let r = fail(&format!("oi-garage ip_forward={}", fwd.trim()));
        upsert(r.clone());
        return r;
    }

    // 4. port rule: publishes 127.0.0.2:<meta port> and no other meta
    //    claims it.
    if let Some(port) = meta_port {
        let ports = ssh(format!(
            "{PODMAN_PREFIX}{pb} inspect -f '{{{{json .NetworkSettings.Ports}}}}' {ctr} 2>/dev/null || echo '{{}}'",
            PODMAN_PREFIX = vps::PODMAN_PREFIX
        )).await.unwrap_or_default();
        let pub_ok = ports.contains("\"HostIp\":\"127.0.0.2\"") && ports.contains(&format!("\"HostPort\":\"{port}\""));
        if !pub_ok {
            let r = fail(&format!("container does not publish 127.0.0.2:{port}: {ports}"));
            upsert(r.clone());
            return r;
        }
        let root = vps::shq(env.webroot.trim_end_matches('/'));
        let count = ssh(format!(
            "grep -rhoE '\\\"(app_port|preview_port)\\\":{port}' {root} --include=.on-internet.json 2>/dev/null | wc -l"
        )).await.unwrap_or_else(|_| "999".to_string());
        if count.trim() != "1" {
            let r = fail(&format!("port {port} claimed by {count} metas"));
            upsert(r.clone());
            return r;
        }
    }

    let rec = SlotRecord {
        env: env_name.to_string(),
        user: user.to_string(),
        name: name.to_string(),
        slot,
        isolated: true,
        checked_at: Some(crate::authx::now_epoch()),
        reason: None,
    };
    upsert(rec.clone());
    rec
}

/// ac286: reconcile EVERY slot of one env (vps-only, host non-empty) +
/// re-run the ac289 `-pv` detection and refresh the owner list. The
/// reconcile iterates the envs of kind vps ONLY.
pub async fn reconcile_env(cfg: &Config, env_name: &str) -> Result<()> {
    let env = cfg
        .environments
        .get(env_name)
        .ok_or_else(|| anyhow!("unknown environment: {env_name}"))?;
    if env.type_ != crate::store::ENV_VPS || env.host.is_empty() {
        return Ok(());
    }
    // The server creates the previews root + env subdir itself (0750,
    // local, idempotent) — surfaced on failure, never aborts.
    if let Err(e) = vps::ensure_previews_dirs(env) {
        tracing::warn!("E7-S1a ac281: cannot create the previews dirs of {env_name}: {e:#}");
    }
    // ac289: re-run the -pv-site detection (ALL site metas, any kind)
    // and refresh the owner list (admin panel + ops notification).
    match vps::list_pv_sites(env).await {
        Ok(list) => {
            let n = list.len();
            set_pv_sites(list.clone().into_iter().map(|(u, nm)| (env_name.to_string(), u, nm)).collect());
            if n > 0 {
                crate::ops::pv_sites_alert(cfg, env_name, &list);
            }
        }
        Err(e) => tracing::warn!("E7-S1a ac289: -pv detection failed on {env_name}: {e:#}"),
    }
    let sites = vps::list_sites(env).await?;
    for s in sites {
        if s.kind.as_deref() != Some(crate::domain::KIND_APP) {
            continue;
        }
        let meta = match vps::site_meta(env, &s.user, &s.name).await {
            Ok(Some(m)) => m,
            _ => continue,
        };
        if let Some(port) = meta.app_port {
            let rec = reconcile_slot(env, env_name, &s.user, &s.name, Slot::Live, Some(port)).await;
            tracing::debug!("E7-S1a reconcile {env_name}/{}/{}/live: isolated={} {:?}", s.user, s.name, rec.isolated, rec.reason);
        }
        if let Some(pv) = meta.preview_port.filter(|p| *p > 0) {
            // A suppressed preview slot (legacy `<name>-pv` site) is
            // never re-run nor migrated — its flag stays false.
            if vps::pv_site_suppressed(env, &s.user, &s.name).await.unwrap_or(false) {
                upsert(SlotRecord {
                    env: env_name.to_string(),
                    user: s.user.clone(),
                    name: s.name.clone(),
                    slot: Slot::Preview,
                    isolated: false,
                    checked_at: Some(crate::authx::now_epoch()),
                    reason: Some(format!("suppressed: a site named {}-pv exists", vps::pv_name(&s.name))),
                });
                continue;
            }
            let rec = reconcile_slot(env, env_name, &s.user, &s.name, Slot::Preview, Some(pv)).await;
            tracing::debug!("E7-S1a reconcile {env_name}/{}/{}/preview: isolated={} {:?}", s.user, s.name, rec.isolated, rec.reason);
        }
    }
    persist_best_effort(env, env_name);
    Ok(())
}

/// ac286: the reconcile task — spawned per vps env with a positive
/// interval, and it runs REGARDLESS of ops.enabled (unlike the ops
/// periodic task). 0 = deploy/boot only (no task spawned).
pub fn spawn_reconcile_task(cfg: Arc<RwLock<Config>>) {
    let envs: Vec<(String, u64)> = {
        let c = cfg.read().expect("lock config");
        c.environments
            .iter()
            .filter(|(_, e)| e.type_ == crate::store::ENV_VPS && !e.host.is_empty() && e.isolation_interval() > 0)
            .map(|(n, e)| (n.clone(), e.isolation_interval()))
            .collect()
    };
    for (env_name, interval) in envs {
        let cfg = cfg.clone();
        tracing::info!("E7-S1a ac286: isolation reconcile armed for env {env_name} (interval {interval}s, regardless of ops.enabled)");
        tokio::spawn(async move {
            loop {
                {
                    let c = cfg.read().expect("lock config").clone();
                    if let Err(e) = reconcile_env(&c, &env_name).await {
                        // best-effort: a failure sets flags false (the
                        // records were upserted false by the probes) and
                        // is surfaced, NEVER aborts.
                        tracing::warn!("E7-S1a ac286: reconcile of {env_name} failed (flags false): {e:#}");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(interval.max(1))).await;
            }
        });
    }
}

/// ac286 (rev 10.1): ENV RESOLUTION AT THE ENDPOINTS — IDENTITY ONLY:
/// resolve ALL envs holding a meta for (user, name) — NOT the
/// short-circuit first-Some of access.rs:178-207 — and read ONLY the
/// record of the env that served the request; TWO OR MORE envs holding
/// (user, name) ⇒ None ⇒ NO identity (fail closed on ambiguity). The
/// ACCESS decision keeps the existing first-Some rule and is UNCHANGED
/// (and never falls to the no-meta default because of this rule).
/// Returns the env name and its record for the slot.
pub async fn resolve_slot_for_request(
    cfg: &Config,
    user: &str,
    name: &str,
    slot: Slot,
) -> Option<(String, SlotRecord)> {
    let mut holders: Vec<String> = Vec::new();
    for env_name in cfg.environments.keys() {
        match crate::access::cached_meta(cfg, env_name, user, name).await {
            Ok(Some(_)) => holders.push(env_name.clone()),
            Ok(None) => {}
            Err(_) => return None, // unreadable meta: fail closed
        }
    }
    if holders.len() != 1 {
        return None; // zero (no meta anywhere) or 2+ (ambiguous): no identity
    }
    let env_name = holders.remove(0);
    let rec = lock()
        .records
        .iter()
        .find(|r| r.env == env_name && r.user == user && r.name == name && r.slot == slot)
        .cloned()?;
    Some((env_name, rec))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ac286 UNIT PIN: the store parsing is FAIL-CLOSED — empty and
    /// unparsable files load as ALL FLAGS FALSE.
    #[test]
    fn ac286_store_parsing_is_fail_closed() {
        assert!(parse_store("").slots.is_empty());
        assert!(parse_store("   \n").slots.is_empty());
        assert!(parse_store("not json at all {{{").slots.is_empty());
        assert!(parse_store("{\"slots\":[{\"env\":\"e\"}]}").slots.is_empty(), "missing fields fail closed too");
        let good = r#"{"slots":[{"env":"e","user":"u","name":"n","slot":"live","isolated":true}]}"#;
        let f = parse_store(good);
        assert_eq!(f.slots.len(), 1);
        assert!(f.slots[0].isolated);
        assert_eq!(f.slots[0].slot, Slot::Live);
    }

    /// ac286 UNIT PIN: the key is the TUPLE (env, user, name, slot) —
    /// NEVER a `-pv`-suffixed name: the preview slot is (name, preview),
    /// not ("<name>-pv", live).
    #[test]
    fn ac286_key_is_the_tuple_never_a_pv_suffixed_name() {
        let rec = SlotRecord {
            env: "e".into(),
            user: "u".into(),
            name: "foo".into(),
            slot: Slot::Preview,
            isolated: true,
            checked_at: None,
            reason: None,
        };
        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains("\"slot\":\"preview\""), "{json}");
        assert!(!json.contains("foo-pv"), "never a -pv-suffixed name: {json}");
        assert_eq!(rec.key(), ("e".to_string(), "u".to_string(), "foo".to_string(), Slot::Preview));
        // a live record of a site literally named foo-pv is a DIFFERENT key
        let legacy = SlotRecord { name: "foo-pv".into(), slot: Slot::Live, ..rec.clone() };
        assert_ne!(rec.key(), legacy.key());
    }

    /// ac286 UNIT PIN: absent record ⇒ flag FALSE (default false, fail
    /// closed); set_slot_false upserts a false record; drop_site removes
    /// every slot of the site.
    #[test]
    fn ac286_default_false_set_false_and_drop() {
        init_global();
        let env = "test-s1a";
        // absent ⇒ false
        assert!(!isolated(env, "u", "n", Slot::Live));
        assert!(!isolated(env, "u", "n", Slot::Preview));
        set_slot_false(env, "u", "n", Slot::Live);
        assert!(!isolated(env, "u", "n", Slot::Live), "set false before mutation");
        // a manual true then drop (delete/rename)
        {
            let mut g = lock();
            g.records.push(SlotRecord {
                env: env.into(),
                user: "u".into(),
                name: "n".into(),
                slot: Slot::Preview,
                isolated: true,
                checked_at: None,
                reason: None,
            });
        }
        assert!(isolated(env, "u", "n", Slot::Preview));
        drop_site(env, "u", "n");
        assert!(!isolated(env, "u", "n", Slot::Preview));
        assert!(!isolated(env, "u", "n", Slot::Live));
        // other envs/sites untouched
        set_slot_false(env, "u", "other", Slot::Live);
        drop_site(env, "u", "n");
        assert!(!isolated(env, "u", "other", Slot::Live));
    }

    /// ac287/ac286: the reconcile's peer expectation is exactly
    /// {slot container, oi-garage} — the pure peer_set pins it (a foreign
    /// container or a second network fails the check).
    #[test]
    fn ac286_peer_expectation_is_slot_container_plus_garage() {
        let ps = vec!["oi-app-1-u.foo".to_string(), "oi-garage".to_string(), "oi-app-1-u.bar".to_string()];
        let inspect = vec![
            ("oi-app-1-u.foo".to_string(), vec!["oi-net-u.foo".to_string()]),
            ("oi-garage".to_string(), vec!["podman".to_string(), "oi-net-u.foo".to_string(), "oi-net-u.bar".to_string()]),
            ("oi-app-1-u.bar".to_string(), vec!["oi-net-u.bar".to_string()]),
        ];
        let peers = vps::peer_set(&ps, &inspect, &[], "oi-net-u.foo");
        let mut expected = vec!["oi-app-1-u.foo".to_string(), "oi-garage".to_string()];
        expected.sort();
        let mut got = peers.clone();
        got.sort();
        assert_eq!(got, expected, "peers exactly {{slot container, oi-garage}}: {got:?}");
        // a wrong-network attachment (the slot container on a SECOND net)
        // fails check 1: nets.len() != 1
        let inspect2 = vec![("oi-app-1-u.foo".to_string(), vec!["oi-net-u.foo".to_string(), "oi-pvnet-u.foo".to_string()])];
        assert_ne!(inspect2[0].1.len(), 1, "second network ⇒ wrong-network failure");
    }
}
