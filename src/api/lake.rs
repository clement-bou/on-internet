//! E5 DuckLake (#19, ADR-0026) — REST surface and shared core of
//! `enable_lake` (ac210). MCP and REST run the SAME core, so the answer
//! (metadata-only LakeInfo + `created`) and every refusal text are
//! identical on both channels.
//!
//! ac214: a site of ANOTHER user answers exactly like a non-existent site
//! (404 + the same text, the caller being an admin changes nothing) and
//! audits `lake_access_denied`. This path never goes through
//! `access::require_site_access` — that helper is the admin bypass, and
//! the lake tools deliberately resolve in the CALLER's own namespace only.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::Identity;
use crate::store::AppState;

#[derive(Deserialize)]
pub struct EnableLakeRequest {
    /// Explicit allocation in MB. Absent = the default of the ledger
    /// (half the remaining box, floor 8 MiB — ADR-0026 §4).
    #[serde(default)]
    pub quota_mb: Option<u64>,
}

/// Metadata-only answer of enable_lake (ac210): the LakeInfo of the
/// registry row — never a credential or key value — plus whether this
/// call created the lake (idempotent: false when it already existed).
#[derive(Serialize)]
pub struct LakeResponse {
    #[serde(flatten)]
    pub lake: crate::storage::LakeInfo,
    pub created: bool,
}

/// E5 (#19): audit one lake event — same shape as `api::sites::audit_site`
/// (durable tracing line + parsed event in the E3-S4 ring). `source` is
/// "rest" or "mcp"; the core is the single emission point for both.
pub(crate) fn audit_lake(
    state: &AppState,
    action: &str,
    actor: &str,
    target: &str,
    reason: Option<&str>,
    source: &str,
) {
    let at = crate::authx::now_epoch();
    let actor_d = crate::api::admin::audit_field(actor);
    let target_d = crate::api::admin::audit_field(target);
    let mut line = format!("[audit] {} actor={} target={}", action, actor_d, target_d);
    if let Some(r) = reason {
        line.push_str(&format!(" reason={}", crate::api::admin::audit_field(r)));
    }
    line.push_str(&format!(" at={at}"));
    line.push_str(&format!(" source={}", crate::api::admin::audit_field(source)));
    tracing::info!("{}", line);
    crate::audit::record(
        state,
        crate::audit::event(at, action, &actor_d, &target_d, reason, None, None, Some(source)),
    );
}

/// ac214: the site of this name that belongs to someone else than `caller`,
/// if any — pure over a `deploy::list_sites` snapshot. The caller's OWN
/// site (their namespace or their owner field) is never a hit.
pub(crate) fn foreign_site<'a>(
    sites: &'a [crate::domain::SiteInfo],
    caller: &str,
    site: &str,
) -> Option<&'a crate::domain::SiteInfo> {
    sites
        .iter()
        .find(|s| s.name == site && s.user != caller && s.owner.as_deref() != Some(caller))
}

/// The one not-found answer of the lake path (ac214): a non-existent site
/// and another user's site are indistinguishable here.
fn not_found(site: &str) -> (StatusCode, String) {
    (StatusCode::NOT_FOUND, format!("site {site} not found"))
}

/// r2 sec review finding 8: the foreign-site audit sweep is BOUNDED — at
/// most ONE `deploy::list_sites` SSH sweep is in flight process-wide; a
/// 404 arriving while one runs skips it (the audit is best-effort, the
/// 404 answer never waits on it either way — request rate cannot
/// multiply SSH scans).
static AUDIT_SWEEP_IN_FLIGHT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// r4 (bug review LOW): 404s arriving while a sweep runs are BUFFERED as
/// (caller, site, source) triples — the running sweep's guard flushes
/// ONE `lake_access_denied` per (caller, source) pair when it releases,
/// so every attempt is attributed to its OWN caller and channel (ac214)
/// instead of one aggregated line naming the sweep's caller. The buffer
/// is BOUNDED: past the cap the triples are counted and dropped, flushed
/// as one aggregated "skipped N" audit. The buffered triples are the
/// (caller, requested site name, source) of unverified 404s — the sweep
/// never ran for them, so the reason says so. r5 (bug review LOW): the
/// flush dedupes by (caller, source) — one event per pair, the count of
/// distinct sites folded into the reason — so one user looping 404s
/// during another's sweep can no longer flood the audit ring (cap 1000)
/// and evict genuine events.
static AUDIT_SWEEP_SKIPPED: std::sync::Mutex<SweepSkips> =
    std::sync::Mutex::new(SweepSkips::new());

/// The bounded buffer of 404s a running sweep could not audit — pure
/// bookkeeping, unit-tested below. `push` records one (caller, site,
/// source) triple until the cap; past it the triple is COUNTED and
/// dropped.
struct SweepSkips {
    entries: Vec<(String, String, String)>,
    dropped: usize,
}

impl SweepSkips {
    const CAP: usize = 64;

    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            dropped: 0,
        }
    }

    fn push(&mut self, caller: &str, site: &str, source: &str) {
        if self.entries.len() < Self::CAP {
            self.entries
                .push((caller.to_string(), site.to_string(), source.to_string()));
        } else {
            self.dropped += 1;
        }
    }

    /// Take everything: the buffered (caller, site, source) triples and
    /// the overflow count. The buffer is left empty and the counter at 0.
    fn take(&mut self) -> (Vec<(String, String, String)>, usize) {
        (
            std::mem::take(&mut self.entries),
            std::mem::replace(&mut self.dropped, 0),
        )
    }
}

/// r3 (bug review LOW): the in-flight flag is released by a DROP GUARD —
/// a panic or abort inside the sweep task can no longer leave it set for
/// the process lifetime (every later cross-user 404 would skip its
/// audit). The guard also flushes the buffered skips on its way out: one
/// `lake_access_denied` per (caller, source) pair (r5 dedupe — the count
/// of distinct sites folded into the reason), then one aggregated line
/// for the overflow past the cap. The flag is cleared BEFORE the buffer
/// is taken (r5 sec review LOW: a skip pushed in between is flushed by
/// THIS guard, never stranded in a buffer no live guard will drain —
/// `take` empties the buffer, so nothing is flushed twice).
struct SweepGuard {
    state: crate::store::AppState,
    caller: String,
    source: String,
}

impl Drop for SweepGuard {
    fn drop(&mut self) {
        AUDIT_SWEEP_IN_FLIGHT.store(false, std::sync::atomic::Ordering::Relaxed);
        // r5 (bug review LOW): a poisoned mutex never stops the skip
        // auditing — the poisoned buffer is still taken.
        let (entries, dropped) = {
            let mut skipped = AUDIT_SWEEP_SKIPPED
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            skipped.take()
        };
        // r5 (bug review LOW): dedupe by (caller, source) — ONE event per
        // pair per flush, each flushed with its OWN channel (r5 sec review
        // LOW) and the count of distinct sites folded into the reason.
        let mut pairs: Vec<((String, String), Vec<String>)> = Vec::new();
        for (caller, site, source) in &entries {
            match pairs
                .iter_mut()
                .find(|((c, s), _)| c == caller && s == source)
            {
                Some((_, sites)) => sites.push(site.clone()),
                None => pairs.push(((caller.clone(), source.clone()), vec![site.clone()])),
            }
        }
        for ((caller, source), sites) in &pairs {
            let mut distinct: Vec<&str> = Vec::new();
            for site in sites {
                if !distinct.contains(&site.as_str()) {
                    distinct.push(site.as_str());
                }
            }
            audit_lake(
                &self.state,
                "lake_access_denied",
                caller,
                &distinct.join(","),
                Some(&format!(
                    "cross_user_sweep_skipped ({} distinct site(s))",
                    distinct.len()
                )),
                source,
            );
        }
        if dropped > 0 {
            audit_lake(
                &self.state,
                "lake_access_denied",
                &self.caller,
                &format!("{dropped} cross-user 404(s) dropped — sweep buffer full"),
                Some("cross_user_sweeps_skipped"),
                &self.source,
            );
        }
    }
}

/// Shared core of the `enable_lake` tool and `POST /sites/{name}/lake`
/// (ac210). Resolves the target in the CALLER's own namespace (kind=app
/// only), runs `storage::enable_lake`, audits `lake_create` on creation
/// and `lake_access_denied` on a cross-user attempt (ac214 — admin
/// included: no admin bypass on this path).
pub(crate) async fn enable_lake_core(
    state: &AppState,
    identity: &Identity,
    site: &str,
    quota_mb: Option<u64>,
    source: &str,
) -> Result<(crate::storage::LakeInfo, bool), (StatusCode, String)> {
    let site = site.trim();
    let cfg = state.cfg.read().expect("lock config").clone();
    match crate::lake::resolve_lake_site(&cfg, &identity.name, site).await {
        Ok(()) => {}
        Err(crate::lake::LakeSiteError::NotAnApp) => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "site {site} is not a kind=app site — lakes are per-app (ADR-0026); convert the site or pick an app"
                ),
            ));
        }
        Err(crate::lake::LakeSiteError::NotFound) => {
            // ac214: another user's site answers EXACTLY like a missing
            // one (same 404, same text) — the audit is the only witness.
            // sec review 3: the response path does CONSTANT work — the
            // foreign-site sweep (one SSH round-trip) and its audit run
            // in a spawned task, so a foreign site and a missing site
            // are indistinguishable in latency too.
            let state = state.clone();
            let (caller, site_owned, source_owned) =
                (identity.name.clone(), site.to_string(), source.to_string());
            // r2 sec review finding 8: spawn the sweep ONLY when none is
            // in flight — r3: the flag is released by the guard's DROP,
            // and a busy flag BUFFERS the skipped 404 as its (caller,
            // site, source) triple — the running sweep's guard drops one
            // audit per (caller, source) pair (r4/r5: never one line
            // attributed to the sweep's caller, never one per 404).
            if AUDIT_SWEEP_IN_FLIGHT
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                tokio::spawn(async move {
                    let guard = SweepGuard {
                        state,
                        caller,
                        source: source_owned,
                    };
                    let cfg = guard.state.cfg.read().expect("lock config").clone();
                    if let Ok(sites) = crate::deploy::list_sites(&cfg).await {
                        if let Some(other) = foreign_site(&sites, &guard.caller, &site_owned) {
                            audit_lake(
                                &guard.state,
                                "lake_access_denied",
                                &guard.caller,
                                &format!("{}/{}", other.user, other.name),
                                Some("cross_user"),
                                &guard.source,
                            );
                        }
                    }
                    // guard drops here: the flag releases and the buffered
                    // skips flush — one audit per (caller, source) pair.
                });
            } else {
                // r5 (bug review LOW): a poisoned mutex never stops the
                // skip auditing — the poisoned buffer still takes the push.
                let mut skipped = AUDIT_SWEEP_SKIPPED
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                skipped.push(&caller, &site_owned, &source_owned);
            }
            return Err(not_found(site));
        }
    }
    // Zero is refused on EVERY path (ac239) — including the idempotent
    // early return of an existing lake (a no-quota lake answers 0 == 0
    // to the conflict check below, which would dress Some(0) as "same
    // allocation" and answer 200).
    if quota_mb == Some(0) {
        return Err((
            StatusCode::BAD_REQUEST,
            "quota_mb 0 is not a valid allocation — omit quota_mb for the default or pass quota_mb >= 1".to_string(),
        ));
    }
    // r1 review finding 8: idempotence answers only the SAME allocation —
    // a second enable_lake with a DIFFERENT quota_mb is an explicit
    // conflict, never a silently ignored correction (an allocation changes
    // via delete_lake, increment 4, or a profile re-clamp, ac240).
    if let Some(mb) = quota_mb {
        if let Some(existing) = crate::lake::live_lake(&cfg, &identity.name, site) {
            // r2 bug review: a no-quota lake (quota_bytes = 0 — admins,
            // box-less profiles, ac241) is not "allocated 0 MB": the
            // conflict is worded for what it actually is.
            if existing.quota_bytes == 0 {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "site {site} already holds a lake without a Garage quota (admin or box-less profile) — a quota_mb override is not applied; release it (delete_lake) or omit quota_mb"
                    ),
                ));
            }
            if existing.quota_bytes != mb.saturating_mul(1024 * 1024) {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "site {site} already holds a lake allocated {} MB — a second enable_lake with quota_mb {mb} is not applied; release it (delete_lake) or keep the current allocation",
                        existing.quota_bytes / (1024 * 1024)
                    ),
                ));
            }
        }
    }
    match crate::storage::enable_lake(state, &identity.name, site, quota_mb).await {
        Ok((lake, created)) => {
            if created {
                audit_lake(
                    state,
                    "lake_create",
                    &identity.name,
                    &format!("{}/{}", identity.name, site),
                    None,
                    source,
                );
            }
            Ok((lake, created))
        }
        Err(e) => {
            // r1 review finding 4: the status comes from the error TYPE
            // (downcast), never from message substrings — and the raw
            // Garage stderr never reaches the client.
            if let Some(refusal) = e.downcast_ref::<crate::lake::LakeRefusal>() {
                match refusal {
                    crate::lake::LakeRefusal::Box(_) => {
                        // ac216: the box refused — the error names it.
                        Err((StatusCode::TOO_MANY_REQUESTS, refusal.to_string()))
                    }
                    crate::lake::LakeRefusal::ZeroQuota => {
                        Err((StatusCode::BAD_REQUEST, refusal.to_string()))
                    }
                }
            } else {
                let msg = e.to_string();
                if msg.contains("storage") {
                    // Storage not configured on the instance (same mapping as
                    // the plain-bucket route: the "storage" prefix is the
                    // marker of every storage_env refusal).
                    Err((StatusCode::NOT_FOUND, msg))
                } else if msg.contains("invalid") {
                    Err((StatusCode::BAD_REQUEST, msg))
                } else {
                    tracing::warn!("enable_lake: {e:#}");
                    Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string()))
                }
            }
        }
    }
}

/// POST /sites/{name}/lake — enable the per-app DuckLake (ac210). Same
/// auth/CSRF/ownership lane as the other mutating site routes: `Identity`
/// (session or bearer) and the router-wide `csrf_guard`; the target is
/// always the CALLER's own site (ac214 — no `user` parameter on purpose).
pub(crate) async fn enable_lake(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<EnableLakeRequest>,
) -> Result<(StatusCode, Json<LakeResponse>), (StatusCode, String)> {
    let (lake, created) = enable_lake_core(&state, &identity, &name, req.quota_mb, "rest").await?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(LakeResponse { lake, created }),
    ))
}

#[cfg(test)]
mod tests {
    use super::{foreign_site, SweepSkips};

    fn site(user: &str, name: &str, owner: Option<&str>) -> crate::domain::SiteInfo {
        crate::domain::SiteInfo {
            name: name.to_string(),
            user: user.to_string(),
            url: format!("https://{user}.x/{name}/"),
            environment: "vps".to_string(),
            owner: owner.map(str::to_string),
            created_at: None,
            public: true,
            kind: "app".to_string(),
            expose_mcp: None,
            expose_api: None,
            preview: false,
            size_bytes: None,
            channels: None,
            lake: None,
        }
    }

    /// ac214: the cross-user predicate never flags the caller's own site
    /// (namespace OR owner field) and always flags a foreign one.
    #[test]
    fn foreign_site_matches_only_other_users() {
        let sites = vec![
            site("mia", "todo", Some("mia")),
            site("ben", "todo", Some("ben")),
            site("shared-ns", "alien", Some("mia")),
        ];
        // Own site by namespace: never a hit (the core only asks after the
        // caller's own resolution failed, so a same-name foreign site is
        // what it is looking for — see the ben case below).
        let own_only = vec![site("mia", "todo", Some("mia"))];
        assert!(foreign_site(&own_only, "mia", "todo").is_none(), "own namespace is not foreign");
        // Another user's site of the same name: a hit (audited, then 404).
        let hit = foreign_site(&sites[1..], "mia", "todo").expect("foreign site detected");
        assert_eq!((hit.user.as_str(), hit.name.as_str()), ("ben", "todo"));
        // Own site living in another namespace (owner field): not foreign.
        assert!(foreign_site(&sites, "mia", "alien").is_none(), "owner field covers a moved namespace");
        // No site of this name at all: no hit (plain not-found, no audit).
        assert!(foreign_site(&sites, "mia", "nope").is_none());
    }

    /// r4 (bug review LOW): the skip buffer is bounded — (caller, site,
    /// source) triples up to the cap, each attributed to its own caller
    /// and channel; past the cap the triples are counted and dropped.
    /// `take` drains both.
    #[test]
    fn sweep_skips_buffer_is_bounded_and_drains() {
        let mut skips = SweepSkips::new();
        // r5 (sec review LOW): each entry keeps its OWN channel — an
        // entry buffered from mcp flushes with source=mcp.
        skips.push("ben", "shop", "mcp");
        for i in 0..70 {
            skips.push("mia", &format!("site{i}"), "rest");
        }
        let (entries, dropped) = skips.take();
        assert_eq!(entries.len(), SweepSkips::CAP, "the buffer holds at most CAP entries");
        assert_eq!(dropped, 71 - SweepSkips::CAP, "the overflow is counted, not buffered");
        // The buffered triples keep their own attribution, in arrival order.
        assert_eq!(
            entries[0],
            ("ben".to_string(), "shop".to_string(), "mcp".to_string())
        );
        assert_eq!(
            entries[1],
            ("mia".to_string(), "site0".to_string(), "rest".to_string())
        );
        assert_eq!(
            entries[63],
            ("mia".to_string(), "site62".to_string(), "rest".to_string())
        );
        // take() drains: a second take answers nothing.
        let (empty, zero) = skips.take();
        assert!(empty.is_empty());
        assert_eq!(zero, 0);
    }
}
