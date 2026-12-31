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

/// ac214/ac226 — shared by EVERY lake tool (enable_lake, lake_query,
/// lake_execute): the not-found answer plus the bounded cross-user sweep
/// audit. sec review 3: the response path does CONSTANT work — the
/// foreign-site sweep (one SSH round-trip) and its audit run in a spawned
/// task, so a foreign site and a missing site are indistinguishable in
/// latency too. r2 sec review finding 8: spawn the sweep ONLY when none is
/// in flight — r3: the flag is released by the guard's DROP, and a busy
/// flag BUFFERS the skipped 404 as its (caller, site, source) triple —
/// the running sweep's guard drops one audit per (caller, source) pair
/// (r4/r5: never one line attributed to the sweep's caller, never one per
/// 404).
fn lake_not_found(state: &AppState, identity: &Identity, site: &str, source: &str) -> (StatusCode, String) {
    let state = state.clone();
    let (caller, site_owned, source_owned) = (identity.name.clone(), site.to_string(), source.to_string());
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
        // r5 (bug review LOW): a poisoned mutex never stops the skip
        // auditing — the poisoned buffer still takes the push.
        let mut skipped = AUDIT_SWEEP_SKIPPED
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        skipped.push(&caller, &site_owned, &source_owned);
    }
    not_found(site)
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
            return Err(lake_not_found(state, identity, site, source));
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

// ---------- Increment 3 (ac223-ac228, ac245): lake_query / lake_execute ----------

/// Which lake tool is calling (ADR-0026 §7): `Query` is Select-only and
/// attaches the catalog READ-ONLY; `Execute` runs one statement
/// read-write (Drop gated by a step-up proof).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LakeTool {
    Query,
    Execute,
}

/// ac224: the no-lake-runtime answer — names the enable path (`enable_lake`
/// / `lake: true` + redeploy). The pinned runtime mounts at deploy time, so
/// a lake enabled after the last deploy is not reachable until the app is
/// redeployed.
fn no_lake_msg(site: &str) -> String {
    format!(
        "site {site} has no lake runtime: enable a lake first (enable_lake, or `lake: true` on the site) and then REDEPLOY the app (the pinned lake runtime is mounted at deploy time) — the lake tools exec inside the app's live container"
    )
}

/// ac224 (review r1 correctness 3, r2 DeepSeek N2): the ONLY stderr shapes
/// that mean "no lake runtime" are the PRE-EXEC ones — podman/crun/runc
/// cannot find the container or the container is not running, or the
/// container has no /opt/oi-lake/duckdb binary:
/// - podman: `no such container`, `can only create exec sessions on
///   running containers` (also matched by the bare `not running`)
/// - crun: `executable file `/opt/oi-lake/duckdb` not found`
/// - runc: `unable to start container process … no such file or
///   directory` (matched together with the /opt/oi-lake/duckdb path), and
///   `oci runtime exec failed`
/// Anything else that merely mentions /opt/oi-lake (an IO or permission
/// error on the ext dir, a duckdb failure) is a real error and must
/// surface as one, never be rewritten into the enable_lake + redeploy
/// answer.
fn is_no_lake_runtime_error(text: &str) -> bool {
    let l = text.to_lowercase();
    l.contains("no such container")
        || l.contains("not running")
        || l.contains("exec sessions on running containers")
        || (l.contains("executable file") && l.contains("not found"))
        || (l.contains("no such file or directory") && l.contains("/opt/oi-lake/duckdb"))
        || l.contains("oci runtime exec failed")
        || l.contains("unable to start container process")
}

/// r2 DeepSeek N5: missing-proof DROP refusals are AGGREGATED per
/// (actor, target) over a 60 s window — one audit event per window,
/// carrying the count, the same buffering shape as the skip-audit
/// aggregation above (SweepSkips/SweepGuard) — so a looping agent cannot
/// flood the audit ring (cap 1000, oldest-first eviction) and evict
/// genuine security events. Pure bookkeeping, unit-tested below.
static DROP_MISSING_PROOF: std::sync::Mutex<DropProofWindows> =
    std::sync::Mutex::new(DropProofWindows::new());

/// The aggregation window: one event per (actor, target) per 60 s.
const DROP_PROOF_WINDOW_SECS: i64 = 60;

/// (actor, target) -> (last_event_at, refusals not yet witnessed). A Vec,
/// not a HashMap: the static below needs a const constructor and
/// `HashMap::new` is not const — the per-(actor,target) windows are few,
/// so a linear scan is the right shape here.
struct DropProofWindows {
    entries: Vec<((String, String), (i64, usize))>,
}

impl DropProofWindows {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Record one missing-proof refusal at `now` for (actor, target).
    /// Returns Some(count) when an audit event must be written NOW —
    /// count is the number of refusals this event covers (all the ones
    /// since the previous event). Within an open window the refusal is
    /// only counted.
    fn record(&mut self, now: i64, actor: &str, target: &str) -> Option<usize> {
        let key = (actor.to_string(), target.to_string());
        if let Some((_, (last, pending))) = self.entries.iter_mut().find(|((a, t), _)| (*a == actor && *t == target)) {
            if now - *last < DROP_PROOF_WINDOW_SECS {
                *pending += 1;
                return None;
            }
            let count = *pending + 1;
            *last = now;
            *pending = 0;
            return Some(count);
        }
        self.entries.push((key, (now, 0)));
        Some(1)
    }
}

/// Audit one missing-proof DROP refusal, aggregated per (actor, target)
/// over the 60 s window (r2 N5): at most one `lake_step_up_denied` event per
/// window, its reason carrying the count when it covers more than one.
fn audit_drop_missing_proof(state: &AppState, actor: &str, target: &str, source: &str) {
    let now = crate::authx::now_epoch();
    let count = {
        let mut w = DROP_MISSING_PROOF
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        w.record(now, actor, target)
    };
    if let Some(count) = count {
        let reason = if count > 1 {
            format!("missing_proof ({count} attempts in the last {DROP_PROOF_WINDOW_SECS} s)")
        } else {
            "missing_proof".to_string()
        };
        audit_lake(state, "lake_step_up_denied", actor, target, Some(&reason), source);
    }
}

/// The lake tools' error (ac246/ac247, review items 5/6): the REST-shaped
/// `(status, message)` PLUS the redaction flag returned by the vps seam
/// and any injection suspects found in the error text. The success result
/// carries a top-level `redacted`; an error carries the marker in its text
/// (the `[redacted]` replacements plus a fixed suffix) and the MCP
/// `isError` payload gains `redacted: true` / `injection_suspects`.
///
/// r2 Sonnet E: every message is capped at 4 KiB on a UTF-8 boundary
/// (`lake::cap_error_text`), AFTER the redaction seam ran (the seam is
/// upstream, in `vps::lake_exec_sql`).
pub(crate) struct LakeStatementError {
    pub status: StatusCode,
    pub message: String,
    pub redacted: bool,
    pub injection_suspects: Vec<serde_json::Value>,
}

impl LakeStatementError {
    fn plain(status: StatusCode, message: String) -> Self {
        LakeStatementError {
            status,
            message: crate::lake::cap_error_text(&message),
            redacted: false,
            injection_suspects: Vec::new(),
        }
    }

    fn finish(
        status: StatusCode,
        message: String,
        redacted: bool,
        injection_suspects: Vec<serde_json::Value>,
    ) -> Self {
        LakeStatementError {
            status,
            message: crate::lake::cap_error_text(&message),
            redacted,
            injection_suspects,
        }
    }
}

/// The extra fields a lake tool's MCP `isError` payload gains (ac246/ac247):
/// `redacted: true` when the seam sealed something, `injection_suspects`
/// when the error text matched a pinned pattern. None when neither applies.
pub(crate) fn lake_error_extra(e: &LakeStatementError) -> Option<serde_json::Value> {
    let mut m = serde_json::Map::new();
    if e.redacted {
        m.insert("redacted".to_string(), serde_json::json!(true));
    }
    if !e.injection_suspects.is_empty() {
        m.insert("injection_suspects".to_string(), serde_json::json!(e.injection_suspects));
    }
    if m.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(m))
    }
}

/// The shared core of the `lake_query` / `lake_execute` MCP tools
/// (ac223-ac228, ac245, ac246/ac247). Owner-only by construction (ac226):
/// the site resolves in the CALLER's own namespace only — another user's
/// app answers the same 404 text as a missing site and audits
/// `lake_access_denied` (admin included). The statement is classified
/// PURELY (ac245) before any proof is consulted: 0 or >1 statements and
/// Forbidden statements are refused outright; a Drop additionally requires
/// a valid `StepUp` proof verified with the platform's existing step-up
/// code and budgets (ADR-0026 §8). Execution runs as the query uid inside
/// the app's live container (ac242/ac243), SQL on stdin only, with the
/// timeout/row/size caps, every result framed as DATA, and every result or
/// error sealed by the ac246 redaction seam.
pub(crate) async fn lake_statement_core(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    identity: &Identity,
    site: &str,
    sql: &str,
    proof: Option<crate::api::auth_routes::StepUp>,
    tool: LakeTool,
    source: &str,
) -> Result<serde_json::Value, LakeStatementError> {
    use crate::lake_sql::StatementClass;
    let site = site.trim();
    let cfg = state.cfg.read().expect("lock config").clone();
    // ac226/ac214: resolve in the CALLER's own namespace only.
    let env_name = match crate::lake::resolve_lake_env_name(&cfg, &identity.name, site).await {
        Ok(n) => n,
        Err(crate::lake::LakeSiteError::NotAnApp) => {
            return Err(LakeStatementError::plain(
                StatusCode::BAD_REQUEST,
                format!("site {site} is not a kind=app site — lakes are per-app (ADR-0026)"),
            ));
        }
        Err(crate::lake::LakeSiteError::NotFound) => {
            return Err(LakeStatementError::plain(StatusCode::NOT_FOUND, lake_not_found(state, identity, site, source).1))
        }
    };
    let Some(env) = cfg.environments.get(&env_name) else {
        return Err(LakeStatementError::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string()));
    };
    if env.type_ != crate::store::ENV_VPS {
        return Err(LakeStatementError::plain(
            StatusCode::BAD_REQUEST,
            format!("site {site} lives on a non-VPS environment — the lake query path runs on VPS only"),
        ));
    }
    // ac224: no lake registered for the caller's own site -> the explicit
    // enable_lake + redeploy answer.
    if crate::lake::live_lake(&cfg, &identity.name, site).is_none() {
        return Err(LakeStatementError::plain(StatusCode::NOT_FOUND, no_lake_msg(site)));
    }
    // ac245: classify PURELY, before any proof is looked at.
    let (class, cleaned) = match crate::lake_sql::classify(sql) {
        Ok(v) => v,
        Err(e) => return Err(LakeStatementError::plain(StatusCode::BAD_REQUEST, e.message())),
    };
    // A.2 + C.6: the statement sent to duckdb is the cleaned single-line
    // statement followed by ';' (a Select is wrapped with LIMIT row_cap+1
    // so duckdb enforces the row cap itself).
    let exec_sql = crate::lake_sql::to_exec_statement(class, &cleaned);
    if class == StatementClass::Forbidden {
        // ac249: the classifier is an ALLOW-LIST — the refusal names the
        // function or form and tells the caller to ask the platform owner
        // to add it.
        let detail = crate::lake_sql::refusal_detail(sql)
            .unwrap_or_else(|| "not in the allow-list".to_string());
        return Err(LakeStatementError::plain(
            StatusCode::BAD_REQUEST,
            format!(
                "statement refused (forbidden): {detail} — ask the platform owner to add it to the lake allow-list. Only the allow-listed statement forms run: SELECT / WITH...SELECT / VALUES (lake_query and lake_execute), INSERT/UPDATE/DELETE, CREATE TABLE/VIEW and ALTER TABLE ... ADD/RENAME (lake_execute), and the Drop-class DROP TABLE/VIEW, ALTER TABLE ... DROP ... and CREATE OR REPLACE TABLE/VIEW behind the ac226 step-up. Every function call (a name followed by `(`) must name the pinned allow-list — aggregates (count/sum/avg/min/max/string_agg/list), the scalar string, numeric and date/time functions, coalesce/nullif/ifnull and cast/try_cast; window functions (row_number/rank/lag/lead/...) only with OVER; qualified calls `x.f(...)` are refused; FROM names tables or views only, never a table function. The standing refusals also apply: exactly one statement per call, no lexer-desync input (a backslash, a dollar sign, a backtick or an E'/x'/b'/U&'-prefixed literal), no non-ASCII character outside a string literal or quoted identifier (named U+XXXX — Unicode inside literals and quoted identifiers is fine data), no identifier starting with `__ducklake` anywhere and no `ducklake_` identifier in a table position, as a qualified part or as a function name (the DuckLake metadata catalog is never exposed, reads and writes alike), no engine introspection view as a table reference (sqlite_master, the duckdb_* views, pragma_database_list, information_schema.* except .tables/.columns), unbalanced parentheses, no SHOW/DESCRIBE/SUMMARIZE/PRAGMA/... anywhere (also inside subqueries), no keyword parenthesized forms (LIMIT (...), ROW(...), ...), no string literal in a table position (FROM/JOIN/comma-in-FROM/LATERAL/ONLY/INTO/... outright) and no quoted identifier in a table position with a path/glob/URL shape (a `/`, `..`, `://`, a glob char with a `.`, a file-extension suffix) — everywhere else string literals are plain data EXCEPT URL/lake-shaped content: any string literal or quoted identifier, in ANY position, containing s3://, s3a://, s3n://, gcs://, gs://, r2://, az://, abfss://, hf://, http://, https://, /lake/ or s3_endpoint (any case) is refused (URL-shaped string literals are refused in lake statements — duckdb's allowed_directories check on s3 URLs is only a textual prefix match, '..' and '?s3_endpoint=' bypass it, ADR-0026 pass-6 amendment) — and no forbidden name directly followed by `(` inside a literal"
            ),
        ));
    }
    if tool == LakeTool::Query && class != StatementClass::Select {
        return Err(LakeStatementError::plain(
            StatusCode::BAD_REQUEST,
            format!(
                "lake_query accepts a single SELECT/WITH...SELECT/VALUES statement only — this statement is classified {}",
                crate::lake_sql::class_name(class)
            ),
        ));
    }
    if class == StatementClass::Drop {
        // ADR-0026 §8: a DROP needs a StepUp proof in this very call,
        // verified with the existing step-up code and its budgets.
        let Some(proof) = proof else {
            // C.9 + r2 N5: a missing-proof DROP refusal is audited too (the
            // step-up spend always has a witness) — aggregated per
            // (actor, target) over a 60 s window, never with SQL text.
            audit_drop_missing_proof(
                state,
                &identity.name,
                &format!("{}/{}", identity.name, site),
                source,
            );
            return Err(LakeStatementError::plain(
                StatusCode::FORBIDDEN,
                "step_up_required: a DROP statement needs your account password or 2FA code in the `proof` field of this call (the human supplies it — an agent cannot fabricate it)".to_string(),
            ));
        };
        if let Err(e) = crate::api::auth_routes::require_step_up(state, headers, &identity.name, &proof, false) {
            let reason = e.1.split(':').next().unwrap_or_default().to_string();
            audit_lake(
                state,
                "lake_step_up_denied",
                &identity.name,
                &format!("{}/{}", identity.name, site),
                Some(&reason),
                source,
            );
            return Err(LakeStatementError::plain(e.0, e.1));
        }
    }
    // The app's live-key s3 env carries LAKE_BUCKET + S3_* (the exec path
    // reads them from the platform side, never from the container).
    let Some(s3_env) = crate::storage::app_s3_env(state, &identity.name, site).await else {
        return Err(LakeStatementError::plain(StatusCode::NOT_FOUND, no_lake_msg(site)));
    };
    if !s3_env.iter().any(|(k, _)| k == "LAKE_BUCKET") {
        return Err(LakeStatementError::plain(StatusCode::NOT_FOUND, no_lake_msg(site)));
    }
    let started = std::time::Instant::now();
    let readonly = tool == LakeTool::Query;
    // ac246: the queried app's own credentials — the value-level redaction
    // of the framing (nested values, \xNN-escaped BLOBs); the raw text was
    // already sealed by the vps seam.
    let key_id = s3_env
        .iter()
        .find(|(k, _)| k == "S3_ACCESS_KEY")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let secret = s3_env
        .iter()
        .find(|(k, _)| k == "S3_SECRET_KEY")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let run = crate::providers::vps::lake_exec_sql(
        env,
        &identity.name,
        site,
        false,
        readonly,
        &exec_sql,
        &s3_env,
        crate::lake::LAKE_TIMEOUT_SECS,
    )
    .await;
    let elapsed = started.elapsed();
    match run {
        Ok(out) => {
            // C.9: a successful gated DROP is audited (the step-up spend
            // has a witness on both branches) — never with SQL text or
            // secrets, only actor/target/reason. Review r3 DeepSeek 4: the
            // audit fires ONLY on this success branch — a run whose preamble
            // failed (`.bail on` / non-empty stderr in the exec) returns
            // Err below and is never audited as executed.
            if class == StatementClass::Drop {
                audit_lake(
                    state,
                    "lake_drop_executed",
                    &identity.name,
                    &format!("{}/{}", identity.name, site),
                    Some("step_up_verified"),
                    source,
                );
            }
            Ok(crate::lake::frame_lake_result(
                site,
                class,
                &out.text,
                elapsed,
                Some(&crate::lake::LakeCreds { key_id: &key_id, secret: &secret }),
                out.redacted,
                out.truncated,
            ))
        }
        Err(e) => {
            // ac247 (review item 10): error text is scanned too — duckdb
            // errors echo offending row values; a suspect there reports
            // the field "error" with no row index.
            let injection_suspects: Vec<serde_json::Value> = crate::lake::scan_text_patterns(&e.text)
                .into_iter()
                .map(|id| serde_json::json!({ "row": serde_json::Value::Null, "field": "error", "pattern_id": id }))
                .collect();
            // ac224 (review r1 correctness 3): ONLY the pre-exec "no
            // runtime" signals map to the enable_lake + redeploy answer —
            // a missing container or a missing /opt/oi-lake/duckdb binary.
            // Any OTHER stderr (even one mentioning /opt/oi-lake, e.g. a
            // permission error on the ext dir) is a real error and
            // surfaces as such.
            if is_no_lake_runtime_error(&e.text) {
                Err(LakeStatementError::finish(
                    StatusCode::NOT_FOUND,
                    no_lake_msg(site),
                    e.redacted,
                    injection_suspects,
                ))
            } else {
                let mut message = format!("lake statement failed: {}", e.text);
                if e.redacted {
                    // ac246 (review item 6): the error carries the marker in
                    // its text — a fixed suffix, never a search result.
                    message.push_str(" [platform redaction applied: credential-shaped strings were replaced with [redacted]]");
                }
                // r2 Sonnet E: the error text is capped at 4 KiB on a UTF-8
                // boundary, after the redaction seam ran (upstream in the vps
                // seam) — `finish` applies the cap.
                Err(LakeStatementError::finish(
                    StatusCode::BAD_REQUEST,
                    message,
                    e.redacted,
                    injection_suspects,
                ))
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
    use super::{foreign_site, is_no_lake_runtime_error, DropProofWindows, SweepSkips, DROP_PROOF_WINDOW_SECS};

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

    /// ac224 r2 (DeepSeek N2): the REAL podman/crun/runc messages map to the
    /// no-lake answer, exactly like the fake ones — one pin per string.
    #[test]
    fn no_lake_runtime_error_matches_real_and_fake_pre_exec_shapes() {
        for text in [
            // the fake podman of the e2e harness
            "Error: executable file not found: /opt/oi-lake/duckdb",
            "Error: container abc is not running",
            // podman
            "Error: no such container: \"ac224app-abc123\"",
            "Error: can only create exec sessions on running containers: container state improper",
            // crun
            "Error: executable file `/opt/oi-lake/duckdb` not found: No such file or directory",
            // runc
            "Error: unable to start container process: exec: \"/opt/oi-lake/duckdb\": stat /opt/oi-lake/duckdb: no such file or directory",
            "runc: oci runtime exec failed: exec failed: no such file or directory: /opt/oi-lake/duckdb",
        ] {
            assert!(is_no_lake_runtime_error(text), "must map to no-lake: {text}");
        }
        // anything else mentioning /opt/oi-lake is a REAL error
        for text in [
            "IO Error: Cannot open file \"/opt/oi-lake/ext/httpfs.duckdb_extension\": Permission denied",
            "Catalog Error: Table with name rows does not exist!",
            "Conversion Error: Could not convert string 'x' to INT32",
            "Error: container exited with code 1",
        ] {
            assert!(!is_no_lake_runtime_error(text), "must NOT map to no-lake: {text}");
        }
    }

    /// r2 DeepSeek N5: missing-proof DROP refusals aggregate per
    /// (actor, target) over the 60 s window — one event per window, carrying
    /// the count of the refusals it covers.
    #[test]
    fn drop_missing_proof_aggregates_per_actor_target_over_the_window() {
        let mut w = DropProofWindows::new();
        // first refusal: one event, count 1
        assert_eq!(w.record(1000, "mia", "mia/todo"), Some(1));
        // refusals inside the window are only counted
        assert_eq!(w.record(1000 + 10, "mia", "mia/todo"), None);
        assert_eq!(w.record(1000 + 59, "mia", "mia/todo"), None);
        // another (actor, target) pair is independent
        assert_eq!(w.record(1000 + 20, "ben", "ben/shop"), Some(1));
        assert_eq!(w.record(1000 + 30, "ben", "ben/shop"), None);
        // the window closes: one event covering everything since the last one
        assert_eq!(
            w.record(1000 + DROP_PROOF_WINDOW_SECS, "mia", "mia/todo"),
            Some(3),
            "the 2 pending + this one"
        );
        // the new window starts fresh
        assert_eq!(w.record(1000 + DROP_PROOF_WINDOW_SECS + 1, "mia", "mia/todo"), None);
        assert_eq!(
            w.record(1000 + 2 * DROP_PROOF_WINDOW_SECS + 5, "mia", "mia/todo"),
            Some(2)
        );
        assert_eq!(
            w.record(1000 + 3 * DROP_PROOF_WINDOW_SECS, "ben", "ben/shop"),
            Some(2)
        );
    }
}
