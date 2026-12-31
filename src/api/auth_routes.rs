//! Human sessions, passwords and magic links (invites, resets).

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::authx::{self, AdminOnly, AuthUser, Identity, OptionalIdentity, ROLE_ADMIN, ROLE_USER};
use crate::store::AppState;

use super::{cookie_domain, secure_request};

#[derive(Deserialize)]
pub struct LoginRequest {
    /// Email or username.
    pub login: String,
    pub password: String,
    /// TOTP code (2FA enabled).
    #[serde(default)]
    pub totp_code: Option<String>,
    /// Recovery code (alternative to TOTP).
    #[serde(default)]
    pub recovery_code: Option<String>,
}

#[derive(Deserialize)]
pub struct SetPasswordRequest {
    pub current_password: Option<String>,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct InviteRequest {
    pub name: String,
    pub email: String,
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct AcceptRequest {
    pub token: String,
    pub password: String,
}
#[derive(serde::Serialize)]
pub struct Whoami {
    pub name: String,
    pub role: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub totp_enabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub totp_required: bool,
    /// #21: set in the LOGIN response only (a flagged account never
    /// reaches whoami — the gate 403s it first).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub must_change_password: bool,
    /// Sites of the user (admin: instance-wide total).
    #[serde(default)]
    pub sites_count: usize,
    /// Site quota (None = unlimited).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sites: Option<usize>,
    /// Default visibility of future sites (ADR-0008).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_public: bool,
    /// Agent token quota (bound, shown in the UI).
    #[serde(default = "default_max_tokens_field")]
    pub max_tokens: usize,
}

fn default_max_tokens_field() -> usize {
    10
}

#[derive(serde::Serialize)]
pub struct InviteResponse {
    pub name: String,
    pub role: String,
    /// The link is NEVER returned: it only lives in the email.
    pub emailed_to: String,
}

#[derive(serde::Serialize)]
pub struct ResetResponse {
    pub emailed_to: String,
}

#[derive(Deserialize)]
pub struct ForgotRequest {
    /// Email or username — same field as login.
    pub login: String,
}

#[derive(Serialize)]
pub struct ForgotResponse {
    pub ok: bool,
}

// ---------- Auth: human sessions + magic links ----------

/// Login attempts per account: 5 failures → 15 min lockout (M4). The
/// counter is cleared on the first success.
static LOGIN_FAILS: Mutex<BTreeMap<String, (u32, i64, i64)>> = Mutex::new(BTreeMap::new());
const LOGIN_MAX_FAILS: u32 = 5;
const LOGIN_BLOCK_SECS: i64 = 15 * 60;
/// SEC-9: entries (blocked_until == 0 AND last failure older than 24 h) are
/// swept on every record, whatever the key — spray does not grow the map.
const MAP_SWEEP_SECS: i64 = 24 * 3600;

/// SEC-9 shared sweep for the (count, blocked_until, last_fail) maps.
fn sweep_fails(fails: &mut BTreeMap<String, (u32, i64, i64)>) {
    let now = authx::now_epoch();
    let dead: Vec<String> = fails
        .iter()
        .filter(|(_, (_, blocked, last))| {
            // Dead when inactive for 24 h, or 24 h past lock expiry — an
            // ACTIVE lock can never be swept (removal is >= 24 h AFTER
            // expiry, redteam verified).
            now - *last > MAP_SWEEP_SECS || (*blocked != 0 && now > *blocked + MAP_SWEEP_SECS)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in dead {
        fails.remove(&k);
    }
}

/// #21 / G2 (E2 ops hardening, F7 SPEC-CHANGES): shared account-failure
/// PRECHECK for the password-verification paths of set_password —
/// the login path keeps its inline precheck (it also consults the
/// per-IP SEC-6 gate). Same (count, blocked_until, last_fail) tuple and
/// the same semantics as login: live lock refuses, expiry FREES the
/// entry (reset to zero, spec F5), and the SEC-9 24 h sweep keeps the
/// map bounded. The lock is only consulted for a RESOLVED account name
/// here (the caller holds the identity), so no per-IP dimension exists.
fn account_locked(account: &str) -> bool {
    budget_spent(&LOGIN_FAILS, account)
}

fn budget_spent(map: &Mutex<BTreeMap<String, (u32, i64, i64)>>, account: &str) -> bool {
    let mut fails = map.lock().unwrap_or_else(|e| e.into_inner());
    sweep_fails(&mut fails);
    match fails.get(account) {
        Some((_, blocked_until, _)) if *blocked_until != 0 => {
            if authx::now_epoch() < *blocked_until {
                true
            } else {
                fails.remove(account);
                false
            }
        }
        _ => false,
    }
}

fn record_login_fail(login: &str) {
    record_fail(&LOGIN_FAILS, login, LOGIN_MAX_FAILS, LOGIN_BLOCK_SECS);
}

fn record_fail(map: &Mutex<BTreeMap<String, (u32, i64, i64)>>, key: &str, max: u32, block_secs: i64) {
    let mut fails = map.lock().unwrap_or_else(|e| e.into_inner());
    let now = authx::now_epoch();
    sweep_fails(&mut fails);
    let entry = fails.entry(key.to_string()).or_insert((0, 0, now));
    entry.2 = now;
    entry.0 += 1;
    if entry.0 >= max {
        entry.1 = now + block_secs;
    }
}

/// SEC-7 (spec review F1): the ONE trusted source-IP derivation. nginx
/// sets X-Real-IP on every proxied location of all three vhosts (the
/// single-hop trust anchor). X-Forwarded-For is only trustworthy where
/// $proxy_add_x_forwarded_for appends ($remote_addr rightmost); the ADMIN
/// vhost sets NO XFF at all, so a client-supplied XFF would pass through
/// verbatim — XFF values are therefore untrusted-unless-appended and only
/// used as a fallback when X-Real-IP is absent (direct/test access).
pub(crate) fn trusted_ip(headers: &HeaderMap) -> String {
    if let Some(ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let ip = ip.trim();
        if !ip.is_empty() {
            return ip.to_string();
        }
    }
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next_back())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_string()
}

/// SEC-6 side-effect bound (spec review F3): every login probe pays one
/// full argon2 after the dummy-verify fix, and nginx limit_req does NOT
/// cover the user-subdomain API-prefix location — this per-IP gate is the
/// bound. LOGIN_FAILS semantics: cumulative, reset at lock expiry, cleared
/// on success (G4); account-level lockout rejections do NOT count. A
/// locked IP is rejected BEFORE any password check or dummy verify (G3).
static LOGIN_IP_FAILS: Mutex<BTreeMap<String, (u32, i64, i64)>> = Mutex::new(BTreeMap::new());
const LOGIN_IP_MAX_FAILS: u32 = 10;
const LOGIN_IP_BLOCK_SECS: i64 = 15 * 60;

fn login_ip_locked(ip: &str) -> bool {
    let mut fails = LOGIN_IP_FAILS.lock().unwrap_or_else(|e| e.into_inner());
    match fails.get(ip) {
        Some((_, blocked_until, _)) if *blocked_until != 0 => {
            if authx::now_epoch() < *blocked_until {
                true
            } else {
                fails.remove(ip);
                false
            }
        }
        _ => false,
    }
}

fn record_login_ip_fail(ip: &str) {
    let mut fails = LOGIN_IP_FAILS.lock().unwrap_or_else(|e| e.into_inner());
    let now = authx::now_epoch();
    sweep_fails(&mut fails);
    let entry = fails.entry(ip.to_string()).or_insert((0, 0, now));
    entry.2 = now;
    entry.0 += 1;
    if entry.0 >= LOGIN_IP_MAX_FAILS {
        entry.1 = now + LOGIN_IP_BLOCK_SECS;
    }
}

/// SEC-2 (audit 2026-11-18, spec SEC-batch-1): consecutive TOTP failures
/// per RESOLVED account name (NOT the raw login — email vs name logins for
/// the same account must not double the budget). Only 6-digit failures
/// count; recovery-code failures do not (spec F6). Counter resets on 2FA
/// success AND when the lockout expires (LOGIN_FAILS semantics, spec F5 —
/// expiry resets to zero so a clock-skewed user does not insta-re-lock).
static TOTP_FAILS: Mutex<BTreeMap<String, (u32, i64, i64)>> = Mutex::new(BTreeMap::new());
const TOTP_MAX_FAILS: u32 = 10;
const TOTP_BLOCK_SECS: i64 = 15 * 60;

fn record_totp_fail(account: &str) {
    let mut fails = TOTP_FAILS.lock().unwrap_or_else(|e| e.into_inner());
    let now = authx::now_epoch();
    sweep_fails(&mut fails);
    let entry = fails.entry(account.to_string()).or_insert((0, 0, now));
    entry.2 = now;
    entry.0 += 1;
    if entry.0 >= TOTP_MAX_FAILS {
        entry.1 = now + TOTP_BLOCK_SECS;
    }
}

/// True while the 6-digit TOTP code is locked for this account. Expiry
/// RESETS the counter (frees the entry entirely).
fn totp_locked(account: &str) -> bool {
    let mut fails = TOTP_FAILS.lock().unwrap_or_else(|e| e.into_inner());
    match fails.get(account) {
        Some((_, blocked_until, _)) if *blocked_until != 0 => {
            if authx::now_epoch() < *blocked_until {
                true
            } else {
                fails.remove(account);
                false
            }
        }
        _ => false,
    }
}

// ---------- SEC-88: step-up proofs for human-only actions ----------
//
// A session proves nothing about a human: an agent can open one (`ui_link`).
// These actions carry the account's password, or a TOTP code where allowed,
// in the SAME request; nothing is remembered on the session.

/// Built from any JSON value: a malformed proof is a plain refusal, never a
/// parse error that would echo it. No `Debug` on purpose.
#[derive(Deserialize, Default)]
#[serde(from = "serde_json::Value")]
pub struct StepUp {
    password: Option<String>,
    totp_code: Option<String>,
}

impl From<serde_json::Value> for StepUp {
    fn from(v: serde_json::Value) -> Self {
        let field = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        StepUp { password: field("password"), totp_code: field("totp_code") }
    }
}

/// Wrong TOTP step-ups per account, apart from login's own counter: 10, then
/// TOTP proofs are refused for 24 h. Only a successful TOTP step-up resets it
/// early. `sweep_fails` forgets it after 24 h without a failure.
static STEP_UP_TOTP_FAILS: Mutex<BTreeMap<String, (u32, i64, i64)>> = Mutex::new(BTreeMap::new());
const STEP_UP_TOTP_MAX_FAILS: u32 = 10;
const STEP_UP_TOTP_BLOCK_SECS: i64 = 24 * 3600;

/// Highest TOTP counter accepted per account, also kept in memory: a stale
/// config write (#70) cannot revive a used code.
static TOTP_USED: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());

/// Covers check + verify + record of every proof, so that parallel guesses
/// cannot outrun a budget. Lock order: this one, then `state.cfg`.
static PROOF_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn proof_guard() -> std::sync::MutexGuard<'static, ()> {
    PROOF_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// True, once, for a counter newer than every accepted one.
fn claim_totp_counter(account: &str, counter: i64, persisted: Option<i64>) -> bool {
    let mut used = TOTP_USED.lock().unwrap_or_else(|e| e.into_inner());
    if used.get(account).copied().max(persisted).is_some_and(|last| counter <= last) {
        return false;
    }
    used.insert(account.to_string(), counter);
    true
}

/// A renamed account keeps its failure budgets and used TOTP codes.
pub(crate) fn rename_account_budgets(old: &str, new: &str) {
    for map in [&LOGIN_FAILS, &TOTP_FAILS, &STEP_UP_TOTP_FAILS] {
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = m.remove(old) {
            let n = m.entry(new.to_string()).or_insert(e);
            *n = (n.0.max(e.0), n.1.max(e.1), n.2.max(e.2));
        }
    }
    let mut used = TOTP_USED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = used.remove(old) {
        let n = used.entry(new.to_string()).or_insert(c);
        *n = (*n).max(c);
    }
}

type Refusal = (StatusCode, String);

fn step_up_failed() -> Refusal {
    (StatusCode::FORBIDDEN, "step_up_failed: wrong password or code".into())
}

fn step_up_locked() -> Refusal {
    (StatusCode::TOO_MANY_REQUESTS, "step_up_locked: too many failed attempts, try again later".into())
}

fn step_up_unavailable() -> Refusal {
    (
        StatusCode::FORBIDDEN,
        "step_up_unavailable: this account has no password yet, set one through the emailed \"forgot password\" link".into(),
    )
}

/// `<label>.<base domain>` hosts user apps on the panel's origin, unless the
/// label is reserved for the platform.
pub(crate) fn is_user_origin(cfg: &crate::store::Config, host: &str) -> bool {
    let bare = |h: &str| h.split([':', '/']).next().unwrap_or("").trim_matches('.').to_ascii_lowercase();
    let host = bare(host);
    let public = cfg.server.public_url.as_deref().unwrap_or("");
    if host == bare(public.split("://").last().unwrap_or("")) {
        return false;
    }
    cfg.environments
        .values()
        .filter_map(|e| e.subdomain_base.as_deref().map(bare))
        .chain([registrable_of(cfg)])
        .filter(|base| !base.is_empty())
        .any(|base| {
            host.strip_suffix(&base)
                .and_then(|l| l.strip_suffix('.'))
                .is_some_and(|label| !crate::domain::RESERVED_NAMESPACES.contains(&label))
        })
}

/// Proofs are never taken on a user subdomain: apps share that origin.
fn refuse_user_origin(state: &AppState, headers: &HeaderMap) -> Result<(), Refusal> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if is_user_origin(&state.cfg.read().expect("lock config"), host) {
        return Err((
            StatusCode::FORBIDDEN,
            "step_up_wrong_origin: do this on the admin. host, not on a user subdomain".into(),
        ));
    }
    Ok(())
}

fn password_hash_of(state: &AppState, account: &str) -> Option<String> {
    let cfg = state.cfg.read().expect("lock config");
    cfg.auth.users.iter().find(|u| u.name == account).and_then(|u| u.password_hash.clone())
}

/// The one password check of a logged-in account; shares its failure budget
/// with login.
fn check_password(state: &AppState, account: &str, password: &str) -> Result<(), Refusal> {
    let _one = proof_guard();
    let hash = password_hash_of(state, account).ok_or_else(step_up_unavailable)?;
    if account_locked(account) {
        return Err(step_up_locked());
    }
    if !authx::verify_password(&hash, password) {
        record_login_fail(account);
        return Err(step_up_failed());
    }
    LOGIN_FAILS.lock().unwrap_or_else(|e| e.into_inner()).remove(account);
    Ok(())
}

fn check_totp(state: &AppState, account: &str, code: &str) -> Result<(), Refusal> {
    let _one = proof_guard();
    let mut cfg = state.cfg.write().expect("lock config");
    let user = cfg.auth.users.iter_mut().find(|u| u.name == account).ok_or_else(step_up_failed)?;
    if user.password_hash.is_none() {
        return Err(step_up_unavailable());
    }
    // a seed nobody vouched for is refused as is: no guess, no budget spent
    let seed = user.totp_secret.clone().filter(|_| user.totp_step_up).ok_or_else(step_up_failed)?;
    if budget_spent(&STEP_UP_TOTP_FAILS, account) {
        return Err(step_up_locked());
    }
    let last = user.totp_last_counter;
    let Some(counter) = authx::verify_totp(&seed, code).filter(|c| claim_totp_counter(account, *c, last)) else {
        record_fail(&STEP_UP_TOTP_FAILS, account, STEP_UP_TOTP_MAX_FAILS, STEP_UP_TOTP_BLOCK_SECS);
        return Err(step_up_failed());
    };
    user.totp_last_counter = Some(counter);
    super::persist_or_revert(state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == account) {
            u.totp_last_counter = last;
        }
    })?;
    STEP_UP_TOTP_FAILS.lock().unwrap_or_else(|e| e.into_inner()).remove(account);
    Ok(())
}

/// Step-up proof of `account`: its password or, unless `password_only`, a
/// TOTP code.
pub(crate) fn require_step_up(
    state: &AppState,
    headers: &HeaderMap,
    account: &str,
    proof: &StepUp,
    password_only: bool,
) -> Result<(), Refusal> {
    refuse_user_origin(state, headers)?;
    match (&proof.password, &proof.totp_code) {
        (Some(p), None) => check_password(state, account, p),
        (None, Some(c)) if !password_only => check_totp(state, account, c),
        _ if password_hash_of(state, account).is_none() => Err(step_up_unavailable()),
        _ if password_only => Err((
            StatusCode::FORBIDDEN,
            "step_up_required: confirm with your current password".into(),
        )),
        _ => Err((
            StatusCode::FORBIDDEN,
            "step_up_required: confirm with your password or a 2FA code".into(),
        )),
    }
}

pub(crate) async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let ok = login_core(&state, &headers, &req)?;
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, ok.cookie)],
        Json(Whoami {
            name: ok.user,
            role: ok.role,
            totp_enabled: ok.totp_enabled,
            totp_required: ok.totp_required,
            must_change_password: ok.must_change_password,
            sites_count: 0,
            max_sites: None,
            default_public: false,
            max_tokens: ok.max_tokens,
        }),
    ))
}

/// Login success: session created (identifier + cookie ready to set).
pub(crate) struct LoginSuccess {
    pub user: String,
    pub role: String,
    pub totp_enabled: bool,
    pub totp_required: bool,
    /// #21: true while the account owes its forced password change —
    /// carried in the login response so both the UI (redirect to
    /// /auth/change-password) and agents (surface "the operator must
    /// change the password") can act on it.
    pub must_change_password: bool,
    /// Agent token quota (shown by the UI).
    pub max_tokens: usize,
    /// Session cookie value to send back as-is in Set-Cookie.
    pub cookie: String,
}

/// Normalizes a login identifier (email or name): trim + lowercase +
/// removal of invisible copy-pasted characters (zero-width, BOM,
/// soft hyphen, controls) — otherwise the lookup fails silently and
/// the user sees "invalid credentials" (incident 2026-11-05).
fn normalize_login(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{0}'..='\u{1F}' | '\u{7F}'))
        .collect::<String>()
        .trim()
        .to_lowercase()
}

/// Login core, shared by the REST API (Json) and the OAuth flow
/// (HTML form of /oauth/authorize): throttle, argon2, TOTP
/// (anti-replay + recovery codes), session creation.
pub(crate) fn login_core(
    state: &AppState,
    headers: &HeaderMap,
    req: &LoginRequest,
) -> Result<LoginSuccess, (StatusCode, String)> {
    // SEC-6/F3: per-IP gate FIRST — before any user lookup, argon2 verify
    // (real or dummy). A locked IP must not pay the cost it is being
    // bounded against (review round-2 G3).
    let ip = trusted_ip(headers);
    if login_ip_locked(&ip) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts from this address, try again later".to_string(),
        ));
    }
    let login = normalize_login(&req.login);
    // Throttle BEFORE the argon2 hash: no timing oracle, no
    // free brute-force (nginx caps at 10 r/s; this guard is per account).
    {
        let mut fails = LOGIN_FAILS.lock().unwrap_or_else(|e| e.into_inner());
        // blocked_until = 0 while the threshold is not reached: in that
        // case we do NOT touch the entry (otherwise each new attempt
        // would reset the counter before the failure is recorded
        // — the lockout would never trigger).
        if let Some((_, blocked_until, _)) = fails.get(&login) {
            if *blocked_until != 0 {
                if authx::now_epoch() < *blocked_until {
                    return Err((
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many attempts, try again later".to_string(),
                    ));
                }
                // lockout expired: start over from zero
                fails.remove(&login);
            }
        }
    }
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| {
            u.email.as_deref().map(str::to_lowercase) == Some(login.clone())
                || u.name.to_lowercase() == login
        });
    let user = match user {
        Some(u) if u.password_hash.is_some() => {
            // F4 (goldfish round 2 on PR #48): the account-failure budget
            // is keyed by the RESOLVED ACCOUNT NAME from here on (SEC-2
            // normalized TOTP the same way). A lock raised via name
            // logins — or via set_password, which shares this map —
            // holds for email logins too: the budget cannot be doubled
            // by switching identifiers.
            if account_locked(&u.name) {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many attempts, try again later".to_string(),
                ));
            }
            u
        }
        _ => {
            // SEC-6 (review F2): BOTH pre-argon2 401 paths pay the same
            // cost as a real verify — a fixed compile-time dummy hash with
            // hash_password's exact params; the first probe cannot
            // distinguish "unknown account" from "bad password" (nor
            // "account without a password yet") by timing.
            let _ = authx::verify_password(authx::DUMMY_HASH, &req.password);
            record_login_fail(&login);
            record_login_ip_fail(&ip);
            return Err((StatusCode::UNAUTHORIZED, "invalid credentials".to_string()));
        }
    };
    if !authx::verify_password(user.password_hash.as_deref().unwrap_or(""), &req.password) {
        // F4: resolved account -> the failure counts against the NAME key
        // (an unknown login keeps the raw-login key: nothing to resolve).
        let acct = user.name.clone();
        record_login_fail(&acct);
        record_login_ip_fail(&ip);
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".to_string()));
    }
    // Copy what is needed next, before borrowing cfg mutably.
    let (user_name, user_role, must_change) =
        (user.name.clone(), user.role.clone(), user.must_change_password);
    let totp_secret = user.totp_secret.clone();
    let totp_enabled = totp_secret.is_some();
    let required_totp = user.required_totp;
    if required_totp && totp_secret.is_none() {
        // 2FA required by the admin but never configured: fail closed (M3).
        return Err((
            StatusCode::FORBIDDEN,
            "2FA required on this account — contact the administrator".to_string(),
        ));
    }
    // 2FA: TOTP or recovery code (consumed on use).
    if let Some(secret) = &totp_secret {
        // SEC-2 lock BEFORE the code check: 10 consecutive 6-digit failures
        // lock the TOTP code for 15 min. Recovery codes stay usable (48-bit
        // guesses are infeasible online); their failures never counted.
        if req.totp_code.is_some() && totp_locked(&user_name) {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "2FA temporarily locked: too many failed codes, try again in a few minutes or use a recovery code".to_string(),
            ));
        }
        let totp_counter = req
            .totp_code
            .as_deref()
            .and_then(|c| authx::verify_totp(secret, c));
        // Anti-replay (M1): an already accepted TOTP counter is rejected.
        let totp_ok = totp_counter
            .is_some_and(|c| claim_totp_counter(&user_name, c, user.totp_last_counter));
        let recovery_hash = req.recovery_code.as_deref().map(|c| authx::hash_token(c.trim()));
        // H3: a recovery code is only valid for ITS user
        // (constant-time comparison, consumed for that user only).
        let recovery_ok = !totp_ok
            && recovery_hash
                .as_deref()
                .map(|h| user.totp_recovery.iter().any(|r| authx::ct_eq(r, h)))
                .unwrap_or(false);
        if !totp_ok && !recovery_ok {
            // SEC-2: 6-digit code failures count (10 -> 15-min lock per
            // resolved account); recovery-code failures do not. The password
            // throttle (LOGIN_FAILS) stays untouched.
            if req.totp_code.is_some() {
                record_totp_fail(&user_name);
            }
            return Err((StatusCode::UNAUTHORIZED, "totp_required".to_string()));
        }
        // SEC-batch-2 (#70): the TOTP counter / recovery-consumption write
        // runs under the WRITE lock with persist_or_revert — the old
        // read-clone/persist could write a stale whole config back and
        // resurrect a concurrent demotion (role: admin).
        {
            let mut wcfg = state.cfg.write().expect("lock config");
            if let Some(u) = wcfg.auth.users.iter_mut().find(|u| u.name == user_name) {
                let (old_counter, old_step_up, old_recovery) =
                    (u.totp_last_counter, u.totp_step_up, u.totp_recovery.clone());
                if let Some(c) = totp_counter.filter(|_| totp_ok) {
                    u.totp_last_counter = Some(c);
                    u.totp_step_up = true;
                }
                if let Some(hash) = recovery_hash.filter(|_| recovery_ok) {
                    u.totp_recovery.retain(|r| !authx::ct_eq(r, &hash));
                }
                super::persist_or_revert(state, &mut wcfg, |c| {
                    if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user_name) {
                        u.totp_last_counter = old_counter;
                        u.totp_step_up = old_step_up;
                        u.totp_recovery = old_recovery;
                    }
                })?;
            }
        }
    }
    // Success: failure counters reset (password + TOTP, SEC-2) — the
    // password budget under BOTH keys of this account (F4): the raw
    // identifier a previous unknown-account probe may have singled out,
    // and the resolved name every known-account failure now counts on.
    {
        let mut fails = LOGIN_FAILS.lock().unwrap_or_else(|e| e.into_inner());
        fails.remove(&login);
        fails.remove(&user_name);
    }
    TOTP_FAILS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&user_name);
    LOGIN_IP_FAILS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&ip);
    // ac206: refuse the mint if the account vanished mid-flow.
    let Some(session) = crate::sessions::create(
        state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    ) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".to_string()));
    };
    let secure = secure_request(headers);
    let domain = cookie_domain(&cfg);
    Ok(LoginSuccess {
        user: user_name,
        role: user_role,
        totp_enabled,
        totp_required: required_totp,
        must_change_password: must_change,
        max_tokens: cfg.auth.max_tokens_per_user,
        cookie: authx::session_cookie(&session.id, secure, domain.as_deref()),
    })
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Revoke ALL sessions carried by the request cookies:
    // an old host-only cookie can coexist with the current Domain one.
    for id in current_session_ids(&headers) {
        crate::sessions::revoke_by_id(&state, &id);
    }
    let secure = secure_request(&headers);
    // Double clear: Domain=<root> AND the host-only variant — a clear
    // with Domain never deletes a host-only cookie (I1), we must
    // emit both to clean up polluted browsers.
    let domain = cookie_domain(&state.cfg.read().expect("lock config"));
    (
        StatusCode::NO_CONTENT,
        axum::response::AppendHeaders([
            (header::SET_COOKIE, authx::clear_session_cookie(secure, None)),
            (
                header::SET_COOKIE,
                authx::clear_session_cookie(secure, domain.as_deref()),
            ),
        ]),
    )
}

/// Session identifiers carried by the request cookies (there may be
/// several: historical host-only + Domain=<root>).
fn current_session_ids(headers: &HeaderMap) -> Vec<String> {
    let cookies = match headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        Some(c) => c,
        None => return Vec::new(),
    };
    authx::session_cookie_values(cookies)
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[derive(serde::Deserialize)]
pub struct SetEmailRequest {
    pub email: String,
    #[serde(default)]
    pub step_up: StepUp,
}

/// Change the email of one's OWN account (self-service). The site grants
/// (shares[] in the .on-internet.json metas) that referenced the old
/// address are re-pointed to the new one — otherwise the user would lose
/// access to the sites shared with them.
pub(crate) async fn set_email(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<SetEmailRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let email = req.email.trim().to_lowercase();
    if !crate::authx::validate_email(&email) {
        return Err((StatusCode::BAD_REQUEST, "invalid email address".into()));
    }
    let old = {
        let cfg = state.cfg.read().expect("lock config");
        let rec = cfg.auth.users.iter().find(|u| u.name == identity.name);
        rec.ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?.email.clone()
    };
    if old.as_deref() == Some(email.as_str()) {
        return Ok(StatusCode::NO_CONTENT);
    }
    // SEC-88: reset links go to this address, so changing it takes the password.
    require_step_up(&state, &headers, &identity.name, &req.step_up, true)?;
    // SEC-batch-2 (#70): the mutation + persist run under the WRITE lock with
    // persist_or_revert (guards re-validated inside) — the old read-clone/
    // persist could write a stale whole config back over a concurrent
    // demotion. The grant re-point below (SSH) stays outside the lock.
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if cfg
            .auth
            .users
            .iter()
            .any(|u| u.name != identity.name
                && u.email.as_deref().map(|e| e.eq_ignore_ascii_case(&email)).unwrap_or(false))
        {
            return Err((
                StatusCode::CONFLICT,
                "this email address is already used by another account".into(),
            ));
        }
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        let old_here = user.email.clone();
        user.email = Some(email.clone());
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
                u.email = old_here;
            }
        })?;
    }

    // Re-point the grants: every meta mentioning the old address.
    // Pending shares and channels follow too.
    if let Some(old) = old {
        let cfg = state.cfg.read().expect("lock config").clone();
        for (env_name, env) in &cfg.environments {
            if env.type_.as_str() != crate::store::ENV_VPS || env.host.is_empty() {
                continue;
            }
            let mentions = match crate::providers::vps::metas_mentioning_email(env, &old).await {
                Ok(m) => m,
                Err(_) => continue,
            };
            for (owner, site) in mentions {
                let Ok(Some(mut meta)) =
                    crate::providers::vps::site_meta(env, &owner, &site).await
                else {
                    continue;
                };
                let mut changed = false;
                let swap = |s: &String| {
                    if s.eq_ignore_ascii_case(&old) {
                        Some(email.clone())
                    } else {
                        None
                    }
                };
                for s in meta.shares.iter_mut() {
                    if let Some(n) = swap(s) {
                        *s = n;
                        changed = true;
                    }
                }
                let pend_keys: Vec<String> = meta.pending_shares.keys().cloned().collect();
                for k in pend_keys.into_iter().filter(|k| k.eq_ignore_ascii_case(&old)) {
                    if let Some(v) = meta.pending_shares.remove(&k) {
                        meta.pending_shares.insert(email.clone(), v);
                        changed = true;
                    }
                }
                let chan_keys: Vec<String> = meta
                    .share_channels
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case(&old))
                    .cloned()
                    .collect();
                for k in chan_keys {
                    if let Some(v) = meta.share_channels.remove(&k) {
                        meta.share_channels.insert(email.clone(), v);
                        changed = true;
                    }
                }
                if changed {
                    if crate::providers::vps::write_meta(env, &owner, &site, &meta)
                        .await
                        .is_ok()
                    {
                        crate::access::invalidate_meta(env_name, &owner, &site);
                    }
                }
            }
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn set_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    identity: Identity,
    Json(req): Json<SetPasswordRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    if req.new_password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "password too short (8 characters minimum)".into(),
        ));
    }
    // G2 (#21) + SEC-88: same budget as login, so no unthrottled probe here;
    // an account without a password gets its first one by email only, which
    // also keeps a flagged account without a hash from clearing its flag (F3).
    check_password(&state, &identity.name, req.current_password.as_deref().unwrap_or(""))?;
    // SEC-batch-2 (#70): the password change + flag clear ride ONE
    // write-locked persist with persist_or_revert (memory == disk on a
    // failed write) — the old read-clone/persist could resurrect a stale
    // whole config over a concurrent role change.
    let was_flagged = {
        let cfg = state.cfg.read().expect("lock config");
        cfg.auth
            .users
            .iter()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?
            .must_change_password
    };
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        let old_hash = user.password_hash.clone();
        if let Some(existing) = &user.password_hash {
            // G1 (#21): the flag must never be cleared without a REAL change —
            // the new password must FAIL verification against the CURRENT hash.
            // Same-password "changes" are rejected (also covers the voluntary
            // flow, defense in depth).
            if authx::verify_password(existing, &req.new_password) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "the new password must be different from the current one".into(),
                ));
            }
        }
        user.password_hash = Some(
            authx::hash_password(&req.new_password)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        );
        // G1 atomicity: the flag clear and the re-hash ride the SAME config
        // write below — no intermediate persisted state can keep the old
        // password with the flag gone (or the reverse).
        user.must_change_password = false;
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
                u.password_hash = old_hash;
                u.must_change_password = was_flagged;
            }
        })?;
    }
    // G4 (#21): FORCED change (flagged account): the performing session
    // SURVIVES, every OTHER session of the account is revoked; existing
    // API tokens stay valid (RQ-3 approved deviation — an agent holding a
    // token survives the human's password change, ADR-0022).
    // Voluntary change from the preferences: M2 semantics unchanged
    // (every session incl. this one is revoked).
    if was_flagged {
        let keep = current_session_ids(&headers);
        crate::sessions::revoke_all_except(&state, &identity.name, &keep);
    } else {
        crate::sessions::revoke_all(&state, &identity.name);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Invite: creates a user without a password and generates a magic link
/// (shown to the admin, handed over — no SMTP in v1).
pub(crate) async fn create_invite(
    State(state): State<AppState>,
    admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<InviteRequest>,
) -> Result<(StatusCode, Json<InviteResponse>), (StatusCode, String)> {
    let role = req.role.unwrap_or_else(|| ROLE_USER.to_string());
    if role != ROLE_ADMIN && role != ROLE_USER {
        return Err((StatusCode::BAD_REQUEST, format!("unknown role: {role}")));
    }
    let name = req.name.trim().to_string();
    let email = req.email.trim().to_string();
    // Strict validation: no CRLF (header injection in the email),
    // no HTML characters, reasonable local@domain format.
    if !authx::validate_email(&email) {
        return Err((StatusCode::BAD_REQUEST, "invalid name or email".into()));
    }
    // Same rules as site names: no spaces or accents, otherwise
    // the name ends up in tokens and magic link URLs.
    if let Err(e) = crate::domain::validate_username(&name) {
        return Err((StatusCode::BAD_REQUEST, e.to_string()));
    }
    // SEC-batch-2 (#70 + #99): the invited account is registered under the
    // WRITE lock with persist_or_revert (guards re-validated inside — the
    // old read-clone/persist could resurrect a stale whole config), and a
    // name that still owns a former account's resources is refused
    // (ac202: a freed name is only reusable once clean).
    let (invite_url, emailed_to) = {
        let mut cfg = state.cfg.write().expect("lock config");
        if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "email delivery disabled — configure SMTP in the admin panel".into(),
            ));
        }
        if cfg.auth.users.iter().any(|u| u.name == name) {
            return Err((StatusCode::CONFLICT, "this user already exists".into()));
        }
        if cfg
            .auth
            .users
            .iter()
            .any(|u| u.email.as_deref() == Some(email.as_str()))
        {
            return Err((StatusCode::CONFLICT, "this email is already in use".into()));
        }
        if super::name_owns_leftovers(&cfg, &name) {
            return Err((
                StatusCode::CONFLICT,
                "this name still owns resources (buckets, S3 keys or secrets) from a former account — delete them first".into(),
            ));
        }
        cfg.auth.users.push(AuthUser {
            name: name.clone(),
            // E7-S1b (ac290): minted by the ONE constructor.
            user_id: Some(crate::userid::UserId::mint()),
            email: Some(email.clone()),
            invited_by: Some(admin.0.name.clone()),
            role: role.clone(),
            password_hash: None,
            tokens: vec![],
            token_hash: None,
            reset_token_hash: None,
            mcp_login_hash: None,
            max_sites: None, // the profile decides (ADR-0012)
            profile: None,
            totp_secret: None,
            totp_pending_secret: None,
            totp_recovery: vec![],
            required_totp: false,
            must_change_password: false,
            totp_last_counter: None,
            totp_step_up: false,
            default_public: false,

        });
        let secret = authx::session_secret(&cfg)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
        let token = authx::sign_token(&secret, "invite", &name, authx::INVITE_TTL_SECS);
        let invite_url = format!("{}/auth/accept?token={token}", apex_base(&cfg));
        let emailed_to = email.clone();
        super::persist_or_revert(&state, &mut cfg, |c| {
            c.auth.users.retain(|u| u.name != name);
        })?;
        (invite_url, emailed_to)
    };
    // Magic link by email ONLY: the link is never returned to the
    // panel. Sending stays a background task; the admin sees the confirmation.
    let to = emailed_to.clone();
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_invite(&cfg2, &to, &invite_url).await {
            tracing::warn!("invite email: {e}");
        }
    });
    Ok((StatusCode::CREATED, Json(InviteResponse {
        name,
        role,
        emailed_to,
    })))
}

/// Reset: single-use magic link (hash stored on the user), 1 h.
pub(crate) async fn create_reset(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<ResetRequest>,
) -> Result<Json<ResetResponse>, (StatusCode, String)> {
    // SEC-batch-2 (#70): the one-shot reset hash is minted under the WRITE
    // lock with persist_or_revert — the old read-clone/persist could write a
    // stale whole config back over a concurrent role change.
    let (reset_url, emailed_to) = {
        let mut cfg = state.cfg.write().expect("lock config");
        if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "email delivery disabled — configure SMTP in the admin panel".into(),
            ));
        }
        let secret = authx::session_secret(&cfg)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
        let (to, old_hash) = {
            let user = cfg
                .auth
                .users
                .iter()
                .find(|u| u.name == req.name)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
            (
                user.email
                    .clone()
                    .ok_or_else(|| (StatusCode::CONFLICT, "this user has no email".to_string()))?,
                user.reset_token_hash.clone(),
            )
        };
        let reset_url = issue_reset_link(&mut cfg, &secret, &req.name);
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == req.name) {
                u.reset_token_hash = old_hash;
            }
        })?;
        (reset_url, to)
    };
    let emailed_out = emailed_to.clone();
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_reset(&cfg2, &emailed_to, &reset_url).await {
            tracing::warn!("reset email: {e}");
        }
    });
    Ok(Json(ResetResponse { emailed_to: emailed_out }))
}

/// Signs the reset magic link (one-shot, TTL 1 h), stores its hash on
/// the user and returns the accept URL. Shared by the admin reset
/// (create_reset) and self-service (forgot_password, #33) — both
/// paths stay identical by construction.
fn issue_reset_link(cfg: &mut crate::store::Config, secret: &str, user_name: &str) -> String {
    let token = authx::sign_token(secret, "reset", user_name, authx::RESET_TTL_SECS);
    if let Some(u) = cfg.auth.users.iter_mut().find(|u| u.name == user_name) {
        u.reset_token_hash = Some(authx::hash_token(&token));
    }
    format!("{}/auth/accept?token={token}", apex_base(cfg))
}

/// #33 — forgot-password anti-bombing: per identifier, cooldown
/// 60 s + cap 5/h; per IP, cap 5/h only (no cooldown
/// IP: two legitimate users behind the same NAT do not block each other).
/// Refusals are silent (same generic response): no oracle.
static FORGOT_RATE: Mutex<BTreeMap<String, Vec<i64>>> = Mutex::new(BTreeMap::new());
const FORGOT_COOLDOWN_SECS: i64 = 60;
const FORGOT_MAX_PER_HOUR: usize = 5;

fn forgot_gate(key: &str, cooldown: bool) -> bool {
    let mut m = FORGOT_RATE.lock().unwrap_or_else(|e| e.into_inner());
    let now = authx::now_epoch();
    // SEC-9: whole-map maintenance — empty-after-prune entries are removed,
    // spray cannot grow the map (whole-entry removal).
    let mut mm = std::mem::take(&mut *m);
    mm.retain(|_, v| {
        v.retain(|t| now - *t < 3600);
        !v.is_empty()
    });
    *m = mm;
    let v = m.entry(key.to_string()).or_default();
    v.retain(|t| now - *t < 3600);
    if v.len() >= FORGOT_MAX_PER_HOUR {
        return false;
    }
    if cooldown && v.last().is_some_and(|t| now - *t < FORGOT_COOLDOWN_SECS) {
        return false;
    }
    v.push(now);
    true
}

/// Client IP: trusted_ip() (SEC-7) — X-Real-IP first, XFF rightmost as
/// the untrusted fallback; "-" for direct/test access.

/// #33 — self-service "Forgot password" from the login page: the
/// SAME magic link as the admin reset (one-shot 1 h; acceptance kills
/// agent tokens, M2), for the user found by name OR email.
/// Anti-enumeration: the response is identical whether the account exists,
/// has an email or not — only a possible email reveals the account.
pub(crate) async fn forgot_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ForgotRequest>,
) -> Result<Json<ForgotResponse>, (StatusCode, String)> {
    let login = normalize_login(&req.login);
    if login.is_empty() || login.len() > 254 {
        return Err((StatusCode::BAD_REQUEST, "invalid identifier".into()));
    }
    // SEC-batch-2 (#70): the one-shot reset hash is minted under the WRITE
    // lock with persist_or_revert (no read-clone/persist window); the
    // anti-enumeration shape is unchanged — same generic answer everywhere.
    let generic = || Json(ForgotResponse { ok: true });
    let mut pending_mail: Option<(String, String)> = None;
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
            // GLOBAL platform state (nothing to enumerate): honest signal.
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "email delivery disabled".into(),
            ));
        }
        if !forgot_gate(&format!("login:{login}"), true)
            || !forgot_gate(&format!("ip:{}", trusted_ip(&headers)), false)
        {
            return Ok(generic());
        }
        let Some(u) = cfg
            .auth
            .users
            .iter()
            .find(|u| {
                u.email.as_deref().map(str::to_lowercase) == Some(login.clone())
                    || u.name.to_lowercase() == login
            })
            .cloned()
        else {
            return Ok(generic());
        };
        if let (Some(to), Some(secret)) = (u.email.clone(), authx::session_secret(&cfg)) {
            let user_name = u.name.clone();
            let old_hash = u.reset_token_hash.clone();
            let reset_url = issue_reset_link(&mut cfg, &secret, &user_name);
            if let Err(e) = super::persist_or_revert(&state, &mut cfg, |c| {
                if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user_name) {
                    u.reset_token_hash = old_hash;
                }
            }) {
                tracing::warn!("forgot-password persist: {e:?}");
            } else {
                // The mail task inputs escape the locked block; the spawn
                // happens AFTER the guard is released (reading the config
                // under the write guard would deadlock).
                pending_mail = Some((to, reset_url));
            }
        }
    }
    if let Some((to, reset_url)) = pending_mail {
        let cfg2 = state.cfg.read().expect("lock config").clone();
        tokio::spawn(async move {
            if let Err(e) = crate::mail::send_reset(&cfg2, &to, &reset_url).await {
                tracing::warn!("forgot-password email: {e}");
            }
        });
    }
    Ok(generic())
}

/// ADR-0018 — contextual MCP magic login: a 5-minute one-shot,
/// bound to the agent token's user, opening a normal cookie session.

/// Registrable domain of the public URL ("on-internet.cloud"); empty if
/// the host is not a real domain (tests on 127.0.0.1).
pub(crate) fn registrable_of(cfg: &crate::store::Config) -> String {
    let public = cfg.server.public_url.as_deref().unwrap_or("");
    let host = public
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 && parts.iter().any(|p| p.chars().any(|c| c.is_ascii_alphabetic())) {
        parts[parts.len() - 2..].join(".")
    } else {
        String::new()
    }
}

/// Valid `next` (anti open-redirect): relative path `/...` or URL
/// https on a platform host (apex, admin, user subdomain).
pub(crate) fn is_valid_next(cfg: &crate::store::Config, next: &str) -> bool {
    if next.is_empty() {
        return true;
    }
    if next.starts_with('/') && !next.starts_with("//") {
        return true;
    }
    let Some(h) = next
        .strip_prefix("https://")
        .map(|s| s.split('/').next().unwrap_or(""))
    else {
        return false;
    };
    let reg = registrable_of(cfg);
    !reg.is_empty() && (h == reg || h.ends_with(&format!(".{reg}")))
}

/// Default target: the caller's user page; "/" in tests.
fn ui_next_target(cfg: &crate::store::Config, user: &str, next: Option<&str>) -> String {
    let reg = registrable_of(cfg);
    let default = if reg.is_empty() {
        "/".to_string()
    } else {
        format!("https://{user}.{reg}/")
    };
    match next {
        None | Some("") => default,
        Some(n) if is_valid_next(cfg, n) => n.to_string(),
        Some(_) => default,
    }
}

/// Public base of the apex — the platform's front door
/// (https://on-internet.cloud): login of all users, invites,
/// MCP endpoint. In tests (127.0.0.1, no real domain) we fall back
/// to the classic public URL.
pub(crate) fn apex_base(cfg: &crate::store::Config) -> String {
    let reg = registrable_of(cfg);
    if reg.is_empty() {
        crate::api::base_url(&HeaderMap::new(), cfg)
    } else {
        format!("https://{reg}")
    }
}

/// Generates the one-shot link for the calling user (MCP tool `ui_link`).
/// A new link replaces the previous one (hash stored, consumed on use).
pub(crate) async fn mcp_login_link(
    state: &crate::store::AppState,
    user: &str,
    next: Option<&str>,
) -> Result<String, String> {
    if let Some(n) = next {
        if !n.is_empty() && !is_valid_next(&state.cfg.read().expect("lock config").clone(), n) {
            return Err(
                "invalid next: relative path /... or https URL on a platform host"
                    .into(),
            );
        }
    }
    // SEC-batch-2 (#70): the one-shot link hash is minted under the WRITE
    // lock with persist_or_revert — no read-clone/persist window.
    let (token, target) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let secret = authx::session_secret(&cfg).ok_or("missing session secret")?;
        let token = authx::sign_token(&secret, "mcplogin", user, authx::MCP_LOGIN_TTL_SECS);
        let u = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == user)
            .ok_or("user not found")?;
        let old_hash = u.mcp_login_hash.take();
        u.mcp_login_hash = Some(authx::hash_token(&token));
        let target = ui_next_target(&cfg, user, next);
        super::persist_or_revert(state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user) {
                u.mcp_login_hash = old_hash;
            }
        })
        .map_err(|(_, m)| m)?;
        (token, target)
    };
    let base = apex_base(&state.cfg.read().expect("lock config").clone());
    Ok(format!(
        "{base}/auth/mcp-login?token={token}&next={}",
        urlencoding_compat(&target)
    ))
}

#[derive(Deserialize)]
pub struct McpLoginQuery {
    pub token: String,
    pub next: Option<String>,
}

/// Consumes the link: checks the signature + one-shot hash, opens a
/// normal cookie session and redirects to `next` (validated).
pub(crate) async fn mcp_login(
    State(state): State<crate::store::AppState>,
    headers: HeaderMap,
    Query(q): Query<McpLoginQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    // SEC-batch-2 (#70): the one-shot consumption runs under the WRITE
    // lock with persist_or_revert — no read-clone/persist window.
    let (user_name, target, domain) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let secret = authx::session_secret(&cfg)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".into()))?;
        let (purpose, user_name) = authx::verify_token(&secret, &q.token)
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid or expired link".into()))?;
        if purpose != "mcplogin" {
            return Err((StatusCode::UNAUTHORIZED, "invalid link".into()));
        }
        // One-shot: the stored hash is consumed (a replay -> 401).
        let expected = {
            let u = cfg
                .auth
                .users
                .iter_mut()
                .find(|u| u.name == user_name)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".into()))?;
            u.mcp_login_hash.take().unwrap_or_default()
        };
        if expected.is_empty() || !authx::ct_eq(&expected, &authx::hash_token(&q.token)) {
            // SEC-batch-2 (#70, ac207): the take() above is rolled back —
            // a failed check must not leave memory != disk (the one-shot
            // hash survives, nothing is consumed by a wrong link).
            if !expected.is_empty() {
                if let Some(u) = cfg.auth.users.iter_mut().find(|u| u.name == user_name) {
                    u.mcp_login_hash = Some(expected);
                }
            }
            return Err((StatusCode::UNAUTHORIZED, "invalid or already used link".into()));
        }
        let target = ui_next_target(&cfg, &user_name, q.next.as_deref());
        let domain = cookie_domain(&cfg);
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user_name) {
                u.mcp_login_hash = Some(expected);
            }
        })?;
        (user_name, target, domain)
    };
    // ac206: refuse the mint if the account vanished mid-flow.
    let Some(session) = crate::sessions::create(
        &state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    ) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid link".to_string()));
    };
    let secure = secure_request(&headers);
    let cookie = authx::session_cookie(&session.id, secure, domain.as_deref());
    Ok((
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, target),
        ],
    ))
}

/// Magic link acceptance (invite or reset): sets the password
/// and opens a session.
pub(crate) async fn accept_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AcceptRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if req.password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "password too short (8 characters minimum)".into(),
        ));
    }
    // SEC-batch-2 (#70): the whole accept (hash consumption, password set,
    // token revocation) runs under the WRITE lock with persist_or_revert —
    // the old read-clone/persist could write a stale whole config back
    // (and resurrect a concurrent demotion).
    let (user_name, role, domain, max_tokens) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let secret = authx::session_secret(&cfg)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
        let (purpose, user_name) = authx::verify_token(&secret, &req.token)
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid or expired link".into()))?;
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == user_name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        let (old_hash, old_reset, old_tokens) =
            (user.password_hash.clone(), user.reset_token_hash.clone(), user.tokens.clone());
        let role = {
            match purpose.as_str() {
                "invite" => {
                    if user.password_hash.is_some() {
                        return Err((
                            StatusCode::GONE,
                            "this invitation link has already been used".into(),
                        ));
                    }
                }
                "reset" => {
                    let expected = user.reset_token_hash.take().unwrap_or_default();
                    if expected.is_empty() || !authx::ct_eq(&expected, &authx::hash_token(&req.token)) {
                        // SEC-batch-2 (#70, ac207): the take() above is
                        // rolled back — a failed check must not leave
                        // memory != disk (the one-shot reset survives).
                        user.reset_token_hash = old_reset;
                        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".into()));
                    }
                    // M2: a password reset also revokes the user's API tokens
                    // (a token thief does not survive the reset).
                    user.tokens.clear();
                }
                _ => return Err((StatusCode::UNAUTHORIZED, "invalid link".into())),
            }
            // SEC-batch-2 (#70, ac207): the hash is computed BEFORE the
            // write; on failure the consumption above (reset take, tokens
            // cleared) is rolled back — memory stays equal to disk.
            let pw_hash = match authx::hash_password(&req.password) {
                Ok(h) => h,
                Err(e) => {
                    user.password_hash = old_hash;
                    user.reset_token_hash = old_reset;
                    user.tokens = old_tokens;
                    return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
                }
            };
            user.password_hash = Some(pw_hash);
            user.role.clone()
        };
        let domain = cookie_domain(&cfg);
        let max_tokens = cfg.auth.max_tokens_per_user;
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user_name) {
                u.password_hash = old_hash;
                u.reset_token_hash = old_reset;
                u.tokens = old_tokens;
            }
        })?;
        (user_name, role, domain, max_tokens)
    };
    // M2: (re)setting the password revokes existing sessions.
    crate::sessions::revoke_all(&state, &user_name);
    // ac206: refuse the mint if the account vanished mid-flow.
    let Some(session) = crate::sessions::create(
        &state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    ) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".to_string()));
    };
    let secure = secure_request(&headers);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session.id, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user_name,
            role,
            totp_enabled: false,
            totp_required: false,
            must_change_password: false,
            sites_count: 0,
            max_sites: None,
            default_public: false,
            max_tokens,
        }),
    ))
}

// ---------- Active sessions (revocable, B1a) ----------

#[derive(Serialize)]
pub struct PublicSession {
    pub id: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub current: bool,
}

/// Active sessions of the current user.
pub(crate) async fn list_sessions(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
) -> Json<Vec<PublicSession>> {
    let current = current_session_ids(&headers);
    Json(
        crate::sessions::list_for(&state, &identity.name)
            .into_iter()
            .map(|s| PublicSession {
                current: current.iter().any(|c| c == &s.id),
                // SEC-100: opaque handle, never the cookie value.
                id: crate::sessions::handle_for(&state, &s.id).unwrap_or_default(),
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                user_agent: s.user_agent,
            })
            .collect(),
    )
}

/// Revokes a session by id (their own only).
/// SEC-100: `id` is the opaque handle from the listing — a raw cookie value
/// is not accepted as a credential.
pub(crate) async fn revoke_session(
    State(state): State<AppState>,
    identity: Identity,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    if crate::sessions::revoke_handle(&state, &identity.name, &id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "session not found".to_string()))
    }
}

/// "Log me out everywhere": revokes all of the user's sessions.
pub(crate) async fn logout_everywhere(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
) -> impl IntoResponse {
    let revoked = crate::sessions::revoke_all(&state, &identity.name);
    let secure = secure_request(&headers);
    let domain = cookie_domain(&state.cfg.read().expect("lock config"));
    (
        StatusCode::OK,
        [(header::SET_COOKIE, authx::clear_session_cookie(secure, domain.as_deref()))],
        Json(serde_json::json!({ "revoked": revoked })),
    )
}

// ---------- TOTP: setup, enable, disable (B1b) ----------

#[derive(Deserialize)]
pub struct TotpEnableRequest {
    pub code: String,
    #[serde(default)]
    pub step_up: StepUp,
}

#[derive(Deserialize)]
pub struct TotpDisableRequest {
    pub password: String,
}

/// Starts the setup: pending secret, returned with the otpauth URI.
pub(crate) async fn totp_setup(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // SEC-batch-2 (#70): the pending secret is minted under the WRITE lock
    // with persist_or_revert — no read-clone/persist window.
    let (secret, uri) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        if user.totp_secret.is_some() {
            return Err((StatusCode::CONFLICT, "2FA is already enabled".to_string()));
        }
        let secret = authx::generate_totp_secret();
        let old_pending = user.totp_pending_secret.replace(secret.clone());
        let uri = authx::otpauth_uri(&identity.name, &secret);
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
                u.totp_pending_secret = old_pending;
            }
        })?;
        (secret, uri)
    };
    Ok(Json(serde_json::json!({ "secret": secret, "otpauth_uri": uri })))
}

/// Confirms the setup with a valid code: enables 2FA and returns the
/// recovery codes (shown once).
pub(crate) async fn totp_enable(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<TotpEnableRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // SEC-88: whoever confirms the seed may later prove it, so it takes the password.
    require_step_up(&state, &headers, &identity.name, &req.step_up, true)?;
    // SEC-batch-2 (#70): the activation runs under the WRITE lock with
    // persist_or_revert — no read-clone/persist window.
    let codes = {
        let mut cfg = state.cfg.write().expect("lock config");
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        let pending = user
            .totp_pending_secret
            .clone()
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "aucun setup en cours".to_string()))?;
        let counter = authx::verify_totp(&pending, &req.code)
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid code".to_string()))?;
        let (old_secret, old_pending, old_counter, old_step_up, old_recovery) = (
            user.totp_secret.clone(),
            user.totp_pending_secret.clone(),
            user.totp_last_counter,
            user.totp_step_up,
            user.totp_recovery.clone(),
        );
        user.totp_secret = Some(pending);
        user.totp_pending_secret = None;
        // The accepted counter is memorized: no replay of the same code (M1).
        user.totp_last_counter = Some(counter);
        user.totp_step_up = true;
        claim_totp_counter(&identity.name, counter, None);
        let codes = authx::generate_recovery_codes();
        user.totp_recovery = codes.iter().map(|(_, h)| h.clone()).collect();
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
                u.totp_secret = old_secret;
                u.totp_pending_secret = old_pending;
                u.totp_last_counter = old_counter;
                u.totp_step_up = old_step_up;
                u.totp_recovery = old_recovery;
            }
        })?;
        codes
    };
    Ok(Json(serde_json::json!({
        "enabled": true,
        "recovery_codes": codes.iter().map(|(d, _)| d).collect::<Vec<_>>(),
    })))
}

/// Disables 2FA (password required).
pub(crate) async fn totp_disable(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<TotpDisableRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    refuse_user_origin(&state, &headers)?;
    check_password(&state, &identity.name, &req.password)?;
    // SEC-batch-2 (#70): the deactivation runs under the WRITE lock with
    // persist_or_revert — no read-clone/persist window.
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == identity.name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
        let (old_secret, old_step_up, old_pending, old_recovery) = (
            user.totp_secret.clone(),
            user.totp_step_up,
            user.totp_pending_secret.clone(),
            user.totp_recovery.clone(),
        );
        user.totp_secret = None;
        user.totp_step_up = false;
        user.totp_pending_secret = None;
        user.totp_recovery = vec![];
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
                u.totp_secret = old_secret;
                u.totp_step_up = old_step_up;
                u.totp_pending_secret = old_pending;
                u.totp_recovery = old_recovery;
            }
        })?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Public info carried by a magic link (shown on the
/// acceptance page). The token IS the secret: nothing sensitive is exposed, and
/// entering the identifier lets password managers
/// associate the username/password pair (best practice).
#[derive(Deserialize)]
pub struct AcceptInfoQuery {
    pub token: String,
}

pub(crate) async fn accept_info(
    State(state): State<AppState>,
    Query(q): Query<AcceptInfoQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config");
    let secret = authx::session_secret(&cfg)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
    let Some((purpose, name)) = authx::verify_token(&secret, &q.token) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".to_string()));
    };
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
    Ok(Json(serde_json::json!({
        "purpose": purpose,
        "name": user.name,
        "email": user.email,
    })))
}

// ---------- Private page sharing (grants, ADR-0008) ----------

#[derive(Deserialize)]
pub struct ShareTokenQuery {
    pub token: String,
}

#[derive(Deserialize)]
pub struct ShareAcceptRequest {
    pub token: String,
    /// New account only: editable username (pre-filled
    /// from the email) and password chosen by the recipient.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// "Sign in": a valid session already exists — we apply the
    /// grant to the session's account (and to the link's email), without creating
    /// an account.
    #[serde(default)]
    pub use_current_session: Option<bool>,
}

/// Suggested username from the email's local part (charset
/// validate_name), numeric suffix on collision.
fn suggested_name(cfg: &crate::store::Config, email: &str) -> String {
    let local = email.split('@').next().unwrap_or("user");
    let mut base: String = local
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' })
        .collect();
    base = base.trim_matches('-').to_string();
    if base.is_empty() {
        base = "user".to_string();
    }
    base.truncate(30);
    let taken = |n: &str| cfg.auth.users.iter().any(|u| u.name == n);
    if !taken(&base) {
        return base;
    }
    for i in 2..1000 {
        let cand = format!("{base}-{i}");
        if !taken(&cand) {
            return cand;
        }
    }
    base
}

/// Info carried by a share link (rendered by the SPA).
/// Only discloses what the link holder already knows: site + email.
pub(crate) async fn share_info(
    State(state): State<AppState>,
    OptionalIdentity(identity): OptionalIdentity,
    Query(q): Query<ShareTokenQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config");
    let secret = authx::session_secret(&cfg)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
    let Some((user, _site, email, _nonce)) = authx::verify_share(&secret, &q.token) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".into()));
    };
    let existing = cfg.auth.users.iter().any(|u| {
        u.email
            .as_deref()
            .map(|e| e.eq_ignore_ascii_case(&email))
            .unwrap_or(false)
    });
    // AC-4.7: logged in under ANOTHER account than the recipient — the UI
    // will show a warning before opening (the link will open a session
    // for the recipient email, not the current account).
    let current_user = identity
        .as_ref()
        .and_then(|id| cfg.auth.users.iter().find(|u| u.name == id.name))
        .filter(|u| {
            u.email
                .as_deref()
                .map(|e| !e.eq_ignore_ascii_case(&email))
                .unwrap_or(true)
        })
        .map(|u| serde_json::json!({ "name": u.name, "email": u.email }));
    Ok(Json(serde_json::json!({
        "site": _site,
        "user": user,
        "email": email,
        "existing_account": existing,
        "suggested_name": suggested_name(&cfg, &email),
        "current_user": current_user,
    })))
}

/// Public page /share/access?token=<magic> (ADR-0013): the recipient
/// of an exposed-app share retrieves their API/MCP access token there.
/// The token is NEVER returned by the API/MCP: it is revealed ONLY
/// here, via rollout (button), and shown once. The magic link is validated
/// WITHOUT consuming the UI grant (consumption stays on /auth/share-accept).
pub(crate) async fn share_access_page(
    State(state): State<AppState>,
    Query(q): Query<ShareTokenQuery>,
) -> Result<axum::response::Html<String>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let secret = authx::session_secret(&cfg)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "secret absent".to_string()))?;
    let Some((user, site, email, _nonce)) = authx::verify_share(&secret, &q.token) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".into()));
    };
    let (_, pending) = crate::deploy::site_shares(&cfg, None, &user, &site)
        .await
        .map_err(|_| (StatusCode::GONE, "invalid link".to_string()))?;
    if !pending.iter().any(|p| p.eq_ignore_ascii_case(&email)) {
        return Err((StatusCode::GONE, "invalid or already used link".into()));
    }
    let exposed = crate::api::sites::site_is_exposed_app_pub(&cfg, &user, &site).await;
    let html = format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>API/MCP access — {site}</title>
<style>body{{font-family:-apple-system,'Segoe UI',sans-serif;background:#f5f5f7;color:#1d1d1f;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}
.card{{max-width:460px;background:#fff;border-radius:16px;padding:32px;box-shadow:0 2px 12px rgba(0,0,0,.08)}}
code{{background:#f4f4f5;padding:2px 6px;border-radius:6px;word-break:break-all}}
button{{background:#0071e3;color:#fff;border:none;border-radius:10px;padding:10px 18px;font-size:15px;cursor:pointer}}
.mut{{color:#86868b;font-size:13px}}pre{{background:#f4f4f5;padding:10px;border-radius:8px;overflow:auto;font-size:12px}}</style>
</head><body><div class="card">
<h1>API/MCP access</h1>
<p>Site <strong>{site}</strong> shared with <code>{email}</code> by <code>{user}</code>.</p>
<p class="mut">This site exposes an API/MCP endpoint. The access token is never sent in clear — reveal it here (each reveal renews it; the previous value is revoked immediately):</p>
<button id="b">Reveal / renew access token</button>
<div id="out" style="margin-top:14px"></div>
<p class="mut" id="hint"></p>
</div>
<script>
const TOK = new URLSearchParams(location.search).get('token');
document.getElementById('b').onclick = async () => {{
  const r = await fetch('/share/access/rollout', {{ method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: JSON.stringify({{ token: TOK }}) }});
  const j = await r.json();
  if (!r.ok) {{ document.getElementById('hint').textContent = j.error || 'error'; return; }}
  document.getElementById('out').innerHTML = '<p>Bearer token (shown once — copy now):</p><pre id="t"></pre><p class="mut">Use it as: Authorization: Bearer &lt;token&gt; on https://{user}.on-internet.cloud/{site}/mcp</p>';
  document.getElementById('t').textContent = j.token;
}};
</script></body></html>"#, site = site, email = email, user = user);
    let _ = exposed;
    Ok(axum::response::Html(html))
}

/// Rollout of the scoped token via the public page (magic link in body):
/// mint/rotate the "site#user#site#email" token, returned ONCE.
pub(crate) async fn share_access_rollout(
    State(state): State<AppState>,
    Json(req): Json<ShareAcceptRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let secret = authx::session_secret(&cfg)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "secret absent".to_string()))?;
    let Some((user, site, email, _nonce)) = authx::verify_share(&secret, &req.token) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".into()));
    };
    let (_, pending) = crate::deploy::site_shares(&cfg, None, &user, &site)
        .await
        .map_err(|_| (StatusCode::GONE, "invalid link".to_string()))?;
    if !pending.iter().any(|p| p.eq_ignore_ascii_case(&email)) {
        return Err((StatusCode::GONE, "invalid or already used link".into()));
    }
    if !crate::api::sites::site_is_exposed_app_pub(&cfg, &user, &site).await {
        return Err((StatusCode::BAD_REQUEST, "this site does not expose an API/MCP".into()));
    }
    // Renews all scoped tokens of this share (one per channel) and
    // returns them ONCE as a channel -> token map (never via the agent API).
    let mut out = serde_json::Map::new();
    {
        let prefix = format!("site#{user}#{site}#{email}#");
        // SEC-batch-2 (#70): the scoped-share token renewal/mint runs under
        // the WRITE lock with persist_or_revert — no read-clone/persist
        // window; a failed write reverts the live tokens (the revealed
        // values die with the error, never half-persisted).
        let mut cfg = state.cfg.write().expect("lock config");
        let now = crate::authx::now_epoch();
        let ttl = cfg.auth.token_ttl_secs;
        // Hoisted before the mutable borrow: reading max_tokens_per_user
        // through the guard would conflict with the owner borrow below.
        let max_tokens = cfg.auth.max_tokens_per_user;
        let owner = cfg.auth.users.iter_mut().find(|u| u.name == user).unwrap();
        let old_tokens = owner.tokens.clone();
        let mut any = false;
        for t in owner.tokens.iter_mut() {
            if t.scope.as_deref().map(|s| s.starts_with(&prefix)).unwrap_or(false) {
                any = true;
                let tok = crate::authx::generate_token();
                t.token_hash = crate::authx::hash_token(&tok);
                t.expires_at = Some(now + ttl);
                let ch = t.scope.as_deref().unwrap().rsplit('#').next().unwrap_or("").to_string();
                out.insert(ch, serde_json::Value::String(tok));
            }
        }
        if !any {
            // First reveal: mint api + mcp.
            let short = &email[..email.len().min(12)];
            for ch in ["api", "mcp"] {
                if owner.tokens.len() >= max_tokens { break; }
                let tok = crate::authx::generate_token();
                owner.tokens.push(crate::authx::AuthToken {
                    name: format!("share-{site}-{short}-{ch}"),
                    token_hash: crate::authx::hash_token(&tok),
                    created_at: Some(now),
                    last_used_at: None,
                    refresh_hash: None,
                    expires_at: Some(now + ttl),
                    scope: Some(format!("{prefix}{ch}")),
                                    client_id: None,
});
                out.insert(ch.to_string(), serde_json::Value::String(tok));
            }
        }
        super::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user) {
                u.tokens = old_tokens;
            }
        })?;
    }
    Ok(Json(serde_json::json!({ "tokens": out, "note": "shown once; previous values revoked" })))
}

/// Share link consumption (flows 1 & 2 of ADR-0008):
/// existing account -> session + grant + redirect; no account ->
/// creation (the link IS the invite, email proven by the token) then
/// session + grant + redirect. One-shot: the nonce is consumed.
#[axum::debug_handler]
pub(crate) async fn share_accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ShareAcceptRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let secret = authx::session_secret(&cfg)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
    let Some((user, site, email, nonce)) = authx::verify_share(&secret, &req.token) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired link".into()));
    };
    // Fail-fast: is the link still pending? (before creating an account)
    let (_, pending) = crate::deploy::site_shares(&cfg, None, &user, &site)
        .await
        .map_err(|_| (StatusCode::GONE, "invalid or already used link".into()))?;
    if !pending.iter().any(|p| p.eq_ignore_ascii_case(&email)) {
        return Err((StatusCode::GONE, "invalid or already used link".into()));
    }
    // "Sign in with my account": the current session takes priority.
    let session_identity = if req.use_current_session.unwrap_or(false) {
        let cookie = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let sid = cookie
            .split(';')
            .map(|c| c.trim())
            .find_map(|c| c.strip_prefix("on-internet_session="))
            .map(str::to_string);
        sid.and_then(|id| crate::sessions::lookup(&state, &id))
    } else {
        None
    };
    if req.use_current_session.unwrap_or(false) && session_identity.is_none() {
        return Err((StatusCode::UNAUTHORIZED, "session required for this choice".into()));
    }
    // Existing account (email match) or creation.
    let user_name = if let Some(id) = &session_identity {
        // Also grant to the connected account's email (if different from the link).
        let account_email = cfg
            .auth
            .users
            .iter()
            .find(|u| u.name == id.user)
            .and_then(|u| u.email.clone());
        Some((id.user.clone(), account_email))
    } else {
        None
    };
    let (user_name, extra_grant) = match user_name {
        Some((n, e)) => (n, e),
        None => (match cfg
        .auth
        .users
        .iter()
        .find(|u| u.email.as_deref().map(|e| e.eq_ignore_ascii_case(&email)).unwrap_or(false))
    {
        Some(u) => (u.name.clone(), None),
        None => {
            let password = req
                .password
                .as_deref()
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "password required to create the account".into()))?;
            if password.len() < 8 {
                return Err((StatusCode::BAD_REQUEST, "password too short (8 characters minimum)".into()));
            }
            let name = req.name.clone().unwrap_or_else(|| suggested_name(&cfg, &email));
            crate::domain::validate_username(&name)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            // An admin sharing to an email without an account: the account
            // is created by the link — trace = the page owner. The slow
            // site_status lookup runs BEFORE the lock (never hold a guard
            // across an .await).
            let invited_by = crate::deploy::site_status(&cfg, &user, &site)
                .await
                .ok()
                .and_then(|st| st.owner);
            // SEC-batch-2 (#70 + #99): the account is registered under the
            // WRITE lock with persist_or_revert (guards re-validated inside),
            // and a name that still owns a former account's resources is
            // refused (ac202).
            {
                let mut wcfg = state.cfg.write().expect("lock config");
                if wcfg.auth.users.iter().any(|u| u.name == name) {
                    return Err((StatusCode::CONFLICT, "this username already exists".into()));
                }
                if wcfg
                    .auth
                    .users
                    .iter()
                    .any(|u| u.email.as_deref().map(|e| e.eq_ignore_ascii_case(&email)).unwrap_or(false))
                {
                    return Err((StatusCode::CONFLICT, "this email is already in use".into()));
                }
                if super::name_owns_leftovers(&wcfg, &name) {
                    return Err((
                        StatusCode::CONFLICT,
                        "this name still owns resources (buckets, S3 keys or secrets) from a former account — delete them first".into(),
                    ));
                }
                wcfg.auth.users.push(AuthUser {
                    name: name.clone(),
                    // E7-S1b (ac290): minted by the ONE constructor.
                    user_id: Some(crate::userid::UserId::mint()),
                    email: Some(email.clone()),
                    invited_by,
                    role: ROLE_USER.to_string(),
                    password_hash: Some(
                        authx::hash_password(password)
                            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
                    ),
                    tokens: vec![],
                    token_hash: None,
                    reset_token_hash: None,
            mcp_login_hash: None,
                    max_sites: None, // the profile decides (ADR-0012)
                    profile: None,
                    totp_secret: None,
                    totp_pending_secret: None,
                    totp_recovery: vec![],
                    required_totp: false,
                    must_change_password: false,
                    totp_last_counter: None,
                    totp_step_up: false,
                    default_public: false,
                });
                super::persist_or_revert(&state, &mut wcfg, |c| {
                    c.auth.users.retain(|u| u.name != name);
                })?;
            }
            (name, None)
        }
        })
    };
    // Consume the link (one-shot nonce) and apply the grant.
    // NB: clone the config — never hold a RwLock guard across an await.
    let cfg2 = state.cfg.read().expect("lock config").clone();
    let (_env, url) = crate::deploy::accept_share(&cfg2, &user, &site, &email, &nonce, extra_grant.as_deref())
        .await
        .map_err(|_| (StatusCode::GONE, "invalid or already used link".into()))?;
    crate::git::schedule_sync(&state);
    // Session for the recipient: the link acts as a magic login.
    let domain = cookie_domain(&state.cfg.read().expect("lock config"));
    // ac206: refuse the mint if the account vanished mid-flow.
    let Some(session) = crate::sessions::create(
        &state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    ) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or already used link".to_string()));
    };
    let secure = secure_request(&headers);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session.id, secure, domain.as_deref()),
        )],
        Json(serde_json::json!({ "redirect": url, "name": user_name })),
    ))
}

/// Interstitial served by nginx (error_page 403) when a visitor lands
/// on a private page. No session: login offer with redirect back
/// automatic; with a non-granted session: "no access".
pub(crate) async fn private_landing(
    State(state): State<AppState>,
    OptionalIdentity(identity): OptionalIdentity,
    headers: HeaderMap,
    Query(q): Query<crate::api::sites::SiteAccessQuery>,
) -> axum::response::Html<String> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let lang_fr = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.to_ascii_lowercase().starts_with("fr"))
        .unwrap_or(false);
    let site = q.site.trim().to_string();
    let owner_ns = q.user.clone().unwrap_or_default();
    let site_url = crate::deploy::site_status(&cfg, &owner_ns, &site)
        .await
        .ok()
        .map(|s| s.url);
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let (title, body, action) = if identity.is_none() {
        // Anonymous: private page, login button with return (next).
        // SEC-100 (#100 review): a login form exists on the PLATFORM hosts
        // only (a namespace host redirects /panel there), so the href is
        // absolute — a relative link would land on a namespace 404. The
        // next return address is kept as-is.
        let next = site_url.clone().unwrap_or_else(|| {
            // namespace root: redirect to the root itself
            let host = headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
            format!("https://{}", host)
        });
        let login = format!(
            "<a class=\"btn\" href=\"{}/panel?login=1&amp;next={}\">{}</a>",
            crate::api::platform_base(&cfg),
            esc(&urlencoding_compat(&next)),
            if lang_fr { "Se connecter" } else { "Sign in" } // no_french: allow — lang_fr (Accept-Language) branch of the server-rendered page, same role as ui/i18n-*.js
        );
        if lang_fr {
            ("Page privée", format!("La page « {} » est privée. Connecte-toi pour la voir si tu y as accès.", esc(&site)), login) // no_french: allow — lang_fr branch, see above
        } else {
            ("Private page", format!("The page \"{}\" is private. Sign in to view it if you have access.", esc(&site)), login)
        }
    } else {
        if lang_fr {
            ("Pas d'accès", "Tu es connecté, mais cette page ne t'a pas été partagée. Demande à son propriétaire de t'inviter.".to_string(), String::new()) // no_french: allow — lang_fr branch, see above
        } else {
            ("No access", "You are signed in, but this page has not been shared with you. Ask its owner to share it with you.".to_string(), String::new())
        }
    };
    axum::response::Html(format!(
        r#"<!DOCTYPE html><html lang="{}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title>
<style>body{{margin:0;font-family:-apple-system,'Segoe UI',sans-serif;color:#1c1c1e;display:flex;min-height:100vh;align-items:center;justify-content:center;background:radial-gradient(900px 600px at 12% -5%, rgba(0,113,227,.52), transparent 62%),radial-gradient(800px 600px at 95% 8%, rgba(191,90,242,.48), transparent 62%),radial-gradient(900px 700px at 85% 95%, rgba(255,45,150,.44), transparent 62%),radial-gradient(700px 500px at 5% 90%, rgba(64,200,255,.40), transparent 62%),linear-gradient(160deg,#dbe7ff 0%,#efe4ff 45%,#ffe6f0 100%);background-attachment:fixed}}@media (prefers-color-scheme: dark){{body{{background:radial-gradient(900px 600px at 12% -5%, rgba(0,113,227,.66), transparent 62%),radial-gradient(800px 600px at 95% 8%, rgba(191,90,242,.60), transparent 62%),radial-gradient(900px 700px at 85% 95%, rgba(255,45,150,.54), transparent 62%),radial-gradient(700px 500px at 5% 90%, rgba(64,200,255,.56), transparent 62%),linear-gradient(160deg,#0b1220 0%,#1a1230 45%,#2a1220 100%);background-attachment:fixed;color:#f5f5f7}}.card{{background:rgba(30,30,34,.55)}}p{{color:#98989d}}}}.card{{max-width:420px;background:rgba(255,255,255,.40);border:1px solid rgba(0,0,0,.08);border-radius:16px;padding:36px;margin:16px;text-align:center;backdrop-filter:blur(22px) saturate(1.7);-webkit-backdrop-filter:blur(22px) saturate(1.7);box-shadow:inset 0 1px 0 rgba(255,255,255,.22), 0 8px 30px rgba(0,0,0,.08)}}h1{{font-size:22px;margin:0 0 12px}}p{{font-size:15px;line-height:1.6;color:#555;margin:0 0 24px}}.btn{{display:inline-block;background:#007aff;color:#fff;text-decoration:none;border-radius:12px;padding:13px 28px;font-size:15px;font-weight:600}}</style>
</head><body><div class="card"><h1>{}</h1><p>{}</p>{}</div></body></html>"#,
        if lang_fr { "fr" } else { "en" },
        esc(title),
        esc(title),
        body,
        action,
    ))
}

/// Minimal encoding for a URL parameter (query).
pub(crate) fn urlencoding_compat(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ---------- Invite requests (a user cannot invite) ----------
// Only an admin invites. A user who wants to share a page with an email
// without an account asks here; the admin approves (the invite then goes out
// in the requester's name, traceability invited_by) or rejects.

#[derive(Deserialize)]
pub struct InviteRequestCreate {
    pub email: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(serde::Serialize)]
pub struct InviteRequestOut {
    pub id: String,
    pub email: String,
    pub requested_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: i64,
}

fn request_out(r: &crate::store::InviteRequest) -> InviteRequestOut {
    InviteRequestOut {
        id: r.id.clone(),
        email: r.email.clone(),
        requested_by: r.requested_by.clone(),
        note: r.note.clone(),
        created_at: r.created_at,
    }
}

/// Invite request creation core (shared REST + MCP).
pub(crate) async fn create_invite_request_core(
    state: &AppState,
    requested_by: &str,
    email: &str,
    note: Option<String>,
) -> Result<InviteRequestOut, (StatusCode, String)> {
    let email = email.trim().to_lowercase();
    if !authx::validate_email(&email) {
        return Err((StatusCode::BAD_REQUEST, "invalid email".into()));
    }
    // SEC-batch-2 (#70): the request is registered under the WRITE lock with
    // persist_or_revert (guards re-validated inside) — no read-clone/persist
    // window.
    let out = {
        let mut cfg = state.cfg.write().expect("lock config");
        if cfg.auth.users.iter().any(|u| {
            u.email
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(&email))
                .unwrap_or(false)
        }) {
            return Err((StatusCode::CONFLICT, "this email already has an account".into()));
        }
        if cfg.auth.invite_requests.iter().any(|r| r.email == email) {
            return Err((StatusCode::CONFLICT, "a request already exists for this email".into()));
        }
        let request = crate::store::InviteRequest {
            id: authx::generate_token()[..12].to_string(),
            email: email.clone(),
            requested_by: requested_by.to_string(),
            note: note.filter(|n| !n.trim().is_empty()),
            created_at: authx::now_epoch(),
        };
        let out = request_out(&request);
        cfg.auth.invite_requests.push(request);
        super::persist_or_revert(state, &mut cfg, |c| {
            c.auth.invite_requests.retain(|r| r.requested_by != requested_by || r.email != email);
        })?;
        out
    };
    Ok(out)
}

/// A (non-admin) user requests an email's invite.
pub(crate) async fn create_invite_request(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<InviteRequestCreate>,
) -> Result<StatusCode, (StatusCode, String)> {
    create_invite_request_core(&state, &identity.name, &req.email, req.note).await?;
    Ok(StatusCode::CREATED)
}

/// Pending requests (admin).
pub(crate) async fn list_invite_requests(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<Vec<InviteRequestOut>> {
    let cfg = state.cfg.read().expect("lock config");
    Json(cfg.auth.invite_requests.iter().map(request_out).collect())
}

#[derive(Deserialize)]
pub struct ApproveRequest {
    /// Desired username for the created account (default: derived from the email).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// Approval core (shared REST + MCP). The invite goes out in the name of the
/// REQUESTER (invited_by), not the admin who clicked — requested trace.
pub(crate) async fn approve_invite_core(
    state: &AppState,
    id: &str,
    name: Option<String>,
    role: Option<String>,
    public_base: &str,
) -> Result<InviteRequestOut, (StatusCode, String)> {
    // SEC-batch-2 (#70 + #99): the approval consumes the request and
    // registers the account under the WRITE lock with persist_or_revert
    // (guards re-validated inside) — no read-clone/persist window — and a
    // name that still owns a former account's resources is refused (ac202).
    let (out, email, invite_url) = {
        let mut cfg = state.cfg.write().expect("lock config");
        let Some(pos) = cfg.auth.invite_requests.iter().position(|r| r.id == id) else {
            return Err((StatusCode::NOT_FOUND, "request not found".into()));
        };
        // SEC-batch-2 (#70, ac207): the request is CLONED here and removed
        // only on the success path — every error return below leaves the
        // config untouched (the previous remove()-then-Err lost the pending
        // invitation in memory until a restart resurrected it from disk).
        let request = cfg.auth.invite_requests[pos].clone();
        let role = role.unwrap_or_else(|| ROLE_USER.to_string());
        if role != ROLE_ADMIN && role != ROLE_USER {
            return Err((StatusCode::BAD_REQUEST, format!("unknown role: {role}")));
        }
        let email = request.email.clone();
        if cfg.auth.users.iter().any(|u| {
            u.email
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(&email))
                .unwrap_or(false)
        }) {
            return Err((StatusCode::CONFLICT, "this email already has an account".into()));
        }
        let name = name
            .clone()
            .unwrap_or_else(|| suggested_name(&cfg, &email));
        crate::domain::validate_username(&name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if cfg.auth.users.iter().any(|u| u.name == name) {
            return Err((StatusCode::CONFLICT, "this username already exists".into()));
        }
        if super::name_owns_leftovers(&cfg, &name) {
            return Err((
                StatusCode::CONFLICT,
                "this name still owns resources (buckets, S3 keys or secrets) from a former account — delete them first".into(),
            ));
        }
        let secret = authx::session_secret(&cfg)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing session secret".to_string()))?;
        let token = authx::sign_token(&secret, "invite", &name, authx::INVITE_TTL_SECS);
        let invite_url = format!("{}/auth/accept?token={token}", public_base.trim_end_matches('/'));
        // Every guard passed: consume the request NOW — nothing fallible
        // remains between this and the persist (whose revert re-pushes it).
        cfg.auth.invite_requests.remove(pos);
        cfg.auth.users.push(AuthUser {
            name: name.clone(),
            // E7-S1b (ac290): minted by the ONE constructor.
            user_id: Some(crate::userid::UserId::mint()),
            email: Some(email.clone()),
            // Trace: invited at the request of `request.requested_by`.
            invited_by: Some(request.requested_by.clone()),
            role,
            password_hash: None,
            tokens: vec![],
            token_hash: None,
            reset_token_hash: None,
            mcp_login_hash: None,
            max_sites: None, // the profile decides (ADR-0012)
            profile: None,
            totp_secret: None,
            totp_pending_secret: None,
            totp_recovery: vec![],
            required_totp: false,
            must_change_password: false,
            totp_last_counter: None,
            totp_step_up: false,
            default_public: false,
        });
        let removed = request.clone();
        super::persist_or_revert(state, &mut cfg, |c| {
            c.auth.users.retain(|u| u.name != name);
            c.auth.invite_requests.push(removed.clone());
        })?;
        (
            InviteRequestOut {
                id: request.id,
                email: request.email,
                requested_by: request.requested_by,
                note: request.note,
                created_at: request.created_at,
            },
            email,
            invite_url,
        )
    };
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_invite(&cfg2, &email, &invite_url).await {
            tracing::warn!("invite email (approbation): {e}");
        }
    });
    Ok(out)
}

/// REST wrapper of the approval (admin).
pub(crate) async fn approve_invite_request(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ApproveRequest>,
) -> Result<(StatusCode, Json<InviteRequestOut>), (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let out = approve_invite_core(
        &state,
        &id,
        req.name,
        req.role,
        &crate::api::base_url(&headers, &cfg),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Rejection: the request is withdrawn, nothing is sent.
pub(crate) async fn reject_invite_request(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    // SEC-batch-2 (#70): the rejection runs under the WRITE lock with
    // persist_or_revert — no read-clone/persist window.
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let before = cfg.auth.invite_requests.len();
        let removed: Vec<_> = cfg
            .auth
            .invite_requests
            .iter()
            .filter(|r| r.id == id)
            .cloned()
            .collect();
        cfg.auth.invite_requests.retain(|r| r.id != id);
        if cfg.auth.invite_requests.len() == before {
            return Err((StatusCode::NOT_FOUND, "request not found".into()));
        }
        super::persist_or_revert(&state, &mut cfg, |c| {
            for r in removed {
                c.auth.invite_requests.push(r);
            }
        })?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    #[test]
    fn normalize_login_strips_invisible_chars() {
        assert_eq!(super::normalize_login("  Cl\u{200B}ement@X.fr\u{FEFF} "), "clement@x.fr");
        assert_eq!(super::normalize_login("clement"), "clement");
    }

    use super::*;

    /// forgot_gate (#33): cooldown per identifier, cap 5/h, sliding
    /// window 1 h. Timestamps injected into the map to stay
    /// deterministic — no real waiting.
    #[test]
    fn forgot_gate_cooldown_and_cap() {
        FORGOT_RATE.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert!(forgot_gate("t:login", true), "first request accepted");
        assert!(
            !forgot_gate("t:login", true),
            "cooldown 60 s per identifier"
        );
        assert!(
            forgot_gate("t:login", false),
            "no cooldown (IP key): two users behind the same NAT get through"
        );
        // Hourly cap: forged key already saturated.
        let now = authx::now_epoch();
        FORGOT_RATE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                "t:full".into(),
                (0..FORGOT_MAX_PER_HOUR as i64)
                    .map(|k| now - 100 - k)
                    .collect(),
            );
        assert!(!forgot_gate("t:full", false), "5/h cap reached");
        // Sliding window: timestamps older than 1 h → purged.
        FORGOT_RATE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert("t:old".into(), vec![now - 3700; FORGOT_MAX_PER_HOUR]);
        assert!(forgot_gate("t:old", true), "window expired: new request ok");
        FORGOT_RATE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}
