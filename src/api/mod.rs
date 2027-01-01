//! HTTP layer: routing and thin handlers per resource. Business rules
//! live in access/deploy/providers, persistence in store — the
//! handlers only parse, delegate and serialize.

pub mod admin;
pub mod buckets;
pub mod home;
pub mod auth_routes;
pub mod lake;
pub mod metrics;
pub mod secrets;
pub mod sites;
pub mod users;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use crate::authx::Identity;
use crate::store::{persist as persist_cfg, AppState, Config};

use crate::api::auth_routes::Whoami;

const INDEX_HTML: &str = include_str!("../../ui/index.html");
const VITRINE_HTML: &str = include_str!("../../ui/vitrine.html");
const I18N_JS_A: &str = include_str!("../../ui/i18n-a.js");
const I18N_JS_B: &str = include_str!("../../ui/i18n-b.js");
const I18N_JS_C: &str = include_str!("../../ui/i18n-c.js");
// PUB-5: translations of the vitrine copy (loaded by ui/vitrine.html only).
const I18N_JS_V: &str = include_str!("../../ui/i18n-v.js");

// PUB-4 vitrine port (#144): the landing page is self-contained — its webfonts
// are served same-origin from ui/fonts/ (OFL-licensed, the OFL-*.txt sit next
// to the woff2 files) instead of the Google Fonts CDN. Seven FIXED paths, no
// path parameter: anything else under /fonts/ 404s like any unknown route.
const FONT_CAVEAT_700: &[u8] = include_bytes!("../../ui/fonts/caveat-700.woff2");
const FONT_INTER_VAR: &[u8] = include_bytes!("../../ui/fonts/inter-var.woff2");
const FONT_MICHROMA_400: &[u8] = include_bytes!("../../ui/fonts/michroma-400.woff2");
const FONT_PLEX_MONO_400: &[u8] = include_bytes!("../../ui/fonts/plex-mono-400.woff2");
const FONT_PLEX_MONO_500: &[u8] = include_bytes!("../../ui/fonts/plex-mono-500.woff2");
const FONT_PLEX_MONO_700: &[u8] = include_bytes!("../../ui/fonts/plex-mono-700.woff2");
const FONT_VT323_400: &[u8] = include_bytes!("../../ui/fonts/vt323-400.woff2");

// Fonts are content-hashed by name and never change: cache them for a year,
// immutable — unlike the HTML/i18n which stay no-store.
const FONT_HEADERS: [(header::HeaderName, &'static str); 2] = [
    (header::CONTENT_TYPE, "font/woff2"),
    (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
];

// ---------- Helpers ----------

/// SEC-99 (#99, ac202/ac203): a name freed by a former account is only
/// reusable once it owns nothing — buckets, master S3 key, per-app S3 keys
/// or vault secrets. A new account under such a name would otherwise
/// inherit (or squat) the previous holder's resources. Pure predicate over
/// the live config + vault — called under the WRITE lock by every account
/// creation path and by the username rename.
pub(crate) fn name_owns_leftovers(cfg: &Config, name: &str) -> bool {
    cfg.storage.buckets.iter().any(|b| b.owner == name)
        || cfg.storage.user_keys.iter().any(|k| k.owner == name)
        || cfg.storage.app_keys.iter().any(|k| k.owner == name)
        || crate::secrets::with(|s| s.count_owner(name)).unwrap_or(0) > 0
}

/// Persists the config to disk then swaps the in-memory state.
pub(crate) fn persist(state: &AppState, cfg: Config) -> Result<(), (StatusCode, String)> {
    persist_cfg(state, cfg).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

/// PR #69 review fix (R1): disk persist for callers already holding the
/// state.cfg WRITE guard — same error mapping as `persist`, touches NO lock
/// so the whole critical section runs under one write lock.
pub(crate) fn persist_locked(state: &AppState, cfg: &Config) -> Result<(), (StatusCode, String)> {
    crate::store::persist_locked(state, cfg).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

/// PR #69 round-2 fix (N1): persist + revert — on a failed disk write the
/// `revert` closure undoes the live mutation (memory == disk again), then
/// the mapped error propagates. Same WRITE-guard contract as persist_locked.
pub(crate) fn persist_or_revert<F>(
    state: &AppState,
    cfg: &mut Config,
    revert: F,
) -> Result<(), (StatusCode, String)>
where
    F: FnOnce(&mut Config),
{
    crate::store::persist_or_revert(state, cfg, revert)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub(crate) fn secure_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// Session cookie domain: shared with the site subdomains
/// so the nginx auth_request sees the visitor's identity.
pub(crate) fn cookie_domain(cfg: &Config) -> Option<String> {
    cfg.environments.values().find_map(|e| {
        e.subdomain_base
            .as_ref()
            .map(|b| b.trim_start_matches('.').to_string())
    })
}

pub(crate) fn base_url(headers: &HeaderMap, cfg: &Config) -> String {
    // The canonical public URL wins over the Host header (an attacker
    // controls Host, not the server config): magic links cannot
    // be forged via Host header injection.
    if let Some(p) = cfg.server.public_url.as_ref().filter(|p| !p.is_empty()) {
        return p.trim_end_matches('/').to_string();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let scheme = if secure_request(headers) { "https" } else { "http" };
    format!("{scheme}://{host}")
}

/// SEC-100 (#100 review): the PLATFORM host's canonical URL — where the
/// panel shell and the credential surfaces live. `server.public_url` when
/// set, else the apex fallback the magic links already use.
pub(crate) fn platform_base(cfg: &Config) -> String {
    if let Some(p) = cfg.server.public_url.as_ref().filter(|p| !p.is_empty()) {
        return p.trim_end_matches('/').to_string();
    }
    auth_routes::apex_base(cfg)
}

/// Generic 500 error: the detail (often SSH stderr or internal paths)
/// goes to the logs, never into the response.
pub(crate) fn internal_err(context: &str, e: anyhow::Error) -> (StatusCode, String) {
    tracing::warn!("{context}: {e:#}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error".to_string(),
    )
}

/// Maps site access errors (404 not found, 403 not owner).
pub(crate) fn access_err(e: anyhow::Error) -> (StatusCode, String) {
    let msg = e.to_string();
    if msg.contains("not found") {
        (StatusCode::NOT_FOUND, msg)
    } else if msg.contains("access denied") {
        (StatusCode::FORBIDDEN, msg)
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

// ---------- Basic handlers ----------

async fn healthz() -> &'static str {
    "ok"
}

/// #21 (E2 ops hardening): standalone forced-change form for flagged
/// accounts. Static, identity-FREE (only /auth/set-password may resolve
/// a flagged identity), CSRF embedded from the visitor's RAW cookie
/// (same pattern as the anonymous panel shell — works for the fresh
/// session the flagged user just opened at login).
async fn change_password_page(headers: HeaderMap) -> impl IntoResponse {
    let csrf = crate::csrf_embed(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    let html = CHANGE_PASSWORD_HTML.replace("/*__CSRF__*/", &csrf);
    (
        [(header::CACHE_CONTROL, "no-store, must-revalidate")],
        axum::response::Html(html),
    )
}

static CHANGE_PASSWORD_HTML: &str = include_str!("../../ui/change-password.html");

/// The UI is NEVER browser-cached (no-store): panel updates must
/// be visible immediately.
async fn index(headers: HeaderMap) -> impl IntoResponse {
    // On the API host, calls stay relative: __API_BASE__ = "".
    // CSRF per-session (ADR-0020 v2): embedded only when a session cookie is
    // present — the apex/admin origin hosts no user content.
    let csrf = crate::csrf_embed(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    let html = INDEX_HTML
        .replace("/*__API_BASE__*/", "")
        .replace("/*__CSRF__*/", &csrf)
        .replace("/*__PANEL_KIND__*/", "admin");
    ([(header::CACHE_CONTROL, "no-store, must-revalidate")], Html(html))
}

/// User panel served at <user>.<domain>/ (user/admin split): the full panel,
/// SAME-ORIGIN (ADR-0020): __API_BASE__ = "" so every call is relative to
/// the user subdomain, which nginx proxies to this backend. The cross-origin
/// (CORS same-site) era ended 2026-11-18 — a hosted page sharing the
/// subdomain origin must not be able to forge credentialed calls (SEC-1).
/// Namespace owner or admin only. ANONYMOUS: the page is still served
/// (kind=user — it IS the subdomain's login shell; nginx serves /panel
/// without auth_request); the UI falls back to its login screen (whoami 401).
/// SEC-100 (#100 review): on a namespace host /panel never reaches this
/// handler — the outer middleware redirects it to the platform host.
async fn panel(
    identity: crate::authx::OptionalIdentity,
    axum::extract::Query(q): axum::extract::Query<crate::api::home::MeQuery>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // CSRF per-session (ADR-0020 v3): embedded from the RAW cookie in every
    // branch, including the anonymous shell — a returning user whose
    // session expired server-side (idle TTL) still holds the cookie for
    // its Max-Age and must be able to log back in: the login POST carries
    // a session cookie, so the guard requires a token, and this shell is
    // the only surface that can hand it over. The token binds to the
    // visitor's own cookie (valid or stale) — no cross-tenant surface:
    // whoever reads it owns that cookie.
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let own_csrf = crate::csrf_embed(cookie);
    let body = match &identity.0 {
        None => INDEX_HTML
            .replace("/*__API_BASE__*/", "")
            .replace("/*__CSRF__*/", &own_csrf)
            .replace("/*__PANEL_KIND__*/", "user"),
        Some(id) => {
            let user = q.user.as_deref().unwrap_or(&id.name);
            if user == id.name || id.is_admin() {
                INDEX_HTML
                    .replace("/*__API_BASE__*/", "")
                    .replace("/*__CSRF__*/", &own_csrf)
                    .replace("/*__PANEL_KIND__*/", "user")
            } else {
                INDEX_HTML
                    .replace("/*__API_BASE__*/", "")
                    .replace("/*__CSRF__*/", &own_csrf)
                    .replace("/*__PANEL_KIND__*/", "admin")
            }
        }
    };
    (
        [
            (header::CACHE_CONTROL, "no-store, must-revalidate"),
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        ],
        Html(body),
    )
}

/// Public vitrine served on the apex root (E1 phase 3, issue #53): nginx
/// proxies `location = /` of the apex vhost to this route. ANONYMOUS visitors
/// get the product page (ui/vitrine.html — positioning, use cases, CTA to
/// sign-in); a LOGGED-IN session keeps today's behavior: the same user panel
/// shell as /panel (kind=user), which client-side redirects to
/// https://<user>.<domain>/. The subdomain /panel login shell is untouched
/// (ac27). CSRF embedded from the raw cookie in both branches so the login
/// POST on the vitrine passes the guard (same pattern as the panel shell).
async fn vitrine(
    identity: crate::authx::OptionalIdentity,
    headers: HeaderMap,
) -> impl IntoResponse {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let csrf = crate::csrf_embed(cookie);
    let body = match &identity.0 {
        None => VITRINE_HTML
            .replace("/*__API_BASE__*/", "")
            .replace("/*__CSRF__*/", &csrf),
        Some(_) => INDEX_HTML
            .replace("/*__API_BASE__*/", "")
            .replace("/*__CSRF__*/", &csrf)
            .replace("/*__PANEL_KIND__*/", "user"),
    };
    (
        [
            (header::CACHE_CONTROL, "no-store, must-revalidate"),
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        ],
        Html(body),
    )
}

/// Admin panel favicon: "world wide web" globe (embedded SVG).
pub(crate) const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="29" fill="#007aff"/><g fill="none" stroke="#fff" stroke-width="2.5"><circle cx="32" cy="32" r="20"/><ellipse cx="32" cy="32" rx="9" ry="20"/><path d="M12.6 24h38.8M12.6 40h38.8M32 12v40"/></g></svg>"##;

async fn favicon() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "no-store, must-revalidate"),
        ],
        FAVICON_SVG,
    )
}

async fn i18n_a() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-store, must-revalidate")], I18N_JS_A)
}

async fn i18n_b() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-store, must-revalidate")], I18N_JS_B)
}

async fn i18n_c() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-store, must-revalidate")], I18N_JS_C)
}
async fn i18n_v() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-store, must-revalidate")], I18N_JS_V)
}

// PUB-4 (#144): one handler per fixed font path, same style as the i18n-*.js
// handlers above.
async fn font_caveat_700() -> impl IntoResponse {
    (FONT_HEADERS, FONT_CAVEAT_700)
}
async fn font_inter_var() -> impl IntoResponse {
    (FONT_HEADERS, FONT_INTER_VAR)
}
async fn font_michroma_400() -> impl IntoResponse {
    (FONT_HEADERS, FONT_MICHROMA_400)
}
async fn font_plex_mono_400() -> impl IntoResponse {
    (FONT_HEADERS, FONT_PLEX_MONO_400)
}
async fn font_plex_mono_500() -> impl IntoResponse {
    (FONT_HEADERS, FONT_PLEX_MONO_500)
}
async fn font_plex_mono_700() -> impl IntoResponse {
    (FONT_HEADERS, FONT_PLEX_MONO_700)
}
async fn font_vt323_400() -> impl IntoResponse {
    (FONT_HEADERS, FONT_VT323_400)
}

async fn whoami(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<Whoami> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let (enabled, required, max_sites, default_public, must_change) = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == identity.name)
        .map(|u| {
            (
                u.totp_secret.is_some(),
                u.required_totp,
                u.max_sites,
                u.default_public,
                // F6 (goldfish round 2): carry the REAL flag, not a hard
                // false — an account fresh out of its forced change (or a
                // future admin-assigned flag) reports its actual state;
                // a flagged session still cannot REACH whoami (the gate
                // 403s first), but the value is honest by construction.
                u.must_change_password,
            )
        })
        .unwrap_or((false, false, None, false, false));
    let sites = crate::deploy::list_sites(&cfg).await.unwrap_or_default();
    let sites_count = if identity.is_admin() {
        sites.len()
    } else {
        sites
            .iter()
            .filter(|s| s.owner.as_deref() == Some(identity.name.as_str()))
            .count()
    };
    Json(Whoami {
        name: identity.name,
        role: identity.role,
        totp_enabled: enabled,
        totp_required: required,
        must_change_password: must_change,
        sites_count,
        max_sites,
        default_public,
        max_tokens: cfg.auth.max_tokens_per_user,
    })
}

/// Account preferences: default visibility and URL style of the
/// FUTURS sites (ADR-0008).
#[derive(Deserialize)]
pub struct PreferencesRequest {
    #[serde(default)]
    pub default_public: Option<bool>,
}

async fn set_preferences(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<PreferencesRequest>,
) -> Result<Json<Whoami>, (StatusCode, String)> {
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window
    // (a stale clone could previously clobber a concurrent role change).
    let mut cfg = state.cfg.write().expect("lock config");
    let max_tokens = cfg.auth.max_tokens_per_user;
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
    let old_public = user.default_public;
    if let Some(p) = req.default_public {
        user.default_public = p;
    }
    let out = Whoami {
        name: user.name.clone(),
        role: user.role.clone(),
        totp_enabled: user.totp_secret.is_some(),
        totp_required: user.required_totp,
        must_change_password: user.must_change_password,
        sites_count: 0,
        max_sites: user.max_sites,
        default_public: user.default_public,
        max_tokens,
    };
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == identity.name) {
            u.default_public = old_public;
        }
    })?;
    drop(cfg);
    Ok(Json(out))
}

/// User feedback: posts a GitHub issue (labels `feedback`,
/// `from:<user>`, `triage`) via `crate::feedback`, same as the MCP tool
/// `report_feedback` — both feed the same issue→roadmap framework.
#[derive(Deserialize)]
pub struct FeedbackRequest {
    kind: String,
    title: String,
    #[serde(default)]
    details: String,
}

async fn post_feedback(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<FeedbackRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // Readiness moved INSIDE feedback::report (SEC-batch-1): caps and the
    // per-account rate limit apply even on an unconfigured deployment —
    // the single call point owns the whole policy (spec review F2/F3).
    let title = req.title.trim();
    if title.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "title required".to_string()));
    }
    match crate::feedback::report(&cfg, &req.kind, title, &req.details, &identity.name, "panel /api/feedback").await {
        Ok(msg) => Ok(Json(serde_json::json!({ "ok": true, "message": msg }))),
        // SEC-5 typed mapping (spec F2/F3): distinct observable statuses.
        Err(crate::feedback::FeedbackError::TooLarge(what)) => {
            Err((StatusCode::BAD_REQUEST, what.to_string()))
        }
        Err(crate::feedback::FeedbackError::RateLimited) => {
            Err((StatusCode::TOO_MANY_REQUESTS, "feedback rate limit exceeded (3 per hour)".to_string()))
        }
        Err(e) => {
            tracing::warn!("post_feedback: {e:#}");
            // #47-3: the generic body is FIXED — GitHub-side error detail
            // (URLs, statuses, provider messages) never reaches the
            // client; it stays in the log line above.
            Err((StatusCode::BAD_GATEWAY, "GitHub submission failed".to_string()))
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/favicon.svg", get(favicon))
        .route("/favicon.ico", get(favicon))
        .route("/i18n-a.js", get(i18n_a))
        .route("/i18n-b.js", get(i18n_b))
        .route("/i18n-c.js", get(i18n_c))
        .route("/i18n-v.js", get(i18n_v))
        .route("/fonts/caveat-700.woff2", get(font_caveat_700))
        .route("/fonts/inter-var.woff2", get(font_inter_var))
        .route("/fonts/michroma-400.woff2", get(font_michroma_400))
        .route("/fonts/plex-mono-400.woff2", get(font_plex_mono_400))
        .route("/fonts/plex-mono-500.woff2", get(font_plex_mono_500))
        .route("/fonts/plex-mono-700.woff2", get(font_plex_mono_700))
        .route("/fonts/vt323-400.woff2", get(font_vt323_400))
        .route("/healthz", get(healthz))
        // OAuth 2.1 (clients MCP type claude.ai — cf. src/oauth.rs)
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::authorization_server),
        )
        .route("/oauth/register", post(crate::oauth::register))
        .route("/oauth/authorize", get(crate::oauth::authorize))
        .route("/oauth/login", post(crate::oauth::oauth_login))
        .route("/oauth/approve", post(crate::oauth::oauth_approve))
        .route("/oauth/deny", post(crate::oauth::oauth_deny))
        .route("/oauth/token", post(crate::oauth::token))
        .route("/auth/whoami", get(whoami))
        .route("/api/feedback", post(post_feedback))
        .route("/api/me/overview", get(home::me_overview))
        .route("/auth/ns-access", get(home::ns_access))
        .route("/home", get(home::home_page))
        .route("/panel", get(panel))
        .route("/vitrine", get(vitrine))
        .route("/auth/preferences", axum::routing::put(set_preferences))
        .route("/auth/rename-username", axum::routing::put(users::rename_self_username))
        .route("/mcp", post(crate::mcp::post_mcp))
        .route("/auth/login", post(auth_routes::login))
        .route("/auth/forgot-password", post(auth_routes::forgot_password))
        .route("/auth/logout", post(auth_routes::logout))
        .route(
            "/auth/sessions",
            get(auth_routes::list_sessions),
        )
        .route(
            "/auth/sessions/logout-all",
            post(auth_routes::logout_everywhere),
        )
        .route("/auth/accept-info", get(auth_routes::accept_info))
        .route(
            "/auth/sessions/{id}",
            axum::routing::delete(auth_routes::revoke_session),
        )
        .route("/auth/totp/setup", post(auth_routes::totp_setup))
        .route("/auth/totp/enable", post(auth_routes::totp_enable))
        .route("/auth/totp/disable", post(auth_routes::totp_disable))
        .route(
            "/users/{name}/require-totp",
            axum::routing::put(users::set_required_totp),
        )
        .route("/auth/set-password", post(auth_routes::set_password))
        // #21: landing page for a flagged account (the gate Location).
        // NO Identity extraction on purpose — a flagged session cannot
        // resolve an identity anywhere but /auth/set-password, so this
        // static form is served on the raw cookie (CSRF embedded, same
        // pattern as the anonymous panel shell).
        .route(
            "/auth/change-password",
            get(change_password_page),
        )
        .route("/auth/email", axum::routing::put(auth_routes::set_email))
        .route("/auth/mcp-login", get(auth_routes::mcp_login))
        .route("/auth/invites", post(auth_routes::create_invite))
        .route("/auth/resets", post(auth_routes::create_reset))
        .route(
            "/auth/invite-requests",
            get(auth_routes::list_invite_requests).post(auth_routes::create_invite_request),
        )
        .route(
            "/auth/invite-requests/{id}/approve",
            post(auth_routes::approve_invite_request),
        )
        .route(
            "/auth/invite-requests/{id}/reject",
            post(auth_routes::reject_invite_request),
        )
        .route("/auth/accept", post(auth_routes::accept_invite).get(index))
        .route("/auth/site-access", get(sites::site_access))
        .route("/auth/site-access-bearer", get(sites::site_access_bearer))
        // Grants (ADR-0008): share links + private interstitial page.
        .route("/auth/share", get(index))
        .route("/auth/share-info", get(auth_routes::share_info))
        .route("/auth/share-accept", post(auth_routes::share_accept))
        .route("/share/access", get(auth_routes::share_access_page))
        .route("/share/access/rollout", post(auth_routes::share_access_rollout))
        .route("/auth/private-landing", get(auth_routes::private_landing))
        .route("/users", get(users::list_users).post(users::create_user))
        .route("/users/{name}", axum::routing::delete(users::delete_user))
        .route("/users/{name}/tokens", get(users::list_tokens).post(users::create_token))
        .route(
            "/users/{name}/tokens/{token_name}",
            axum::routing::delete(users::delete_token),
        )
        .route(
            "/users/{name}/tokens/{token_name}/rotate",
            post(users::rotate_token),
        )
        .route("/users/{name}/max-sites", axum::routing::put(users::set_max_sites))
        .route("/users/{name}/username", axum::routing::put(users::rename_user_username))
        // E3-S2 (#15): sessions of a user, viewed/revoked by the admin.
        .route(
            "/users/{name}/sessions",
            get(users::admin_list_sessions).delete(users::admin_revoke_all_sessions),
        )
        .route(
            "/users/{name}/sessions/{id}",
            axum::routing::delete(users::admin_revoke_session),
        )
        .route("/admin/git", get(admin::get_git).put(admin::update_git))
        .route(
            "/admin/environments",
            get(admin::get_environments),
        )
        .route(
            "/admin/environments/{name}",
            axum::routing::put(admin::update_environment),
        )
        .route("/admin/git/sync", post(admin::sync_git))
        .route("/admin/smtp", get(admin::get_smtp).put(admin::update_smtp))
        .route("/admin/profiles", get(admin::list_profiles).post(admin::create_profile))
        .route(
            "/admin/profiles/{name}",
            axum::routing::put(admin::update_profile).delete(admin::delete_profile),
        )
        .route("/admin/users/{name}/profile", axum::routing::put(admin::set_user_profile))
        .route("/admin/users/{name}/role", axum::routing::put(admin::set_user_role))
        // E3-S4 (#68): read-only audit log view (admin only).
        .route("/admin/audit", get(admin::list_audit))
        // E3-S5 (#68): storage & limits settings (admin Settings page).
        .route("/admin/storage", get(admin::get_storage).put(admin::update_storage))
        // E4 (#17): backups — status/settings + manual snapshot run (admin only).
        .route("/admin/backups", get(admin::get_backups).put(admin::update_backups))
        .route("/admin/backups/snapshot", post(admin::run_backup))
        // E7-S1a (#152, ac283/ac286/ac289): isolation state + reconcile +
        // the owner-run "migrate all" (admin only).
        .route("/admin/isolation", get(admin::get_isolation))
        .route("/admin/isolation/reconcile", post(admin::reconcile_isolation))
        .route("/admin/migrate-networks", post(admin::migrate_networks))
        .route("/admin/smtp/test", post(admin::test_smtp))
        .route("/admin/git/test", post(admin::test_git))
        .route("/metrics/host", get(metrics::metrics_host))
        .route("/metrics/sites", get(metrics::metrics_sites))
        .route("/sites", post(sites::create_site).get(sites::list_sites))
        // S3 buckets (ADR-0011 phase 3): per-user storage, outside sites.
        .route("/buckets", post(buckets::create_bucket).get(buckets::list_buckets))
        .route("/buckets/{name}", axum::routing::delete(buckets::delete_bucket).patch(buckets::link_bucket))
        // E5 secrets vault (#28, ADR-0024): metadata-only REST + panel page.
        .route("/secrets", post(secrets::create_secret).get(secrets::list_secrets))
        .route("/panel/secrets", get(secrets::panel_page))
        .route("/secrets/{name}/fill", post(secrets::fill_secret))
        .route("/secrets/{name}/rotate", post(secrets::rotate_secret))
        .route("/secrets/{name}/link", post(secrets::link_secret))
        .route("/secrets/{name}/unlink", post(secrets::unlink_secret))
        .route("/secrets/{name}/agent-linkable", post(secrets::set_agent_linkable))
        .route("/secrets/{name}", axum::routing::delete(secrets::delete_secret))
        .route("/admin/secrets/{owner}/{name}", axum::routing::delete(secrets::admin_delete_secret))
        .route(
            "/sites/{name}",
            get(sites::site_status).put(sites::update_site).delete(sites::delete_site),
        )
        .route("/sites/{name}/rename", post(sites::rename_site))
        .route("/sites/{name}/convert", post(sites::convert_site))
        .route("/sites/{name}/redeploy", post(sites::redeploy_site))
        // E5 DuckLake (#19, ac210): enable the per-app lake — MCP = REST
        // parity via api::lake::enable_lake_core.
        .route("/sites/{name}/lake", post(lake::enable_lake))
        .route("/sites/{name}/files", get(sites::site_files))
        .route("/sites/{name}/publish-preview", post(sites::publish_preview_site))
        .route("/sites/{name}/discard-preview", post(sites::discard_preview_site))
        .route(
            "/sites/{name}/visibility",
            axum::routing::put(sites::set_site_visibility),
        )
        .route("/sites/{name}/html", get(sites::site_html))
        .route("/sites/{name}/qr.svg", get(sites::site_qr))
        .route("/sites/shared", get(sites::shared_with_me))
        .route("/sites/shared/{owner}/{name}/rollout", post(sites::shared_rollout))
        .route(
            "/sites/{name}/shares/rollout",
            post(sites::rollout_share_token),
        )
        .route("/sites/{name}/tools", get(sites::site_tools))
        .route("/sites/{name}/logs", get(sites::site_logs))
        .route(
            "/sites/{name}/shares",
            get(sites::list_shares)
                .post(sites::create_share)
                .patch(sites::update_share)
                .delete(sites::delete_share),
        )
        .route("/archive", get(sites::list_archive))
        .route("/archive/{name}/restore", post(sites::restore_site))
        .route("/archive/{name}", axum::routing::delete(sites::purge_archive))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    #[test]
    fn vitrine_html_has_root_marker_and_placeholders() {
        // E1 phase 3 (#53): the vitrine page served on the apex root must
        // carry its root marker (e2e ac48) and the placeholders the handler
        // substitutes (API base + per-session CSRF token).
        assert!(super::VITRINE_HTML.contains("id=\"vitrine\""));
        assert!(super::VITRINE_HTML.contains("id=\"use-cases\""));
        assert!(super::VITRINE_HTML.contains("id=\"signin\""));
        assert!(super::VITRINE_HTML.contains("/*__API_BASE__*/"));
        assert!(super::VITRINE_HTML.contains("/*__CSRF__*/"));
        // never the panel marker: the vitrine is not a panel shell
        assert!(!super::VITRINE_HTML.contains("/*__PANEL_KIND__*/"));
    }

    /// PUB-4 (#144): each fixed /fonts/<file> route answers 200 with
    /// Content-Type font/woff2, the immutable cache header, and exactly the
    /// embedded woff2 bytes; the router registers the seven fixed paths.
    #[tokio::test]
    async fn font_routes_serve_woff2() {
        use super::{header, StatusCode};
        use axum::response::IntoResponse;
        async fn check<R: IntoResponse>(r: R, expected: &'static [u8]) {
            let resp = r.into_response();
            assert_eq!(resp.status(), StatusCode::OK, "font route must be 200");
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "font/woff2"
            );
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "public, max-age=31536000, immutable"
            );
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&body[..], expected, "served bytes must be the embedded woff2");
        }
        check(super::font_caveat_700().await, super::FONT_CAVEAT_700).await;
        check(super::font_inter_var().await, super::FONT_INTER_VAR).await;
        check(super::font_michroma_400().await, super::FONT_MICHROMA_400).await;
        check(super::font_plex_mono_400().await, super::FONT_PLEX_MONO_400).await;
        check(super::font_plex_mono_500().await, super::FONT_PLEX_MONO_500).await;
        check(super::font_plex_mono_700().await, super::FONT_PLEX_MONO_700).await;
        check(super::font_vt323_400().await, super::FONT_VT323_400).await;
        // wiring: the router registers exactly these seven fixed paths (no
        // /fonts/{param} wildcard)
        const SRC: &str = include_str!("mod.rs");
        for f in [
            "caveat-700.woff2",
            "inter-var.woff2",
            "michroma-400.woff2",
            "plex-mono-400.woff2",
            "plex-mono-500.woff2",
            "plex-mono-700.woff2",
            "vt323-400.woff2",
        ] {
            assert!(
                SRC.contains(&format!(".route(\"/fonts/{f}\", get(")),
                "missing fixed route for /fonts/{f}"
            );
        }
    }
}

/// SEC-batch-2 (#70, ac205): the write-lock migration ratchet. After every
/// handler in auth_routes.rs and oauth.rs moved to the WRITE lock with
/// `persist_or_revert`, a whole-config `persist` call is BANNED in those
/// two files: the read-clone/persist pattern can write a stale config back
/// over a concurrent write and resurrect `role: admin` (issue #70). This
/// test fails the build if a future writer reintroduces the pattern.
#[cfg(test)]
mod sec_batch2_ratchet {
    const AUTH_ROUTES: &str = include_str!("auth_routes.rs");
    const OAUTH: &str = include_str!("../oauth.rs");

    #[test]
    fn no_whole_config_persist_in_migrated_files() {
        for (name, src) in [("auth_routes.rs", AUTH_ROUTES), ("oauth.rs", OAUTH)] {
            assert!(
                !src.contains("store::persist(") && !src.contains("persist(&state") && !src.contains("persist(state"),
                "{name}: whole-config persist() is banned — hold the WRITE lock and use persist_or_revert"
            );
        }
    }

    /// SEC-99 (#99, ac202): the freed-name guard is a pure predicate over
    /// the config — buckets, master key, app keys or vault secrets owned by
    /// the name make it non-reusable.
    #[test]
    fn name_owns_leftovers_detects_each_registry() {
        let mut cfg: crate::store::Config = serde_yaml::from_str(
            "server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n",
        )
        .unwrap();
        assert!(!super::name_owns_leftovers(&cfg, "mia"), "clean name");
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
        assert!(super::name_owns_leftovers(&cfg, "mia"), "bucket leftover");
        cfg.storage.buckets.clear();
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK".into(),
            secret_key: None,
            created_at: 0,
            slot: crate::store::BucketSlot::Live,
        });
        assert!(super::name_owns_leftovers(&cfg, "mia"), "app key leftover");
        cfg.storage.app_keys.clear();
        cfg.storage.user_keys.push(crate::store::S3KeyEntry {
            owner: "mia".into(),
            access_key: "GK".into(),
            secret_key: None,
            created_at: 0,
        });
        assert!(super::name_owns_leftovers(&cfg, "mia"), "master key leftover");
        assert!(!super::name_owns_leftovers(&cfg, "other"), "other names clean");
    }
}

/// E7-S1b (ac290, #152): ratchet over the account creation sites. The
/// internal id is minted by ONE constructor (userid::UserId::mint —
/// compiler-enforced: the newtype's inner field is private, so only
/// that module can build an id, and a struct-update syntax can only
/// copy an existing one). This TEXT layer walks EVERY .rs file under
/// CARGO_MANIFEST_DIR/src recursively at test time (std::fs, not
/// include_str!) and fails the build if an AuthUser construction
/// literal appears in a file outside the allowlist below, if an
/// allowlisted file's literal or mint count drifts, or if a
/// user_id-None assignment appears outside the cfg(test) helpers of
/// userid.rs / store.rs. The needles are concat-built so this
/// module's own source is never counted.
#[cfg(test)]
mod e7s1b_ratchet {
    /// (path under src/, expected construction-literal count, expected
    /// mint-call count). store.rs carries two literals (the
    /// cfg(test) helper's return-type signature + its literal) and two
    /// mints (the helper + the boot backfill in
    /// backfill_stable_ids_and_pairwise_key); authx.rs carries the
    /// struct definition itself (no mint).
    const ALLOWLIST: &[(&str, usize, usize)] = &[
        ("authx.rs", 1, 0),
        ("main.rs", 1, 1),
        ("api/users.rs", 1, 1),
        ("api/auth_routes.rs", 3, 3),
        ("mcp.rs", 1, 1),
        ("store.rs", 2, 2),
        ("lake.rs", 1, 1),
        ("storage.rs", 1, 1),
    ];

    fn count(hay: &str, needle: &str) -> usize {
        hay.match_indices(needle).count()
    }

    /// Recursively collect every .rs file under `dir`.
    fn walk_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).expect("read dir").flatten() {
            let p = e.path();
            if p.is_dir() {
                walk_rs(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }

    #[test]
    fn authuser_literals_stay_on_the_allowlist_and_mint_their_id() {
        // needles concat-built: this file's own source must not match them
        let lit_space = ["AuthUser", " {"].concat();
        let lit_tight = ["AuthUser", "{"].concat();
        let mint = ["UserId", "::mint()"].concat();
        let none_space = ["user_id", ": None"].concat();
        let none_tight = ["user_id", ":None"].concat();
        let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk_rs(&src_root, &mut files);
        assert!(!files.is_empty(), "the src walk found no .rs files");
        let mut seen: Vec<String> = Vec::new();
        for f in &files {
            let rel = f
                .strip_prefix(&src_root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            let src = std::fs::read_to_string(f).expect("read src file");
            let literals = count(&src, &lit_space) + count(&src, &lit_tight);
            match ALLOWLIST.iter().find(|(p, _, _)| *p == rel.as_str()) {
                Some((_, want_literals, want_mints)) => {
                    assert_eq!(
                        literals, *want_literals,
                        "{rel}: construction-literal count drifted from the allowlist — mint the id with the userid constructor at an allowed site instead"
                    );
                    let mints = count(&src, &mint);
                    assert_eq!(
                        mints, *want_mints,
                        "{rel}: every construction literal must mint its id via the ONE constructor ({mints} mints for {literals} literals)"
                    );
                }
                None => {
                    assert_eq!(
                        literals, 0,
                        "{rel}: a construction literal appeared outside the allowlist — mint the id with the userid constructor at an allowed site instead"
                    );
                }
            }
            // a None user_id is tolerated ONLY inside the cfg(test)
            // helpers of userid.rs / store.rs (everything after a
            // cfg(test) marker).
            let test_start = src.lines().position(|l| l.contains("#[cfg(test)]"));
            for (i, line) in src.lines().enumerate() {
                if line.contains(&none_space) || line.contains(&none_tight) {
                    let in_test_helper = matches!(rel.as_str(), "userid.rs" | "store.rs")
                        && test_start.is_some_and(|t| i > t);
                    assert!(
                        in_test_helper,
                        "{rel}:{}: user_id must be minted (Some(mint())), never None, outside the cfg(test) helpers of userid.rs/store.rs",
                        i + 1
                    );
                }
            }
            seen.push(rel);
        }
        // every allowlisted file exists in the walk
        for (p, _, _) in ALLOWLIST {
            assert!(
                seen.iter().any(|s| s.as_str() == *p),
                "allowlisted file {p} not found under src/"
            );
        }
        // the struct definition lives in authx.rs (concat-built needle)
        let authx = std::fs::read_to_string(src_root.join("authx.rs")).expect("read authx.rs");
        assert!(authx.contains(&["pub struct AuthUser", " {"].concat()));
    }
}
