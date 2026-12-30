//! ADR-0016: home dashboard of the `<user>.<domain>/` namespace.
//!
//! - `GET /api/me/overview`: READ-ONLY aggregation of everything the
//!   platform knows about the user (sites/apps/previews, access given/received,
//!   resources/quotas, buckets, sessions, tokens, archives). Never any
//!   secret value (ADR-0013 rule extended to the dashboard).
//! - `GET /home?user=X`: the HTML page (ui/home.html) with the data
//!   embedded — served at the namespace root via nginx
//!   (`location = /` + auth_request /_ns_auth).
//! - `GET /auth/ns-access?user=X`: internal nginx endpoint — 200 if
//!   the caller (cookie/bearer) is the namespace owner or admin.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    Json,
};
use serde::Serialize;

use crate::authx::{Identity, OptionalIdentity};
use crate::store::AppState;

#[derive(serde::Deserialize)]
pub struct MeQuery {
    #[serde(default)]
    pub user: Option<String>,
}

/// Aggregated overview (ADR-0016 §3). Read-only: no writes here.
pub async fn me_overview(
    State(state): State<AppState>,
    identity: Identity,
    Query(q): Query<MeQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = q.user.as_deref().unwrap_or(&identity.name).to_string();
    // Privacy (ADR-0016 §5): owner only, or admin.
    if user != identity.name && !identity.is_admin() {
        return Err((StatusCode::FORBIDDEN, "owner only".into()));
    }
    let rec = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == user)
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;

    // Sites/apps of the owner (with previews and exposures).
    let all_sites = crate::deploy::list_sites(&cfg).await.unwrap_or_default();
    let sites: Vec<serde_json::Value> = all_sites
        .iter()
        .filter(|s| s.owner.as_deref() == Some(user.as_str()))
        .map(|s| {
            serde_json::json!({
                "name": s.name, "kind": s.kind, "public": s.public, "url": s.url,
                "preview": s.preview, "expose_mcp": s.expose_mcp, "expose_api": s.expose_api,
                "created_at": s.created_at, "environment": s.environment,
            })
        })
        .collect();

    // Access given: grants of each of the owner's sites, with channels.
    let mut grants: Vec<serde_json::Value> = Vec::new();
    for s in all_sites.iter().filter(|s| s.owner.as_deref() == Some(user.as_str())) {
        if let Ok((entries, _pending)) =
            crate::deploy::site_share_entries(&cfg, None, &user, &s.name).await
        {
            for (email, channels) in entries {
                grants.push(serde_json::json!({
                    "site": s.name, "email": email, "channels": channels,
                }));
            }
        }
    }

    // Access received (other people's sites shared with the user's email).
    let shared = crate::deploy::shared_sites(&cfg, &identity).await.unwrap_or_default();
    let shared: Vec<serde_json::Value> = shared
        .iter()
        .filter(|_| user == identity.name) // an admin viewing another user only sees their own received shares
        .map(|s| {
            serde_json::json!({
                "name": s.name, "owner": s.user, "url": s.url, "kind": s.kind,
                "channels": s.channels.clone().unwrap_or_else(|| vec!["ui".to_string()]),
            })
        })
        .collect();

    // Ressources : buckets + usage + quotas.
    let buckets_cfg = crate::storage::list_buckets(&cfg, Some(&user));
    let usage = crate::storage::buckets_usage(&cfg).await.unwrap_or_default();
    let buckets: Vec<serde_json::Value> = buckets_cfg
        .iter()
        .map(|b| {
            serde_json::json!({
                "name": b.name, "full_name": b.full_name, "site": b.site,
                "used_bytes": usage.get(&b.full_name).copied(),
            })
        })
        .collect();
    let storage_used: u64 = buckets
        .iter()
        .filter_map(|b| b["used_bytes"].as_u64())
        .sum();
    let storage_quota = crate::store::effective_storage_quota_bytes(&cfg, &rec)
        .unwrap_or_else(|| crate::storage::user_storage_quota(&cfg));

    // Sessions + tokens (metadata only — never hash/value).
    let sessions = crate::sessions::list_for(&state, &user);
    let tokens: Vec<serde_json::Value> = rec
        .tokens
        .iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name, "created_at": t.created_at, "last_used_at": t.last_used_at,
                "expires_at": t.expires_at, "scoped": t.scope.is_some(),
            })
        })
        .collect();

    // Archive.
    let archive = crate::git::list_archive(&cfg);
    let archive: Vec<serde_json::Value> = archive
        .iter()
        .filter(|a| a.owner.as_deref() == Some(user.as_str()))
        .map(|a| {
            serde_json::json!({
                "name": a.name, "archived_at": a.archived_at, "environment": a.environment,
            })
        })
        .collect();

    let max_static = crate::store::effective_max_sites_static(&cfg, &rec);
    let max_apps = crate::store::effective_max_apps(&cfg, &rec);

    Ok(Json(serde_json::json!({
        "user": {
            "name": rec.name, "email": rec.email, "role": rec.role,
            "profile": rec.profile.clone().or(Some(cfg.auth.default_profile.clone())),
            "default_public": rec.default_public,
            "totp_enabled": rec.totp_secret.is_some(), "totp_required": rec.required_totp,
        },
        "sites": sites,
        "previews": [], // previews are in sites (preview=true) — dedicated section on the UI side
        "grants_given": grants,
        "shares_received": shared,
        "buckets": buckets,
        "resources": {
            "sites_static_used": sites.iter().filter(|s| s["kind"] != "app").count(),
            "sites_static_max": max_static,
            "apps_used": sites.iter().filter(|s| s["kind"] == "app").count(),
            "apps_max": max_apps,
            "storage_used_bytes": storage_used,
            "storage_quota_bytes": storage_quota,
            "buckets_used": buckets.len(),
            "buckets_max": cfg.storage.max_buckets_per_user,
            "tokens_used": tokens.len(),
            "tokens_max": cfg.auth.max_tokens_per_user,
            "sessions_active": sessions.len(),
        },
        "sessions_count": sessions.len(),
        "tokens": tokens,
        "archive": archive,
        // ADR-0016 §2 + extended ADR-0013: secret metadata ONLY,
        // never values. Empty until #28 exists.
        "secrets": [],
    })))
}

/// Internal nginx endpoint (auth_request) for the namespace root:
/// 200 if the caller is the namespace owner or an admin, 403 otherwise.
pub(crate) async fn ns_access(
    State(state): State<AppState>,
    OptionalIdentity(identity): OptionalIdentity,
    headers: axum::http::HeaderMap,
    Query(q): Query<MeQuery>,
) -> StatusCode {
    let cfg = state.cfg.read().expect("lock config").clone();
    // #47-1: the internal-auth gate FAILED OPEN here (SEC-3 fixed the two
    // siblings in sites.rs but ns_access kept its own "else if none"
    // branch, so an unset secret let any session through). Same semantics
    // as site_access: fail closed — secret unset or wrong header -> 403
    // unconditionally, identity only consulted after the gate.
    let provided = headers
        .get("x-oi-internal-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !crate::api::sites::internal_auth_ok(cfg.auth_request_secret.as_deref(), provided) {
        return StatusCode::FORBIDDEN;
    }
    let user = q.user.as_deref().unwrap_or("");
    match &identity {
        Some(id) if id.name == user || id.is_admin() => StatusCode::OK,
        _ => StatusCode::FORBIDDEN,
    }
}

const HOME_HTML: &str = include_str!("../../ui/home.html");

/// Dashboard page served at the namespace root (ADR-0016): HTML with
/// embedded data (no CORS, no API round-trip).
pub(crate) async fn home_page(
    State(state): State<AppState>,
    identity: Identity,
    Query(q): Query<MeQuery>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, (StatusCode, String)> {
    let user = q.user.as_deref().unwrap_or(&identity.name).to_string();
    if user != identity.name && !identity.is_admin() {
        return Err((StatusCode::FORBIDDEN, "owner only".into()));
    }
    // Reuses the aggregation (identity can be an admin viewing a user:
    // we call me_overview with an adapted identity).
    let view_identity = if user == identity.name {
        identity.clone()
    } else {
        Identity { name: user.clone(), role: "user".into() }
    };
    let Json(data) = me_overview(
        State(state.clone()),
        view_identity,
        Query(MeQuery { user: Some(user.clone()) }),
    )
    .await?;
    let json = serde_json::to_string(&data).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Anti-XSS escaping: </script> in the JSON would break the page.
    let json = json.replace("</", "<\\/");
    // Same-origin (ADR-0020): the home page is served by this backend on the
    // user subdomain; nginx proxies the API prefixes there, so every call is
    // root-relative to the same origin. The credentialed cross-origin era is
    // over (SEC-1 fix). The injected base is "/" because home.html template
    // paths ("auth/...", "i18n-a.js") expect a base ending with a slash.
    // CSRF per-session (ADR-0020 v2): the home page is the owner surface,
    // embedded unconditionally — owner or admin only here.
    let csrf = crate::csrf_embed(headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok()));
    let html = HOME_HTML
        .replace("/*__HOME_DATA__*/", &format!("window.__HOME_DATA__ = {json};"))
        .replace("/*__API_BASE__*/", "/")
        .replace("/*__CSRF__*/", &csrf);
    // Like the panel (index/panel): NEVER browser cache — otherwise the
    // dashboard updates are not seen (stale "Manage" etc.).
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store, must-revalidate")],
        Html(html),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn home_html_embeds_data_placeholder() {
        assert!(super::HOME_HTML.contains("/*__HOME_DATA__*/"));
    }
}
