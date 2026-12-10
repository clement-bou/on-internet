//! E5 secrets vault (#28, ADR-0024) — REST + panel surfaces.
//!
//! WRITE-ONLY towards machines: a value write (fill) or an agent-channel
//! link/toggle carrying a Bearer token is refused 403 (ac74/ac80), and a
//! session must add a password or TOTP proof (SEC-88). Values
//! enter only via the panel fill form (session + CSRF, enforced by the
//! csrf_guard middleware) or are platform-generated (CSPRNG). No response
//! ever carries a value, a length, a hash or a ciphertext (ac75) — only
//! `SecretMeta`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::api::auth_routes::StepUp;
use crate::authx::Identity;
use crate::store::AppState;

const SECRETS_HTML: &str = include_str!("../../ui/secrets.html");

#[derive(Deserialize)]
pub struct CreateSecretRequest {
    pub name: String,
    #[serde(default)]
    pub generate: Option<GenerateSpec>,
    /// filled slots only: pre-link this ONE app at creation (ac80).
    #[serde(default)]
    pub link_site: Option<String>,
}

#[derive(Deserialize)]
pub struct GenerateSpec {
    pub bytes: usize,
    #[serde(default = "default_encoding")]
    pub encoding: String,
}

fn default_encoding() -> String {
    "hex".to_string()
}

#[derive(Deserialize)]
pub struct FillRequest {
    pub value: String,
    /// What the form showed (ac143): the record id and the granted apps.
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub apps: Option<Vec<String>>,
    #[serde(default)]
    pub step_up: StepUp,
}

#[derive(Deserialize)]
pub struct LinkRequest {
    pub site: String,
    /// Looked at only when linking a non-agent-linkable secret.
    #[serde(default)]
    pub step_up: StepUp,
}

#[derive(Deserialize)]
pub struct ToggleRequest {
    pub enabled: bool,
    #[serde(default)]
    pub step_up: StepUp,
}

#[derive(Serialize)]
pub struct CreateSecretResponse {
    #[serde(flatten)]
    pub meta: crate::secrets::SecretMeta,
    /// filled slot: deep link to the panel fill form (ac74).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_link: Option<String>,
}

#[derive(Serialize)]
pub struct SecretsList {
    pub secrets: Vec<crate::secrets::SecretMeta>,
}

#[derive(Serialize)]
pub struct RolloutResponse {
    #[serde(flatten)]
    pub meta: crate::secrets::SecretMeta,
    #[serde(default)]
    pub rollout: Vec<serde_json::Value>,
}

fn err(status: StatusCode, msg: String) -> (StatusCode, String) {
    (status, msg)
}

/// True when the request carries an `Authorization: Bearer` header — the
/// agent/MCP channel. Value writes and non-linkable links/toggles are
/// refused on this channel (ac74/ac80).
fn has_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("Bearer "))
        .unwrap_or(false)
}

/// Resolve the target secret owner: the caller's own namespace, except an
/// admin naming another owner's secret — mutating another user's secret is
/// refused 403 (ac88), listing is allowed (metadata only).
fn resolve_owner(state: &AppState, identity: &Identity, name: &str) -> Result<String, (StatusCode, String)> {
    let own = crate::secrets::with(|s| s.get(&identity.name, name).is_some());
    if own.unwrap_or(false) {
        return Ok(identity.name.clone());
    }
    // LOW-2 (review PR #84): a name that exists under ANOTHER owner is a
    // cross-owner probe — audited as secret_access_denied (never reveals
    // existence to a non-admin: still 404 there, 403 for an admin).
    let other_owner = crate::secrets::with(|s| {
        s.list(None)
            .iter()
            .find(|m| m.name == name && m.owner != identity.name)
            .map(|m| m.owner.clone())
    })
    .flatten();
    if let Some(owner) = other_owner {
        crate::secrets::audit(state, "secret_access_denied", &identity.name, &owner, name, None, "rest");
        if identity.is_admin() {
            return Err(err(
                StatusCode::FORBIDDEN,
                "admin may list and delete another user's secrets (metadata only), never fill/link/rotate/toggle them".into(),
            ));
        }
    }
    Err(err(StatusCode::NOT_FOUND, format!("secret {name} not found")))
}

/// The site must be a kind=app owned by `owner` (ac79: cross-owner or
/// non-app targets are refused 404/400, admin included).
pub(crate) async fn require_own_app(state: &AppState, owner: &str, site: &str) -> Result<(), (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = crate::deploy::site_status(&cfg, owner, site).await
        .map_err(|_| err(StatusCode::NOT_FOUND, format!("site {site} not found")))?;
    if st.owner.as_deref() != Some(owner) {
        return Err(err(StatusCode::BAD_REQUEST, format!("site {site} is not owned by {owner}")));
    }
    let Some(env) = cfg.environments.get(&st.environment).filter(|e| e.type_ == crate::store::ENV_VPS && !e.host.is_empty()) else {
        return Err(err(StatusCode::BAD_REQUEST, format!("site {site} is not a VPS app")));
    };
    match crate::providers::vps::site_meta(env, owner, site).await {
        Ok(Some(m)) if m.kind.as_deref() == Some(crate::domain::KIND_APP) => Ok(()),
        _ => Err(err(StatusCode::BAD_REQUEST, format!("site {site} is not a kind=app site"))),
    }
}


/// Unwrap the process-global vault result: store down -> 500, domain error
/// -> mapped status.
fn unwrap_store<T>(r: Option<Result<T, anyhow::Error>>) -> Result<T, (StatusCode, String)> {
    match r {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) => Err(map_err(e)),
        None => Err(err(StatusCode::INTERNAL_SERVER_ERROR, "secrets store unavailable".into())),
    }
}

fn map_err(e: anyhow::Error) -> (StatusCode, String) {
    let msg = e.to_string();
    if msg.starts_with("secret_changed") {
        err(StatusCode::CONFLICT, msg)
    } else if msg.contains("quota") {
        err(StatusCode::TOO_MANY_REQUESTS, msg)
    } else if msg.contains("FORBIDDEN") {
        err(StatusCode::FORBIDDEN, msg)
    } else if msg.contains("not found") || msg.contains("introuvable") {
        err(StatusCode::NOT_FOUND, msg)
    } else if msg.contains("invalid") || msg.contains("too large") || msg.contains("already") {
        err(StatusCode::BAD_REQUEST, msg)
    } else {
        tracing::warn!("secrets op failed: {e:#}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

/// SEC-88: audits a refused human-only action. The reason is the code the
/// refusal starts with, never the proof.
fn audit_refusal(state: &AppState, identity: &Identity, owner: &str, name: &str, e: (StatusCode, String)) -> (StatusCode, String) {
    let reason = e.1.split(':').next().unwrap_or_default();
    if reason.starts_with("step_up_") || reason == "secret_changed" {
        crate::secrets::audit(state, "secret_step_up_denied", &identity.name, owner, name, Some(reason), "panel");
    }
    e
}

/// SEC-88: the caller's password or TOTP code, in this very request.
fn step_up(state: &AppState, headers: &HeaderMap, identity: &Identity, owner: &str, name: &str, proof: &StepUp) -> Result<(), (StatusCode, String)> {
    crate::api::auth_routes::require_step_up(state, headers, &identity.name, proof, false)
        .map_err(|e| audit_refusal(state, identity, owner, name, e))
}

/// GET /secrets — metadata only. Own secrets; an admin sees all (ac88).
pub(crate) async fn list_secrets(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<SecretsList> {
    let scope = if identity.is_admin() { None } else { Some(identity.name.as_str()) };
    let secrets = crate::secrets::with(|s| s.list(scope)).unwrap_or_default();
    Json(SecretsList { secrets })
}

/// POST /secrets — create a generated secret (CSPRNG) or an unset filled
/// slot with a panel deep link (ac73/ac74). Quota ac84.
pub(crate) async fn create_secret(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<CreateSecretResponse>), (StatusCode, String)> {
    let name = req.name.trim().to_string();
    // quota (ac84): profile max_secrets, admins exempt
    {
        let cfg = state.cfg.read().expect("lock config").clone();
        if !identity.is_admin() {
            if let Some(user) = cfg.auth.users.iter().find(|u| u.name == identity.name) {
                if let Some(max) = crate::store::effective_max_secrets(&cfg, user) {
                    let count = crate::secrets::with(|s| s.count_owner(&identity.name)).unwrap_or(0);
                    if count >= max {
                        return Err(err(
                            StatusCode::TOO_MANY_REQUESTS,
                            format!("quota exceeded: max_secrets={max} for the profile of {0}", identity.name),
                        ));
                    }
                }
            }
        }
    }
    let link_site = req.link_site.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(site) = link_site {
        require_own_app(&state, &identity.name, site).await?;
    }
    let generate = req.generate.as_ref().map(|g| (g.bytes, g.encoding.as_str()));
    let meta = unwrap_store(crate::secrets::with_mut(|s| {
        s.create(&identity.name, &name, generate, link_site)
    }))?;
    crate::secrets::audit(&state, "secret_create", &identity.name, &identity.name, &name, None, "rest");
    crate::git::schedule_sync(&state);
    let panel_link = (meta.state == "unset").then(|| format!("/panel/secrets?fill={name}"));
    Ok((
        StatusCode::CREATED,
        Json(CreateSecretResponse { meta, panel_link }),
    ))
}

/// POST /secrets/{name}/fill — panel ONLY (session + CSRF): a Bearer value
/// write is refused 403 and stores nothing (ac74). Filling is a rotation
/// for filled secrets: version bump + rollout (ac81).
pub(crate) async fn fill_secret(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<FillRequest>,
) -> Result<Json<RolloutResponse>, (StatusCode, String)> {
    if has_bearer(&headers) {
        // ac74: never store a value coming from a bearer token.
        crate::secrets::audit(&state, "secret_fill", &identity.name, &identity.name, &name, Some("denied_bearer"), "rest");
        return Err(err(
            StatusCode::FORBIDDEN,
            "value writes are panel-only (session + CSRF): bearer tokens cannot write secret values".into(),
        ));
    }
    let owner = resolve_owner(&state, &identity, &name)?;
    step_up(&state, &headers, &identity, &owner, &name, &req.step_up)?;
    // BUG-90 (#90): refuse BEFORE the store mutation when a granted site's S3
    // key has no stored secret — the rotation rollout would drop its S3
    // mounts. 409, record untouched.
    let cfg = state.cfg.read().expect("lock config").clone();
    let sites = crate::secrets::with(|s| s.granted_sites(&owner, &name)).unwrap_or_default();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, &sites) {
        crate::secrets::audit(&state, "secret_fill", &identity.name, &owner, &name, Some("s3_preflight_refused"), "panel");
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    let meta = unwrap_store(crate::secrets::with_mut(|s| {
        s.fill_shown(&owner, &name, req.value.as_bytes(), req.id.as_deref(), req.apps.as_deref())
    }))
    .map_err(|e| audit_refusal(&state, &identity, &owner, &name, e))?;
    crate::secrets::audit(&state, "secret_fill", &identity.name, &owner, &name, Some(&meta.version.to_string()), "panel");
    crate::git::schedule_sync(&state);
    let rollout = crate::deploy::rotate_secret_rollout(&cfg, &owner, &name).await;
    Ok(Json(RolloutResponse { meta, rollout }))
}

/// POST /secrets/{name}/rotate — generated secrets (ac81). A new fill in
/// the panel is the rotation path for filled ones.
pub(crate) async fn rotate_secret(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<RolloutResponse>, (StatusCode, String)> {
    let owner = resolve_owner(&state, &identity, &name)?;
    // BUG-90 (#90): refuse BEFORE the rotation when a granted site's S3 key
    // has no stored secret — the rollout would drop its S3 mounts. 409.
    let cfg = state.cfg.read().expect("lock config").clone();
    let sites = crate::secrets::with(|s| s.granted_sites(&owner, &name)).unwrap_or_default();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, &sites) {
        crate::secrets::audit(&state, "secret_rotate", &identity.name, &owner, &name, Some("s3_preflight_refused"), "rest");
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    let (meta, _new_value) = unwrap_store(crate::secrets::with_mut(|s| s.rotate(&owner, &name)))?;
    crate::secrets::audit(&state, "secret_rotate", &identity.name, &owner, &name, Some(&meta.version.to_string()), "rest");
    crate::git::schedule_sync(&state);
    let rollout = crate::deploy::rotate_secret_rollout(&cfg, &owner, &name).await;
    Ok(Json(RolloutResponse { meta, rollout }))
}

/// POST /secrets/{name}/link — ac79 (own app only) + ac80 (bearer/MCP refused
/// for non-agent-linkable secrets, audited secret_link_denied).
pub(crate) async fn link_secret(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<RolloutResponse>, (StatusCode, String)> {
    let owner = resolve_owner(&state, &identity, &name)?;
    let site = req.site.trim().to_string();
    require_own_app(&state, &owner, &site).await?;
    let via_agent = has_bearer(&headers);
    let linkable = crate::secrets::with(|s| s.get(&owner, &name).map(|r| r.agent_linkable)).flatten().unwrap_or(false);
    if via_agent && !linkable {
        crate::secrets::audit(&state, "secret_link_denied", &identity.name, &owner, &name, Some(&site), "rest");
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("secret {name} is not agent_linkable — link it from the panel or toggle the flag there"),
        ));
    }
    if !linkable {
        step_up(&state, &headers, &identity, &owner, &name, &req.step_up)?;
    }
    // BUG-90 (#90): refuse BEFORE the link mutation when the site's S3 key
    // has no stored secret — the rollout would drop its S3 mounts. 409.
    let cfg = state.cfg.read().expect("lock config").clone();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, std::slice::from_ref(&site)) {
        crate::secrets::audit(&state, "secret_link", &identity.name, &owner, &name, Some("s3_preflight_refused"), if via_agent { "rest" } else { "panel" });
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    // Unproven links are re-checked under the store lock: the flag may have
    // been turned off since it was read.
    let meta = unwrap_store(crate::secrets::with_mut(|s| s.link(&owner, &name, &site, linkable)))?;
    crate::secrets::audit(&state, "secret_link", &identity.name, &owner, &name, Some(&site), if via_agent { "rest" } else { "panel" });
    crate::git::schedule_sync(&state);
    let rollout = crate::deploy::rollout_site_secrets(&cfg, &owner, &site).await;
    Ok(Json(RolloutResponse { meta, rollout }))
}

/// POST /secrets/{name}/unlink — ac82.
pub(crate) async fn unlink_secret(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<RolloutResponse>, (StatusCode, String)> {
    let owner = resolve_owner(&state, &identity, &name)?;
    let site = req.site.trim().to_string();
    // BUG-90 (#90): refuse BEFORE the unlink mutation when the site's S3 key
    // has no stored secret — the rollout would drop its S3 mounts. 409.
    let cfg = state.cfg.read().expect("lock config").clone();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, std::slice::from_ref(&site)) {
        crate::secrets::audit(&state, "secret_unlink", &identity.name, &owner, &name, Some("s3_preflight_refused"), "rest");
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    let (meta, grant_id) = unwrap_store(crate::secrets::with_mut(|s| s.unlink(&owner, &name, &site)))?;
    crate::secrets::audit(&state, "secret_unlink", &identity.name, &owner, &name, Some(&site), "rest");
    crate::git::schedule_sync(&state);
    let rollout = crate::deploy::unlink_secret_rollout(&cfg, &owner, &site, &grant_id).await;
    Ok(Json(RolloutResponse { meta, rollout }))
}

/// POST /secrets/{name}/agent-linkable — panel ONLY (ac80): bearer/MCP
/// refused 403 and audited.
pub(crate) async fn set_agent_linkable(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<ToggleRequest>,
) -> Result<Json<crate::secrets::SecretMeta>, (StatusCode, String)> {
    if has_bearer(&headers) {
        crate::secrets::audit(&state, "secret_agent_linkable", &identity.name, &identity.name, &name, Some("denied_bearer"), "rest");
        return Err(err(
            StatusCode::FORBIDDEN,
            "the agent_linkable toggle is panel-only: bearer/MCP requests are refused".into(),
        ));
    }
    let owner = resolve_owner(&state, &identity, &name)?;
    if req.enabled {
        step_up(&state, &headers, &identity, &owner, &name, &req.step_up)?;
    }
    let meta = unwrap_store(crate::secrets::with_mut(|s| s.set_agent_linkable(&owner, &name, req.enabled)))?;
    crate::secrets::audit(&state, "secret_agent_linkable", &identity.name, &owner, &name, Some(if req.enabled { "true" } else { "false" }), "panel");
    crate::git::schedule_sync(&state);
    Ok(Json(meta))
}

/// DELETE /secrets/{name} — ac83: revoke every grant (rollout), then destroy
/// the ciphertext.
pub(crate) async fn delete_secret(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let owner = resolve_owner(&state, &identity, &name)?;
    let grants_by_site: Vec<(String, String)> = crate::secrets::with(|s| {
        s.get(&owner, &name)
            .map(|r| r.grants.iter().map(|g| (g.site.clone(), g.id.clone())).collect())
            .unwrap_or_default()
    })
    .unwrap_or_default();
    // BUG-90 (#90): refuse BEFORE the delete when a granted site's S3 key has
    // no stored secret — the rollout would drop its S3 mounts. 409.
    let cfg = state.cfg.read().expect("lock config").clone();
    let sites: Vec<String> = grants_by_site.iter().map(|(s, _)| s.clone()).collect();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, &sites) {
        crate::secrets::audit(&state, "secret_delete", &identity.name, &owner, &name, Some("s3_preflight_refused"), "rest");
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    let meta = unwrap_store(crate::secrets::with_mut(|s| s.delete(&owner, &name)))?;
    crate::secrets::audit(&state, "secret_delete", &identity.name, &owner, &name, None, "rest");
    crate::git::schedule_sync(&state);
    let _rollout = crate::deploy::delete_secret_rollout(&cfg, &owner, &grants_by_site).await;
    let _ = meta;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /admin/secrets/{owner}/{name} — ac88: an admin may DELETE another
/// user's secret (incident response); the revocation runs as ac83 and the
/// audit carries source=admin. Fill/link/rotate/toggle stay 403 via
/// resolve_owner on the owner-scoped routes.
pub(crate) async fn admin_delete_secret(
    State(state): State<AppState>,
    admin: crate::authx::AdminOnly,
    Path((owner, name)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let grants_by_site: Vec<(String, String)> = crate::secrets::with(|s| {
        s.get(&owner, &name)
            .map(|r| r.grants.iter().map(|g| (g.site.clone(), g.id.clone())).collect())
            .unwrap_or_default()
    })
    .unwrap_or_default();
    // BUG-90 (#90): refuse BEFORE the delete when a granted site's S3 key has
    // no stored secret — the rollout would drop its S3 mounts. 409.
    let cfg = state.cfg.read().expect("lock config").clone();
    let sites: Vec<String> = grants_by_site.iter().map(|(s, _)| s.clone()).collect();
    if let Err(e) = crate::deploy::preflight_rollout_s3(&cfg, &owner, &sites) {
        crate::secrets::audit(&state, "secret_delete", &admin.0.name, &owner, &name, Some("s3_preflight_refused"), "admin");
        return Err(err(StatusCode::CONFLICT, e.to_string()));
    }
    unwrap_store(crate::secrets::with_mut(|s| s.delete(&owner, &name)))?;
    crate::secrets::audit(&state, "secret_delete", &admin.0.name, &owner, &name, None, "admin");
    crate::git::schedule_sync(&state);
    let _rollout = crate::deploy::delete_secret_rollout(&cfg, &owner, &grants_by_site).await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /panel/secrets — the secrets panel page (write-only display, fill
/// form via ?fill=NAME, ac74). Session required; CSRF token embedded.
pub(crate) async fn panel_page(
    identity: Identity,
    headers: HeaderMap,
    Query(q): Query<std::collections::BTreeMap<String, String>>,
) -> Response {
    let cookie = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok());
    let csrf = crate::csrf_embed(cookie);
    // HIGH-1 (review PR #84): the fill param lands in an inline JS string
    // literal of the served page — validate it against the secret-name
    // contract (the deep link only ever produces valid names) and refuse
    // anything else with 400, so no reflected XSS is possible.
    let fill = q.get("fill").cloned().unwrap_or_default();
    if !fill.is_empty() {
        if crate::secrets::validate_secret_name(&fill).is_err() {
            // never echo the rejected value back (no reflection, even in
            // an error body)
            return (
                StatusCode::BAD_REQUEST,
                "invalid fill parameter".to_string(),
            )
                .into_response();
        }
    }
    let body = SECRETS_HTML
        .replace("/*__CSRF__*/", &csrf)
        .replace("/*__FILL__*/", &fill);
    let _ = identity;
    Html(body).into_response()
}
