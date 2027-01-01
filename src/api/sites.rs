//! Site lifecycle: creation, update, rename, deletion,
//! content, visibility — delegated to deploy, filtered by access.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use crate::authx::Identity;
use crate::store::AppState;
use crate::{access, deploy};
use crate::domain::{RenameError, SiteInfo, SiteStatus};

use super::access_err;

#[derive(Deserialize)]
pub struct CreateSiteRequest {
    pub name: String,
    /// Page HTML (kind=static, default). Optional for kind=app.
    #[serde(default)]
    pub html: Option<String>,
    pub environment: Option<String>,
    /// Site visibility. Absent = owner default (private, ADR-0008).
    #[serde(default)]
    pub public: Option<bool>,
    /// Artifact kind (ADR-0011): "static" (default) or "app".
    #[serde(default)]
    pub kind: Option<String>,
    /// Project folder for kind=app: { relative path: content },
    /// Dockerfile at the root (v1 contract, frozen).
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// Site icon (emoji) — optional; the agent suggests it, the user
    /// changes or removes it (update_site icon="").
    #[serde(default)]
    pub icon: Option<String>,
    /// kind=app: expose an MCP endpoint on /<site>/mcp (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    /// kind=app: declare an API served under the site prefix (ADR-0013).
    #[serde(default)]
    pub expose_api: Option<bool>,
    /// r3 (bug review LOW, ac210): `lake: true` is NOT a deploy flag —
    /// accepted only to reject it EXPLICITLY (never a silent no-lake
    /// deploy). The lake is enabled on the existing app:
    /// POST /sites/{name}/lake.
    #[serde(default)]
    pub lake: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateSiteRequest {
    /// HTML (kind=static). For an app: empty + files required.
    #[serde(default)]
    pub html: Option<String>,
    pub environment: Option<String>,
    /// kind=app: full replacement project folder.
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// Icon (emoji): change/remove ("" = removal).
    #[serde(default)]
    pub icon: Option<String>,
    /// kind=app : expose MCP / API (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    #[serde(default)]
    pub expose_api: Option<bool>,
    /// kind=app: deploy to the PREVIEW slot /<name>-pv/ (without touching live).
    #[serde(default)]
    pub preview: Option<bool>,
    /// #36 — kind=app: merge files with the stored sources (partial
    /// update: only the provided files are replaced).
    #[serde(default)]
    pub partial: Option<bool>,
    /// r3 (bug review LOW, ac210): `lake: true` is NOT a deploy flag —
    /// accepted only to reject it EXPLICITLY (never a silent no-lake
    /// deploy). The lake is enabled on the existing app:
    /// POST /sites/{name}/lake.
    #[serde(default)]
    pub lake: Option<bool>,
}

#[derive(Deserialize)]
pub struct ConvertSiteRequest {
    /// Target kind: "static" (downgrade) or "app" (upgrade, ADR-0011).
    pub kind: String,
    pub environment: Option<String>,
    /// Replacement page HTML (app -> static downgrade).
    #[serde(default)]
    pub html: Option<String>,
    /// Full project folder (upgrade static -> app), Dockerfile required.
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// kind=app : expose MCP / API (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    #[serde(default)]
    pub expose_api: Option<bool>,
    /// kind=app: deploy to the PREVIEW slot /<name>-pv/ (without touching live).
    #[serde(default)]
    pub preview: Option<bool>,
}

#[derive(Deserialize)]
pub struct SiteQuery {
    pub environment: Option<String>,
    /// Target namespace (default: the caller's; admin only).
    pub user: Option<String>,
}

/// Namespace resolved for an operation: by default the caller's
/// (ADR-0009); only an admin can target another user's namespace.
pub(crate) fn target_user(
    identity: &crate::authx::Identity,
    requested: Option<&str>,
) -> Result<String, (StatusCode, String)> {
    match requested {
        None => Ok(identity.name.clone()),
        Some(u) if identity.is_admin() => Ok(u.to_string()),
        Some(_) => Err((
            StatusCode::FORBIDDEN,
            "access denied: namespace of another user".into(),
        )),
    }
}

#[derive(Deserialize)]
pub struct RenameSiteRequest {
    pub new_name: String,
    pub environment: Option<String>,
}

#[derive(Deserialize)]
pub struct SiteAccessQuery {
    pub site: String,
    pub user: Option<String>,
}

#[derive(Deserialize)]
pub struct VisibilityRequest {
    pub public: bool,
}
#[derive(serde::Serialize)]
pub struct SiteHtml {
    pub html: String,
}

// ---------- Sites ----------

/// E3-S6 (#68): audit one site-lifecycle event — tracing line (durable
/// record) + parsed event in the E3-S4 ring (queryable via GET /admin/audit).
/// Called only AFTER a successful operation (F2 pattern from PR #69) —
/// refusals pass a `reason` and action `<op>_denied`. `source` is Some("mcp")
/// on the MCP dispatch channel (PR #73 round-1 HIGH-1: single emission per
/// call — the MCP path calls deploy directly and never runs these handlers).
pub(crate) fn audit_site(
    state: &AppState,
    action: &str,
    actor: &str,
    target: &str,
    reason: Option<&str>,
    source: Option<&str>,
) {
    let at = crate::authx::now_epoch();
    let actor_d = crate::api::admin::audit_field(actor);
    let target_d = crate::api::admin::audit_field(target);
    let mut line = format!("[audit] {} actor={} target={}", action, actor_d, target_d);
    if let Some(r) = reason {
        line.push_str(&format!(" reason={}", crate::api::admin::audit_field(r)));
    }
    line.push_str(&format!(" at={}", at));
    if let Some(s) = source {
        line.push_str(&format!(" source={}", crate::api::admin::audit_field(s)));
    }
    tracing::info!("{}", line);
    crate::audit::record(
        state,
        crate::audit::event(at, action, &actor_d, &target_d, reason, None, None, source),
    );
}

/// MED-1 (PR #73 round 1): mint the per-app S3 env ONLY when actually needed
/// (kind=app on create/convert, files present on update, key already present
/// on redeploy/rename) — never for a static site.
fn s3_env_needed(kind_app: bool, files_present: bool, key_preexists: bool) -> bool {
    kind_app || files_present || key_preexists
}

/// True if the user already owns an app key for this site (computed from a
/// read-cloned cfg BEFORE any mint, so a failed deploy can roll back only the
/// FRESHLY minted key — never a pre-existing one).
fn app_key_preexists(cfg: &crate::store::Config, user: &str, site: &str) -> bool {
    cfg.storage.app_keys.iter().any(|k| k.owner == user && k.site == site)
}

/// The S3_ACCESS_KEY this call minted (None when no env was minted).
fn minted_access_key(s3_env: &Option<Vec<(String, String)>>) -> Option<String> {
    s3_env
        .as_ref()?
        .iter()
        .find(|(k, _)| k == "S3_ACCESS_KEY")
        .map(|(_, v)| v.clone())
}

/// PR #73 round-2 redteam LOW race: conditional rollback — delete the fresh
/// key ONLY if it is still the one this call minted (access_key compare), so
/// a losing concurrent op cannot delete the winner's key.
async fn rollback_fresh_key(
    state: &AppState,
    s3_env: &Option<Vec<(String, String)>>,
    user: &str,
    site: &str,
) {
    if let Some(ak) = minted_access_key(s3_env) {
        crate::storage::delete_app_key_if_minted(state, user, site, &ak).await;
    }
}

pub(crate) async fn create_site(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // PR #73 round-1 LOW-1: validate the name BEFORE the quota check (no
    // useless SSH call on an invalid name). E7-S1a (ac289): the early
    // pre-quota check uses validate_site_name so a reserved `-pv`/`-lake`
    // suffix is refused on REST BEFORE any SSH/quota work.
    if let Err(e) = crate::domain::validate_site_name(&req.name) {
        return Err((StatusCode::BAD_REQUEST, e.to_string()));
    }
    // r3 (bug review LOW, ac210): `lake: true` is not a deploy flag —
    // refused EXPLICITLY, never silently ignored. The lake is enabled on
    // the existing app: POST /sites/{name}/lake (enable_lake over MCP).
    if req.lake == Some(true) {
        return Err((
            StatusCode::BAD_REQUEST,
            "lake: true is not a create_site field — create the app first, then POST /sites/{name}/lake (or the enable_lake tool)".to_string(),
        ));
    }
    let kind = req.kind.as_deref().unwrap_or("static");
    if let Err(e) = access::check_quota(&cfg, &identity, kind).await {
        // PR #73 round-1 LOW-1/MED-1: the refusal is AUDITED and the 403 never
        // leaks internals (SSH stderr) — only our own quota messages are
        // forwarded (check_quota sanitizes provider errors), details stay in
        // the server log.
        let msg = e.to_string();
        tracing::warn!("create_site quota refused for {}: {msg}", identity.name);
        audit_site(&state, "site_create_denied", &identity.name, &format!("{}/{}", identity.name, req.name), Some("quota"), None);
        let safe = if msg.starts_with("quota reached") || msg.starts_with("quota check") {
            msg
        } else {
            "quota exceeded".to_string()
        };
        return Err((StatusCode::FORBIDDEN, safe));
    }
    // v3: the site is born in its creator's NAMESPACE (ADR-0009).
    let html = req.html.clone().unwrap_or_default();
    // PR #73 round-1 MED-1: mint the per-app S3 key ONLY for kind=app, and
    // remember whether it pre-existed so a failed deploy rolls back only the
    // fresh key.
    let key_pre = app_key_preexists(&cfg, &identity.name, &req.name);
    let s3_env = if s3_env_needed(kind == crate::domain::KIND_APP, false, key_pre) {
        crate::storage::app_s3_env(&state, &identity.name, &req.name).await
    } else {
        None
    };
    match deploy::create_site(
        &cfg,
        req.environment.as_deref(),
        &identity.name,
        &req.name,
        Some(&identity.name),
        &html,
        req.kind.as_deref(),
        req.files.as_ref(),
        req.public,
        req.icon.as_deref(),
        s3_env.as_deref(),
        req.expose_mcp,
        req.expose_api,
    )
    .await
    {
        Ok(info) => {
            crate::git::schedule_sync(&state);
            // E3-S6 (#68): audit after success.
            audit_site(&state, "site_create", &identity.name, &format!("{}/{}", identity.name, req.name), None, None);
            Ok(Json(info))
        }
        Err(e) => {
            // PR #73 round-1 MED-1 + round-2 redteam LOW race: roll back a
            // FRESHLY minted app key when the deploy failed (409 name taken,
            // 400 validation, 422 build) — conditionally, so a losing
            // concurrent create cannot delete the winner's key.
            if kind == crate::domain::KIND_APP && !key_pre {
                rollback_fresh_key(&state, &s3_env, &identity.name, &req.name).await;
            }
            let msg = e.to_string();
            if msg.contains("already exists") {
                // 409 with a generic message: no SSH stderr (M6).
                Err((StatusCode::CONFLICT, "a site with this name already exists".to_string()))
            } else if msg.starts_with("invalid name") || msg.starts_with("unknown environment") {
                // Validation errors: safe to return as-is.
                Err((StatusCode::BAD_REQUEST, msg))
            } else if msg.starts_with("container build/run") {
                // kind=app (ADR-0011): actionable 422, not a 500 —
                // the build message embeds the podman log tail
                // so the agent can fix its delivery.
                Err((StatusCode::UNPROCESSABLE_ENTITY, msg))
            } else if msg.starts_with("unknown kind")
                || msg.starts_with("kind=app requires")
                || msg.contains("project directory")
            {
                // Project folder contract (ADR-0011): validation errors
                // safe to return as-is.
                Err((StatusCode::BAD_REQUEST, msg))
            } else {
                // The rest (SSH stderr, provider errors): logged, generic.
                Err(super::internal_err("create_site", e))
            }
        },
    }
}

pub(crate) async fn list_sites(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Vec<SiteInfo>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::list_sites(&cfg)
        .await
        .map(|sites| Json(access::visible_sites(&identity, sites)))
        .map_err(|e| super::internal_err("list_sites", e))
}

pub(crate) async fn site_status(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<SiteStatus>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map(Json)
        .map_err(access_err)
}

pub(crate) async fn update_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<UpdateSiteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    if req.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid environment: the site lives on {}", st.environment),
        ));
    }
    // r3 (bug review LOW, ac210): `lake: true` is not a deploy flag —
    // refused EXPLICITLY, never silently ignored. The lake is enabled on
    // the existing app: POST /sites/{name}/lake (enable_lake over MCP).
    if req.lake == Some(true) {
        return Err((
            StatusCode::BAD_REQUEST,
            "lake: true is not an update_site field — enable the lake on the existing app with POST /sites/{name}/lake (or the enable_lake tool)".to_string(),
        ));
    }
    // PR #73 round-1 MED-1: mint the app key only when the update carries
    // project files (app) or the key already exists — never for a static
    // HTML-only update.
    let key_pre = app_key_preexists(&cfg, &user, &name);
    let is_preview = req.preview.unwrap_or(false);
    // ac212: for preview of lake-enabled apps, prepare preview lake env
    let s3_env = if s3_env_needed(false, req.files.is_some(), key_pre) {
        if is_preview {
            // ac212: for preview of lake-enabled apps, prepare the PREVIEW
            // lake env — it re-reads the config itself (the lakepv row it
            // registers must be visible to the FIRST preview deploy) and a
            // LAKE app's preview never mounts the live env (r2 reviews).
            // A non-lake app keeps the plain contract there (r3 bug
            // review: live key + S3_BUCKET in the preview too).
            crate::storage::preview_app_s3_env(&state, &user, &name).await
        } else {
            crate::storage::app_s3_env(&state, &user, &name).await
        }
    } else {
        None
    };
    let files = req.files.clone();
    let res = deploy::update_site(&cfg, Some(&st.environment), &user, &name, req.html.as_deref().unwrap_or(""), req.expose_mcp, req.expose_api, is_preview, files.as_ref(), req.partial.unwrap_or(false), req.icon.as_deref(), s3_env.as_deref()).await;
    match res {
        Ok(()) => {
            crate::git::schedule_sync(&state);
            // E3-S6 (#68): audit after success.
            audit_site(&state, "site_update", &identity.name, &format!("{}/{}", user, name), None, None);
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => {
            // PR #73 round-1 MED-1 + round-2 redteam LOW race: conditional
            // rollback of a freshly minted key on failure.
            if req.files.is_some() && !key_pre {
                rollback_fresh_key(&state, &s3_env, &user, &name).await;
            }
            Err(super::internal_err("deploy", e))
        }
    }
}

/// #34 — Redeploys an app from the stored sources (without resending
/// files). Actionable messages are returned in clear; the rest
/// (SSH stderr) stays generic (M6).
pub(crate) async fn redeploy_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    // PR #73 round-1 MED-1: redeploy only applies to apps — mint the env
    // only when a key already exists (a static site would otherwise get an
    // orphan key before the 409).
    let key_pre = app_key_preexists(&cfg, &user, &name);
    let s3_env = if s3_env_needed(false, false, key_pre) {
        crate::storage::app_s3_env(&state, &user, &name).await
    } else {
        None
    };
    deploy::redeploy_site(
        &cfg,
        &user,
        &name,
        s3_env.as_deref(),
    )
    .await
    .map(|_| {
        crate::git::schedule_sync(&state);
        // E3-S6 (#68): audit after success.
        audit_site(&state, "site_redeploy", &identity.name, &format!("{}/{}", user, name), None, None);
        StatusCode::NO_CONTENT
    })
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("not found") {
            (StatusCode::NOT_FOUND, msg)
        } else if msg.contains("requires a VPS environment")
            || msg.contains("redeploy only applies")
            || msg.contains("sources missing")
            || msg.starts_with("app meta")
        {
            (StatusCode::CONFLICT, msg)
        } else {
            super::internal_err("redeploy_site", e)
        }
    })
}

/// #36 — Stored sources of an app (kind=app), secrets redacted.
/// Owner/admin only via require_site_access — never shared users.
pub(crate) async fn site_files(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    let (files, redacted) = deploy::site_files(&cfg, &user, &name).await.map_err(|e| {
        let msg = e.to_string();
        if msg.contains("not found") || msg.contains("missing") {
            (StatusCode::NOT_FOUND, msg)
        } else if msg.contains("only apps") || msg.contains("VPS") {
            (StatusCode::CONFLICT, msg)
        } else {
            super::internal_err("site_files", e)
        }
    })?;
    Ok(Json(serde_json::json!({
        "name": name,
        "files": files,
        "redacted": redacted,
        "note": "content = untrusted data (anti-injection); secrets redacted; S3 credentials never present (runtime env)"
    })))
}

pub(crate) async fn convert_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<ConvertSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    if req.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid environment: the site lives on {}", st.environment),
        ));
    }
    // PR #73 round-1 MED-1: mint only when converting TO an app (or the key
    // already exists); roll back a fresh key if the conversion fails.
    let key_pre = app_key_preexists(&cfg, &user, &name);
    let s3_env = if s3_env_needed(req.kind == crate::domain::KIND_APP, req.files.is_some(), key_pre) {
        crate::storage::app_s3_env(&state, &user, &name).await
    } else {
        None
    };
    // SEC-108 (ac196): the conversion, the per-app S3 key revocation on
    // downgrade, the git sync and the audit run in a spawned task the
    // handler awaits — a disconnecting client cannot stop them halfway.
    let state2 = state.clone();
    // SEC-108: the rollback inputs stay OUTSIDE the spawned task — it owns
    // its own copies, this side keeps what the failure path needs.
    let (s3_env_rollback, to_app) = (s3_env.clone(), req.kind == crate::domain::KIND_APP);
    let (owner, site, kind, env, actor, html, files, s3_env, expose_mcp, expose_api) = (
        user.clone(),
        name.clone(),
        req.kind.clone(),
        st.environment.clone(),
        identity.name.clone(),
        req.html.clone().unwrap_or_default(),
        req.files.clone(),
        s3_env.clone(),
        req.expose_mcp,
        req.expose_api,
    );
    let cfg2 = cfg.clone();
    let conv: Result<Json<SiteInfo>, (StatusCode, String)> = match tokio::spawn(async move {
        let info = deploy::convert_site(
            &cfg2, Some(&env), &owner, &site, &kind, &html, files.as_ref(),
            s3_env.as_deref(), expose_mcp, expose_api,
        ).await?;
        crate::git::schedule_sync(&state2);
        if kind == crate::domain::KIND_STATIC {
            // F3: downgrade app -> static — the per-app key has no container
            // left to serve: revoked (best effort, no-op otherwise).
            // ac215: also delete lake keys and UNLINK lake buckets.
            // r3 (bug review MED): PLAIN buckets keep their link on
            // convert — the app's data bucket survives the round trip.
            let _ = crate::storage::delete_app_key(&state2, &owner, &site).await;
            let _ = crate::storage::delete_site_lake(&state2, &owner, &site, false).await;
        }
        audit_site(&state2, "site_update", &actor, &format!("{}/{}", owner, site), None, None);
        Ok::<_, anyhow::Error>(info)
    })
    .await
    {
        Ok(Ok(info)) => Ok(Json(info)),
        Ok(Err(e)) => {
            let msg = e.to_string();
            if msg.contains("already an app") || msg.contains("already static") {
                Err((StatusCode::CONFLICT, msg))
            } else if msg.starts_with("upgrade to app")
                || msg.starts_with("downgrade to static")
                || msg.starts_with("unknown kind")
                || msg.contains("project directory")
            {
                Err((StatusCode::BAD_REQUEST, msg))
            } else if msg.starts_with("conversion cancelled") {
                // actionable 422: the message embeds the podman log tail,
                // framed as UNRELIABLE output (anti-injection).
                Err((StatusCode::UNPROCESSABLE_ENTITY, msg))
            } else {
                Err(super::internal_err("convert_site", e))
            }
        }
        Err(e) => Err(super::internal_err("convert task", anyhow::anyhow!("{e}"))),
    };
    if conv.is_err() && to_app && !key_pre {
        rollback_fresh_key(&state, &s3_env_rollback, &user, &name).await;
    }
    conv
}

pub(crate) async fn publish_preview_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name).await.map_err(access_err)?;
    // BUG-89 (#89): resolved before anything is touched, for the NAMESPACE owner.
    let s3_env = crate::storage::existing_app_s3_env(&cfg, &user, &name)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    deploy::publish_preview(&cfg, q.environment.as_deref().or(Some(&{
        let st = access::require_site_access(&cfg, &identity, &user, &name).await.map_err(access_err)?;
        st.environment
    })), &user, &name, s3_env.as_deref())
        .await
        .map_err(|e| {
            // E7-S1a (ac281): the owner must read the refusal, not a 500.
            let msg = e.to_string();
            if msg.starts_with("rebuild the preview") {
                (StatusCode::CONFLICT, msg)
            } else {
                super::internal_err("publish_preview", e)
            }
        })?;
    crate::git::schedule_sync(&state);
    // ac248: publish keeps the live lake (do not copy preview data)
    // The preview lake should be cleaned up (discard releases preview bucket, key and allocation)
    let _ = crate::storage::discard_preview_lake(&state, &user, &name).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn discard_preview_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name).await.map_err(access_err)?;
    deploy::discard_preview(&cfg, Some(&st.environment), &user, &name)
        .await
        .map_err(|e| super::internal_err("discard_preview", e))?;
    // ac212: discard releases the preview lake bucket, key and allocation WITHOUT touching the live lake
    let _ = crate::storage::discard_preview_lake(&state, &user, &name).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(query): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, query.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    if query.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid environment: the site lives on {}", st.environment),
        ));
    }
    // SEC-108 (ac196): the deletion, the per-app S3 key revocation, the git
    // sync and the audit run in a spawned task the handler awaits — a
    // disconnecting client cannot stop the revocation halfway.
    let state2 = state.clone();
    let (owner, site, env, actor) = (
        user.clone(),
        name.clone(),
        st.environment.clone(),
        identity.name.clone(),
    );
    let cfg2 = cfg.clone();
    match tokio::spawn(async move {
        deploy::delete_site(&cfg2, Some(&env), &owner, &site).await?;
        crate::git::schedule_sync(&state2);
        // F3 (ADR-0015): the per-app S3 key dies with the site
        // (no-op for a static site — no key). Best effort.
        // ac215: delete lake keys (live and preview), UNLINK buckets
        // (plain included — the site is gone), keep data ownerless
        let _ = crate::storage::delete_site_lake(&state2, &owner, &site, true).await;
        audit_site(&state2, "site_delete", &actor, &format!("{}/{}", owner, site), None, None);
        Ok::<_, anyhow::Error>(())
    })
    .await
    {
        Ok(Ok(())) => Ok(StatusCode::NO_CONTENT),
        Ok(Err(e)) => Err(super::internal_err("deploy", e)),
        Err(e) => Err(super::internal_err("delete task", anyhow::anyhow!("{e}"))),
    }
}

pub(crate) async fn rename_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<RenameSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    if req.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid environment: the site lives on {}", st.environment),
        ));
    }
    deploy::rename_site(&state, &st.environment, &user, &name, &req.new_name)
        .await
        .map(Json)
        .map_err(|e| {
            let msg = e.to_string();
            match e {
                RenameError::Taken => (StatusCode::CONFLICT, msg),
                RenameError::Missing => (StatusCode::NOT_FOUND, msg),
                RenameError::Invalid(_) => (StatusCode::BAD_REQUEST, msg),
                RenameError::State(_) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
                RenameError::Other(e) => super::internal_err("rename_site", e),
            }
        })
}

/// QR code (SVG) of the site's public URL — to share outside email
/// (display, slide, print). The content is the URL, never a secret.
pub(crate) async fn site_qr(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    let st = deploy::site_status(&cfg, &user, &name)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("site not found: {e}")))?;
    let code = qrcode::QrCode::with_error_correction_level(&st.url, qrcode::EcLevel::M)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("qr: {e}")))?;
    let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(180, 180).build();
    Ok(axum::response::Response::builder()
        .header(axum::http::header::CONTENT_TYPE, "image/svg+xml")
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(svg))
        .unwrap())
}

pub(crate) async fn site_html(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<SiteHtml>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::get_site_html(&cfg, &st.environment, &user, &name)
        .await
        .map_err(|e| super::internal_err("get_site_html", e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("content not found: {name}")))
        .map(|html| Json(SiteHtml { html }))
}

/// Internal endpoint called by the nginx `auth_request` to decide whether a visitor
/// can see a private site. Gated by a shared secret (header
/// `X-OI-Internal-Auth`): without it, the endpoint is unusable from
/// the outside (otherwise anyone could probe site existence and,
/// before the injection fix, run code on the VPS).
/// Internal-auth gate shared by the nginx auth_request endpoints (SEC-3):
/// fail closed — an UNSET secret refuses EVERYTHING. Both endpoints must
/// be indistinguishable between "exists, private" and "does not exist"
/// when the deploy secret is missing, otherwise an enumeration oracle
/// survives (audit SEC-3, spec review F1: the bearer sibling had no check
/// at all).
pub(crate) fn internal_auth_ok(secret: Option<&str>, provided: &str) -> bool {
    match secret {
        Some(s) => crate::authx::ct_eq(provided, s),
        None => false,
    }
}

/// SEC-107: is the request's scoped token good for this page? On a `-pv`
/// page, the exact name's token needs a real site of that name AND a base
/// that is not an app (an app's preview is served at that address); the
/// base name's token needs that no real site has the exact name (a
/// preview). Unreadable metadata on either name: refuse.
async fn scoped_token_opens(
    state: &AppState,
    cfg: &crate::store::Config,
    headers: &axum::http::HeaderMap,
    user: &str,
    names: &[&str],
    channel: &str,
) -> bool {
    let allows = |name: &str| crate::authx::scoped_site_token_allows(state, headers, user, name, channel);
    match names {
        [name] => allows(name),
        [exact, base] if allows(exact) || allows(base) => {
            // The base's metadata: an app there serves its preview at the
            // exact name's address.
            let mut base_is_app = false;
            for env_name in cfg.environments.keys() {
                match access::cached_meta(cfg, env_name, user, base).await {
                    Ok(Some(m)) => {
                        base_is_app = m.kind.as_deref() == Some(crate::domain::KIND_APP);
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("scoped_token_opens: {user}/{base}: {e}");
                        return false;
                    }
                }
            }
            match access::site_has_meta(cfg, user, exact).await {
                Ok(true) => allows(exact) && !base_is_app,
                Ok(false) => allows(base),
                Err(e) => {
                    tracing::warn!("scoped_token_opens: {e}");
                    false
                }
            }
        }
        _ => false,
    }
}

pub(crate) async fn site_access(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<SiteAccessQuery>,
) -> StatusCode {
    let cfg = state.cfg.read().expect("lock config").clone();
    let provided = headers
        .get("x-oi-internal-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !internal_auth_ok(cfg.auth_request_secret.as_deref(), provided) {
        // SEC-3 fail closed when the secret is unset: no authenticated
        // probe may pass (the canonical deployment always sets it).
        return StatusCode::FORBIDDEN;
    }
    // E7-S1b (ac294, #152): ONE resolution drives the access decision
    // (and, in S1c, the emitted identity headers). No resolved identity
    // -> the caller is anonymous for the access rules below (a scoped
    // bearer or a must_change_password account gets NO identity here).
    let identity = crate::authx::resolve_identity_and_context(&state, &headers)
        .map(|r| Identity { name: r.name, role: r.role });
    let user = q.user.as_deref().unwrap_or("");
    // The /<name>-pv/ preview slot inherits the base site's visibility.
    let names = access::page_names(&q.site);
    // Scoped token "site#user#site#email" (ADR-0013): opens the site in
    // bearer even without an account (API/MCP endpoints exposed by an app).
    if scoped_token_opens(&state, &cfg, &headers, user, &names, "api").await {
        return StatusCode::OK;
    }
    for name in names {
        match access::site_access_allowed(&cfg, identity.as_ref(), user, name).await {
            Ok(true) => {}
            Ok(false) => return StatusCode::FORBIDDEN,
            Err(e) => {
                tracing::warn!("site_access: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
        }
    }
    StatusCode::OK
}

/// Internal nginx endpoint (auth_request) for the apps' MCP endpoints
/// (ADR-0013): /<site>/mcp ALWAYS requires a valid bearer token from a
/// user with access to the site — even if the site is public. 200 if OK,
/// 401 otherwise (never a cookie fallback: machine interface).
pub(crate) async fn site_access_bearer(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<SiteAccessQuery>,
) -> StatusCode {
    use axum::http::StatusCode as SC;
    let cfg = state.cfg.read().expect("lock config").clone();
    let provided = headers
        .get("x-oi-internal-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !internal_auth_ok(cfg.auth_request_secret.as_deref(), provided) {
        // SEC-3 fail closed (spec review F1): an unset secret used to fall
        // through with NO check here — bearer holders probed site existence
        // AND reached access::site_access_allowed, whose default-public for
        // unknown sites answered 200 (exists/private = 401, absent = 200).
        return SC::FORBIDDEN;
    }
    let user = q.user.as_deref().unwrap_or("");
    let names = access::page_names(&q.site);
    // Real MCP toggle (extended ADR-0013): the /<site>/mcp endpoint is dead
    // if the app does not explicitly expose MCP in its meta.
    for &name in &names {
        for (env_name, env) in &cfg.environments {
            if env.type_ != "vps" || env.host.is_empty() {
                continue;
            }
            if let Ok(Some(meta)) = crate::access::cached_meta(&cfg, env_name, user, name).await {
                // An app that does not expose MCP: dead endpoint (404). A static
                // site or an exposed app: the bearer check below.
                if meta.kind.as_deref() == Some(crate::domain::KIND_APP)
                    && meta.expose_mcp != Some(true)
                {
                    return SC::NOT_FOUND;
                }
                break;
            }
        }
    }
    // Site's scoped token (API/MCP share of an app) accepted even without an account.
    if scoped_token_opens(&state, &cfg, &headers, user, &names, "mcp").await {
        return SC::OK;
    }
    // E7-S1b (ac294, #152): the same ONE resolution drives this endpoint
    // too. The /mcp gate stays BEARER-ONLY (ac18, ADR-0013): a session
    // cookie never opens it, so only the token/oauth vias of the
    // resolution count here — a cookie-only request is 401 as before.
    let identity = match crate::authx::resolve_identity_and_context(&state, &headers) {
        Some(r) if r.via != crate::authx::IdentityVia::Session => Some(Identity {
            name: r.name,
            role: r.role,
        }),
        _ => None,
    };
    let Some(identity) = identity else {
        return SC::UNAUTHORIZED;
    };
    for name in names {
        match access::site_access_allowed(&cfg, Some(&identity), user, name).await {
            Ok(true) => {}
            _ => return SC::UNAUTHORIZED,
        }
    }
    SC::OK
}


/// MCP functions of an app (extended ADR-0013): the platform queries the
/// container and reports what the app can do (tools + descriptions).
pub(crate) async fn site_tools(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::app_mcp_tools(&cfg, q.environment.as_deref().or(Some(&st.environment)), &user, &name)
        .await
        .map(Json)
        .map_err(|e| super::access_err(e))
}


/// App logs (startup crash debugging): `podman logs --tail N`.
pub(crate) async fn site_logs(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::app_logs(&cfg, q.environment.as_deref().or(Some(&st.environment)), &user, &name, 50)
        .await
        .map(Json)
        .map_err(|e| super::access_err(e))
}

/// Changes a site's visibility (owner or admin).
pub(crate) async fn set_site_visibility(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<VisibilityRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let st = access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::set_site_visibility(&cfg, Some(&st.environment), &user, &name, req.public)
        .await
        .map(|_| {
            crate::git::schedule_sync(&state);
            StatusCode::NO_CONTENT
        })
        .map_err(|e| super::internal_err("deploy", e))
}

// ---------- Archive (Git mirror: deleted sites restorable) ----------

#[derive(Deserialize)]
pub struct RestoreRequest {
    pub environment: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

/// Archived sites: their own, or all for an admin.
pub(crate) async fn list_archive(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<Vec<crate::git::ArchivedSite>> {
    let cfg = state.cfg.read().expect("lock config");
    let mut out = crate::git::list_archive(&cfg);
    if !identity.is_admin() {
        out.retain(|a| a.owner.as_deref() == Some(identity.name.as_str()));
    }
    Json(out)
}

/// Restores an archived site (owner/admin, quota and admission applied).
pub(crate) async fn restore_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<RestoreRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let user = target_user(&identity, req.user.as_deref())?;
    let env = match req.environment {
        Some(e) => e,
        None => {
            let cfg = state.cfg.read().expect("lock config");
            match crate::git::find_archived(&cfg, &user, &name) {
                Some(a) => a.environment,
                None => {
                    return Err((StatusCode::NOT_FOUND, "site not found in the archive".to_string()))
                }
            }
        }
    };
    match crate::git::restore_archived(&state, &identity, &env, &user, &name).await {
        Ok(info) => Ok(Json(info)),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("access denied") {
                Err((StatusCode::FORBIDDEN, msg))
            } else if msg.contains("not found") {
                Err((StatusCode::NOT_FOUND, msg))
            } else if msg.contains("quota") {
                Err((StatusCode::FORBIDDEN, msg))
            } else if msg.contains("already exists") {
                Err((StatusCode::CONFLICT, "a site with this name already exists".to_string()))
            } else if msg.contains("are reserved (E7-S1a ac289)") {
                // The owner needs the manual recovery note, not a 500.
                Err((StatusCode::BAD_REQUEST, msg))
            } else {
                Err(super::internal_err("restore_archived", e))
            }
        }
    }
}

/// Definitive purge of an archive entry.
pub(crate) async fn purge_archive(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    let env = match q.environment {
        Some(e) => e,
        None => match crate::git::find_archived(&cfg, &user, &name) {
            Some(a) => a.environment,
            None => {
                return Err((StatusCode::NOT_FOUND, "site not found in the archive".to_string()))
            }
        },
    };
    match crate::git::purge_archived(&cfg, &identity, &env, &user, &name) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((StatusCode::NOT_FOUND, "site {name} not found in the archive".to_string())),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("access denied") {
                Err((StatusCode::FORBIDDEN, msg))
            } else {
                Err((StatusCode::NOT_FOUND, format!("site {name} not found in the archive")))
            }
        }
    }
}

// ---------- Sharing / grants (ADR-0008) ----------

#[derive(Deserialize)]
pub struct ShareRequest {
    pub email: String,
    /// Granted channels (ADR-0013): "ui" (default, account required), "api",
    /// "mcp" (channel-scoped tokens). Empty/absent = ["ui"].
    #[serde(default)]
    pub channels: Option<Vec<String>>,
    #[serde(default)]
    pub environment: Option<String>,
    /// Target namespace (default: the caller; admin only).
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(serde::Serialize)]
pub struct ShareEntryOut {
    pub email: String,
    /// Granted channels (ADR-0013): ui/api/mcp.
    pub channels: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct SharesResponse {
    pub shares: Vec<ShareEntryOut>,
    /// Shares pending link consumption.
    pub pending: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct ShareSentResponse {
    /// The link is NEVER returned: it only lives in the email.
    pub emailed_to: String,
    /// Link to the platform page that reveals the site's scoped token
    /// (ADR-0013) — NEVER the raw token in an API/MCP response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_url: Option<String>,
}

/// Pages shared with the current user (via their email).
pub(crate) async fn shared_with_me(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Vec<SiteInfo>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::shared_sites(&cfg, &identity)
        .await
        .map(Json)
        .map_err(|e| super::internal_err("shared_sites", e))
}

/// Grants of a site (owner/admin).
pub(crate) async fn list_shares(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
) -> Result<Json<SharesResponse>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref())?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::site_share_entries(&cfg, None, &user, &name)
        .await
        .map(|(shares, pending)| Json(SharesResponse {
            shares: shares.into_iter().map(|(email, channels)| ShareEntryOut { email, channels }).collect(),
            pending,
        }))
        .map_err(|e| super::access_err(e))
}


/// Mints (or reactivates) the scoped token of an app share: scope
/// "site#<owner>#<site>#<email>" — it only opens THAT site in bearer,
/// never a full identity (ADR-0013). Returned ONCE.
pub(crate) fn mint_scoped_site_token(
    state: &AppState,
    owner: &str,
    site: &str,
    email: &str,
    channel: Option<&str>,
) -> Result<String, (StatusCode, String)> {
    use crate::authx::AuthToken;
    let scope = match channel {
        Some(c) => format!("site#{owner}#{site}#{email}#{c}"),
        None => format!("site#{owner}#{site}#{email}"),
    };
    // PR #69 round-2 fix (R1/N1): mint under the WRITE lock (clone-based
    // persist could clobber a concurrent change) — a failed disk write ALSO
    // reverts the live token (memory == disk): a share token that is shown
    // to the user once must never authenticate after a failed save.
    let mut cfg = state.cfg.write().expect("lock config");
    let now = crate::authx::now_epoch();
    let ttl = cfg.auth.token_ttl_secs;
    let max_tokens = cfg.auth.max_tokens_per_user;
    let token = crate::authx::generate_token();
    let new_hash = crate::authx::hash_token(&token);
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == owner)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "owner not found".into()))?;
    let mut rotated: Option<(String, String, Option<i64>)> = None; // (name, old_hash, old_expires)
    let mut pushed = false;
    if let Some(t) = user.tokens.iter_mut().find(|t| t.scope.as_deref() == Some(scope.as_str())) {
        rotated = Some((t.name.clone(), t.token_hash.clone(), t.expires_at));
        t.token_hash = new_hash.clone();
        t.expires_at = Some(now + ttl);
    } else {
        if user.tokens.len() >= max_tokens {
            return Err((StatusCode::TOO_MANY_REQUESTS, "token quota reached — revoke one first".into()));
        }
        let short = &email[..email.len().min(12)];
        user.tokens.push(AuthToken {
            name: format!("share-{site}-{short}{}", channel.map(|c| format!("-{c}")).unwrap_or_default()),
            token_hash: new_hash.clone(),
            created_at: Some(now),
            last_used_at: None,
            refresh_hash: None,
            expires_at: Some(now + ttl),
            scope: Some(scope),
                            client_id: None,
});
        pushed = true;
    }
    if let Err(m) = crate::store::persist_or_revert(state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == owner) {
            if pushed {
                // the freshly minted token dies with the failed save —
                // the one-time-returned value never authenticates.
                u.tokens.retain(|t| t.token_hash != new_hash);
            } else if let Some((name, old_hash, old_expires)) = &rotated {
                if let Some(t) = u.tokens.iter_mut().find(|t| t.name == *name) {
                    t.token_hash = old_hash.clone();
                    t.expires_at = *old_expires;
                }
            }
        }
    }) {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, m));
    }
    drop(cfg);
    Ok(token)
}

/// Is the site an exposed app (API/MCP)? Reads the meta on all envs.
pub(crate) async fn site_is_exposed_app(cfg: &crate::store::Config, user: &str, name: &str) -> bool {
    for (_env_name, env) in &cfg.environments {
        if env.type_ == "vps" && !env.host.is_empty() {
            if let Ok(Some(meta)) = crate::providers::vps::site_meta(env, user, name).await {
                return meta.kind.as_deref() == Some(crate::domain::KIND_APP)
                    && (meta.expose_mcp == Some(true) || meta.expose_api == Some(true));
            }
        }
    }
    false
}

/// Shares a private site by email: one-shot link sent over SMTP.
pub(crate) async fn create_share(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(q): Query<SiteQuery>,
    Json(req): Json<ShareRequest>,
) -> Result<(StatusCode, Json<ShareSentResponse>), (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "email delivery disabled — configure SMTP in the admin panel".into(),
        ));
    }
    let user = target_user(&identity, q.user.as_deref().or(req.user.as_deref()))?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    // Only an admin can invite on the platform: a non-admin
    // can only share with emails that ALREADY have an account. Otherwise they must
    // request the invitation (POST /auth/invite-requests).
    if !identity.is_admin() {
        let email = req.email.trim().to_lowercase();
        let known = cfg.auth.users.iter().any(|u| {
            u.email
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(&email))
                .unwrap_or(false)
        });
        if !known {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "this email has no account — only an admin can invite: request an invitation (POST /auth/invite-requests)".into(),
            ));
        }
    }
    let base = super::base_url(&headers, &cfg);
    // Exposed app (API/MCP)? -> we return a LINK to the access page,
    // never the raw token (ADR-0013: a token is never exposed to an LLM).
    let exposed = site_is_exposed_app(&cfg, &user, &name).await;
    // Requested channels (default: ui only). api/mcp => one scoped token per channel.
    let channels: Vec<String> = req
        .channels
        .clone()
        .unwrap_or_else(|| vec!["ui".to_string()]);
    for c in &channels {
        if !["ui", "api", "mcp"].contains(&c.as_str()) {
            return Err((StatusCode::BAD_REQUEST, format!("unknown channel: {c} (ui|api|mcp)")));
        }
    }
    if exposed {
        for c in channels.iter().filter(|c| c.as_str() != "ui") {
            mint_scoped_site_token(&state, &user, &name, &req.email, Some(c))
                .map_err(|e| e)?;
        }
    }
    let emailed_to = deploy::share_site(&cfg, req.environment.as_deref(), &user, &name, &req.email, &base, &channels)
        .await
        .map_err(|e| super::access_err(e))?;
    let access_url = if exposed {
        Some(access_url_for(&cfg, &user, &name, &req.email, &base))
    } else {
        None
    };
    Ok((StatusCode::OK, Json(ShareSentResponse { emailed_to, access_url })))
}

/// Signed URL (one-shot, same magic as the emailed link) to the
/// /share/access: the scoped token is revealed ONLY there, via rollout.
pub(crate) fn access_url_for(
    cfg: &crate::store::Config,
    user: &str,
    name: &str,
    email: &str,
    base: &str,
) -> String {
    let secret = crate::authx::session_secret(cfg).unwrap_or_default();
    let nonce = crate::authx::generate_token();
    let tok = crate::authx::sign_share(&secret, user, name, &email.trim().to_lowercase(), &nonce);
    let encoded: String = tok.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect();
    format!("{}/share/access?token={encoded}", base.trim_end_matches('/'))
}

/// Rollout of an app share's scoped token (ADR-0013): new value,
/// new end of life, returned ONCE.
pub(crate) async fn rollout_share_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<ShareRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref().or(req.user.as_deref()))?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    let email = req.email.trim().to_lowercase();
    let prefix = format!("site#{user}#{name}#{email}#");
    // PR #69 round-2 fix (R1/N1): roll out under the WRITE lock (clone-based
    // persist could clobber a concurrent change) — a failed disk write also
    // reverts the live tokens (memory == disk): values shown to the user
    // once must never authenticate after a failed save.
    let mut out = serde_json::Map::new();
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let now = crate::authx::now_epoch();
        let ttl = cfg.auth.token_ttl_secs;
        let max_tokens = cfg.auth.max_tokens_per_user;
        let owner = cfg.auth.users.iter_mut().find(|u| u.name == user).unwrap();
        let mut any = false;
        // N1: snapshot the rotated tokens; remember rotated vs pushed.
        let mut rotated: Vec<(String, String, Option<i64>)> = Vec::new(); // (name, old_hash, old_expires)
        let mut pushed_hashes: Vec<String> = Vec::new();
        for t in owner.tokens.iter_mut() {
            if t.scope.as_deref().map(|s| s.starts_with(&prefix)).unwrap_or(false) {
                any = true;
                let token = crate::authx::generate_token();
                let new_hash = crate::authx::hash_token(&token);
                rotated.push((t.name.clone(), t.token_hash.clone(), t.expires_at));
                t.token_hash = new_hash;
                t.expires_at = Some(now + ttl);
                let channel = t.scope.as_deref().unwrap().rsplit('#').next().unwrap_or("").to_string();
                out.insert(channel, serde_json::Value::String(token));
            }
        }
        if !any {
            // First rollout: mint one token per requested channel.
            let short = &email[..email.len().min(12)];
            for ch in ["api", "mcp"] {
                if owner.tokens.len() >= max_tokens {
                    return Err((StatusCode::TOO_MANY_REQUESTS, "token quota reached — revoke one first".into()));
                }
                let token = crate::authx::generate_token();
                let new_hash = crate::authx::hash_token(&token);
                owner.tokens.push(crate::authx::AuthToken {
                    name: format!("share-{name}-{short}-{ch}"),
                    token_hash: new_hash.clone(),
                    created_at: Some(now),
                    last_used_at: None,
                    refresh_hash: None,
                    expires_at: Some(now + ttl),
                    scope: Some(format!("{prefix}{ch}")),
                                    client_id: None,
});
                pushed_hashes.push(new_hash);
                out.insert(ch.to_string(), serde_json::Value::String(token));
            }
        }
        if let Err(m) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user) {
                // mint-on-failure tokens die with the failed save...
                u.tokens.retain(|t| !pushed_hashes.contains(&t.token_hash));
                // ...and rotated ones go back to the PREVIOUS value.
                for (name, old_hash, old_expires) in &rotated {
                    if let Some(t) = u.tokens.iter_mut().find(|t| t.name == *name) {
                        t.token_hash = old_hash.clone();
                        t.expires_at = *old_expires;
                    }
                }
            }
        }) {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, m));
        }
    }
    Ok(Json(serde_json::json!({ "tokens": out, "note": "shown once; old values revoked" })))
}

/// Revokes a grant (owner/admin). Immediate loss of access.
pub(crate) async fn delete_share(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<ShareRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref().or(req.user.as_deref()))?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    deploy::unshare_site(&cfg, req.environment.as_deref(), &user, &name, &req.email)
        .await
        .map_err(|e| super::access_err(e))?;
    // Revokes the share's scoped token (ADR-0013): immediate API/MCP access loss.
    // PR #69 round-2 fix (R1/N1): revoke under the WRITE lock; a failed disk
    // write restores the in-memory tokens (memory == disk). Best-effort
    // semantics preserved.
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let scope_prefix = format!("site#{user}#{name}#{}#", req.email.trim().to_lowercase());
        let mut removed: Vec<crate::authx::AuthToken> = Vec::new();
        if let Some(owner) = cfg.auth.users.iter_mut().find(|u| u.name == user) {
            removed = owner
                .tokens
                .iter()
                .filter(|t| t.scope.as_deref().map(|s| s.starts_with(&scope_prefix)).unwrap_or(false))
                .cloned()
                .collect();
            owner.tokens.retain(|t| !t.scope.as_deref().map(|s| s.starts_with(&scope_prefix)).unwrap_or(false));
        }
        if !removed.is_empty() {
            let _ = crate::store::persist_or_revert(&state, &mut cfg, |c| {
                if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user) {
                    for t in removed.clone() {
                        u.tokens.push(t);
                    }
                }
            });
        }
    }
    crate::git::schedule_sync(&state);
    Ok(StatusCode::NO_CONTENT)
}

/// SELF-SERVICE rollout (ADR-0013): the grantee themselves re-rolls the
/// scoped tokens of an api/mcp share. Once the email link is consumed, no
/// magic link exists anymore — the panel stays the only place where a token
/// is revealed (never via an agent API or MCP response). Scope: the
/// channels granted to them (share_channels), nothing more.
pub(crate) async fn shared_rollout(
    State(state): State<AppState>,
    identity: Identity,
    Path((owner, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let email = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == identity.name)
        .and_then(|u| u.email.clone())
        .map(|e| e.to_lowercase())
        .ok_or((StatusCode::FORBIDDEN, "this account has no email".into()))?;
    // The account's email must be granted on this site.
    let status = deploy::site_status(&cfg, &owner, &name)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("site not found: {e}")))?;
    let env = cfg
        .environments
        .get(&status.environment)
        .ok_or((StatusCode::NOT_FOUND, "unknown environment".into()))?;
    let meta = crate::providers::vps::site_meta(env, &owner, &name)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?
        .ok_or((StatusCode::NOT_FOUND, "site not found".into()))?;
    if !meta
        .shares
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&email))
    {
        return Err((StatusCode::FORBIDDEN, "this site is not shared with you".into()));
    }
    if !site_is_exposed_app(&cfg, &owner, &name).await {
        return Err((StatusCode::BAD_REQUEST, "this site does not expose an API/MCP".into()));
    }
    // Granted channels (historical default: ui only) — only api/mcp yield a token.
    let channels: Vec<String> = meta
        .share_channels
        .get(&email)
        .cloned()
        .unwrap_or_else(|| vec!["ui".to_string()])
        .into_iter()
        .filter(|c| c != "ui")
        .collect();
    if channels.is_empty() {
        return Err((StatusCode::FORBIDDEN, "no api/mcp channel granted to you".into()));
    }
    let mut out = serde_json::Map::new();
    for c in &channels {
        let token = mint_scoped_site_token(&state, &owner, &name, &email, Some(c))?;
        out.insert(c.clone(), serde_json::Value::String(token));
    }
    Ok(Json(serde_json::json!({
        "tokens": out,
        "note": "shown once; previous values revoked",
        "site_url": status.url,
    })))
}

/// Revokes a channel's scoped token (site#owner#site#email#channel).
fn revoke_scoped_channel_token(state: &AppState, owner: &str, site: &str, email: &str, channel: &str) {
    let scope = format!("site#{owner}#{site}#{email}#{channel}");
    // PR #69 round-2 fix (R1/N1): revoke under the WRITE lock; a failed disk
    // write restores the in-memory token (memory == disk). Best-effort
    // semantics preserved.
    let mut cfg = state.cfg.write().expect("lock config");
    let mut removed: Vec<crate::authx::AuthToken> = Vec::new();
    if let Some(u) = cfg.auth.users.iter_mut().find(|u| u.name == owner) {
        removed = u
            .tokens
            .iter()
            .filter(|t| t.scope.as_deref() == Some(scope.as_str()))
            .cloned()
            .collect();
        u.tokens.retain(|t| t.scope.as_deref() != Some(scope.as_str()));
    }
    if !removed.is_empty() {
        let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == owner) {
                for t in removed.clone() {
                    u.tokens.push(t);
                }
            }
        });
    }
}

/// Updates the CHANNELS of an existing grant without re-sharing (ADR-0013).
/// Side effects: mint scoped tokens for added api/mcp channels,
/// revocation of removed ones (immediate access loss), access link
/// returned if the app is exposed and an api/mcp channel is present.
pub(crate) async fn update_share(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(q): Query<SiteQuery>,
    Json(req): Json<ShareRequest>,
) -> Result<Json<ShareSentResponse>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let user = target_user(&identity, q.user.as_deref().or(req.user.as_deref()))?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    let email = req.email.trim().to_lowercase();
    let channels: Vec<String> = req.channels.clone().unwrap_or_else(|| vec!["ui".to_string()]);
    for c in &channels {
        if !["ui", "api", "mcp"].contains(&c.as_str()) {
            return Err((StatusCode::BAD_REQUEST, format!("unknown channel: {c} (ui|api|mcp)")));
        }
    }
    // Previous channels (for the scoped-token diff).
    let prev = deploy::share_channels_for(&cfg, req.environment.as_deref(), &user, &name, &email)
        .await
        .map_err(super::access_err)?;
    deploy::update_share_channels(&cfg, req.environment.as_deref(), &user, &name, &email, channels.clone())
        .await
        .map_err(super::access_err)?;
    crate::git::schedule_sync(&state);
    let exposed = site_is_exposed_app(&cfg, &user, &name).await;
    if exposed {
        for c in channels.iter().filter(|c| c.as_str() != "ui") {
            if !prev.contains(c) {
                mint_scoped_site_token(&state, &user, &name, &email, Some(c)).map_err(|e| e)?;
            }
        }
        for c in prev.iter().filter(|c| c.as_str() != "ui") {
            if !channels.contains(c) {
                revoke_scoped_channel_token(&state, &user, &name, &email, c);
            }
        }
    }
    let base = cfg
        .server
        .public_url
        .clone()
        .unwrap_or_else(|| "https://admin.on-internet.cloud".to_string());
    let access_url = if exposed && channels.iter().any(|c| c != "ui") {
        Some(access_url_for(&cfg, &user, &name, &email, &base))
    } else {
        None
    };
    Ok(Json(ShareSentResponse { emailed_to: email, access_url }))
}

// pub wrappers for the MCP
pub fn mint_scoped_site_token_pub(state: &AppState, owner: &str, site: &str, email: &str) -> Result<String, (StatusCode, String)> {
    mint_scoped_site_token(state, owner, site, email, None)
}
pub async fn site_is_exposed_app_pub(cfg: &crate::store::Config, user: &str, name: &str) -> bool {
    site_is_exposed_app(cfg, user, name).await
}

pub fn mint_scoped_site_token_pub_ch(state: &AppState, owner: &str, site: &str, email: &str, channel: &str) -> Result<String, (StatusCode, String)> {
    mint_scoped_site_token(state, owner, site, email, Some(channel))
}

#[cfg(test)]
mod sec3_tests {
    use super::internal_auth_ok;

    #[test]
    fn fail_closed_without_secret() {
        assert!(!internal_auth_ok(None, ""));
        assert!(!internal_auth_ok(None, "anything"));
    }

    #[test]
    fn constant_time_with_secret() {
        assert!(internal_auth_ok(Some("s3cr3t"), "s3cr3t"));
        assert!(!internal_auth_ok(Some("s3cr3t"), "wrong"));
    }
}
