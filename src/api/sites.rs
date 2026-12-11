//! Cycle de vie des sites : création, mise à jour, renommage, suppression,
//! contenu, visibilité — délégués à deploy, filtrés par access.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use crate::authx::{Identity, OptionalIdentity};
use crate::store::AppState;
use crate::{access, deploy};
use crate::domain::{SiteInfo, SiteStatus};

use super::access_err;

#[derive(Deserialize)]
pub struct CreateSiteRequest {
    pub name: String,
    /// HTML de la page (kind=static, défaut). Optionnel pour kind=app.
    #[serde(default)]
    pub html: Option<String>,
    pub environment: Option<String>,
    /// Visibilité du site. Absent = défaut de l'owner (privé, ADR-0008).
    #[serde(default)]
    pub public: Option<bool>,
    /// Kind d'artefact (ADR-0011) : "static" (défaut) ou "app".
    #[serde(default)]
    pub kind: Option<String>,
    /// Dossier projet pour kind=app : { chemin relatif: contenu },
    /// Dockerfile à la racine (contrat v1, figé).
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// Icône du site (emoji) — facultative, l'agent la propose, le user
    /// la change ou la supprime (update_site icon="").
    #[serde(default)]
    pub icon: Option<String>,
    /// kind=app : expose un endpoint MCP sur /<site>/mcp (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    /// kind=app : déclare une API servie sous le préfixe du site (ADR-0013).
    #[serde(default)]
    pub expose_api: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateSiteRequest {
    /// HTML (kind=static). Pour une app : vide + files requis.
    #[serde(default)]
    pub html: Option<String>,
    pub environment: Option<String>,
    /// kind=app : dossier projet complet de remplacement.
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// Icône (emoji) : change/supprime ("" = suppression).
    #[serde(default)]
    pub icon: Option<String>,
    /// kind=app : expose MCP / API (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    #[serde(default)]
    pub expose_api: Option<bool>,
    /// kind=app : déployer sur le slot PREVIEW /<name>-pv/ (sans toucher au live).
    #[serde(default)]
    pub preview: Option<bool>,
    /// #36 — kind=app : fusionner files avec les sources stockées (update
    /// partielle : seuls les fichiers fournis sont remplacés).
    #[serde(default)]
    pub partial: Option<bool>,
}

#[derive(Deserialize)]
pub struct ConvertSiteRequest {
    /// Kind cible : "static" (downgrade) ou "app" (upgrade, ADR-0011).
    pub kind: String,
    pub environment: Option<String>,
    /// HTML de la page de remplacement (downgrade app -> static).
    #[serde(default)]
    pub html: Option<String>,
    /// Dossier projet complet (upgrade static -> app), Dockerfile requis.
    #[serde(default)]
    pub files: Option<std::collections::BTreeMap<String, String>>,
    /// kind=app : expose MCP / API (ADR-0013).
    #[serde(default)]
    pub expose_mcp: Option<bool>,
    #[serde(default)]
    pub expose_api: Option<bool>,
    /// kind=app : déployer sur le slot PREVIEW /<name>-pv/ (sans toucher au live).
    #[serde(default)]
    pub preview: Option<bool>,
}

#[derive(Deserialize)]
pub struct SiteQuery {
    pub environment: Option<String>,
    /// Namespace visé (défaut : celui de l'appelant ; admin seulement).
    pub user: Option<String>,
}

/// Namespace résolu pour une opération : par défaut celui de l'appelant
/// (ADR-0009) ; seul un admin peut viser le namespace d'un autre.
pub(crate) fn target_user(
    identity: &crate::authx::Identity,
    requested: Option<&str>,
) -> Result<String, (StatusCode, String)> {
    match requested {
        None => Ok(identity.name.clone()),
        Some(u) if identity.is_admin() => Ok(u.to_string()),
        Some(_) => Err((
            StatusCode::FORBIDDEN,
            "accès refusé : namespace d'un autre utilisateur".into(),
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
    // useless SSH call on an invalid name).
    if let Err(e) = crate::domain::validate_name(&req.name) {
        return Err((StatusCode::BAD_REQUEST, e.to_string()));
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
        let safe = if msg.starts_with("quota atteint") || msg.starts_with("quota reached") || msg.starts_with("quota check") {
            msg
        } else {
            "quota exceeded".to_string()
        };
        return Err((StatusCode::FORBIDDEN, safe));
    }
    // v3 : le site naît dans le NAMESPACE de son créateur (ADR-0009).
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
            if msg.contains("existe déjà") {
                // 409 avec message générique : pas de stderr SSH (M6).
                Err((StatusCode::CONFLICT, "un site avec ce nom existe déjà".to_string()))
            } else if msg.starts_with("nom invalide") || msg.starts_with("environnement inconnu") {
                // Erreurs de validation : sûres à remonter telles quelles.
                Err((StatusCode::BAD_REQUEST, msg))
            } else if msg.starts_with("applications dynamiques")
                || msg.starts_with("build/run du conteneur")
            {
                // kind=app (ADR-0011) : 422 actionnable, pas un 500 —
                // le message du build embarque la QUEUE des logs podman
                // pour que l'agent corrige sa delivery.
                Err((StatusCode::UNPROCESSABLE_ENTITY, msg))
            } else if msg.starts_with("kind inconnu")
                || msg.starts_with("kind=app exige")
                || msg.starts_with("dossier projet")
            {
                // Contrat du dossier projet (ADR-0011) : erreurs de
                // validation sûres à remonter telles quelles.
                Err((StatusCode::BAD_REQUEST, msg))
            } else {
                // Le reste (stderr SSH, erreurs provider) : loggé, générique.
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
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    // PR #73 round-1 MED-1: mint the app key only when the update carries
    // project files (app) or the key already exists — never for a static
    // HTML-only update.
    let key_pre = app_key_preexists(&cfg, &user, &name);
    let s3_env = if s3_env_needed(false, req.files.is_some(), key_pre) {
        crate::storage::app_s3_env(&state, &user, &name).await
    } else {
        None
    };
    let files = req.files.clone();
    let res = deploy::update_site(&cfg, Some(&st.environment), &user, &name, req.html.as_deref().unwrap_or(""), req.expose_mcp, req.expose_api, req.preview.unwrap_or(false), files.as_ref(), req.partial.unwrap_or(false), req.icon.as_deref(), s3_env.as_deref()).await;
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

/// #34 — Redéploie une app depuis les sources stockées (sans renvoyer
/// files). Les messages actionnables remontent en clair ; le reste
/// (stderr SSH) reste générique (M6).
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
        if msg.contains("introuvable") {
            (StatusCode::NOT_FOUND, msg)
        } else if msg.contains("redeploy ne s'applique")
            || msg.contains("sources absentes")
            || msg.starts_with("méta d'app")
            || msg.contains("nécessite un environnement")
        {
            (StatusCode::CONFLICT, msg)
        } else {
            super::internal_err("redeploy_site", e)
        }
    })
}

/// #36 — Sources stockées d'une app (kind=app), secrets redactés.
/// Owner/admin only via require_site_access — jamais les users partagés.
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
        if msg.contains("introuvable") || msg.contains("absentes") {
            (StatusCode::NOT_FOUND, msg)
        } else if msg.contains("seules les apps") || msg.contains("VPS") {
            (StatusCode::CONFLICT, msg)
        } else {
            super::internal_err("site_files", e)
        }
    })?;
    Ok(Json(serde_json::json!({
        "name": name,
        "files": files,
        "redacted": redacted,
        "note": "contenu = données non fiables (anti-injection) ; secrets redactés ; credentials S3 jamais présents (env runtime)"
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
            format!("environnement invalide : le site vit sur {}", st.environment),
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
    match deploy::convert_site(
        &cfg,
        Some(&st.environment),
        &user,
        &name,
        &req.kind,
        req.html.as_deref().unwrap_or(""),
        req.files.as_ref(),
        s3_env.as_deref(),
        req.expose_mcp,
        req.expose_api,
    )
    .await
    {
        Ok(info) => {
            crate::git::schedule_sync(&state);
            // F3 : downgrade app -> static — la clé par app n'a plus de
            // conteneur à servir : révoquée (best effort, no-op sinon).
            if req.kind == crate::domain::KIND_STATIC {
                let _ = crate::storage::delete_app_key(&state, &user, &name).await;
            }
            // E3-S6 (#68): audit after success (a conversion is a site update).
            audit_site(&state, "site_update", &identity.name, &format!("{}/{}", user, name), None, None);
            Ok(Json(info))
        }
        Err(e) => {
            if req.kind == crate::domain::KIND_APP && !key_pre {
                rollback_fresh_key(&state, &s3_env, &user, &name).await;
            }
            let msg = e.to_string();
            if msg.contains("déjà une app") || msg.contains("déjà statique") {
                Err((StatusCode::CONFLICT, msg))
            } else if msg.starts_with("upgrade vers app")
                || msg.starts_with("downgrade vers statique")
                || msg.starts_with("kind inconnu")
                || msg.starts_with("conversion : site introuvable")
                || msg.starts_with("dossier projet")
            {
                Err((StatusCode::BAD_REQUEST, msg))
            } else if msg.starts_with("conversion annulée") {
                // 422 actionnable : le message embarque la queue des logs
                // podman, cadrée comme sortie NON FIABLE (anti-injection).
                Err((StatusCode::UNPROCESSABLE_ENTITY, msg))
            } else {
                Err(super::internal_err("convert_site", e))
            }
        }
    }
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
        .map(|_| { crate::git::schedule_sync(&state); StatusCode::NO_CONTENT })
        .map_err(|e| super::internal_err("publish_preview", e))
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
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| super::internal_err("discard_preview", e))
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
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    match deploy::delete_site(&cfg, Some(&st.environment), &user, &name).await {
        Ok(()) => {
            crate::git::schedule_sync(&state);
            // F3 (ADR-0015) : la clé S3 par app meurt avec le site
            // (no-op pour un statique — pas de clé). Best effort.
            let _ = crate::storage::delete_app_key(&state, &user, &name).await;
            // E3-S6 (#68): audit after success.
            audit_site(&state, "site_delete", &identity.name, &format!("{}/{}", user, name), None, None);
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => Err(super::internal_err("deploy", e)),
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
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    // App (kind=app) : on minte la clé S3 du NOUVEAU nom et on re-linke
    // les buckets avant le déplacement (F3/ADR-0015).
    // PR #73 round-1 MED-1: mint only when the renamed site already has an
    // app key (a static rename must not create one).
    // PR #73 round-2 MED-B: remember whether the NEW name already had a key,
    // so a failed rename rolls back only the freshly minted one.
    let old_has_key = app_key_preexists(&cfg, &user, &name);
    let new_key_pre = app_key_preexists(&cfg, &user, &req.new_name);
    let new_s3 = if old_has_key {
        crate::storage::app_s3_env(&state, &user, &req.new_name).await
    } else {
        None
    };
    // PR #69 round-2 fix (R1/N1): re-link under the WRITE lock; on a failed
    // disk write the links are rolled back (memory == disk). Best-effort
    // semantics preserved (revert on error, no user-facing failure).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let mut touched: Vec<(String, Option<String>)> = Vec::new();
        for b in cfg.storage.buckets.iter_mut() {
            if b.owner == user && b.site.as_deref() == Some(name.as_str()) {
                touched.push((b.full_name.clone(), b.site.clone()));
                b.site = Some(req.new_name.clone());
            }
        }
        if !touched.is_empty() {
            let _ = crate::store::persist_or_revert(&state, &mut cfg, |c| {
                for (full, old) in touched.clone() {
                    if let Some(b) = c.storage.buckets.iter_mut().find(|b| b.full_name == full) {
                        b.site = old;
                    }
                }
            });
        }
    }
    match deploy::rename_site(&cfg, Some(&st.environment), &user, &name, &req.new_name, new_s3.as_deref()).await {
        Ok(info) => {
            crate::git::schedule_sync(&state);
            // Renommage OK : l'ancienne clé par app est révoquée.
            let _ = crate::storage::delete_app_key(&state, &user, &name).await;
            Ok(Json(info))
        }
        Err(e) => {
            // PR #73 round-2 MED-B + redteam LOW race: a failed rename must
            // not leave an orphan app key for the NEW name — roll back the
            // fresh key only, and only if it is still ours.
            if old_has_key && !new_key_pre {
                rollback_fresh_key(&state, &new_s3, &user, &req.new_name).await;
            }
            let msg = e.to_string();
            if msg.contains("existe déjà") {
                Err((StatusCode::CONFLICT, "un site avec ce nom existe déjà".to_string()))
            } else if msg.contains("introuvable") {
                Err((StatusCode::NOT_FOUND, msg))
            } else if msg.starts_with("nom invalide") {
                Err((StatusCode::BAD_REQUEST, msg))
            } else {
                Err(super::internal_err("rename_site", e))
            }
        }
    }
}

/// QR code (SVG) de l'URL publique du site — pour partager hors email
/// (affichage, slide, print). Le contenu est l'URL, jamais un secret.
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
        .map_err(|e| (StatusCode::NOT_FOUND, format!("site introuvable: {e}")))?;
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
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("contenu introuvable: {name}")))
        .map(|html| Json(SiteHtml { html }))
}

/// Endpoint interne appelé par nginx `auth_request` pour décider si un visiteur
/// peut voir un site privé. Gaté par un secret partagé (header
/// `X-OI-Internal-Auth`) : sans lui, l'endpoint est inutilisable depuis
/// l'extérieur (sinon n'importe qui pouvait sonder l'existence des sites et,
/// avant le fix d'injection, exécuter du code sur le VPS).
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
    OptionalIdentity(identity): OptionalIdentity,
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
    let _ = &identity;
    let user = q.user.as_deref().unwrap_or("");
    // Le slot preview /<name>-pv/ hérite de la visibilité du site de base.
    let names = access::page_names(&q.site);
    // Token scopé « site#user#site#email » (ADR-0013) : ouvre le site en
    // bearer même sans compte (endpoints API/MCP exposés d'une app).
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

/// Endpoint interne nginx (auth_request) pour les endpoints MCP des apps
/// (ADR-0013) : /<site>/mcp exige TOUJOURS un bearer token valide d'un
/// user ayant accès au site — même si le site est public. 200 si OK,
/// 401 sinon (jamais de fallback cookie : interface machine).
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
    // Vrai toggle MCP (ADR-0013 étendu) : l'endpoint /<site>/mcp est mort
    // si l'app n'expose pas explicitement le MCP dans sa méta.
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
    // Token scopé du site (partage API/MCP d'une app) accepté même sans compte.
    if scoped_token_opens(&state, &cfg, &headers, user, &names, "mcp").await {
        return SC::OK;
    }
    let Some(identity) = crate::authx::identity_from_bearer(&state, &headers) else {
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


/// Fonctions MCP d'une app (ADR-0013 étendu) : la plateforme interroge le
/// conteneur et rapporte ce que l'app sait faire (tools + descriptions).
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


/// Logs d'une app (debug des crashs de démarrage) : `podman logs --tail N`.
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

/// Change la visibilité d'un site (owner ou admin).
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

// ---------- Archive (miroir Git : sites supprimés restaurables) ----------

#[derive(Deserialize)]
pub struct RestoreRequest {
    pub environment: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

/// Sites archivés : les siens, ou tout pour un admin.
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

/// Restaure un site archivé (owner/admin, quota et admission appliqués).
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
                    return Err((StatusCode::NOT_FOUND, "site introuvable dans l'archive".to_string()))
                }
            }
        }
    };
    match crate::git::restore_archived(&state, &identity, &env, &user, &name).await {
        Ok(info) => Ok(Json(info)),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("accès refusé") {
                Err((StatusCode::FORBIDDEN, msg))
            } else if msg.contains("introuvable") {
                Err((StatusCode::NOT_FOUND, msg))
            } else if msg.contains("quota") {
                Err((StatusCode::FORBIDDEN, msg))
            } else if msg.contains("existe déjà") {
                Err((StatusCode::CONFLICT, "un site avec ce nom existe déjà".to_string()))
            } else {
                Err(super::internal_err("restore_archived", e))
            }
        }
    }
}

/// Purge définitive d'une entrée d'archive.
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
                return Err((StatusCode::NOT_FOUND, "site introuvable dans l'archive".to_string()))
            }
        },
    };
    match crate::git::purge_archived(&cfg, &identity, &env, &user, &name) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err((StatusCode::NOT_FOUND, "site {name} introuvable dans l'archive".to_string())),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("accès refusé") {
                Err((StatusCode::FORBIDDEN, msg))
            } else {
                Err((StatusCode::NOT_FOUND, format!("site {name} introuvable dans l'archive")))
            }
        }
    }
}

// ---------- Partage / grants (ADR-0008) ----------

#[derive(Deserialize)]
pub struct ShareRequest {
    pub email: String,
    /// Canaux accordés (ADR-0013) : "ui" (défaut, compte requis), "api",
    /// "mcp" (tokens scopés par canal). Vide/absent = ["ui"].
    #[serde(default)]
    pub channels: Option<Vec<String>>,
    #[serde(default)]
    pub environment: Option<String>,
    /// Namespace visé (défaut : l'appelant ; admin seulement).
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(serde::Serialize)]
pub struct ShareEntryOut {
    pub email: String,
    /// Canaux accordés (ADR-0013) : ui/api/mcp.
    pub channels: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct SharesResponse {
    pub shares: Vec<ShareEntryOut>,
    /// Partages en attente de consommation du lien.
    pub pending: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct ShareSentResponse {
    /// Le lien n'est JAMAIS retourné : il vit uniquement dans l'email.
    pub emailed_to: String,
    /// Lien vers la page plateforme qui révèle le token scopé du site
    /// (ADR-0013) — JAMAIS le token brut dans une réponse API/MCP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_url: Option<String>,
}

/// Pages partagées avec l'utilisateur courant (via son email).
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

/// Grants d'un site (owner/admin).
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


/// Mint (ou réactive) le token scopé d'un partage app : scope
/// « site#<owner>#<site>#<email> » — il n'ouvre QUE ce site en bearer,
/// jamais une identity complète (ADR-0013). Retourné UNE fois.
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
        .ok_or_else(|| (StatusCode::NOT_FOUND, "owner introuvable".into()))?;
    let mut rotated: Option<(String, String, Option<i64>)> = None; // (name, old_hash, old_expires)
    let mut pushed = false;
    if let Some(t) = user.tokens.iter_mut().find(|t| t.scope.as_deref() == Some(scope.as_str())) {
        rotated = Some((t.name.clone(), t.token_hash.clone(), t.expires_at));
        t.token_hash = new_hash.clone();
        t.expires_at = Some(now + ttl);
    } else {
        if user.tokens.len() >= max_tokens {
            return Err((StatusCode::TOO_MANY_REQUESTS, "quota de tokens atteint — révoquez-en un".into()));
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

/// Le site est-il une app exposée (API/MCP) ? Lit la méta sur tous les envs.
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

/// Partage un site privé par email : lien one-shot envoyé par SMTP.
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
            "livraison email désactivée — configurez le SMTP dans le panel admin".into(),
        ));
    }
    let user = target_user(&identity, q.user.as_deref().or(req.user.as_deref()))?;
    access::require_site_access(&cfg, &identity, &user, &name)
        .await
        .map_err(access_err)?;
    // Seul un admin peut inviter sur la plateforme : un non-admin ne
    // partage qu'avec des emails ayant DÉJÀ un compte. Sinon il doit
    // demander l'invitation (POST /auth/invite-requests).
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
                "cet email n'a pas de compte — seul un admin peut inviter : demande l'invitation (POST /auth/invite-requests)".into(),
            ));
        }
    }
    let base = super::base_url(&headers, &cfg);
    // App exposée (API/MCP) ? -> on rendra un LIEN vers la page d'accès,
    // jamais le token brut (ADR-0013 : un token n'est jamais exposé à un LLM).
    let exposed = site_is_exposed_app(&cfg, &user, &name).await;
    // Canaux demandés (défaut : ui seul). api/mcp => un token scopé par canal.
    let channels: Vec<String> = req
        .channels
        .clone()
        .unwrap_or_else(|| vec!["ui".to_string()]);
    for c in &channels {
        if !["ui", "api", "mcp"].contains(&c.as_str()) {
            return Err((StatusCode::BAD_REQUEST, format!("canal inconnu: {c} (ui|api|mcp)")));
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

/// URL signée (one-shot, même magie que le lien emailé) vers la page
/// /share/access : le token scopé n'y est révélé QUE par rollout.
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

/// Rollout du token scopé d'un partage app (ADR-0013) : nouvelle valeur,
/// nouvelle fin de vie, retournée UNE fois.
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

/// Révoque un grant (owner/admin). Perte d'accès immédiate.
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
    // Révoque le token scopé du partage (ADR-0013) : perte d'accès API/MCP immédiate.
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

/// Rollout SELF-SERVICE (ADR-0013) : le granté renvoie lui-même les tokens
/// scopés d'un partage api/mcp. Après consommation du lien email, plus
/// aucun magic link n'existe — le panel reste le seul endroit où un token
/// est révélé (jamais via une réponse API agent ni MCP). Portée : les
/// canaux qui lui ont été accordés (share_channels), rien de plus.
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
        .ok_or((StatusCode::FORBIDDEN, "ce compte n'a pas d'email".into()))?;
    // L'email du compte doit être granté sur ce site.
    let status = deploy::site_status(&cfg, &owner, &name)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, format!("site introuvable: {e}")))?;
    let env = cfg
        .environments
        .get(&status.environment)
        .ok_or((StatusCode::NOT_FOUND, "environnement inconnu".into()))?;
    let meta = crate::providers::vps::site_meta(env, &owner, &name)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?
        .ok_or((StatusCode::NOT_FOUND, "site introuvable".into()))?;
    if !meta
        .shares
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&email))
    {
        return Err((StatusCode::FORBIDDEN, "ce site n'est pas partagé avec vous".into()));
    }
    if !site_is_exposed_app(&cfg, &owner, &name).await {
        return Err((StatusCode::BAD_REQUEST, "ce site n'expose pas d'API/MCP".into()));
    }
    // Canaux accordés (défaut historique : ui seul) — seuls api/mcp donnent un token.
    let channels: Vec<String> = meta
        .share_channels
        .get(&email)
        .cloned()
        .unwrap_or_else(|| vec!["ui".to_string()])
        .into_iter()
        .filter(|c| c != "ui")
        .collect();
    if channels.is_empty() {
        return Err((StatusCode::FORBIDDEN, "aucun canal api/mcp ne vous a été accordé".into()));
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

/// Révoque le token scopé d'un canal (site#owner#site#email#channel).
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

/// Met à jour les CANAUX d'un grant existant sans re-partager (ADR-0013).
/// Effets de bord : mint des tokens scopés des canaux api/mcp ajoutés,
/// révocation de ceux retirés (perte d'accès immédiate), lien d'accès
/// renvoyé si l'app est exposée et qu'un canal api/mcp est présent.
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
            return Err((StatusCode::BAD_REQUEST, format!("canal inconnu: {c} (ui|api|mcp)")));
        }
    }
    // Canaux précédents (pour le diff des tokens scopés).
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

// wrappers pub pour le MCP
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
