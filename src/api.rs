use std::sync::{Arc, RwLock};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::auth::{self, AdminOnly, AuthToken, AuthUser, Identity, OptionalIdentity, ROLE_ADMIN, ROLE_USER};
use crate::config::Config;
use crate::deploy;
use crate::k8s::{SiteInfo, SiteStatus};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const I18N_JS_A: &str = include_str!("../ui/i18n-a.js");
const I18N_JS_B: &str = include_str!("../ui/i18n-b.js");
const I18N_JS_C: &str = include_str!("../ui/i18n-c.js");

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<RwLock<Config>>,
    pub config_path: String,
}

// ---------- Requêtes ----------

#[derive(Deserialize)]
pub struct CreateSiteRequest {
    pub name: String,
    pub html: String,
    pub environment: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateSiteRequest {
    pub html: String,
    pub environment: Option<String>,
}

#[derive(Deserialize)]
pub struct SiteQuery {
    pub environment: Option<String>,
}

#[derive(Deserialize)]
pub struct RenameSiteRequest {
    pub new_name: String,
    pub environment: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    /// Email ou nom d'utilisateur.
    pub login: String,
    pub password: String,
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

#[derive(Deserialize)]
pub struct CreateTokenRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub struct MaxSitesRequest {
    pub max_sites: Option<usize>,
}

#[derive(Deserialize)]
pub struct SiteAccessQuery {
    pub site: String,
}

#[derive(Deserialize)]
pub struct VisibilityRequest {
    pub public: bool,
}

// ---------- Réponses ----------

#[derive(serde::Serialize)]
pub struct Whoami {
    pub name: String,
    pub role: String,
}

#[derive(serde::Serialize)]
pub struct PublicToken {
    pub name: String,
    pub created_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

#[derive(serde::Serialize)]
pub struct PublicUser {
    pub name: String,
    pub role: String,
    pub email: Option<String>,
    pub password_set: bool,
    pub tokens: Vec<PublicToken>,
    pub max_sites: Option<usize>,
}

#[derive(serde::Serialize)]
pub struct CreatedUser {
    pub name: String,
    pub role: String,
    pub token: String,
}

#[derive(serde::Serialize)]
pub struct InviteResponse {
    pub name: String,
    pub role: String,
    pub invite_url: String,
}

#[derive(serde::Serialize)]
pub struct ResetResponse {
    pub reset_url: String,
}

#[derive(serde::Serialize)]
pub struct TokenCreated {
    pub name: String,
    pub token: String,
}

#[derive(serde::Serialize)]
pub struct SiteHtml {
    pub html: String,
}

// ---------- Helpers ----------

/// Sauvegarde la config sur disque puis remplace l'état en mémoire.
fn persist(state: &AppState, cfg: Config) -> Result<(), (StatusCode, String)> {
    cfg.save(&state.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    *state.cfg.write().expect("lock config") = cfg;
    Ok(())
}

fn secure_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// Domaine du cookie de session : partagé avec les sous-domaines des sites
/// pour que le auth_request nginx voie l'identité du visiteur.
fn cookie_domain(cfg: &Config) -> Option<String> {
    cfg.environments.values().find_map(|e| {
        e.subdomain_base
            .as_ref()
            .map(|b| b.trim_start_matches('.').to_string())
    })
}

fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let scheme = if secure_request(headers) { "https" } else { "http" };
    format!("{scheme}://{host}")
}

/// Mappe les erreurs d'accès site (404 introuvable, 403 non-propriétaire).
fn access_err(e: anyhow::Error) -> (StatusCode, String) {
    let msg = e.to_string();
    if msg.contains("introuvable") {
        (StatusCode::NOT_FOUND, msg)
    } else if msg.contains("accès refusé") {
        (StatusCode::FORBIDDEN, msg)
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

// ---------- Handlers de base ----------

async fn healthz() -> &'static str {
    "ok"
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn i18n_a() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        I18N_JS_A,
    )
}

async fn i18n_b() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        I18N_JS_B,
    )
}

async fn i18n_c() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        I18N_JS_C,
    )
}

async fn whoami(identity: Identity) -> Json<Whoami> {
    Json(Whoami {
        name: identity.name,
        role: identity.role,
    })
}

// ---------- Auth : sessions humaines + magic links ----------

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let login = req.login.trim().to_lowercase();
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| {
            u.email.as_deref().map(str::to_lowercase) == Some(login.clone())
                || u.name.to_lowercase() == login
        });
    let user = match user {
        Some(u) if u.password_hash.is_some() => u,
        _ => return Err((StatusCode::UNAUTHORIZED, "identifiants invalides".to_string())),
    };
    if !auth::verify_password(user.password_hash.as_deref().unwrap_or(""), &req.password) {
        return Err((StatusCode::UNAUTHORIZED, "identifiants invalides".to_string()));
    }
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let session = auth::sign_token(&secret, "session", &user.name, auth::SESSION_TTL_SECS);
    let secure = secure_request(&headers);
    let domain = cookie_domain(&cfg);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            auth::session_cookie(&session, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user.name.clone(),
            role: user.role.clone(),
        }),
    ))
}

async fn logout(headers: HeaderMap) -> impl IntoResponse {
    let secure = secure_request(&headers);
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, auth::clear_session_cookie(secure, None))],
    )
}

async fn set_password(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<SetPasswordRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    if req.new_password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "mot de passe trop court (8 caractères minimum)".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    if let Some(existing) = &user.password_hash {
        let ok = req
            .current_password
            .as_deref()
            .map(|c| auth::verify_password(existing, c))
            .unwrap_or(false);
        if !ok {
            return Err((
                StatusCode::FORBIDDEN,
                "mot de passe actuel incorrect".into(),
            ));
        }
    }
    user.password_hash = Some(
        auth::hash_password(&req.new_password)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Invitation : crée un user sans mot de passe et génère un magic link
/// (affiché à l'admin, remis à la main — pas de SMTP en v1).
async fn create_invite(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<InviteRequest>,
) -> Result<(StatusCode, Json<InviteResponse>), (StatusCode, String)> {
    let role = req.role.unwrap_or_else(|| ROLE_USER.to_string());
    if role != ROLE_ADMIN && role != ROLE_USER {
        return Err((StatusCode::BAD_REQUEST, format!("rôle inconnu: {role}")));
    }
    let name = req.name.trim().to_string();
    let email = req.email.trim().to_string();
    if name.is_empty() || name.len() > 40 || !email.contains('@') {
        return Err((StatusCode::BAD_REQUEST, "nom ou email invalide".into()));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if cfg.auth.users.iter().any(|u| u.name == name) {
        return Err((StatusCode::CONFLICT, "cet utilisateur existe déjà".into()));
    }
    if cfg
        .auth
        .users
        .iter()
        .any(|u| u.email.as_deref() == Some(email.as_str()))
    {
        return Err((StatusCode::CONFLICT, "cet email est déjà utilisé".into()));
    }
    cfg.auth.users.push(AuthUser {
        name: name.clone(),
        email: Some(email),
        role: role.clone(),
        password_hash: None,
        tokens: vec![],
        token_hash: None,
        reset_token_hash: None,
        max_sites: None,
    });
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let token = auth::sign_token(&secret, "invite", &name, auth::INVITE_TTL_SECS);
    persist(&state, cfg)?;
    let invite_url = format!("{}/auth/accept?token={token}", base_url(&headers));
    Ok((StatusCode::CREATED, Json(InviteResponse {
        name,
        role,
        invite_url,
    })))
}

/// Reset : magic link à usage unique (hash stocké sur le user), 1 h.
async fn create_reset(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<ResetRequest>,
) -> Result<Json<ResetResponse>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == req.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let token = auth::sign_token(&secret, "reset", &req.name, auth::RESET_TTL_SECS);
    user.reset_token_hash = Some(auth::hash_token(&token));
    persist(&state, cfg)?;
    Ok(Json(ResetResponse {
        reset_url: format!("{}/auth/accept?token={token}", base_url(&headers)),
    }))
}

/// Acceptation d'un magic link (invitation ou reset) : fixe le mot de
/// passe et ouvre une session.
async fn accept_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AcceptRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if req.password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "mot de passe trop court (8 caractères minimum)".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let (purpose, user_name) = auth::verify_token(&secret, &req.token)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "lien invalide ou expiré".into()))?;
    let role = {
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == user_name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
        match purpose.as_str() {
            "invite" => {
                if user.password_hash.is_some() {
                    return Err((
                        StatusCode::GONE,
                        "ce lien d'invitation a déjà été utilisé".into(),
                    ));
                }
            }
            "reset" => {
                let expected = user.reset_token_hash.take().unwrap_or_default();
                if expected.is_empty() || expected != auth::hash_token(&req.token) {
                    return Err((StatusCode::UNAUTHORIZED, "lien invalide ou expiré".into()));
                }
            }
            _ => return Err((StatusCode::UNAUTHORIZED, "lien invalide".into())),
        }
        user.password_hash = Some(
            auth::hash_password(&req.password)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        );
        user.role.clone()
    };
    let domain = cookie_domain(&cfg);
    persist(&state, cfg)?;
    let session = auth::sign_token(&secret, "session", &user_name, auth::SESSION_TTL_SECS);
    let secure = secure_request(&headers);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            auth::session_cookie(&session, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user_name,
            role,
        }),
    ))
}

// ---------- Sites ----------

async fn create_site(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if let Err(e) = deploy::check_quota(&cfg, &identity).await {
        return Err((StatusCode::FORBIDDEN, e.to_string()));
    }
    match deploy::create_site(
        &cfg,
        req.environment.as_deref(),
        &req.name,
        Some(&identity.name),
        &req.html,
    )
    .await
    {
        Ok(info) => Ok(Json(info)),
        Err(e) => match e.to_string().contains("existe déjà") {
            true => Err((StatusCode::CONFLICT, e.to_string())),
            false => Err((StatusCode::BAD_REQUEST, e.to_string())),
        },
    }
}

async fn list_sites(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Vec<SiteInfo>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::list_sites(&cfg)
        .await
        .map(|sites| Json(deploy::visible_sites(&identity, sites)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn site_status(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<SiteStatus>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map(Json)
        .map_err(access_err)
}

async fn update_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<UpdateSiteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map_err(access_err)?;
    if req.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    deploy::update_site(&cfg, Some(&st.environment), &name, &req.html)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn delete_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Query(query): Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map_err(access_err)?;
    if query.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    deploy::delete_site(&cfg, Some(&st.environment), &name)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn rename_site(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<RenameSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map_err(access_err)?;
    if req.environment.map_or(false, |e| e != st.environment) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("environnement invalide : le site vit sur {}", st.environment),
        ));
    }
    deploy::rename_site(&cfg, Some(&st.environment), &name, &req.new_name)
        .await
        .map(Json)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("existe déjà") {
                (StatusCode::CONFLICT, msg)
            } else if msg.contains("introuvable") {
                (StatusCode::NOT_FOUND, msg)
            } else {
                (StatusCode::BAD_REQUEST, msg)
            }
        })
}

async fn site_html(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<SiteHtml>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map_err(access_err)?;
    deploy::get_site_html(&cfg, &st.environment, &name)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("contenu introuvable: {name}")))
        .map(|html| Json(SiteHtml { html }))
}

// ---------- Users et tokens d'agents ----------

async fn list_users(State(state): State<AppState>, _admin: AdminOnly) -> Json<Vec<PublicUser>> {
    let cfg = state.cfg.read().expect("lock config");
    Json(
        cfg.auth
            .users
            .iter()
            .map(|u| PublicUser {
                name: u.name.clone(),
                role: u.role.clone(),
                email: u.email.clone(),
                password_set: u.password_hash.is_some(),
                tokens: u
                    .tokens
                    .iter()
                    .map(|t| PublicToken {
                        name: t.name.clone(),
                        created_at: t.created_at,
                        last_used_at: t.last_used_at,
                    })
                    .collect(),
                max_sites: u.max_sites,
            })
            .collect(),
    )
}

async fn create_user(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<CreatedUser>), (StatusCode, String)> {
    let role = req.role.unwrap_or_else(|| ROLE_USER.to_string());
    if role != ROLE_ADMIN && role != ROLE_USER {
        return Err((StatusCode::BAD_REQUEST, format!("rôle inconnu: {role}")));
    }
    if req.name.trim().is_empty() || req.name.len() > 40 {
        return Err((StatusCode::BAD_REQUEST, "nom d'utilisateur invalide".into()));
    }

    let token = auth::generate_token();
    let user = AuthUser {
        name: req.name.trim().to_string(),
        email: None,
        role: role.clone(),
        password_hash: None,
        tokens: vec![AuthToken {
            name: "principal".to_string(),
            token_hash: auth::hash_token(&token),
            created_at: Some(auth::now_epoch()),
            last_used_at: None,
        }],
        token_hash: None,
        reset_token_hash: None,
        max_sites: None,
    };

    let mut cfg = state.cfg.write().expect("lock config").clone();
    if cfg.auth.users.iter().any(|u| u.name == user.name) {
        return Err((StatusCode::CONFLICT, "cet utilisateur existe déjà".into()));
    }
    cfg.auth.users.push(user.clone());
    persist(&state, cfg)?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedUser {
            name: user.name,
            role: user.role,
            token,
        }),
    ))
}

async fn delete_user(
    State(state): State<AppState>,
    admin: AdminOnly,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    if name == admin.0.name {
        return Err((
            StatusCode::BAD_REQUEST,
            "impossible de se supprimer soi-même".into(),
        ));
    }
    let mut cfg = state.cfg.write().expect("lock config").clone();
    let before = cfg.auth.users.len();
    cfg.auth.users.retain(|u| u.name != name);
    if cfg.auth.users.len() == before {
        return Err((StatusCode::NOT_FOUND, "utilisateur introuvable".into()));
    }
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Liste les tokens d'un user (soi-même, ou admin pour autrui).
async fn list_tokens(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<Vec<PublicToken>>, (StatusCode, String)> {
    if identity.name != name && !identity.is_admin() {
        return Err((
            StatusCode::FORBIDDEN,
            "privilèges admin requis pour lister les tokens d'un autre utilisateur".into(),
        ));
    }
    let cfg = state.cfg.read().expect("lock config");
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    Ok(Json(
        user.tokens
            .iter()
            .map(|t| PublicToken {
                name: t.name.clone(),
                created_at: t.created_at,
                last_used_at: t.last_used_at,
            })
            .collect(),
    ))
}

/// Crée un token d'agent pour un user (soi-même, ou admin pour autrui).
async fn create_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<TokenCreated>), (StatusCode, String)> {
    if identity.name != name && !identity.is_admin() {
        return Err((
            StatusCode::FORBIDDEN,
            "privilèges admin requis pour gérer les tokens d'un autre utilisateur".into(),
        ));
    }
    let token_name = req.name.trim().to_string();
    if token_name.is_empty() || token_name.len() > 40 {
        return Err((StatusCode::BAD_REQUEST, "nom de token invalide".into()));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    if user.tokens.iter().any(|t| t.name == token_name) {
        return Err((StatusCode::CONFLICT, "ce nom de token existe déjà".into()));
    }
    let token = auth::generate_token();
    user.tokens.push(AuthToken {
        name: token_name.clone(),
        token_hash: auth::hash_token(&token),
        created_at: Some(auth::now_epoch()),
        last_used_at: None,
    });
    persist(&state, cfg)?;
    Ok((StatusCode::CREATED, Json(TokenCreated {
        name: token_name,
        token,
    })))
}

/// Révoque un token d'agent (soi-même, ou admin pour autrui).
async fn delete_token(
    State(state): State<AppState>,
    identity: Identity,
    Path((name, token_name)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    if identity.name != name && !identity.is_admin() {
        return Err((
            StatusCode::FORBIDDEN,
            "privilèges admin requis pour gérer les tokens d'un autre utilisateur".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let before = user.tokens.len();
    user.tokens.retain(|t| t.name != token_name);
    if user.tokens.len() == before {
        return Err((StatusCode::NOT_FOUND, "token introuvable".into()));
    }
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Remplace un token par une nouvelle valeur (l'ancien meurt immédiatement).
async fn rotate_token(
    State(state): State<AppState>,
    identity: Identity,
    Path((name, token_name)): Path<(String, String)>,
) -> Result<Json<TokenCreated>, (StatusCode, String)> {
    if identity.name != name && !identity.is_admin() {
        return Err((
            StatusCode::FORBIDDEN,
            "privilèges admin requis pour gérer les tokens d'un autre utilisateur".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let token = auth::generate_token();
    let tok = user
        .tokens
        .iter_mut()
        .find(|t| t.name == token_name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token introuvable".into()))?;
    tok.token_hash = auth::hash_token(&token);
    tok.created_at = Some(auth::now_epoch());
    tok.last_used_at = None;
    persist(&state, cfg)?;
    Ok(Json(TokenCreated {
        name: token_name,
        token,
    }))
}

/// Fixe le quota de sites d'un utilisateur (None = illimité).
async fn set_max_sites(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path(name): Path<String>,
    Json(req): Json<MaxSitesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    user.max_sites = req.max_sites;
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Check interne pour le auth_request nginx : le contenu du site peut-il
/// être servi à l'appelant (anonyme, session partagée ou Bearer) ?
async fn site_access(
    State(state): State<AppState>,
    OptionalIdentity(identity): OptionalIdentity,
    Query(q): Query<SiteAccessQuery>,
) -> StatusCode {
    let cfg = state.cfg.read().expect("lock config").clone();
    match deploy::site_access_allowed(&cfg, identity.as_ref(), &q.site).await {
        Ok(true) => StatusCode::OK,
        Ok(false) => StatusCode::FORBIDDEN,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Change la visibilité d'un site (owner ou admin).
async fn set_site_visibility(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<VisibilityRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let st = deploy::require_site_access(&cfg, &identity, &name)
        .await
        .map_err(access_err)?;
    deploy::set_site_visibility(&cfg, Some(&st.environment), &name, req.public)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Métriques de capacité des hôtes (admin) — polymorphes par type d'env.
async fn metrics_host(
    State(state): State<AppState>,
    _admin: AdminOnly,
) -> Result<Json<Vec<deploy::HostMetrics>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::host_metrics(&cfg)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Activité des sites : dernier accès et visites du jour (admin).
async fn metrics_sites(
    State(state): State<AppState>,
    _admin: AdminOnly,
) -> Result<Json<Vec<deploy::SiteActivity>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::sites_activity(&cfg)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/i18n-a.js", get(i18n_a))
        .route("/i18n-b.js", get(i18n_b))
        .route("/i18n-c.js", get(i18n_c))
        .route("/healthz", get(healthz))
        .route("/auth/whoami", get(whoami))
        .route("/mcp", post(crate::mcp::post_mcp))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/set-password", post(set_password))
        .route("/auth/invites", post(create_invite))
        .route("/auth/resets", post(create_reset))
        .route("/auth/accept", post(accept_invite).get(index))
        .route("/auth/site-access", get(site_access))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{name}", axum::routing::delete(delete_user))
        .route("/users/{name}/tokens", get(list_tokens).post(create_token))
        .route(
            "/users/{name}/tokens/{token_name}",
            axum::routing::delete(delete_token),
        )
        .route(
            "/users/{name}/tokens/{token_name}/rotate",
            post(rotate_token),
        )
        .route("/users/{name}/max-sites", axum::routing::put(set_max_sites))
        .route("/metrics/host", get(metrics_host))
        .route("/metrics/sites", get(metrics_sites))
        .route("/sites", post(create_site).get(list_sites))
        .route(
            "/sites/{name}",
            get(site_status).put(update_site).delete(delete_site),
        )
        .route("/sites/{name}/rename", post(rename_site))
        .route(
            "/sites/{name}/visibility",
            axum::routing::put(set_site_visibility),
        )
        .route("/sites/{name}/html", get(site_html))
        .with_state(state)
}
