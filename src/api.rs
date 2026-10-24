use std::sync::{Arc, RwLock};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use crate::auth::{self, AdminOnly, AuthUser, Identity, ROLE_ADMIN, ROLE_USER};
use crate::config::Config;
use crate::deploy;
use crate::k8s::{SiteInfo, SiteStatus};

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<RwLock<Config>>,
    pub config_path: String,
}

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

#[derive(serde::Serialize)]
pub struct SiteHtml {
    pub html: String,
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
    pub role: Option<String>,
}

#[derive(serde::Serialize)]
pub struct Whoami {
    pub name: String,
    pub role: String,
}

#[derive(serde::Serialize)]
pub struct PublicUser {
    pub name: String,
    pub role: String,
}

#[derive(serde::Serialize)]
pub struct CreatedUser {
    pub name: String,
    pub role: String,
    pub token: String,
}

async fn healthz() -> &'static str {
    "ok"
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn whoami(identity: Identity) -> Json<Whoami> {
    Json(Whoami {
        name: identity.name,
        role: identity.role,
    })
}

async fn create_site(
    State(state): State<AppState>,
    _identity: Identity,
    Json(req): Json<CreateSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    match deploy::create_site(&cfg, req.environment.as_deref(), &req.name, &req.html).await {
        Ok(info) => Ok(Json(info)),
        Err(e) => match e.to_string().contains("existe déjà") {
            true => Err((StatusCode::CONFLICT, e.to_string())),
            false => Err((StatusCode::BAD_REQUEST, e.to_string())),
        },
    }
}

async fn list_sites(
    State(state): State<AppState>,
    _identity: Identity,
) -> Result<Json<Vec<SiteInfo>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::list_sites(&cfg)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn site_status(
    State(state): State<AppState>,
    _identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<SiteStatus>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::site_status(&cfg, &name)
        .await
        .map(Json)
        .map_err(|e| {
            if e.to_string().contains("introuvable") {
                (StatusCode::NOT_FOUND, e.to_string())
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }
        })
}

async fn update_site(
    State(state): State<AppState>,
    _identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<UpdateSiteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // Sans environment explicite, la mise à jour cible l'env où le site vit.
    deploy::update_site(&cfg, req.environment.as_deref(), &name, &req.html)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| {
            if e.to_string().contains("introuvable") {
                (StatusCode::NOT_FOUND, e.to_string())
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }
        })
}

async fn delete_site(
    State(state): State<AppState>,
    _identity: Identity,
    Path(name): Path<String>,
    axum::extract::Query(query): axum::extract::Query<SiteQuery>,
) -> Result<StatusCode, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // Suppression ciblée : l'env du site si non précisé, jamais cross-env.
    deploy::delete_site(&cfg, query.environment.as_deref(), &name)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn rename_site(
    State(state): State<AppState>,
    _identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<RenameSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::rename_site(&cfg, req.environment.as_deref(), &name, &req.new_name)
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
    _identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<SiteHtml>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::read_site_html(&cfg, &name)
        .await
        .map(|html| Json(SiteHtml { html }))
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))
}

async fn list_users(
    State(state): State<AppState>,
    _admin: AdminOnly,
) -> Json<Vec<PublicUser>> {
    let cfg = state.cfg.read().expect("lock config");
    Json(
        cfg.auth
            .users
            .iter()
            .map(|u| PublicUser {
                name: u.name.clone(),
                role: u.role.clone(),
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
        token_hash: auth::hash_token(&token),
        role: role.clone(),
    };

    let mut cfg = state.cfg.write().expect("lock config").clone();
    if cfg.auth.users.iter().any(|u| u.name == user.name) {
        return Err((StatusCode::CONFLICT, "cet utilisateur existe déjà".into()));
    }
    cfg.auth.users.push(user.clone());
    cfg.save(&state.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    *state.cfg.write().expect("lock config") = cfg;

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
        return Err((StatusCode::BAD_REQUEST, "impossible de se supprimer soi-même".into()));
    }
    let mut cfg = state.cfg.write().expect("lock config").clone();
    let before = cfg.auth.users.len();
    cfg.auth.users.retain(|u| u.name != name);
    if cfg.auth.users.len() == before {
        return Err((StatusCode::NOT_FOUND, "utilisateur introuvable".into()));
    }
    cfg.save(&state.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    *state.cfg.write().expect("lock config") = cfg;
    Ok(StatusCode::NO_CONTENT)
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/auth/whoami", get(whoami))
        .route("/mcp", post(crate::mcp::post_mcp))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{name}", axum::routing::delete(delete_user))
        .route("/sites", post(create_site).get(list_sites))
        .route("/sites/{name}", get(site_status).put(update_site).delete(delete_site))
        .route("/sites/{name}/rename", post(rename_site))
        .route("/sites/{name}/html", get(site_html))
        .with_state(state)
}
