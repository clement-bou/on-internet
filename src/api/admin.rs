//! Panel admin : configuration du miroir Git (ADR-0005) et statut de sync.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::AdminOnly;
use crate::store::{persist, AppState, Config, GitConfig};

#[derive(Serialize)]
pub struct GitAdminStatus {
    pub enabled: bool,
    pub remote: String,
    pub branch: String,
    pub workdir: String,
    pub identity_file: Option<String>,
    #[serde(flatten)]
    pub sync: crate::git::SyncStatus,
}

#[derive(Deserialize)]
pub struct GitAdminUpdate {
    pub enabled: Option<bool>,
    pub remote: Option<String>,
    pub branch: Option<String>,
    pub identity_file: Option<String>,
}

fn admin_status(cfg: &Config) -> GitAdminStatus {
    GitAdminStatus {
        enabled: cfg.git.enabled,
        remote: cfg.git.remote.clone(),
        branch: cfg.git.branch.clone(),
        workdir: cfg.git.resolved_workdir().to_string(),
        identity_file: cfg.git.identity_file.clone(),
        sync: crate::git::status(),
    }
}

pub(crate) async fn get_git(_admin: AdminOnly, State(state): State<AppState>) -> Json<GitAdminStatus> {
    let cfg = state.cfg.read().expect("lock config");
    Json(admin_status(&cfg))
}

pub(crate) async fn update_git(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<GitAdminUpdate>,
) -> Result<Json<GitAdminStatus>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let git = GitConfig {
        enabled: req.enabled.unwrap_or(cfg.git.enabled),
        remote: req.remote.unwrap_or_else(|| cfg.git.remote.clone()),
        branch: req.branch.unwrap_or_else(|| cfg.git.branch.clone()),
        identity_file: match req.identity_file {
            Some(v) if v.is_empty() => None,
            Some(v) => Some(v),
            None => cfg.git.identity_file.clone(),
        },
        ..cfg.git.clone()
    };
    cfg.git = git;
    persist(&state, cfg.clone()).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(admin_status(&cfg)))
}

pub(crate) async fn test_git(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    match crate::git::test_connection(&cfg).await {
        Ok(msg) => Ok(Json(serde_json::json!({ "ok": true, "message": msg }))),
        Err(e) => Err((StatusCode::BAD_GATEWAY, e)),
    }
}

pub(crate) async fn sync_git(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<GitAdminStatus> {
    crate::git::sync_now(&state).await;
    let cfg = state.cfg.read().expect("lock config");
    Json(admin_status(&cfg))
}
