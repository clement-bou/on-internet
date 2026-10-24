use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kube::Client;
use serde::Deserialize;

use crate::config::Config;
use crate::k8s::{self, SiteInfo, SiteStatus};

#[derive(Clone)]
pub struct AppState {
    pub kube: Client,
    pub cfg: Config,
}

#[derive(Deserialize)]
pub struct CreateSiteRequest {
    pub name: String,
    pub html: String,
}

async fn healthz() -> &'static str {
    "ok"
}

async fn create_site(
    State(state): State<AppState>,
    Json(req): Json<CreateSiteRequest>,
) -> Result<Json<SiteInfo>, (StatusCode, String)> {
    match k8s::create_site(&state.kube, &state.cfg.kubernetes, &req.name, &req.html).await {
        Ok(info) => Ok(Json(info)),
        Err(e) => match e.to_string().contains("existe déjà") {
            true => Err((StatusCode::CONFLICT, e.to_string())),
            false => Err((StatusCode::BAD_REQUEST, e.to_string())),
        },
    }
}

async fn list_sites(State(state): State<AppState>) -> Result<Json<Vec<SiteInfo>>, (StatusCode, String)> {
    k8s::list_sites(&state.kube, &state.cfg.kubernetes)
        .await
        .map(|sites| Json(sites))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn site_status(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<SiteStatus>, (StatusCode, String)> {
    k8s::site_status(&state.kube, &state.cfg.kubernetes, &name)
        .await
        .map(|s| Json(s))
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
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    k8s::delete_site(&state.kube, &state.cfg.kubernetes, &name)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/sites", post(create_site).get(list_sites))
        .route("/sites/{name}", get(site_status).delete(delete_site))
        .with_state(state)
}
