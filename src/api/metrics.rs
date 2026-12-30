//! Host capacity metrics and site activity (admin).

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;

use crate::authx::AdminOnly;
use crate::store::AppState;
use crate::deploy;
use crate::domain::{HostMetrics, SiteActivity};

/// Host capacity metrics (admin) — polymorphic by environment type.
pub(crate) async fn metrics_host(
    State(state): State<AppState>,
    _admin: AdminOnly,
) -> Result<Json<Vec<HostMetrics>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::host_metrics(&cfg)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Site activity: last access and visits of the day (admin).
pub(crate) async fn metrics_sites(
    State(state): State<AppState>,
    _admin: AdminOnly,
) -> Result<Json<Vec<SiteActivity>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    deploy::sites_activity(&cfg)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}
