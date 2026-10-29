//! REST : buckets S3 par user (ADR-0011 phase 3). Le stockage est un
//! holdback des apps — les buckets vivent indépendamment des sites, la
//! clé d'accès (credentials) viendra avec le chantier secrets.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::Identity;
use crate::store::{AppState, BucketEntry};

#[derive(Deserialize)]
pub struct CreateBucketRequest {
    pub name: String,
}

#[derive(Serialize)]
pub struct BucketOut {
    pub name: String,
    pub full_name: String,
    pub owner: String,
    pub created_at: i64,
    /// Taille max appliquée côté S3 (Mo).
    pub quota_mb: u64,
}

fn out(e: &BucketEntry, quota_mb: u64) -> BucketOut {
    BucketOut {
        name: e.name.clone(),
        full_name: e.full_name.clone(),
        owner: e.owner.clone(),
        created_at: e.created_at,
        quota_mb,
    }
}

fn err(status: StatusCode, msg: String) -> (StatusCode, String) {
    (status, msg)
}

pub(crate) async fn create_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateBucketRequest>,
) -> Result<(StatusCode, Json<BucketOut>), (StatusCode, String)> {
    let quota = state.cfg.read().expect("lock config").storage.bucket_quota_mb;
    match crate::storage::create_bucket(&state, &identity.name, req.name.trim()).await {
        Ok(e) => Ok((StatusCode::CREATED, Json(out(&e, quota)))),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("quota") {
                Err(err(StatusCode::TOO_MANY_REQUESTS, msg))
            } else if msg.contains("existe déjà") || msg.contains("invalide") {
                Err(err(StatusCode::BAD_REQUEST, msg))
            } else if msg.contains("désactivé") {
                Err(err(StatusCode::NOT_FOUND, msg))
            } else {
                tracing::warn!("create_bucket: {e:#}");
                Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}

/// Buckets : les siens ; un admin voit TOUS les buckets de l'instance.
pub(crate) async fn list_buckets(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<Vec<BucketOut>> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let scope = if identity.is_admin() { None } else { Some(identity.name.as_str()) };
    Json(
        crate::storage::list_buckets(&cfg, scope)
            .iter()
            .map(|e| out(e, cfg.storage.bucket_quota_mb))
            .collect(),
    )
}

/// Suppression : le sien (un admin peut viser celui d'un autre via le
/// registre — la cible est <owner>-<name>).
pub(crate) async fn delete_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Admin : le nom peut être le nom complet <owner>-<name> d'autrui.
    let (owner, short) = if identity.is_admin() {
        let cfg = state.cfg.read().expect("lock config").clone();
        match cfg.storage.buckets.iter().find(|b| b.name == name || b.full_name == name) {
            Some(e) => (e.owner.clone(), e.name.clone()),
            None => return Err((StatusCode::NOT_FOUND, "bucket introuvable".into())),
        }
    } else {
        (identity.name.clone(), name)
    };
    match crate::storage::delete_bucket(&state, &owner, &short).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("introuvable") {
                Err((StatusCode::NOT_FOUND, msg))
            } else if msg.contains("accès refusé") {
                Err((StatusCode::FORBIDDEN, msg))
            } else {
                tracing::warn!("delete_bucket: {e:#}");
                Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}
