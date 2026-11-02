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
    /// Site/app à laquelle lier le bucket (F3, ADR-0015) : la clé par app
    /// n'ouvre que les buckets liés à son site.
    #[serde(default)]
    pub site: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct LinkBucketRequest {
    /// Site/app à lier ; null/absent = déliaison (révoque la clé par app).
    #[serde(default)]
    pub site: Option<String>,
    /// #34 — déplacer/délier un bucket lié à une app vivante exige
    /// force:true (sinon 409 : l'app propriétaire perdrait son S3).
    #[serde(default)]
    pub force: Option<bool>,
}

#[derive(Serialize)]
pub struct BucketOut {
    pub name: String,
    pub full_name: String,
    pub owner: String,
    pub created_at: i64,
    /// Taille max appliquée côté S3 (Mo).
    pub quota_mb: u64,
    /// Usage réel du bucket (octets), lu dans le store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    /// Site/app liée (F3, ADR-0015) : la clé par app n'ouvre que ses
    /// buckets liés. None = clé maître du user uniquement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
}

#[derive(Serialize)]
pub struct BucketsResponse {
    pub buckets: Vec<BucketOut>,
    /// Usage TOTAL des buckets visibles (octets).
    pub used_bytes: u64,
    /// Quota de stockage total (max_buckets * bucket_quota_mb).
    pub quota_bytes: u64,
    pub quota_buckets: usize,
}

fn out(e: &BucketEntry, quota_mb: u64, used: Option<u64>) -> BucketOut {
    BucketOut {
        name: e.name.clone(),
        full_name: e.full_name.clone(),
        owner: e.owner.clone(),
        created_at: e.created_at,
        quota_mb,
        used_bytes: used,
        site: e.site.clone(),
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
    match crate::storage::create_bucket(&state, &identity.name, req.name.trim(), req.site.as_deref().map(str::trim).filter(|s| !s.is_empty())).await {
        Ok(e) => Ok((StatusCode::CREATED, Json(out(&e, quota, Some(0))))),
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

/// Lie/délie un bucket à un site (F3, ADR-0015) : la clé par app de ce
/// site (et elle seule) ouvre le bucket.
pub(crate) async fn link_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(req): Json<LinkBucketRequest>,
) -> Result<Json<BucketOut>, (StatusCode, String)> {
    let site = req.site.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let force = req.force.unwrap_or(false);
    match crate::storage::link_bucket_site(&state, &identity.name, name.trim(), site, force).await {
        Ok(e) => {
            let quota = state.cfg.read().expect("lock config").storage.bucket_quota_mb;
            Ok(Json(out(&e, quota, None)))
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("introuvable") || msg.contains("invalide") {
                Err(err(StatusCode::NOT_FOUND, msg))
            } else if msg.contains("est lié à l'app") {
                // #34 — garde-fou : conflit actionnable, pas un 500.
                Err(err(StatusCode::CONFLICT, msg))
            } else if msg.contains("accès refusé") {
                Err(err(StatusCode::FORBIDDEN, msg))
            } else {
                tracing::warn!("link_bucket: {e:#}");
                Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}

/// Buckets : les siens ; un admin voit TOUS les buckets de l'instance.
/// La réponse embarque l'usage réel de chaque bucket + le résumé de quota
/// (pour la barre « % stockage » de la UI, comme pour les sites).
pub(crate) async fn list_buckets(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<BucketsResponse> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let scope = if identity.is_admin() { None } else { Some(identity.name.as_str()) };
    // Usage réel : une passe SSH pour TOUS les buckets du registre ;
    // indisponible (store down) -> None par bucket, résumé dégradé à 0.
    let usage = crate::storage::buckets_usage(&cfg).await.unwrap_or_default();
    let buckets = crate::storage::list_buckets(&cfg, scope)
        .iter()
        .map(|e| {
            let used = usage.get(&e.full_name).copied();
            out(e, cfg.storage.bucket_quota_mb, used)
        })
        .collect::<Vec<_>>();
    let used_total = buckets.iter().map(|b| b.used_bytes.unwrap_or(0)).sum();
    Json(BucketsResponse {
        buckets,
        used_bytes: used_total,
        quota_bytes: crate::storage::user_storage_quota(&cfg),
        quota_buckets: cfg.storage.max_buckets_per_user,
    })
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
