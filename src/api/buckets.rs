//! REST: per-user S3 buckets (ADR-0011 phase 3). Storage is a
//! holdback of apps — buckets live independently of sites, the
//! access key (credentials) will come with the secrets workstream.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::Identity;
use crate::store::{AppState, BucketEntry, BucketKind};

#[derive(Deserialize)]
pub struct CreateBucketRequest {
    pub name: String,
    /// Site/app to link the bucket to (F3, ADR-0015): the per-app key
    /// only opens the buckets linked to its site.
    #[serde(default)]
    pub site: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct LinkBucketRequest {
    /// Site/app to link; null/absent = unlink (revokes the per-app key).
    #[serde(default)]
    pub site: Option<String>,
    /// #34 — moving/unlinking a bucket linked to a live app requires
    /// force:true (otherwise 409: the owning app would lose its S3).
    #[serde(default)]
    pub force: Option<bool>,
}

#[derive(Serialize)]
pub struct BucketOut {
    pub name: String,
    pub full_name: String,
    pub owner: String,
    pub created_at: i64,
    /// Max size enforced on the S3 side (MB).
    pub quota_mb: u64,
    /// Actual bucket usage (bytes), read from the store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    /// Linked site/app (F3, ADR-0015): the per-app key only opens its
    /// linked buckets. None = user master key only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
}

#[derive(Serialize)]
pub struct BucketsResponse {
    pub buckets: Vec<BucketOut>,
    /// TOTAL usage of visible buckets (bytes).
    pub used_bytes: u64,
    /// Total storage quota (max_buckets * bucket_quota_mb).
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
            } else if msg.contains("already exists") || msg.contains("invalid") {
                Err(err(StatusCode::BAD_REQUEST, msg))
            } else if msg.contains("disabled") {
                Err(err(StatusCode::NOT_FOUND, msg))
            } else {
                tracing::warn!("create_bucket: {e:#}");
                Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}

/// Links/unlinks a bucket to a site (F3, ADR-0015): that site's per-app
/// key (and only it) opens the bucket.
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
            if msg.contains("not found") || msg.contains("invalid") {
                Err(err(StatusCode::NOT_FOUND, msg))
            } else if msg.contains("is linked to the app") {
                // #34 — guardrail: actionable conflict, not a 500.
                Err(err(StatusCode::CONFLICT, msg))
            } else if msg.contains("access denied") {
                Err(err(StatusCode::FORBIDDEN, msg))
            } else {
                tracing::warn!("link_bucket: {e:#}");
                Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}

/// Buckets: their own; an admin sees ALL buckets of the instance.
/// The response embeds the actual usage of each bucket + the quota summary
/// (for the UI's "% storage" bar, as for sites).
pub(crate) async fn list_buckets(
    State(state): State<AppState>,
    identity: Identity,
) -> Json<BucketsResponse> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let scope = if identity.is_admin() { None } else { Some(identity.name.as_str()) };
    // Actual usage: one SSH pass for ALL buckets in the registry;
    // unavailable (store down) -> None per bucket, summary degraded to 0.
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

/// Deletion: their own (an admin can target another's via the
/// registry — the target is <owner>-<name>).
pub(crate) async fn delete_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Admin: the name can be another user's full <owner>-<name>.
    // E5 (#19, r1 review finding 3): lakes are a separate registry class
    // — the plain-delete lookup resolves PLAIN rows only, so a lake whose
    // site name matches a plain bucket can never shadow it.
    let (owner, short) = if identity.is_admin() {
        let cfg = state.cfg.read().expect("lock config").clone();
        match cfg
            .storage
            .buckets
            .iter()
            .find(|b| b.kind == BucketKind::Plain && (b.name == name || b.full_name == name))
        {
            Some(e) => (e.owner.clone(), e.name.clone()),
            None => return Err((StatusCode::NOT_FOUND, "bucket not found".into())),
        }
    } else {
        (identity.name.clone(), name)
    };
    match crate::storage::delete_bucket(&state, &owner, &short).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("not found") {
                Err((StatusCode::NOT_FOUND, msg))
            } else if msg.contains("access denied") {
                Err((StatusCode::FORBIDDEN, msg))
            } else {
                tracing::warn!("delete_bucket: {e:#}");
                Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()))
            }
        }
    }
}
