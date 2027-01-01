//! Admin panel: Git mirror configuration (ADR-0005) and sync status.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::{AdminOnly, Identity};
use crate::store::{AppState, Config, GitConfig};

// ---------- Host field validation (MEDIUM-8) ----------
// These fields are admin-editable and end up interpolated into
// shell commands (VPS provider: ssh, mkdir, nginx) or in GIT_SSH_COMMAND.
// Strict charset, no `..`, no spaces, no shell metacharacters.

/// Absolute file/dir path: `/` + `[A-Za-z0-9/_.-]`, without `..`.
fn validate_path(field: &str, value: &str) -> Result<(), (StatusCode, String)> {
    let bad = anyhow::anyhow!("{field} invalid (absolute path expected, characters [A-Za-z0-9/_.-] only)");
    if !value.starts_with('/') {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    if value.split('/').any(|seg| seg == "..") {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-'))
    {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    Ok(())
}

/// SSH host: hostname or IP (with optional `:` port).
fn validate_host(value: &str) -> Result<(), (StatusCode, String)> {
    let bad = "host invalid (hostname or IP, characters [A-Za-z0-9.-:] only)";
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    Ok(())
}

/// SSH user: Unix login charset.
fn validate_user(value: &str) -> Result<(), (StatusCode, String)> {
    let bad = "user invalid (characters [A-Za-z0-9._-] only)";
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    Ok(())
}

/// Kubeconfig context: simple identifier.
fn validate_context(value: &str) -> Result<(), (StatusCode, String)> {
    let bad = "context invalid (characters [A-Za-z0-9._-] only)";
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err((StatusCode::BAD_REQUEST, bad.to_string()));
    }
    Ok(())
}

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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    if let Some(remote) = &req.remote {
        crate::git::validate_remote(remote)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    if let Some(key) = &req.identity_file {
        validate_path("identity_file", key)?;
    }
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
    let old_git = cfg.git.clone();
    cfg.git = git;
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| c.git = old_git.clone()) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    let out = admin_status(&cfg);
    drop(cfg);
    Ok(Json(out))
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

// ---------- SMTP (magic link delivery) ----------

#[derive(Serialize)]
pub struct SmtpAdminStatus {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub encryption: String,
    pub username: String,
    /// Never returned — write-only.
    pub password_set: bool,
    pub from: String,
}

fn smtp_status(cfg: &Config) -> SmtpAdminStatus {
    SmtpAdminStatus {
        enabled: cfg.smtp.enabled,
        host: cfg.smtp.host.clone(),
        port: cfg.smtp.port,
        encryption: cfg.smtp.encryption.clone(),
        username: cfg.smtp.username.clone(),
        password_set: !cfg.smtp.password.is_empty(),
        from: cfg.smtp.from.clone(),
    }
}

pub(crate) async fn get_smtp(_admin: AdminOnly, State(state): State<AppState>) -> Json<SmtpAdminStatus> {
    let cfg = state.cfg.read().expect("lock config");
    Json(smtp_status(&cfg))
}

#[derive(Deserialize)]
pub struct SmtpAdminUpdate {
    pub enabled: Option<bool>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub encryption: Option<String>,
    pub username: Option<String>,
    /// Empty = keep the current password.
    #[serde(default)]
    pub password: Option<String>,
    pub from: Option<String>,
    /// The ADMIN's password (SEC-88): reset mails leave through this server.
    #[serde(default)]
    pub step_up: super::auth_routes::StepUp,
}

pub(crate) async fn update_smtp(
    admin: AdminOnly,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SmtpAdminUpdate>,
) -> Result<Json<SmtpAdminStatus>, (StatusCode, String)> {
    super::auth_routes::require_step_up(&state, &headers, &admin.0.name, &req.step_up, true)?;
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    if let Some(enc) = &req.encryption {
        if enc != "starttls" && enc != "tls" {
            return Err((StatusCode::BAD_REQUEST, "encryption: starttls or tls".to_string()));
        }
    }
    let password = match req.password.as_deref() {
        Some("") | None => cfg.smtp.password.clone(),
        Some(p) => p.to_string(),
    };
    // PR #69 round-2 (N1): snapshot BEFORE the mutation; a failed disk write
    // reverts the live change too.
    let old_smtp = cfg.smtp.clone();
    cfg.smtp = crate::store::SmtpConfig {
        enabled: req.enabled.unwrap_or(cfg.smtp.enabled),
        host: req.host.unwrap_or_else(|| cfg.smtp.host.clone()),
        port: req.port.unwrap_or(cfg.smtp.port),
        encryption: req.encryption.unwrap_or_else(|| cfg.smtp.encryption.clone()),
        username: req.username.unwrap_or_else(|| cfg.smtp.username.clone()),
        password,
        from: req.from.unwrap_or_else(|| cfg.smtp.from.clone()),
    };
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| c.smtp = old_smtp.clone()) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    let out = smtp_status(&cfg);
    drop(cfg);
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct SmtpTestRequest {
    pub to: String,
}

pub(crate) async fn test_smtp(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<SmtpTestRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let body = format!(
        "This is a test email from on-internet.\n\nIf you read this, SMTP delivery works.\n"
    );
    match crate::mail::send(&cfg, &req.to, "on-internet SMTP test", &body).await {
        Ok(()) => Ok(Json(serde_json::json!({ "ok": true, "sent_to": req.to }))),
        // M6: the SMTP detail (server responses) is logged, not returned.
        Err(e) => {
            tracing::warn!("smtp_test: {e:#}");
            Err((StatusCode::BAD_GATEWAY, "SMTP send failed".to_string()))
        }
    }
}

// ---------- Environments (host setup) ----------

#[derive(Serialize)]
pub struct EnvAdmin {
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub host: String,
    pub user: String,
    pub webroot: String,
    pub identity_file: Option<String>,
    pub path_base: Option<String>,
    pub subdomain_base: Option<String>,
    pub kubeconfig: Option<String>,
    pub context: Option<String>,
    pub max_sites_per_host: Option<usize>,
    pub min_free_disk_mb: Option<u64>,
}

fn env_admin(name: &str, e: &crate::store::Environment) -> EnvAdmin {
    EnvAdmin {
        name: name.to_string(),
        type_: e.type_.clone(),
        host: e.host.clone(),
        user: e.user.clone(),
        webroot: e.webroot.clone(),
        identity_file: e.identity_file.clone(),
        path_base: e.path_base.clone(),
        subdomain_base: e.subdomain_base.clone(),
        kubeconfig: e.kubeconfig.clone(),
        context: e.context.clone(),
        max_sites_per_host: e.max_sites_per_host,
        min_free_disk_mb: e.min_free_disk_mb,
    }
}

pub(crate) async fn get_environments(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<Vec<EnvAdmin>> {
    let cfg = state.cfg.read().expect("lock config");
    Json(
        cfg.environments
            .iter()
            .map(|(n, e)| env_admin(n, e))
            .collect(),
    )
}

#[derive(Deserialize)]
pub struct EnvAdminUpdate {
    pub host: Option<String>,
    pub user: Option<String>,
    pub webroot: Option<String>,
    /// Some("") = clear the field, None = keep.
    pub identity_file: Option<String>,
    pub path_base: Option<String>,
    pub subdomain_base: Option<String>,
    pub kubeconfig: Option<String>,
    pub context: Option<String>,
    pub max_sites_per_host: Option<usize>,
    pub min_free_disk_mb: Option<u64>,
    /// The ADMIN's password (SEC-88): deploys deliver secrets to this host.
    #[serde(default)]
    pub step_up: super::auth_routes::StepUp,
}

fn upd_opt_field(field: &mut Option<String>, value: Option<String>) {
    match value {
        Some(v) if v.is_empty() => *field = None,
        Some(v) => *field = Some(v),
        None => {}
    }
}

pub(crate) async fn update_environment(
    admin: AdminOnly,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<EnvAdminUpdate>,
) -> Result<Json<EnvAdmin>, (StatusCode, String)> {
    super::auth_routes::require_step_up(&state, &headers, &admin.0.name, &req.step_up, true)?;
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    // PR #69 round-2 (N1): snapshot BEFORE the mutation; a failed disk write
    // reverts the live change too.
    let old_env = cfg.environments.get(&name).cloned();
    let env = cfg
        .environments
        .get_mut(&name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "environment not found".to_string()))?;
    // The type does not change from the UI: it defines the nature of the env.
    if let Some(host) = &req.host {
        validate_host(host)?;
        env.host = host.clone();
    }
    if let Some(user) = &req.user {
        validate_user(user)?;
        env.user = user.clone();
    }
    if let Some(webroot) = &req.webroot {
        validate_path("webroot", webroot)?;
        env.webroot = webroot.clone();
    }
    if let Some(key) = &req.identity_file {
        validate_path("identity_file", key)?;
    }
    upd_opt_field(&mut env.identity_file, req.identity_file.clone());
    upd_opt_field(&mut env.path_base, req.path_base.clone());
    upd_opt_field(&mut env.subdomain_base, req.subdomain_base.clone());
    if let Some(kubeconfig) = &req.kubeconfig {
        validate_path("kubeconfig", kubeconfig)?;
    }
    upd_opt_field(&mut env.kubeconfig, req.kubeconfig.clone());
    if let Some(context) = &req.context {
        validate_context(context)?;
    }
    upd_opt_field(&mut env.context, req.context.clone());
    if req.max_sites_per_host.is_some() {
        env.max_sites_per_host = req.max_sites_per_host;
    }
    if req.min_free_disk_mb.is_some() {
        env.min_free_disk_mb = req.min_free_disk_mb;
    }
    let out = env_admin(&name, env);
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(old) = &old_env {
            c.environments.insert(name.clone(), old.clone());
        }
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    drop(cfg);
    Ok(Json(out))
}

// ---------- Quota profiles (ADR-0012) ----------

/// Lists the profiles + number of attached users.
pub(crate) async fn list_profiles(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let profiles: Vec<serde_json::Value> = cfg
        .auth
        .profiles
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "max_sites_static": p.max_sites_static,
                "max_apps": p.max_apps,
                "storage_mb": p.storage_mb,
                "max_secrets": p.max_secrets,
                "is_default": p.name == cfg.auth.default_profile,
                "users": cfg.auth.users.iter().filter(|u| u.profile.as_deref() == Some(p.name.as_str())).count(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "profiles": profiles,
        "default_profile": cfg.auth.default_profile,
    }))
}

#[derive(Deserialize)]
pub struct ProfileRequest {
    pub name: Option<String>,
    pub max_sites_static: Option<usize>,
    pub max_apps: Option<usize>,
    pub storage_mb: Option<u64>,
    /// E5 (#28): secrets quota per user (ADR-0024 §7).
    pub max_secrets: Option<usize>,
}

fn validate_profile_name(name: &str) -> Result<(), (StatusCode, String)> {
    crate::domain::validate_username(name).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

pub(crate) async fn create_profile(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<ProfileRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let name = req.name.unwrap_or_default();
    validate_profile_name(&name)?;
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    if cfg.auth.profile_of(&name).is_some() {
        return Err((StatusCode::CONFLICT, "this profile already exists".into()));
    }
    cfg.auth.profiles.push(crate::store::Profile {
        name: name.clone(),
        max_sites_static: req.max_sites_static,
        max_apps: req.max_apps,
        storage_mb: req.storage_mb,
        max_secrets: req.max_secrets,
    });
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        c.auth.profiles.retain(|p| p.name != name);
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    drop(cfg);
    Ok(Json(serde_json::json!({ "created": name })))
}

pub(crate) async fn update_profile(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<ProfileRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // r3 (bug review MED, ac240): the usage snapshot is read BEFORE the
    // write lock — the re-clamp plan never cuts below current usage.
    let usage = crate::storage::lake_usage_snapshot(&state).await;
    let (answer, plans) = update_profile_locked(&state, name, req, &usage)?;
    crate::storage::apply_lake_quotas(&state, &plans).await;
    Ok(answer)
}

/// The locked part of `update_profile`: no `.await` while the std write
/// guard lives (an async handler holding it would not be `Send`). Returns
/// the answer and the Garage re-clamp plan (ac240) to apply after.
#[allow(clippy::type_complexity)]
fn update_profile_locked(
    state: &AppState,
    name: String,
    req: ProfileRequest,
    usage: &std::collections::BTreeMap<String, u64>,
) -> Result<(Json<serde_json::Value>, Vec<(String, u64)>), (StatusCode, String)> {
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    let p = cfg
        .auth
        .profiles
        .iter_mut()
        .find(|p| p.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "profile not found".to_string()))?;
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    let old = (
        p.max_sites_static,
        p.max_apps,
        p.storage_mb,
        p.max_secrets,
    );
    if let Some(m) = req.max_sites_static {
        p.max_sites_static = Some(m);
    }
    if let Some(m) = req.max_apps {
        p.max_apps = Some(m);
    }
    if let Some(m) = req.storage_mb {
        p.storage_mb = Some(m);
    }
    if let Some(m) = req.max_secrets {
        p.max_secrets = Some(m);
    }
    let new_storage_mb = p.storage_mb;
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(p) = c.auth.profiles.iter_mut().find(|p| p.name == name) {
            p.max_sites_static = old.0;
            p.max_apps = old.1;
            p.storage_mb = old.2;
            p.max_secrets = old.3;
        }
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    // ac240 (r2 reviews): a storage_mb change re-clamps every lake of the
    // profile's users — the registry caps update under the SAME write lock
    // (persist-or-revert), the Garage set-quotas run after the guard is
    // dropped (no await under a std lock). r3 (bug review HIGH): the users
    // are selected by their EFFECTIVE profile (profile_for_user's
    // resolution — a `profile: null` user on the default profile is
    // re-clamped too, exactly the case ac240 exists for). The caps never
    // cut below current usage (the snapshot read before the lock).
    let mut plans: Vec<(String, u64)> = Vec::new();
    if new_storage_mb != old.2 {
        let users: Vec<String> = cfg
            .auth
            .users
            .iter()
            .filter(|u| cfg.auth.user_effective_profile_is(u, name.as_str()))
            .map(|u| u.name.clone())
            .collect();
        for user in &users {
            plans.extend(crate::storage::reclamp_lakes_under_lock(&state, &mut cfg, user, usage));
        }
    }
    drop(cfg);
    Ok((Json(serde_json::json!({ "updated": name })), plans))
}

pub(crate) async fn delete_profile(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    if name == cfg.auth.default_profile {
        return Err((
            StatusCode::BAD_REQUEST,
            "cannot delete the default profile".into(),
        ));
    }
    let in_use = cfg
        .auth
        .users
        .iter()
        .any(|u| u.profile.as_deref() == Some(name.as_str()));
    if in_use {
        return Err((
            StatusCode::CONFLICT,
            "users still use this profile — reassign them first".into(),
        ));
    }
    let removed = cfg.auth.profiles.iter().find(|p| p.name == name).cloned();
    if removed.is_none() {
        return Err((StatusCode::NOT_FOUND, "profile not found".into()));
    }
    cfg.auth.profiles.retain(|p| p.name != name);
    // PR #69 round-2 (N1): a failed disk write reverts the live change too
    // (the EXACT removed profile comes back — count and fields preserved).
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(p) = removed.clone() {
            c.auth.profiles.push(p);
        }
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    drop(cfg);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct SetProfileRequest {
    /// Profile name, or null to fall back to the default profile.
    pub profile: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct SetRoleRequest {
    pub role: String,
}

/// Change a user's role (admin <-> user). Guard: the last remaining admin
/// cannot lose the admin role.
/// PR #69 review fixes: this handler takes Identity (NOT AdminOnly) and does
/// the admin check itself so DENIED attempts are auditable here — the
/// AdminOnly extractor would 403 in `authx.rs` before any handler code runs
/// (F3/F5). R1: the whole critical section (guard + update + persist) holds
/// the WRITE lock — no read-clone/persist window, two parallel demotions can
/// no longer both pass the last-admin check (and no self-service
/// clone-based persist can resurrect `role: admin`). F2: the audit line is
/// emitted only AFTER a successful persist.
pub(crate) async fn set_user_role(
    identity: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<SetRoleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    // R7-L (PR #69 review): audit fields are charset-defanged defensively —
    // actor/target are captured through the audit path even if a future
    // caller skips validation upstream.
    let actor = audit_field(&identity.name);
    let target = audit_field(&name);
    if !identity.is_admin() {
        let at = crate::authx::now_epoch();
        tracing::info!(
            "[audit] role_change_denied actor={} target={} reason=non_admin at={}",
            actor, target, at
        );
        // E3-S4 (#68): same event into the queryable ring (GET /admin/audit).
        crate::audit::record(&state, crate::audit::event(at, "role_change_denied", &actor, &target, Some("non_admin"), None, None, None));
        return Err((StatusCode::FORBIDDEN, "admin privileges required".into()));
    }
    if !["user", "admin"].contains(&req.role.as_str()) {
        let at = crate::authx::now_epoch();
        tracing::info!(
            "[audit] role_change_denied actor={} target={} reason=invalid_role at={}",
            actor, target, at
        );
        crate::audit::record(&state, crate::audit::event(at, "role_change_denied", &actor, &target, Some("invalid_role"), None, None, None));
        return Err((StatusCode::BAD_REQUEST, "invalid role (user|admin)".into()));
    }
    let mut cfg = state.cfg.write().expect("lock config");
    let admins = cfg.auth.users.iter().filter(|u| u.role == "admin").count();
    if let Some(u) = cfg.auth.users.iter_mut().find(|u| u.name == name) {
        if u.role == "admin" && req.role == "user" && admins <= 1 {
            let at = crate::authx::now_epoch();
            drop(cfg);
            tracing::info!(
                "[audit] role_change_denied actor={} target={} reason=last_admin at={}",
                actor, target, at
            );
            crate::audit::record(&state, crate::audit::event(at, "role_change_denied", &actor, &target, Some("last_admin"), None, None, None));
            return Err((StatusCode::CONFLICT, "last admin — cannot remove the admin role".into()));
        }
        let old = u.role.clone();
        u.role = req.role.clone();
        // N1 (PR #69 round 2): on a failed disk write the live change is
        // rolled back too (memory == disk) — via the shared helper.
        if let Err(m) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
                u.role = old.clone();
            }
        }) {
            drop(cfg);
            return Err((StatusCode::INTERNAL_SERVER_ERROR, m));
        }
        drop(cfg);
        // F2 (PR #69 review): audit only after a successful persist.
        // E3-S3 (#68) who/what/when; the queryable audit-log UI is E3-S4.
        let at = crate::authx::now_epoch();
        let old_d = audit_field(&old);
        let new_d = audit_field(&req.role);
        tracing::info!(
            "[audit] role_change actor={} target={} old={} new={} at={}",
            actor, target, old_d, new_d, at
        );
        crate::audit::record(&state, crate::audit::event(at, "role_change", &actor, &target, None, Some(&old_d), Some(&new_d), None));
        Ok(StatusCode::NO_CONTENT)
    } else {
        let at = crate::authx::now_epoch();
        drop(cfg);
        tracing::info!(
            "[audit] role_change_denied actor={} target={} reason=unknown_user at={}",
            actor, target, at
        );
        crate::audit::record(&state, crate::audit::event(at, "role_change_denied", &actor, &target, Some("unknown_user"), None, None, None));
        Err((StatusCode::NOT_FOUND, "user not found".into()))
    }
}

/// R7-L (PR #69 review): defense in depth — keep only printable ASCII in the
/// audit fields, so a hostile value can never smuggle log-forging payloads.
/// pub(crate) so the MCP dispatch site (mcp.rs) audits its refusals in the
/// same format (M3, PR #69 round 2).
pub(crate) fn audit_field(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

// ---------- E3-S4 (#68): queryable audit log ----------

#[derive(Deserialize)]
pub struct AuditQuery {
    /// Exact event-type filter, e.g. role_change / role_change_denied.
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub page_size: Option<usize>,
}

#[derive(Serialize)]
pub struct AuditPage {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub events: Vec<crate::audit::AuditEvent>,
}

/// Read-only audit view (E3-S4): parsed events from the in-process ring,
/// newest first, exact type filter, 1-based pagination clamped to [1, 100].
/// NEVER exposes the raw log file — only the parsed, defanged fields.
pub(crate) async fn list_audit(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> Json<AuditPage> {
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 100);
    let (events, total) = state.audit.list(q.r#type.as_deref(), page, page_size);
    Json(AuditPage {
        total,
        page,
        page_size,
        events,
    })
}

pub(crate) async fn set_user_profile(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<SetProfileRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    // r3 (bug review MED, ac240): usage snapshot BEFORE the write lock.
    let usage = crate::storage::lake_usage_snapshot(&state).await;
    let reclamp = set_user_profile_locked(&state, name, req, &usage)?;
    crate::storage::apply_lake_quotas(&state, &reclamp).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The locked part of `set_user_profile` (see `update_profile_locked`).
fn set_user_profile_locked(
    state: &AppState,
    name: String,
    req: SetProfileRequest,
    usage: &std::collections::BTreeMap<String, u64>,
) -> Result<Vec<(String, u64)>, (StatusCode, String)> {
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and the
    // disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    if let Some(p) = &req.profile {
        if cfg.auth.profile_of(p).is_none() {
            return Err((StatusCode::BAD_REQUEST, "unknown profile".into()));
        }
    }
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
    let old_profile = user.profile.clone();
    user.profile = req.profile;
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            u.profile = old_profile.clone();
        }
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    // ac240 (r2 reviews): the user's new box re-clamps their lakes —
    // registry caps under the SAME write lock (persist-or-revert), the
    // Garage set-quotas run after the guard is dropped. r3: the caps never
    // cut below current usage (the snapshot read before the lock).
    let reclamp = crate::storage::reclamp_lakes_under_lock(&state, &mut cfg, name.as_str(), usage);
    drop(cfg);
    Ok(reclamp)
}

// ---------- E3-S5 (#68): storage & limits settings (admin Settings page) ----------

/// Non-secret view of the storage settings — NEVER includes `user_keys` /
/// `app_keys` / `secret_key`: secret material stays server-side (same class
/// as the session secret).
#[derive(Serialize)]
pub struct StorageAdminStatus {
    pub backend: String,
    pub enabled: bool,
    pub garage_config: Option<String>,
    pub garage_bin: String,
    pub max_buckets_per_user: usize,
    pub bucket_quota_mb: u64,
    pub app_s3_endpoint: String,
}

fn storage_status(cfg: &Config) -> StorageAdminStatus {
    StorageAdminStatus {
        backend: cfg.storage.backend.clone(),
        enabled: cfg.storage.garage_config.is_some(),
        garage_config: cfg.storage.garage_config.clone(),
        garage_bin: cfg.storage.garage_bin.clone(),
        max_buckets_per_user: cfg.storage.max_buckets_per_user,
        bucket_quota_mb: cfg.storage.bucket_quota_mb,
        app_s3_endpoint: cfg.storage.app_s3_endpoint.clone(),
    }
}

/// Read-only non-secret status — shared by the REST handler and the MCP
/// `get_storage_settings` dispatch (UI == MCP parity, same code path).
pub(crate) fn storage_status_of(state: &AppState) -> StorageAdminStatus {
    let cfg = state.cfg.read().expect("lock config");
    storage_status(&cfg)
}

pub(crate) async fn get_storage(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<StorageAdminStatus> {
    Json(storage_status_of(&state))
}

#[derive(Deserialize)]
pub struct StorageAdminUpdate {
    /// Path of garage.toml on the default VPS; Some("") DISABLES storage.
    pub garage_config: Option<String>,
    pub garage_bin: Option<String>,
    pub max_buckets_per_user: Option<usize>,
    pub bucket_quota_mb: Option<u64>,
}

/// Compact snapshot of the editable storage fields, for the audit old/new.
fn storage_snapshot(s: &crate::store::StorageConfig) -> String {
    format!(
        "garage_config={};garage_bin={};max_buckets_per_user={};bucket_quota_mb={}",
        s.garage_config.as_deref().unwrap_or(""),
        s.garage_bin,
        s.max_buckets_per_user,
        s.bucket_quota_mb
    )
}

/// Absolute-path charset check (same rule as validate_path above, English
/// error for this endpoint).
fn validate_abs_path(field: &str, value: &str) -> Result<(), (StatusCode, String)> {
    if !value.starts_with('/')
        || value.split('/').any(|seg| seg == "..")
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-'))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{field}: absolute path expected ([A-Za-z0-9/_.-], no ..)"),
        ));
    }
    Ok(())
}

/// Core of PUT /admin/storage — called by BOTH the REST handler and the MCP
/// `set_storage_settings` dispatch (UI == MCP parity, same code path).
/// R1/N1 (PR #69 pattern): the whole validation+update+persist critical
/// section holds the cfg WRITE lock; a failed disk write reverts the
/// in-memory change (memory == disk). F2: the audit line is emitted only
/// AFTER a successful persist, and recorded in the E3-S4 audit ring.
pub(crate) fn apply_storage_update(
    state: &AppState,
    actor: &str,
    req: StorageAdminUpdate,
) -> Result<StorageAdminStatus, (StatusCode, String)> {
    let mut cfg = state.cfg.write().expect("lock config");
    if let Some(gb) = req.garage_bin.as_deref().map(str::trim) {
        validate_abs_path("garage_bin", gb)?;
    }
    if let Some(gc) = req.garage_config.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_abs_path("garage_config", gc)?;
    }
    if let Some(m) = req.max_buckets_per_user {
        if m < 1 {
            return Err((StatusCode::BAD_REQUEST, "max_buckets_per_user must be >= 1".to_string()));
        }
    }
    if let Some(q) = req.bucket_quota_mb {
        if q < 1 {
            return Err((StatusCode::BAD_REQUEST, "bucket_quota_mb must be >= 1".to_string()));
        }
    }
    let old = storage_snapshot(&cfg.storage);
    let old_storage = cfg.storage.clone();
    if let Some(gc) = req.garage_config {
        let t = gc.trim();
        cfg.storage.garage_config = if t.is_empty() { None } else { Some(t.to_string()) };
    }
    if let Some(gb) = req.garage_bin {
        cfg.storage.garage_bin = gb.trim().to_string();
    }
    if let Some(m) = req.max_buckets_per_user {
        cfg.storage.max_buckets_per_user = m;
    }
    if let Some(q) = req.bucket_quota_mb {
        cfg.storage.bucket_quota_mb = q;
    }
    if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
        c.storage = old_storage.clone();
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    let new = storage_snapshot(&cfg.storage);
    let out = storage_status(&cfg);
    drop(cfg);
    // F2: audit only after a successful persist; E3-S4 ring record so the
    // change is queryable via GET /admin/audit?type=storage_settings.
    let at = crate::authx::now_epoch();
    let actor_d = audit_field(actor);
    let old_d = audit_field(&old);
    let new_d = audit_field(&new);
    tracing::info!(
        "[audit] storage_settings actor={} target=storage old={} new={} at={}",
        actor_d, old_d, new_d, at
    );
    crate::audit::record(
        state,
        crate::audit::event(at, "storage_settings", &actor_d, "storage", None, Some(&old_d), Some(&new_d), None),
    );
    Ok(out)
}

pub(crate) async fn update_storage(
    admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<StorageAdminUpdate>,
) -> Result<Json<StorageAdminStatus>, (StatusCode, String)> {
    let out = apply_storage_update(&state, &admin.0.name, req)?;
    Ok(Json(out))
}

// ---------- E4 (#17): backups — status, manual run, settings ----------

/// Non-secret backup status for GET /admin/backups (config fields overlaid
/// from the live config by backup::status).
pub(crate) async fn get_backups(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<crate::backup::BackupStatus> {
    let cfg = state.cfg.read().expect("lock config").clone();
    Json(crate::backup::status(&cfg))
}

/// POST /admin/backups/snapshot — run the snapshot job NOW (same serialized
/// path as the nightly task). 200 with the status on success, 502 when the
/// job failed (the failure is also in the status ring + audited + alerted),
/// 400 when backups are disabled.
pub(crate) async fn run_backup(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Result<Json<crate::backup::BackupStatus>, (StatusCode, String)> {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !cfg.backup.enabled {
            return Err((
                StatusCode::BAD_REQUEST,
                "backups disabled (backup.enabled=false)".to_string(),
            ));
        }
    }
    let st = crate::backup::run_snapshot(&state).await;
    if st.last_result == "ok" {
        Ok(Json(st))
    } else {
        Err((
            StatusCode::BAD_GATEWAY,
            st.last_error.unwrap_or_else(|| "backup snapshot failed".to_string()),
        ))
    }
}

#[derive(Deserialize)]
pub struct BackupAdminUpdate {
    pub enabled: Option<bool>,
    /// Directory on the default VPS holding snapshots/<id>/.
    pub snapshot_dir: Option<String>,
    /// Garage data dir on the default VPS (writes storage.garage_data_dir).
    pub garage_data_dir: Option<String>,
    pub retention_days: Option<u64>,
    pub min_free_disk_mb: Option<u64>,
    /// UTC hour of the nightly run, 0-23.
    pub hour_utc: Option<u64>,
}

/// Compact snapshot of the editable backup fields, for the audit old/new.
fn backup_snapshot_of(cfg: &Config) -> String {
    format!(
        "enabled={};snapshot_dir={};data_dir={};retention_days={};min_free_disk_mb={};hour_utc={}",
        cfg.backup.enabled,
        cfg.backup.snapshot_dir,
        cfg.storage.resolved_garage_data_dir(),
        cfg.backup.retention_days,
        cfg.backup.min_free_disk_mb,
        cfg.backup.hour_utc
    )
}

/// PUT /admin/backups — edit the backup section (persisted to config.yaml,
/// the canonical home of the retention window per the E4 spec). R1/N1: the
/// whole validation+update+persist runs under the cfg WRITE lock; a failed
/// disk write reverts the live change. F2: audit only after a successful
/// persist, recorded in the E3-S4 ring.
pub(crate) async fn update_backups(
    admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<BackupAdminUpdate>,
) -> Result<Json<crate::backup::BackupStatus>, (StatusCode, String)> {
    let mut cfg = state.cfg.write().expect("lock config");
    if let Some(d) = req.snapshot_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        crate::backup::validate_abs_path("snapshot_dir", d).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        // MED-2 (round-1 review, ADR-0011): never inside the git mirror
        // workdir — `git add -A` would push bucket data to the remote.
        crate::backup::ensure_outside_workdir(&cfg, "snapshot_dir", d).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    if let Some(d) = req.garage_data_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        crate::backup::validate_abs_path("garage_data_dir", d).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        crate::backup::ensure_outside_workdir(&cfg, "garage_data_dir", d).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    if let Some(h) = req.hour_utc {
        if h > 23 {
            return Err((StatusCode::BAD_REQUEST, "hour_utc must be 0-23".to_string()));
        }
    }
    let old = backup_snapshot_of(&cfg);
    let old_backup = cfg.backup.clone();
    let old_data_dir = cfg.storage.garage_data_dir.clone();
    if let Some(e) = req.enabled {
        cfg.backup.enabled = e;
    }
    if let Some(d) = req.snapshot_dir {
        let t = d.trim().to_string();
        cfg.backup.snapshot_dir = if t.is_empty() { crate::store::BackupConfig::default().snapshot_dir } else { t };
    }
    if let Some(d) = req.garage_data_dir {
        let t = d.trim().to_string();
        cfg.storage.garage_data_dir = if t.is_empty() { String::new() } else { t };
    }
    if let Some(r) = req.retention_days {
        cfg.backup.retention_days = r;
    }
    if let Some(m) = req.min_free_disk_mb {
        cfg.backup.min_free_disk_mb = m;
    }
    if let Some(h) = req.hour_utc {
        cfg.backup.hour_utc = h;
    }
    if let Err(e) = crate::store::persist_or_revert(&state, &mut cfg, |c| {
        c.backup = old_backup.clone();
        c.storage.garage_data_dir = old_data_dir.clone();
    }) {
        drop(cfg);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    let new = backup_snapshot_of(&cfg);
    let out = crate::backup::status(&cfg);
    drop(cfg);
    let at = crate::authx::now_epoch();
    let actor_d = audit_field(&admin.0.name);
    let old_d = audit_field(&old);
    let new_d = audit_field(&new);
    tracing::info!(
        "[audit] backup_settings actor={} target=backup old={} new={} at={}",
        actor_d, old_d, new_d, at
    );
    crate::audit::record(
        &state,
        crate::audit::event(at, "backup_settings", &actor_d, "backup", None, Some(&old_d), Some(&new_d), None),
    );
    Ok(Json(out))
}

// ---------- E7-S1a (#152, ac283/ac286/ac289): isolation admin actions ----------

/// E7-S1a (ac286/ac289): the per-slot isolation state + the `-pv`
/// discovery list — the admin panel listing (owner rename queue).
#[derive(Serialize)]
pub struct IsolationAdminStatus {
    pub records: Vec<crate::isolation::SlotRecord>,
    /// (env, user, name) of every site whose name ends in `-pv`.
    pub pv_sites: Vec<(String, String, String)>,
}

/// GET /admin/isolation — read the in-process snapshot (under the one
/// lock) + the `-pv` list.
pub(crate) async fn get_isolation(
    _admin: AdminOnly,
    State(_state): State<AppState>,
) -> Json<IsolationAdminStatus> {
    Json(IsolationAdminStatus {
        records: crate::isolation::records(),
        pv_sites: crate::isolation::pv_sites(),
    })
}

/// POST /admin/isolation/reconcile — run the isolation reconcile NOW on
/// every vps env (the periodic task and the deploy/boot hooks also run
/// it; this is the owner-triggered pass).
pub(crate) async fn reconcile_isolation(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let mut envs = Vec::new();
    for (env_name, env) in &cfg.environments {
        if env.type_ != crate::store::ENV_VPS || env.host.is_empty() {
            continue;
        }
        let r = crate::isolation::reconcile_env(&cfg, env_name).await;
        envs.push(serde_json::json!({
            "env": env_name, "ok": r.is_ok(), "error": r.err().map(|e| e.to_string()),
        }));
    }
    Json(serde_json::json!({
        "environments": envs,
        "records": crate::isolation::records(),
        "pv_sites": crate::isolation::pv_sites(),
    }))
}

/// POST /admin/migrate-networks — the owner-runnable "migrate all"
/// (ac283): every app/preview still on a legacy or shared network is
/// migrated now, without waiting for a redeploy.
pub(crate) async fn migrate_networks(
    _admin: AdminOnly,
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let results = crate::deploy::migrate_all_networks(&cfg).await;
    Json(serde_json::json!({ "results": results }))
}

#[cfg(test)]
mod s5_tests {
    use super::*;

    #[test]
    fn abs_path_validation() {
        assert!(validate_abs_path("garage_bin", "/usr/local/bin/garage").is_ok());
        assert!(validate_abs_path("garage_config", "/etc/garage/garage.toml").is_ok());
        assert!(validate_abs_path("garage_config", "relative.toml").is_err());
        assert!(validate_abs_path("garage_config", "/etc/../x.toml").is_err());
        assert!(validate_abs_path("garage_bin", "/bin/garage x").is_err());
        assert!(validate_abs_path("garage_bin", "/bin/garage;rm").is_err());
    }

    #[test]
    fn storage_snapshot_marks_disabled_as_empty() {
        let s = crate::store::StorageConfig {
            garage_config: None,
            garage_bin: "/usr/local/bin/garage".into(),
            max_buckets_per_user: 5,
            bucket_quota_mb: 100,
            ..Default::default()
        };
        let snap = storage_snapshot(&s);
        assert!(snap.starts_with("garage_config=;"), "disabled storage = empty field: {snap}");
        assert!(snap.contains("max_buckets_per_user=5") && snap.contains("bucket_quota_mb=100"));
    }
}
