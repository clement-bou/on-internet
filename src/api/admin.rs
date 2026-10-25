//! Panel admin : configuration du miroir Git (ADR-0005) et statut de sync.

use axum::extract::{Path, State};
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

// ---------- SMTP (livraison des magic links) ----------

#[derive(Serialize)]
pub struct SmtpAdminStatus {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub encryption: String,
    pub username: String,
    /// Jamais retourné — écriture seule.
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
    /// Vide = conserver le mot de passe actuel.
    #[serde(default)]
    pub password: Option<String>,
    pub from: Option<String>,
}

pub(crate) async fn update_smtp(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<SmtpAdminUpdate>,
) -> Result<Json<SmtpAdminStatus>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if let Some(enc) = &req.encryption {
        if enc != "starttls" && enc != "tls" {
            return Err((StatusCode::BAD_REQUEST, "encryption: starttls ou tls".to_string()));
        }
    }
    let password = match req.password.as_deref() {
        Some("") | None => cfg.smtp.password.clone(),
        Some(p) => p.to_string(),
    };
    cfg.smtp = crate::store::SmtpConfig {
        enabled: req.enabled.unwrap_or(cfg.smtp.enabled),
        host: req.host.unwrap_or_else(|| cfg.smtp.host.clone()),
        port: req.port.unwrap_or(cfg.smtp.port),
        encryption: req.encryption.unwrap_or_else(|| cfg.smtp.encryption.clone()),
        username: req.username.unwrap_or_else(|| cfg.smtp.username.clone()),
        password,
        from: req.from.unwrap_or_else(|| cfg.smtp.from.clone()),
    };
    persist(&state, cfg.clone()).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(smtp_status(&cfg)))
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
        Err(e) => Err((StatusCode::BAD_GATEWAY, e.to_string())),
    }
}

// ---------- Environnements (setup des hôtes) ----------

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
    /// Some("") = effacer le champ, None = conserver.
    pub identity_file: Option<String>,
    pub path_base: Option<String>,
    pub subdomain_base: Option<String>,
    pub kubeconfig: Option<String>,
    pub context: Option<String>,
    pub max_sites_per_host: Option<usize>,
    pub min_free_disk_mb: Option<u64>,
}

fn upd_opt_field(field: &mut Option<String>, value: Option<String>) {
    match value {
        Some(v) if v.is_empty() => *field = None,
        Some(v) => *field = Some(v),
        None => {}
    }
}

pub(crate) async fn update_environment(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<EnvAdminUpdate>,
) -> Result<Json<EnvAdmin>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let env = cfg
        .environments
        .get_mut(&name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "environnement introuvable".to_string()))?;
    // Le type ne change pas depuis l'UI : il définit la nature de l'env.
    if let Some(host) = &req.host {
        env.host = host.clone();
    }
    if let Some(user) = &req.user {
        env.user = user.clone();
    }
    if let Some(webroot) = &req.webroot {
        env.webroot = webroot.clone();
    }
    upd_opt_field(&mut env.identity_file, req.identity_file.clone());
    upd_opt_field(&mut env.path_base, req.path_base.clone());
    upd_opt_field(&mut env.subdomain_base, req.subdomain_base.clone());
    upd_opt_field(&mut env.kubeconfig, req.kubeconfig.clone());
    upd_opt_field(&mut env.context, req.context.clone());
    if req.max_sites_per_host.is_some() {
        env.max_sites_per_host = req.max_sites_per_host;
    }
    if req.min_free_disk_mb.is_some() {
        env.min_free_disk_mb = req.min_free_disk_mb;
    }
    let out = env_admin(&name, env);
    persist(&state, cfg).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(out))
}
