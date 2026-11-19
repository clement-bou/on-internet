//! Users, rôles, tokens d'agents et quotas.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::authx::{self, AdminOnly, AuthToken, AuthUser, Identity, ROLE_ADMIN, ROLE_USER};
use crate::store::AppState;

use super::persist;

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
#[derive(serde::Serialize)]
pub struct PublicToken {
    pub name: String,
    pub created_at: Option<i64>,
    pub last_used_at: Option<i64>,
    /// Fin de vie du token (#11) : affichée dans la UI, aucun token
    /// permanent.
    pub expires_at: Option<i64>,
}

#[derive(serde::Serialize)]
pub struct PublicUser {
    pub name: String,
    pub role: String,
    pub email: Option<String>,
    pub password_set: bool,
    pub tokens: Vec<PublicToken>,
    pub max_sites: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub totp_enabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub required_totp: bool,
    /// Traçabilité : qui a invité ce compte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invited_by: Option<String>,
    /// Usage de stockage S3 du user (octets) — None si store indisponible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_used_bytes: Option<u64>,
    /// Quota de stockage total du user, dérivé de son PROFIL (ADR-0012).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_quota_bytes: Option<u64>,
    /// Profil de quotas assigné (ADR-0012) — None = profil par défaut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Quota de sites statiques effectif. None = illimité.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sites_effective: Option<usize>,
    /// Quota d'apps effectif (profil). None = illimité. (ADR-0013)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_apps_effective: Option<usize>,
    /// Sessions actives (cookies serveur valides).
    pub sessions_count: usize,
    /// Nombre de sites possédés.
    pub sites_count: usize,
}

#[derive(serde::Serialize)]
pub struct CreatedUser {
    pub name: String,
    pub role: String,
    pub token: String,
}

#[derive(serde::Serialize)]
pub struct TokenCreated {
    pub name: String,
    pub token: String,
}

// ---------- Users et tokens d'agents ----------

pub(crate) async fn list_users(State(state): State<AppState>, _admin: AdminOnly) -> Json<Vec<PublicUser>> {
    let cfg = state.cfg.read().expect("lock config").clone();
    // Métriques de stockage (une seule passe SSH pour tous les buckets) :
    // usage par user pour la barre « % du quota », comme pour les sites.
    let usage: std::collections::BTreeMap<String, u64> =
        crate::storage::buckets_usage(&cfg)
            .await
            .unwrap_or_default()
            .iter()
            .map(|(full, used)| {
                // <owner>-<name> : le owner est l'entrée du registre la plus
                // fiable — on mappe full_name -> owner via le registre.
                let owner = cfg
                    .storage
                    .buckets
                    .iter()
                    .find(|b| &b.full_name == full)
                    .map(|b| b.owner.clone())
                    .unwrap_or_default();
                (owner, *used)
            })
            .fold(std::collections::BTreeMap::new(), |mut acc, (owner, used)| {
                *acc.entry(owner).or_insert(0) += used;
                acc
            });
    let storage_on = crate::storage::storage_env(&cfg).is_ok();
    let all_sites = crate::deploy::list_sites(&cfg).await.unwrap_or_default();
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
                        expires_at: t.expires_at,
                    })
                    .collect(),
                max_sites: u.max_sites,
                totp_enabled: u.totp_secret.is_some(),
                required_totp: u.required_totp,
                invited_by: u.invited_by.clone(),
                storage_used_bytes: storage_on.then(|| usage.get(&u.name).copied().unwrap_or(0)),
                storage_quota_bytes: storage_on
                    .then(|| crate::store::effective_storage_quota_bytes(&cfg, u))
                    .flatten(),
                profile: u.profile.clone(),
                max_sites_effective: crate::store::effective_max_sites_static(&cfg, u),
                max_apps_effective: crate::store::effective_max_apps(&cfg, u),
                sessions_count: crate::sessions::list_for(&state, &u.name).len(),
                sites_count: all_sites
                    .iter()
                    .filter(|s| s.user == u.name || s.owner.as_deref() == Some(u.name.as_str()))
                    .count(),
            })
            .collect(),
    )
}

pub(crate) async fn create_user(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<CreatedUser>), (StatusCode, String)> {
    let role = req.role.unwrap_or_else(|| ROLE_USER.to_string());
    if role != ROLE_ADMIN && role != ROLE_USER {
        return Err((StatusCode::BAD_REQUEST, format!("rôle inconnu: {role}")));
    }
    // LOW-13/L6 : mêmes règles que les noms de sites — le nom d'utilisateur
    // finit dans les URLs de magic link, les logs et les chemins de session.
    if let Err(e) = crate::domain::validate_username(req.name.trim()) {
        return Err((StatusCode::BAD_REQUEST, e.to_string()));
    }

    let token_ttl = state
        .cfg
        .read()
        .expect("lock config")
        .auth
        .token_ttl_secs;
    let token = authx::generate_token();
    let user = AuthUser {
        name: req.name.trim().to_string(),
        email: None,
        role: role.clone(),
        password_hash: None,
        tokens: vec![AuthToken {
            name: "principal".to_string(),
            token_hash: authx::hash_token(&token),
            created_at: Some(authx::now_epoch()),
            last_used_at: None,
            refresh_hash: None,
            expires_at: Some(authx::now_epoch() + token_ttl),
            scope: None,
                        client_id: None,
}],
        token_hash: None,
        reset_token_hash: None,
        mcp_login_hash: None,
        max_sites: None, // le PROFIL décide (ADR-0012)
        profile: None,
        totp_secret: None,
        totp_pending_secret: None,
        totp_recovery: vec![],
        required_totp: false,
        must_change_password: false,
        totp_last_counter: None,

        invited_by: None,

        default_public: false,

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

pub(crate) async fn delete_user(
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
    // #14 : la clé S3 du compte supprimé est révoquée côté store (les
    // buckets restent, administrables par l'admin).
    let _ = crate::storage::delete_user_key(&state, &name).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Liste les tokens d'un user (soi-même, ou admin pour autrui).
pub(crate) async fn list_tokens(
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
                expires_at: t.expires_at,
            })
            .collect(),
    ))
}

/// Crée un token d'agent pour un user (soi-même, ou admin pour autrui).
pub(crate) async fn create_token(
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
    // Quota de tokens (garde-fou : chaque token est un identifiant vivant).
    if user.tokens.len() >= cfg.auth.max_tokens_per_user {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "quota de tokens atteint ({} / {}) — révoquez un token avant d\'en créer un autre",
                user.tokens.len(),
                cfg.auth.max_tokens_per_user
            ),
        ));
    }
    let token = authx::generate_token();
    user.tokens.push(AuthToken {
        name: token_name.clone(),
        token_hash: authx::hash_token(&token),
        created_at: Some(authx::now_epoch()),
        last_used_at: None,
        refresh_hash: None,
        expires_at: Some(authx::now_epoch() + cfg.auth.token_ttl_secs),
        scope: None,
                        client_id: None,
});
    persist(&state, cfg)?;
    Ok((StatusCode::CREATED, Json(TokenCreated {
        name: token_name,
        token,
    })))
}

/// Révoque un token d'agent (soi-même, ou admin pour autrui).
pub(crate) async fn delete_token(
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
pub(crate) async fn rotate_token(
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
    let token = authx::generate_token();
    let tok = user
        .tokens
        .iter_mut()
        .find(|t| t.name == token_name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token introuvable".into()))?;
    tok.token_hash = authx::hash_token(&token);
    tok.created_at = Some(authx::now_epoch());
    tok.last_used_at = None;
    // Le rollout RENOUVELLE la fin de vie (#11) : c'est le moyen prévu
    // de prolonger un agent — pas de token permanent, un nouveau bail.
    tok.expires_at = Some(authx::now_epoch() + cfg.auth.token_ttl_secs);
    persist(&state, cfg)?;
    Ok(Json(TokenCreated {
        name: token_name,
        token,
    }))
}

/// Fixe le quota de sites d'un utilisateur (None = illimité).
pub(crate) async fn set_max_sites(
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

#[derive(Deserialize)]
pub struct RequireTotpRequest {
    pub required: bool,
}

/// L'admin exige (ou non) la 2FA pour un user. N'active rien de force :
/// le user voit une bannière l'invitant à activer sa 2FA (jamais de
/// deadlock : il peut toujours se connecter pour la configurer).
pub(crate) async fn set_required_totp(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path(name): Path<String>,
    Json(req): Json<RequireTotpRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    user.required_totp = req.required;
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Username éditable (ADR-0009) ----------

#[derive(Deserialize)]
pub struct RenameUsernameRequest {
    pub new_name: String,
}

/// Logique commune du renommage : validations, namespace disque + métas,
/// config, sessions conservées. Toutes les URLs du user changent
/// (https://<new>.on-internet.cloud/<page>/).
pub(crate) async fn apply_username_rename(
    state: &AppState,
    old: &str,
    new: &str,
) -> Result<(), (StatusCode, String)> {
    if old == new {
        return Ok(());
    }
    crate::domain::validate_username(new).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if cfg.auth.users.iter().any(|u| u.name == new) {
        return Err((StatusCode::CONFLICT, "ce nom d'utilisateur existe déjà".into()));
    }
    if !cfg.auth.users.iter().any(|u| u.name == old) {
        return Err((StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()));
    }
    // Namespace disque (webroot/<old> -> webroot/<new>) + métas owner.
    crate::deploy::rename_namespace(&cfg, old, new)
        .await
        .map_err(|e| super::internal_err("rename_namespace", e))?;
    // Config : le compte lui-même (login + namespace).
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == old)
        .expect("vérifié ci-dessus");
    user.name = new.to_string();
    persist(state, cfg)?;
    // Sessions actives : le titulaire change, les sessions restent valides.
    crate::sessions::rename_user(state, old, new);
    Ok(())
}

/// Renommage de son PROPRE username (self-service).
pub(crate) async fn rename_self_username(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<RenameUsernameRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    apply_username_rename(&state, &identity.name, req.new_name.trim()).await?;
    crate::git::schedule_sync(&state);
    Ok(StatusCode::NO_CONTENT)
}

/// Renommage par un admin (n'importe quel user).
pub(crate) async fn rename_user_username(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path(name): Path<String>,
    Json(req): Json<RenameUsernameRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    apply_username_rename(&state, &name, req.new_name.trim()).await?;
    crate::git::schedule_sync(&state);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Sessions of a user, viewed by the admin — E3-S2 (#15) ----------
// The self-service surface (/auth/sessions*) lives in auth_routes.rs and is
// untouched; these admin-only routes reuse the session store directly.

/// Active sessions of any user, admin only (E3-S2). `current` only means
/// something for the caller's own sessions, so it is false here.
pub(crate) async fn admin_list_sessions(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path(name): Path<String>,
) -> Result<Json<Vec<crate::api::auth_routes::PublicSession>>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.auth.users.iter().any(|u| u.name == name) {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    Ok(Json(
        crate::sessions::list_for(&state, &name)
            .into_iter()
            .map(|s| crate::api::auth_routes::PublicSession {
                current: false,
                id: s.id,
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                user_agent: s.user_agent,
            })
            .collect(),
    ))
}

/// Revoke ONE session of any user, admin only (E3-S2).
pub(crate) async fn admin_revoke_session(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    if crate::sessions::revoke(&state, &name, &id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "session not found".into()))
    }
}

/// Revoke ALL sessions of any user, admin only (E3-S2). Unlike
/// /auth/sessions/logout-all this does NOT clear the caller's cookie.
pub(crate) async fn admin_revoke_all_sessions(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.auth.users.iter().any(|u| u.name == name) {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    let revoked = crate::sessions::revoke_all(&state, &name);
    Ok(Json(serde_json::json!({ "revoked": revoked })))
}
