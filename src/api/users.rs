//! Users, rôles, tokens d'agents et quotas.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use crate::authx::{self, AdminOnly, AuthToken, AuthUser, Identity, ROLE_ADMIN, ROLE_USER};
use crate::store::AppState;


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
        totp_step_up: false,

        invited_by: None,

        default_public: false,

    };

    // PR #69 review fix (R1): hold the WRITE lock across insertion and the
    // disk persist — no read-clone/persist lost-update window (a demoted
    // admin can no longer resurrect `role: admin` via this path).
    let mut cfg = state.cfg.write().expect("lock config");
    if cfg.auth.users.iter().any(|u| u.name == user.name) {
        return Err((StatusCode::CONFLICT, "cet utilisateur existe déjà".into()));
    }
    // SEC-99 (#99, ac202): a name freed by a deleted account is only
    // reusable once it owns nothing — buckets, S3 keys or vault secrets.
    if super::name_owns_leftovers(&cfg, &user.name) {
        return Err((
            StatusCode::CONFLICT,
            "this name still owns resources (buckets, S3 keys or secrets) from a former account — delete them first".into(),
        ));
    }
    cfg.auth.users.push(user.clone());
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    super::persist_or_revert(&state, &mut cfg, |c| {
        c.auth.users.retain(|u| u.name != user.name);
    })?;
    drop(cfg);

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
    // PR #69 review fix (R1): hold the WRITE lock across removal and the
    // disk persist. The guard lives in a lexical BLOCK so it is provably
    // released before the async S3 call (RwLockWriteGuard is !Send — the
    // async Send analysis needs the scope to END, not just a drop()).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let removed: Vec<_> = cfg
            .auth
            .users
            .iter()
            .filter(|u| u.name == name)
            .cloned()
            .collect();
        if removed.is_empty() {
            return Err((StatusCode::NOT_FOUND, "utilisateur introuvable".into()));
        }
        cfg.auth.users.retain(|u| u.name != name);
        // PR #69 round-2 (N1): a failed disk write reverts the live change too.
        super::persist_or_revert(&state, &mut cfg, |c| {
            for u in removed.clone() {
                c.auth.users.push(u);
            }
        })?;
    }
    // #115 (ac197): every session of the deleted name dies with the account —
    // a session cookie must never open a recreated account of the same name.
    crate::sessions::revoke_all(&state, &name);
    // #14 : la clé S3 du compte supprimé est révoquée côté store (les
    // buckets restent, administrables par l'admin).
    let _ = crate::storage::delete_user_key(&state, &name).await;
    // E5 (#28, ac83): the deleted user's secrets are purged — grants and
    // podman secrets removed, ciphertexts destroyed, each audited.
    {
        let cfg = state.cfg.read().expect("lock config").clone();
        let (metas, _grant_ids) = crate::deploy::purge_user_secrets(&cfg, &name).await;
        for m in &metas {
            crate::secrets::audit(&state, "secret_delete", &admin.0.name, &m.owner, &m.name, None, "admin");
        }
        crate::git::schedule_sync(&state);
    }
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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window.
    // The guards' scalars are hoisted: the mutable user borrow below would
    // otherwise conflict with shared reads through the lock guard.
    let mut cfg = state.cfg.write().expect("lock config");
    let (max_tokens, token_ttl) = {
        let c = &*cfg;
        (c.auth.max_tokens_per_user, c.auth.token_ttl_secs)
    };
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
    if user.tokens.len() >= max_tokens {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "quota de tokens atteint ({} / {}) — révoquez un token avant d\'en créer un autre",
                user.tokens.len(),
                max_tokens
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
        expires_at: Some(authx::now_epoch() + token_ttl),
        scope: None,
                        client_id: None,
});
    // PR #69 round-2 (N1): a failed disk write NEVER leaves an authenticating
    // token alive in memory (goldfish example) — the push is reverted.
    super::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            u.tokens.retain(|t| t.name != token_name);
        }
    })?;
    drop(cfg);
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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let removed: Vec<authx::AuthToken> = user
        .tokens
        .iter()
        .filter(|t| t.name == token_name)
        .cloned()
        .collect();
    if removed.is_empty() {
        return Err((StatusCode::NOT_FOUND, "token introuvable".into()));
    }
    user.tokens.retain(|t| t.name != token_name);
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    super::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            for t in removed.clone() {
                u.tokens.push(t);
            }
        }
    })?;
    drop(cfg);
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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window.
    // token_ttl hoisted: reading it through the guard would conflict with the
    // mutable borrows below (a lock guard, unlike a clone, cannot be aliased).
    let mut cfg = state.cfg.write().expect("lock config");
    let token_ttl = cfg.auth.token_ttl_secs;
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
    // PR #69 round-2 (N1): snapshot BEFORE the mutation — a failed disk
    // write reverts the live rotation (the OLD token value stays valid).
    let old_tok = tok.clone();
    tok.token_hash = authx::hash_token(&token);
    tok.created_at = Some(authx::now_epoch());
    tok.last_used_at = None;
    // Le rollout RENOUVELLE la fin de vie (#11) : c'est le moyen prévu
    // de prolonger un agent — pas de token permanent, un nouveau bail.
    tok.expires_at = Some(authx::now_epoch() + token_ttl);
    super::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            if let Some(t) = u.tokens.iter_mut().find(|t| t.name == token_name) {
                *t = old_tok.clone();
            }
        }
    })?;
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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let old_max = user.max_sites;
    user.max_sites = req.max_sites;
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    super::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            u.max_sites = old_max;
        }
    })?;
    drop(cfg);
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
    // PR #69 review fix (R1): hold the WRITE lock across the mutation and
    // the disk persist — closes the read-clone/persist lost-update window.
    let mut cfg = state.cfg.write().expect("lock config");
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let old_required = user.required_totp;
    user.required_totp = req.required;
    // PR #69 round-2 (N1): a failed disk write reverts the live change too.
    super::persist_or_revert(&state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == name) {
            u.required_totp = old_required;
        }
    })?;
    drop(cfg);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Username éditable (ADR-0009) ----------

#[derive(Deserialize)]
pub struct RenameUsernameRequest {
    pub new_name: String,
    /// The CALLER's password (SEC-88).
    #[serde(default)]
    pub step_up: crate::api::auth_routes::StepUp,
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
    // PR #69 review fix (R1): the rename has a SLOW SSH step, so the critical
    // section cannot simply hold the WRITE lock end-to-end (that would block
    // every config read online). Instead: pre-validate on a read snapshot,
    // run the disk/namespace rename with NO lock held, then RE-validate and
    // mutate + persist under the WRITE lock — the config mutation is atomic
    // w.r.t. every other write path migrated to the same pattern.
    {
        let cfg = state.cfg.read().expect("lock config");
        if cfg.auth.users.iter().any(|u| u.name == new) {
            return Err((StatusCode::CONFLICT, "username already taken".into()));
        }
        if !cfg.auth.users.iter().any(|u| u.name == old) {
            return Err((StatusCode::NOT_FOUND, "utilisateur introuvable".into()));
        }
    }
    // SEC-88 (ac141) + SEC-99 (#99, ac203): records left by a former account
    // of that name must not be merged into this one — vault secrets, S3 keys
    // or buckets. A freed name is only reusable once clean.
    {
        let cfg = state.cfg.read().expect("lock config");
        if super::name_owns_leftovers(&cfg, new) {
            return Err((StatusCode::CONFLICT, "this name still owns resources (buckets, S3 keys or secrets), choose another one".into()));
        }
    }
    // Disk namespace (webroot/<old> -> webroot/<new>) + owner metadata.
    // No lock held here: the SSH step can be slow.
    {
        let cfg = state.cfg.read().expect("lock config").clone();
        if let Err(e) = crate::deploy::rename_namespace(&cfg, old, new).await {
            // it may have moved part of the way: put it back (best effort)
            let _ = crate::deploy::rename_namespace(&cfg, new, old).await;
            return Err(super::internal_err("rename_namespace", e));
        }
    }
    // The account itself (login + namespace), under the WRITE lock,
    // RE-validated after the slow step (the state may have changed during
    // the SSH rename). The guard lives in a lexical BLOCK: the
    // RwLockWriteGuard is !Send, so its scope must END before any .await
    // below.
    let res: Result<(), (StatusCode, String)> = {
        let _proofs = crate::api::auth_routes::proof_guard();
        let mut cfg = state.cfg.write().expect("lock config");
        if !cfg.auth.users.iter().any(|u| u.name == old) {
            Err((StatusCode::NOT_FOUND, "utilisateur introuvable".into()))
        } else if cfg.auth.users.iter().any(|u| u.name == new) {
            Err((StatusCode::CONFLICT, "username already taken".into()))
        } else {
            let user = cfg
                .auth
                .users
                .iter_mut()
                .find(|u| u.name == old)
                .expect("checked above");
            user.name = new.to_string();
            // SEC-99 (#99, ac201): the S3 registries follow the account in
            // the SAME persisted write — the renamed user keeps their master
            // key, app keys and buckets, and the freed name inherits
            // nothing. Bucket full_names stay as-is: they name the Garage
            // buckets (no store-side rename exists) and remain unique.
            let mut moved_keys = Vec::new();
            for k in cfg.storage.user_keys.iter_mut().filter(|k| k.owner == old) {
                k.owner = new.to_string();
                moved_keys.push(k.access_key.clone());
            }
            let mut moved_apps = Vec::new();
            for k in cfg.storage.app_keys.iter_mut().filter(|k| k.owner == old) {
                k.owner = new.to_string();
                moved_apps.push(k.access_key.clone());
            }
            let mut moved_buckets = Vec::new();
            for b in cfg.storage.buckets.iter_mut().filter(|b| b.owner == old) {
                b.owner = new.to_string();
                moved_buckets.push(b.full_name.clone());
            }
            // SEC-88 (ac141): the vault moves last, once the account has.
            let moved = super::persist_locked(state, &cfg).and_then(|_| {
                crate::secrets::with_mut(|s| s.rename_owner(old, new))
                    .unwrap_or(Ok(()))
                    .map_err(|e| super::internal_err("rename_owner", e))
            });
            if let Err(e) = moved {
                // roll the live change back, memory == disk
                if let Some(u) = cfg.auth.users.iter_mut().find(|u| u.name == new) {
                    u.name = old.to_string();
                }
                for k in cfg.storage.user_keys.iter_mut().filter(|k| moved_keys.contains(&k.access_key)) {
                    k.owner = old.to_string();
                }
                for k in cfg.storage.app_keys.iter_mut().filter(|k| moved_apps.contains(&k.access_key)) {
                    k.owner = old.to_string();
                }
                for b in cfg.storage.buckets.iter_mut().filter(|b| moved_buckets.contains(&b.full_name)) {
                    b.owner = old.to_string();
                }
                if let Err((_, m)) = super::persist_locked(state, &cfg) {
                    tracing::warn!("rename rollback: {m}");
                }
                Err(e)
            } else {
                crate::api::auth_routes::rename_account_budgets(old, new);
                Ok(())
            }
        }
    };
    if res.is_err() {
        // Roll the disk rename back (best effort) so the namespace and the
        // config stay consistent; the outcome below is the user-facing error.
        let snapshot = state.cfg.read().expect("lock config").clone();
        let _ = crate::deploy::rename_namespace(&snapshot, new, old).await;
    }
    res?;
    // Sessions actives : le titulaire change, les sessions restent valides.
    crate::sessions::rename_user(state, old, new);
    Ok(())
}

/// Renommage de son PROPRE username (self-service).
pub(crate) async fn rename_self_username(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<RenameUsernameRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    crate::api::auth_routes::require_step_up(&state, &headers, &identity.name, &req.step_up, true)?;
    apply_username_rename(&state, &identity.name, req.new_name.trim()).await?;
    crate::git::schedule_sync(&state);
    Ok(StatusCode::NO_CONTENT)
}

/// Renommage par un admin (n'importe quel user).
pub(crate) async fn rename_user_username(
    State(state): State<AppState>,
    admin: AdminOnly,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<RenameUsernameRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    crate::api::auth_routes::require_step_up(&state, &headers, &admin.0.name, &req.step_up, true)?;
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
                // SEC-100: opaque handle, never the cookie value.
                id: crate::sessions::handle_for(&state, &s.id).unwrap_or_default(),
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                user_agent: s.user_agent,
            })
            .collect(),
    ))
}

/// Revoke ONE session of any user, admin only (E3-S2). SEC-100: `id` is the
/// opaque handle from the listing — a raw cookie value is not accepted.
pub(crate) async fn admin_revoke_session(
    State(state): State<AppState>,
    _admin: AdminOnly,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    if crate::sessions::revoke_handle(&state, &name, &id) {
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
