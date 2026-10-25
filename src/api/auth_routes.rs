//! Sessions humaines, mots de passe et magic links (invites, resets).

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::authx::{self, AdminOnly, AuthUser, Identity, ROLE_ADMIN, ROLE_USER};
use crate::store::{AppState, Config};

use super::{base_url, cookie_domain, persist, secure_request};

#[derive(Deserialize)]
pub struct LoginRequest {
    /// Email ou nom d'utilisateur.
    pub login: String,
    pub password: String,
    /// Code TOTP (2FA activée).
    #[serde(default)]
    pub totp_code: Option<String>,
    /// Code de récupération (alternative au TOTP).
    #[serde(default)]
    pub recovery_code: Option<String>,
}

#[derive(Deserialize)]
pub struct SetPasswordRequest {
    pub current_password: Option<String>,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct InviteRequest {
    pub name: String,
    pub email: String,
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct AcceptRequest {
    pub token: String,
    pub password: String,
}
#[derive(serde::Serialize)]
pub struct Whoami {
    pub name: String,
    pub role: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub totp_enabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub totp_required: bool,
}

#[derive(serde::Serialize)]
pub struct InviteResponse {
    pub name: String,
    pub role: String,
    /// Le lien n'est JAMAIS retourné : il vit uniquement dans l'email.
    pub emailed_to: String,
}

#[derive(serde::Serialize)]
pub struct ResetResponse {
    pub emailed_to: String,
}

// ---------- Auth : sessions humaines + magic links ----------

pub(crate) async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let login = req.login.trim().to_lowercase();
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| {
            u.email.as_deref().map(str::to_lowercase) == Some(login.clone())
                || u.name.to_lowercase() == login
        });
    let user = match user {
        Some(u) if u.password_hash.is_some() => u,
        _ => return Err((StatusCode::UNAUTHORIZED, "identifiants invalides".to_string())),
    };
    if !authx::verify_password(user.password_hash.as_deref().unwrap_or(""), &req.password) {
        return Err((StatusCode::UNAUTHORIZED, "identifiants invalides".to_string()));
    }
    // Copie de ce dont on a besoin ensuite, avant d'emprunter cfg en mutable.
    let (user_name, user_role) = (user.name.clone(), user.role.clone());
    let totp_secret = user.totp_secret.clone();
    // 2FA : TOTP ou code de récupération (consommé à l'usage).
    let totp_enabled = totp_secret.is_some();
    if let Some(secret) = &totp_secret {
        let totp_ok = req
            .totp_code
            .as_deref()
            .map(|c| authx::verify_totp(&secret, c))
            .unwrap_or(false);
        let recovery_hash = req.recovery_code.as_deref().map(|c| authx::hash_token(c.trim()));
        let recovery_ok = !totp_ok
            && recovery_hash
                .as_deref()
                .map(|h| cfg.auth.users.iter().any(|u| u.totp_recovery.iter().any(|r| r == h)))
                .unwrap_or(false);
        if !totp_ok && !recovery_ok {
            return Err((StatusCode::UNAUTHORIZED, "totp_required".to_string()));
        }
        if let Some(hash) = recovery_hash.filter(|_| recovery_ok) {
            let mut cfg2 = cfg.clone();
            if let Some(u) = cfg2.auth.users.iter_mut().find(|u| u.name == user_name) {
                u.totp_recovery.retain(|r| r != &hash);
            }
            persist(&state, cfg2)?;
        }
    }
    let session = crate::sessions::create(
        &state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    );
    let secure = secure_request(&headers);
    let domain = cookie_domain(&cfg);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session.id, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user_name,
            role: user_role,
            totp_enabled,
            totp_required: false,
        }),
    ))
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Révoque la session serveur portée par ce cookie.
    if let Some(id) = current_session_id(&headers) {
        crate::sessions::revoke_by_id(&state, &id);
    }
    let secure = secure_request(&headers);
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, authx::clear_session_cookie(secure, None))],
    )
}

/// Identifiant de session porté par le cookie de la requête, s'il existe.
fn current_session_id(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{}=", authx::SESSION_COOKIE);
    cookies
        .split(';')
        .map(|c| c.trim())
        .find_map(|c| c.strip_prefix(&prefix))
        .map(str::to_string)
}

pub(crate) async fn set_password(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<SetPasswordRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    if req.new_password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "mot de passe trop court (8 caractères minimum)".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    if let Some(existing) = &user.password_hash {
        let ok = req
            .current_password
            .as_deref()
            .map(|c| authx::verify_password(existing, c))
            .unwrap_or(false);
        if !ok {
            return Err((
                StatusCode::FORBIDDEN,
                "mot de passe actuel incorrect".into(),
            ));
        }
    }
    user.password_hash = Some(
        authx::hash_password(&req.new_password)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Invitation : crée un user sans mot de passe et génère un magic link
/// (affiché à l'admin, remis à la main — pas de SMTP en v1).
pub(crate) async fn create_invite(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<InviteRequest>,
) -> Result<(StatusCode, Json<InviteResponse>), (StatusCode, String)> {
    let role = req.role.unwrap_or_else(|| ROLE_USER.to_string());
    if role != ROLE_ADMIN && role != ROLE_USER {
        return Err((StatusCode::BAD_REQUEST, format!("rôle inconnu: {role}")));
    }
    let name = req.name.trim().to_string();
    let email = req.email.trim().to_string();
    if name.is_empty() || name.len() > 40 || !email.contains('@') {
        return Err((StatusCode::BAD_REQUEST, "nom ou email invalide".into()));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "livraison email désactivée — configurez le SMTP dans le panel admin".into(),
        ));
    }
    if cfg.auth.users.iter().any(|u| u.name == name) {
        return Err((StatusCode::CONFLICT, "cet utilisateur existe déjà".into()));
    }
    if cfg
        .auth
        .users
        .iter()
        .any(|u| u.email.as_deref() == Some(email.as_str()))
    {
        return Err((StatusCode::CONFLICT, "cet email est déjà utilisé".into()));
    }
    cfg.auth.users.push(AuthUser {
        name: name.clone(),
        email: Some(email),
        role: role.clone(),
        password_hash: None,
        tokens: vec![],
        token_hash: None,
        reset_token_hash: None,
        max_sites: None,
        totp_secret: None,
        totp_pending_secret: None,
        totp_recovery: vec![],
        required_totp: false,
    });
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let token = authx::sign_token(&secret, "invite", &name, authx::INVITE_TTL_SECS);
    let email = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == name)
        .and_then(|u| u.email.clone());
    persist(&state, cfg)?;
    let invite_url = format!("{}/auth/accept?token={token}", base_url(&headers));
    // Magic link par email UNIQUEMENT : le lien n'est jamais retourné au
    // panel. L'envoi reste en tâche de fond, l'admin voit la confirmation.
    let to = email.clone().unwrap_or_default();
    let emailed_to = to.clone();
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_invite(&cfg2, &to, &invite_url).await {
            tracing::warn!("invite email: {e}");
        }
    });
    Ok((StatusCode::CREATED, Json(InviteResponse {
        name,
        role,
        emailed_to,
    })))
}

/// Reset : magic link à usage unique (hash stocké sur le user), 1 h.
pub(crate) async fn create_reset(
    State(state): State<AppState>,
    _admin: AdminOnly,
    headers: HeaderMap,
    Json(req): Json<ResetRequest>,
) -> Result<Json<ResetResponse>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "livraison email désactivée — configurez le SMTP dans le panel admin".into(),
        ));
    }
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == req.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let to = user
        .email
        .clone()
        .ok_or_else(|| (StatusCode::CONFLICT, "cet utilisateur n'a pas d'email".to_string()))?;
    let token = authx::sign_token(&secret, "reset", &req.name, authx::RESET_TTL_SECS);
    user.reset_token_hash = Some(authx::hash_token(&token));
    persist(&state, cfg)?;
    let reset_url = format!("{}/auth/accept?token={token}", base_url(&headers));
    let emailed_to = to.clone();
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_reset(&cfg2, &to, &reset_url).await {
            tracing::warn!("reset email: {e}");
        }
    });
    Ok(Json(ResetResponse { emailed_to }))
}

/// Acceptation d'un magic link (invitation ou reset) : fixe le mot de
/// passe et ouvre une session.
pub(crate) async fn accept_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AcceptRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if req.password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "mot de passe trop court (8 caractères minimum)".into(),
        ));
    }
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let (purpose, user_name) = authx::verify_token(&secret, &req.token)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "lien invalide ou expiré".into()))?;
    let role = {
        let user = cfg
            .auth
            .users
            .iter_mut()
            .find(|u| u.name == user_name)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
        match purpose.as_str() {
            "invite" => {
                if user.password_hash.is_some() {
                    return Err((
                        StatusCode::GONE,
                        "ce lien d'invitation a déjà été utilisé".into(),
                    ));
                }
            }
            "reset" => {
                let expected = user.reset_token_hash.take().unwrap_or_default();
                if expected.is_empty() || expected != authx::hash_token(&req.token) {
                    return Err((StatusCode::UNAUTHORIZED, "lien invalide ou expiré".into()));
                }
            }
            _ => return Err((StatusCode::UNAUTHORIZED, "lien invalide".into())),
        }
        user.password_hash = Some(
            authx::hash_password(&req.password)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        );
        user.role.clone()
    };
    let domain = cookie_domain(&cfg);
    persist(&state, cfg)?;
    let session = crate::sessions::create(
        &state,
        &user_name,
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    );
    let secure = secure_request(&headers);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session.id, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user_name,
            role,
            totp_enabled: false,
            totp_required: false,
        }),
    ))
}

// ---------- Sessions actives (révocables, B1a) ----------

#[derive(Serialize)]
pub struct PublicSession {
    pub id: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub current: bool,
}

/// Sessions actives de l'utilisateur courant.
pub(crate) async fn list_sessions(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
) -> Json<Vec<PublicSession>> {
    let current = current_session_id(&headers);
    Json(
        crate::sessions::list_for(&state, &identity.name)
            .into_iter()
            .map(|s| PublicSession {
                current: current.as_deref() == Some(s.id.as_str()),
                id: s.id,
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                user_agent: s.user_agent,
            })
            .collect(),
    )
}

/// Révoque une session par id (les siennes uniquement).
pub(crate) async fn revoke_session(
    State(state): State<AppState>,
    identity: Identity,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    if crate::sessions::revoke(&state, &identity.name, &id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "session introuvable".to_string()))
    }
}

/// « Me déconnecter partout » : révoque toutes les sessions du user.
pub(crate) async fn logout_everywhere(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
) -> impl IntoResponse {
    let revoked = crate::sessions::revoke_all(&state, &identity.name);
    let secure = secure_request(&headers);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, authx::clear_session_cookie(secure, None))],
        Json(serde_json::json!({ "revoked": revoked })),
    )
}

// ---------- TOTP : setup, activation, désactivation (B1b) ----------

#[derive(Deserialize)]
pub struct TotpEnableRequest {
    pub code: String,
}

#[derive(Deserialize)]
pub struct TotpDisableRequest {
    pub password: String,
}

/// Démarre le setup : secret en attente, retourné avec l'URI otpauth.
pub(crate) async fn totp_setup(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    if user.totp_secret.is_some() {
        return Err((StatusCode::CONFLICT, "la 2FA est déjà activée".to_string()));
    }
    let secret = authx::generate_totp_secret();
    user.totp_pending_secret = Some(secret.clone());
    let uri = authx::otpauth_uri(&identity.name, &secret);
    persist(&state, cfg)?;
    Ok(Json(serde_json::json!({ "secret": secret, "otpauth_uri": uri })))
}

/// Confirme le setup avec un code valide : active la 2FA et retourne les
/// codes de récupération (affichés une seule fois).
pub(crate) async fn totp_enable(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<TotpEnableRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let pending = user
        .totp_pending_secret
        .clone()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "aucun setup en cours".to_string()))?;
    if !authx::verify_totp(&pending, &req.code) {
        return Err((StatusCode::UNAUTHORIZED, "code invalide".to_string()));
    }
    user.totp_secret = Some(pending);
    user.totp_pending_secret = None;
    let codes = authx::generate_recovery_codes();
    user.totp_recovery = codes.iter().map(|(_, h)| h.clone()).collect();
    persist(&state, cfg)?;
    Ok(Json(serde_json::json!({
        "enabled": true,
        "recovery_codes": codes.iter().map(|(d, _)| d).collect::<Vec<_>>(),
    })))
}

/// Désactive la 2FA (mot de passe exigé).
pub(crate) async fn totp_disable(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<TotpDisableRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == identity.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let ok = user
        .password_hash
        .as_deref()
        .map(|h| authx::verify_password(h, &req.password))
        .unwrap_or(false);
    if !ok {
        return Err((StatusCode::FORBIDDEN, "mot de passe incorrect".to_string()));
    }
    user.totp_secret = None;
    user.totp_pending_secret = None;
    user.totp_recovery = vec![];
    persist(&state, cfg)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Self-signup : email -> magic link d'invitation ----------

/// Capacités publiques de l'instance (login screen adapte son UI).
pub(crate) async fn auth_features(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config");
    Json(serde_json::json!({
        "open_signup": cfg.auth.open_signup && cfg.smtp.enabled,
    }))
}

#[derive(Deserialize)]
pub struct SignupRequest {
    pub email: String,
}

/// Nom d'utilisateur dérivé de la partie locale de l'email, dédupliqué.
fn derive_name(cfg: &mut Config, email_local: &str) -> String {
    let base: String = email_local
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' })
        .collect();
    let base = base.trim_matches('-').chars().take(30).collect::<String>();
    let base = if base.is_empty() {
        authx::generate_token()[..8].to_string()
    } else {
        base
    };
    let mut name = base.clone();
    let mut i = 1;
    while cfg.auth.users.iter().any(|u| u.name == name) {
        i += 1;
        name = format!("{base}-{i}");
        if i > 50 {
            return format!("{base}-{}", &authx::generate_token()[..6]);
        }
    }
    name
}

/// Demande d'accès : crée un user en attente (sans mot de passe) et lui
/// envoie le magic link. Réponse générique — ne révèle pas si l'email a
/// déjà un compte (anti-énumération), et n'envoie rien aux comptes
/// existants (anti-spam).
pub(crate) async fn signup_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SignupRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    if !cfg.auth.open_signup || !cfg.smtp.enabled {
        return Err((StatusCode::FORBIDDEN, "inscription libre désactivée".to_string()));
    }
    let email = req.email.trim().to_lowercase();
    if !email.contains('@') || email.len() > 254 {
        return Err((StatusCode::BAD_REQUEST, "email invalide".to_string()));
    }
    if cfg.auth.users.iter().any(|u| u.email.as_deref() == Some(email.as_str())) {
        // Compte existant : réponse identique, aucun envoi (anti-spam).
        return Ok(StatusCode::ACCEPTED);
    }
    let name = derive_name(&mut cfg, email.split('@').next().unwrap_or(""));
    cfg.auth.users.push(AuthUser {
        name: name.clone(),
        email: Some(email.clone()),
        role: authx::ROLE_USER.to_string(),
        password_hash: None,
        tokens: vec![],
        token_hash: None,
        reset_token_hash: None,
        max_sites: None,
        totp_secret: None,
        totp_pending_secret: None,
        totp_recovery: vec![],
        required_totp: false,
    });
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let token = authx::sign_token(&secret, "invite", &name, authx::INVITE_TTL_SECS);
    persist(&state, cfg)?;
    let invite_url = format!("{}/auth/accept?token={token}", base_url(&headers));
    let cfg2 = state.cfg.read().expect("lock config").clone();
    tokio::spawn(async move {
        if let Err(e) = crate::mail::send_invite(&cfg2, &email, &invite_url).await {
            tracing::warn!("signup email: {e}");
        }
    });
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
pub struct AuthSettingsRequest {
    pub open_signup: bool,
}

/// L'admin active/désactive le self-signup.
pub(crate) async fn update_auth_settings(
    _admin: AdminOnly,
    State(state): State<AppState>,
    Json(req): Json<AuthSettingsRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut cfg = state.cfg.read().expect("lock config").clone();
    cfg.auth.open_signup = req.open_signup;
    persist(&state, cfg.clone())?;
    Ok(Json(serde_json::json!({
        "open_signup": cfg.auth.open_signup && cfg.smtp.enabled,
    })))
}

/// Information publique portée par un magic link (affichée sur la page
/// d'acceptation). Le token EST le secret : rien de sensible n'est exposé,
/// et ce renseigner l'identifiant permet aux gestionnaires de mot de passe
/// d'associer le couple identifiant/mot de passe (best practice).
#[derive(Deserialize)]
pub struct AcceptInfoQuery {
    pub token: String,
}

pub(crate) async fn accept_info(
    State(state): State<AppState>,
    Query(q): Query<AcceptInfoQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let cfg = state.cfg.read().expect("lock config");
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let Some((purpose, name)) = authx::verify_token(&secret, &q.token) else {
        return Err((StatusCode::UNAUTHORIZED, "lien invalide ou expiré".to_string()));
    };
    let user = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    Ok(Json(serde_json::json!({
        "purpose": purpose,
        "name": user.name,
        "email": user.email,
    })))
}
