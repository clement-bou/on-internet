//! Sessions humaines, mots de passe et magic links (invites, resets).

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::authx::{self, AdminOnly, AuthUser, Identity, ROLE_ADMIN, ROLE_USER};
use crate::store::AppState;

use super::{base_url, cookie_domain, persist, secure_request};

#[derive(Deserialize)]
pub struct LoginRequest {
    /// Email ou nom d'utilisateur.
    pub login: String,
    pub password: String,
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
}

#[derive(serde::Serialize)]
pub struct InviteResponse {
    pub name: String,
    pub role: String,
    pub invite_url: String,
}

#[derive(serde::Serialize)]
pub struct ResetResponse {
    pub reset_url: String,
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
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let session = authx::sign_token(&secret, "session", &user.name, authx::SESSION_TTL_SECS);
    let secure = secure_request(&headers);
    let domain = cookie_domain(&cfg);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user.name.clone(),
            role: user.role.clone(),
        }),
    ))
}

pub(crate) async fn logout(headers: HeaderMap) -> impl IntoResponse {
    let secure = secure_request(&headers);
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, authx::clear_session_cookie(secure, None))],
    )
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
    });
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let token = authx::sign_token(&secret, "invite", &name, authx::INVITE_TTL_SECS);
    persist(&state, cfg)?;
    let invite_url = format!("{}/auth/accept?token={token}", base_url(&headers));
    Ok((StatusCode::CREATED, Json(InviteResponse {
        name,
        role,
        invite_url,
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
    let secret = cfg.auth.session_secret.clone().unwrap_or_default();
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == req.name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "utilisateur introuvable".to_string()))?;
    let token = authx::sign_token(&secret, "reset", &req.name, authx::RESET_TTL_SECS);
    user.reset_token_hash = Some(authx::hash_token(&token));
    persist(&state, cfg)?;
    Ok(Json(ResetResponse {
        reset_url: format!("{}/auth/accept?token={token}", base_url(&headers)),
    }))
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
    let session = authx::sign_token(&secret, "session", &user_name, authx::SESSION_TTL_SECS);
    let secure = secure_request(&headers);
    Ok((
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            authx::session_cookie(&session, secure, domain.as_deref()),
        )],
        Json(Whoami {
            name: user_name,
            role,
        }),
    ))
}
