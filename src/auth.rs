use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUser {
    pub name: String,
    pub token_hash: String,
    pub role: String,
}

/// Hash SHA-256 d'un token, préfixé pour distinguer le schéma.
pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    format!("sha256${digest:x}")
}

/// Génère un token aléatoire (32 octets depuis /dev/urandom, hex).
pub fn generate_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("lecture /dev/urandom");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Identité authentifiée d'une requête, extraite du header Bearer.
#[derive(Debug, Clone)]
pub struct Identity {
    pub name: String,
    pub role: String,
}

impl Identity {
    pub fn is_admin(&self) -> bool {
        self.role == ROLE_ADMIN
    }
}

impl FromRequestParts<crate::api::AppState> for Identity {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::api::AppState,
    ) -> Result<Self, Self::Rejection> {
        let err = |msg: &str| (StatusCode::UNAUTHORIZED, msg.to_string());
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| err("header Authorization manquant"))?;

        let token = header
            .strip_prefix("Bearer ")
            .ok_or_else(|| err("authentification Bearer attendue"))?;

        let cfg = state.cfg.read().expect("lock config");
        let user = cfg
            .auth
            .users
            .iter()
            .find(|u| u.token_hash == hash_token(token))
            .ok_or_else(|| err("token invalide"))?;

        Ok(Identity {
            name: user.name.clone(),
            role: user.role.clone(),
        })
    }
}

/// Identité avec privilèges admin exigés.
pub struct AdminOnly(pub Identity);

impl FromRequestParts<crate::api::AppState> for AdminOnly {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::api::AppState,
    ) -> Result<Self, Self::Rejection> {
        let id = Identity::from_request_parts(parts, state).await?;
        if id.is_admin() {
            Ok(AdminOnly(id))
        } else {
            Err((StatusCode::FORBIDDEN, "privilèges admin requis".to_string()))
        }
    }
}
