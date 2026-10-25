//! Auth : users, mots de passe (argon2), sessions cookie signées HMAC,
//! magic links (invitations / resets) et tokens Bearer pour les agents.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

pub const SESSION_COOKIE: &str = "on-internet_session";
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
pub const INVITE_TTL_SECS: i64 = 24 * 3600;
pub const RESET_TTL_SECS: i64 = 3600;

/// Token d'agent rattaché à un user (un par agent/appareil).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthToken {
    pub name: String,
    pub token_hash: String,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUser {
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: String,
    /// Hash argon2 du mot de passe (None = pas encore inscrit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    /// Tokens d'agents (multiples par user).
    #[serde(default)]
    pub tokens: Vec<AuthToken>,
    /// Legacy : token unique d'avant la v2, migré vers tokens[] au boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    /// Hash du magic link de reset en cours (usage unique).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_token_hash: Option<String>,
    /// Quota : nombre maximum de sites (None = illimité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites: Option<usize>,
    /// Secret TOTP activé (base32) — None = 2FA désactivée.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    /// Secret TOTP en attente de confirmation (setup démarré, non validé).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_pending_secret: Option<String>,
    /// Hashes des codes de récupération non consommés.
    #[serde(default)]
    pub totp_recovery: Vec<String>,
    /// L'admin exige la 2FA pour ce user (bannière UI tant que non activée).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required_totp: bool,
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

pub fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------- Mots de passe (argon2) ----------

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    use std::io::Read;
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| anyhow::anyhow!("lecture /dev/urandom: {e}"))?;
    let salt = SaltString::encode_b64(&buf).map_err(|e| anyhow::anyhow!("salt: {e}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hash argon2: {e}"))
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

// ---------- Valeurs signées HMAC : sessions + magic links ----------

type HmacSha256 = Hmac<Sha256>;

fn hmac_hex(secret: &str, payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("clé hmac");
    mac.update(payload.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Valeur signée : "<purpose>:<user>:<exp>:<hmac>".
pub fn sign_token(secret: &str, purpose: &str, user: &str, ttl_secs: i64) -> String {
    let exp = now_epoch() + ttl_secs;
    let payload = format!("{purpose}:{user}:{exp}");
    format!("{payload}:{}", hmac_hex(secret, &payload))
}

/// Vérifie une valeur signée → (purpose, user). None si invalide ou expirée.
pub fn verify_token(secret: &str, value: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 4 {
        return None;
    }
    let exp: i64 = parts[2].parse().ok()?;
    if exp < now_epoch() {
        return None;
    }
    let payload = format!("{}:{}:{}", parts[0], parts[1], parts[2]);
    if hmac_hex(secret, &payload) != parts[3] {
        return None;
    }
    Some((parts[0].to_string(), parts[1].to_string()))
}

pub fn session_cookie(value: &str, secure: bool, domain: Option<&str>) -> String {
    format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{}{}",
        if secure { "; Secure" } else { "" },
        domain.map(|d| format!("; Domain={d}")).unwrap_or_default(),
    )
}

pub fn clear_session_cookie(secure: bool, domain: Option<&str>) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}{}",
        if secure { "; Secure" } else { "" },
        domain.map(|d| format!("; Domain={d}")).unwrap_or_default(),
    )
}

/// Identité authentifiée d'une requête (Bearer agent ou session humaine).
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

impl FromRequestParts<crate::store::AppState> for Identity {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        let err = |msg: &str| (StatusCode::UNAUTHORIZED, msg.to_string());

        // 1) Bearer : tokens d'agents (tokens[] + legacy token_hash).
        if let Some(value) = parts.headers.get(axum::http::header::AUTHORIZATION) {
            let header = value
                .to_str()
                .map_err(|_| err("header Authorization invalide"))?;
            let token = header
                .strip_prefix("Bearer ")
                .ok_or_else(|| err("authentification Bearer attendue"))?;
            let hash = hash_token(token);
            let mut cfg = state.cfg.write().expect("lock config");
            for user in &mut cfg.auth.users {
                if let Some(tok) = user.tokens.iter_mut().find(|t| t.token_hash == hash) {
                    // last_used rafraîchi au maximum toutes les heures (mémoire,
                    // persisté à la prochaine sauvegarde de la config).
                    if tok.last_used_at.map(|t| now_epoch() - t > 3600).unwrap_or(true) {
                        tok.last_used_at = Some(now_epoch());
                    }
                    return Ok(Identity {
                        name: user.name.clone(),
                        role: user.role.clone(),
                    });
                }
                if user.token_hash.as_deref() == Some(hash.as_str()) {
                    return Ok(Identity {
                        name: user.name.clone(),
                        role: user.role.clone(),
                    });
                }
            }
            return Err(err("token invalide"));
        }

        // 2) Cookie de session : humains. Sessions révocables côté serveur ;
        //    les anciens cookies HMAC restent acceptés jusqu'à expiration.
        if let Some(value) = parts.headers.get(axum::http::header::COOKIE) {
            let cookies = value.to_str().map_err(|_| err("cookie invalide"))?;
            let prefix = format!("{SESSION_COOKIE}=");
            let token = cookies
                .split(';')
                .map(|c| c.trim())
                .find_map(|c| c.strip_prefix(&prefix));
            if let Some(token) = token {
                // a) Session serveur (B1a) : identifiant opaque dans le store.
                if let Some(session) = crate::sessions::lookup(state, token) {
                    let cfg = state.cfg.read().expect("lock config");
                    if let Some(user) = cfg.auth.users.iter().find(|u| u.name == session.user) {
                        return Ok(Identity {
                            name: user.name.clone(),
                            role: user.role.clone(),
                        });
                    }
                }
                // b) Legacy HMAC : accepté jusqu'à expiration naturelle (≤ TTL).
                let cfg = state.cfg.read().expect("lock config");
                let secret = cfg.auth.session_secret.clone().unwrap_or_default();
                if let Some((purpose, user_name)) = verify_token(&secret, token) {
                    if purpose == "session" {
                        if let Some(user) = cfg.auth.users.iter().find(|u| u.name == user_name) {
                            return Ok(Identity {
                                name: user.name.clone(),
                                role: user.role.clone(),
                            });
                        }
                    }
                }
            }
        }

        Err(err("authentification requise (Bearer ou session)"))
    }
}

/// Identité avec privilèges admin exigés.
pub struct AdminOnly(pub Identity);

impl FromRequestParts<crate::store::AppState> for AdminOnly {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        let id = Identity::from_request_parts(parts, state).await?;
        if id.is_admin() {
            Ok(AdminOnly(id))
        } else {
            Err((StatusCode::FORBIDDEN, "privilèges admin requis".to_string()))
        }
    }
}

/// Identité optionnelle : None si l'appelant est anonyme (pas d'erreur).
/// Utilisé pour les checks de visibilité des sites (auth_request nginx).
pub struct OptionalIdentity(pub Option<Identity>);

impl FromRequestParts<crate::store::AppState> for OptionalIdentity {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        match Identity::from_request_parts(parts, state).await {
            Ok(id) => Ok(OptionalIdentity(Some(id))),
            Err(_) => Ok(OptionalIdentity(None)),
        }
    }
}

// ---------- TOTP (RFC 6238) — 2FA optionnelle, chantier B1b ----------

const TOTP_STEP_SECS: i64 = 30;
const TOTP_DIGITS: u32 = 6;
/// Tolérance ±1 fenêtre (horloge légèrement décalée).
const TOTP_WINDOW: i64 = 1;
const RECOVERY_CODE_COUNT: usize = 10;

/// Encodage Base32 (RFC 4648, sans padding) pour les secrets TOTP.
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Décode le Base32 d'un secret TOTP (tolérant : ignore espaces et casse).
fn base32_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars().filter(|c| !c.is_whitespace()) {
        let Some(v) = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .find(c.to_ascii_uppercase())
            .map(|i| i as u32)
        else {
            continue;
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    out
}

/// Code TOTP pour un compteur donné (dynamic truncation du RFC 4226).
fn hotp(secret: &[u8], counter: u64) -> u32 {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;
    let mut msg = [0u8; 8];
    msg.copy_from_slice(&counter.to_be_bytes());
    let mut mac = HmacSha1::new_from_slice(secret).expect("clé hmac");
    mac.update(&msg);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    code % 10_u32.pow(TOTP_DIGITS)
}

/// Génère un secret TOTP (20 octets, base32).
pub fn generate_totp_secret() -> String {
    let secret = generate_token(); // 32 octets hex : source d'aléa
    let bytes: Vec<u8> = secret
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .take(20)
        .collect();
    base32_encode(&bytes)
}

/// URI otpauth:// pour les apps (QR code côté UI).
pub fn otpauth_uri(user: &str, secret: &str) -> String {
    format!("otpauth://totp/on-internet:{user}?secret={secret}&issuer=on-internet&digits={TOTP_DIGITS}&period={TOTP_STEP_SECS}")
}

/// Vérifie un code TOTP (fenêtre ±1).
pub fn verify_totp(secret: &str, code: &str) -> bool {
    let bytes = base32_decode(secret);
    let now = now_epoch();
    let counter = now / TOTP_STEP_SECS;
    let Ok(code) = code.trim().parse::<u32>() else {
        return false;
    };
    (-TOTP_WINDOW..=TOTP_WINDOW).any(|w| hotp(&bytes, (counter + w) as u64) == code)
}

/// Génère les codes de récupération (format xxxx-xxxx, hashés au stockage).
pub fn generate_recovery_codes() -> Vec<(String, String)> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let raw = generate_token();
            let display = format!("{}-{}", &raw[..4], &raw[4..8]);
            let hash = hash_token(&display);
            (display, hash)
        })
        .collect()
}
