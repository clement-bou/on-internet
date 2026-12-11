//! Auth : users, mots de passe (argon2), sessions cookie signées HMAC,
//! magic links (invitations / resets) et tokens Bearer pour les agents.

use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use axum::http::request::Parts;
use axum::http::StatusCode;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

pub const SESSION_COOKIE: &str = "on-internet_session";
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
/// #37 — Timeout d'inactivité des sessions UI : 5 h sans requête = session
/// expirée côté serveur (plafond absolu SESSION_TTL_SECS toujours appliqué).
pub const SESSION_IDLE_TTL_SECS: i64 = 5 * 3600;
/// Durée de vie maximale d'un token d'agent (bearer). AUCUN token n'est
/// permanent (issue #11) : à l'expiration l'agent doit être reconfiguré
/// (rollout) ou repasser par le refresh OAuth, qui renouvelle le couple.
pub const TOKEN_TTL_SECS: i64 = 90 * 24 * 3600;
pub const INVITE_TTL_SECS: i64 = 24 * 3600;
pub const RESET_TTL_SECS: i64 = 3600;
/// Magic login contextuel MCP (ADR-0018) : très court.
pub const MCP_LOGIN_TTL_SECS: i64 = 300;
/// Lien de partage (grants, ADR-0008) : même TTL que les invitations.
pub const SHARE_TTL_SECS: i64 = 24 * 3600;

/// Token de partage (ADR-0008/0009) : purpose "share", payload
/// "<user>#<site>#<email>#<nonce>". Le séparateur `#` n'existe ni dans les
/// usernames/noms de pages ([a-z0-9-]) ni dans les emails validés par
/// validate_email — le découpage est non ambigu. Le nonce est comparé à
/// `pending_shares[email]` dans la méta du site : consommé au premier
/// usage, remplacé au re-partage (lien one-shot).
pub fn sign_share(secret: &str, user: &str, site: &str, email: &str, nonce: &str) -> String {
    sign_token(secret, "share", &format!("{user}#{site}#{email}#{nonce}"), SHARE_TTL_SECS)
}

/// Décode un token de partage -> (user, site, email, nonce).
pub fn verify_share(secret: &str, value: &str) -> Option<(String, String, String, String)> {
    let (purpose, payload) = verify_token(secret, value)?;
    if purpose != "share" {
        return None;
    }
    let mut it = payload.splitn(4, '#');
    let user = it.next()?.to_string();
    let site = it.next()?.to_string();
    let email = it.next()?.to_string();
    let nonce = it.next()?.to_string();
    if user.is_empty() || site.is_empty() || email.is_empty() || nonce.is_empty() {
        return None;
    }
    Some((user, site, email, nonce))
}

/// Token d'agent rattaché à un user (un par agent/appareil).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthToken {
    pub name: String,
    pub token_hash: String,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub last_used_at: Option<i64>,
    /// Hash du refresh token OAuth associé (clients MCP type claude.ai).
    /// Rotation à chaque refresh : l'ancien est invalidé.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hash: Option<String>,
    /// SEC-8: OAuth client the token was minted for — a refresh grant must
    /// match it (public clients: the only identifying credential left).
    /// None = UI-created token (not refreshable) or pre-SEC-8 legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Scope restrictif (ADR-0013) : un token scopé « site#<owner>#<site>#<email> »
    /// n'ouvre QUE ce site en bearer (endpoints exposés API/MCP) — il ne
    /// donne JAMAIS une Identity complète (les extracteurs l'ignorent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Fin de vie du token (epoch secondes) — TOUJOURS fixée à la création
    /// (created_at + auth.token_ttl_secs). Un token expiré est refusé au
    /// bearer ; les tokens pré-existant sans date (pré-TTL) reçoivent la
    /// leur au boot (migration main.rs, âge réel pris en compte).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl AuthToken {
    /// Calcule la fin de vie d'un token : âge connu + TTL, sinon maintenant
    /// + TTL (migration des tokens hérités sans created_at).
    pub fn expiry_from(created_at: Option<i64>, ttl_secs: i64) -> i64 {
        created_at.unwrap_or_else(crate::authx::now_epoch) + ttl_secs
    }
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
    /// Hash du magic login MCP en cours (ADR-0018 — usage unique, un seul
    /// lien actif par user : un nouveau lien invalide le précédent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_login_hash: Option<String>,
    /// Quota : nombre maximum de sites (None = illimité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites: Option<usize>,
    /// Profil de quotas assigné (ADR-0012) — None = profil par défaut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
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
    /// #21 (E2 ops hardening, F7 SPEC-CHANGES applied): this password was
    /// NOT chosen by the account owner (bootstrap-generated; any future
    /// admin-assigned-password flow must set it too — RQ-1 APPROVED). While
    /// true, every authenticated action except POST /auth/set-password is
    /// 403 (gate below, cookie AND Bearer/MCP alike); the forced change
    /// clears the flag atomically with the re-hash (G1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub must_change_password: bool,
    /// Dernier compteur TOTP accepté (anti-replay : un code déjà utilisé
    /// est refusé, même dans sa fenêtre de validité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_last_counter: Option<i64>,
    /// SEC-88: a password holder vouched for the enrolled seed (enrolment
    /// with the password, or a password + TOTP login) — only then does a
    /// TOTP code count as a step-up proof.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub totp_step_up: bool,
    /// Visibilité par défaut des NOUVEAUX sites de ce user (grants/ADR-0008 :
    /// privé par défaut = safe default, override par site à la création).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_public: bool,
    /// Traçabilité : nom de l'utilisateur qui a invité ce compte
    /// (admin direct, ou demandeur approuvé).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by: Option<String>,
}

/// Comparaison à temps constant (évite le side-channel sur les HMAC et
/// les codes de récupération).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Secret de session : jamais de fallback sur chaîne vide (fail-closed).
pub fn session_secret(cfg: &crate::store::Config) -> Option<String> {
    cfg.auth.session_secret.clone().filter(|s| !s.is_empty())
}

/// Validation stricte d'un email (invites, resets, grants) : pas de
/// whitespace ni de caractères d'injection HTML/CRLF, un seul @, domaine
/// avec un point.
pub fn validate_email(email: &str) -> bool {
    let email = email.trim();
    if email.is_empty() || email.len() > 254 {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if email.matches('@').count() != 1 {
        return false;
    }
    let ok_local = !local.is_empty()
        && local.len() <= 64
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
    let ok_domain = !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    ok_local && ok_domain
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

/// Mot de passe bootstrap lisible et fort (20 caractères sans
/// ambigus, 4 groupes de 5) : l'admin le retape une fois puis le change.
pub fn generate_bootstrap_password() -> String {
    use std::io::Read;
    // Alphabet sans confusion (0/O, 1/l/I, u/v séparés).
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 20];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("lecture /dev/urandom");
    let chars: Vec<char> = buf
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    (0..4)
        .map(|g| chars[g * 5..g * 5 + 5].iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

pub fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------- Mots de passe (argon2) ----------

/// Hash du mot de passe (argon2id, paramètres explicites : 64 MiB / 3
/// itérations — au-dessus du minimum OWASP. La vérification reste
/// agnostique : les anciens hash (19 MiB) continuent de passer).
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    use argon2::password_hash::SaltString;
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
    use std::io::Read;
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| anyhow::anyhow!("lecture /dev/urandom: {e}"))?;
    let salt = SaltString::encode_b64(&buf).map_err(|e| anyhow::anyhow!("salt: {e}"))?;
    let params = Params::new(64 * 1024, 3, 1, None).map_err(|e| anyhow::anyhow!("params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hash argon2: {e}"))
}

/// SEC-6: fixed compile-time-constant dummy hash for the not-found and
/// no-password-hash login paths — SAME parameters as hash_password
/// (Argon2id v0x13, m=64 MiB, t=3, p=1), precomputed once, never re-hashed
/// per request. Both pre-argon2 401 paths become indistinguishable in
/// time from a real bad-password verify (spec SEC-low-batch, review F2).
pub const DUMMY_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=1$7kGyRj0YPUDYzd/B3L/Axg$7nKWFCRWTkIEX1TzOnJjpauk/dQmwpBYPqGEndSOWOA";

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

/// Per-session CSRF token (ADR-0020 v3): HMAC(derived_key, "csrf:" + session id).
/// Embedded in server-rendered panel surfaces (from the raw cookie, valid or
/// stale); required by csrf_guard on EVERY cookie-bearing mutating request —
/// regardless of Fetch Metadata or Origin headers (browsers that never send
/// Sec-Fetch-* must not fail open), so hosted content on ANY origin,
/// including the same subdomain, cannot forge panel actions.
/// CSRF key derived from the internal auth secret (ADR-0020 v3, key
/// separation per review F2): the browser-facing CSRF token does not share
/// its key with the X-OI-Internal-Auth infrastructure header.
pub fn derived_csrf_key(secret: &str) -> String {
    hmac_hex(secret, "csrf-key-v1")
}

pub fn session_csrf(secret: &str, sid: &str) -> String {
    hmac_hex(secret, &format!("csrf:{sid}"))
}

/// SEC-100 (issue #100): opaque session HANDLE, the only session identifier
/// the API ever serialises. `UserSession.id` IS the cookie value, so listing
/// it handed a live credential to any script sharing the origin; the handle
/// is a one-way function of the id, stable for the life of the session, and
/// useless as a cookie. Single-stage HMAC over "handle:" + id, keyed with its
/// OWN derived key (a hosted page that reads a handle must not be able to
/// turn it into the CSRF token, and vice versa).
pub fn derived_handle_key(secret: &str) -> String {
    hmac_hex(secret, "session-handle-key-v1")
}

pub fn session_handle(secret: &str, sid: &str) -> String {
    hmac_hex(&derived_handle_key(secret), &format!("handle:{sid}"))
}

/// SEC-100: the namespace label when this request was addressed to a user
/// subdomain (`<ns>.<base>`), None on a platform host. `crate::nsorigin` owns
/// the definition, resolved from the Host header AND the configured subdomain
/// bases — a request cannot steer it. SEC-88's `is_user_origin`
/// (api::auth_routes) keeps answering its own, broader question for the
/// step-up refusal and is left untouched.
pub fn request_namespace(
    state: &crate::store::AppState,
    headers: &axum::http::HeaderMap,
) -> Option<String> {
    let host = headers.get(axum::http::header::HOST)?.to_str().ok()?;
    let bases = {
        let cfg = state.cfg.read().expect("lock config");
        namespace_bases(&cfg)
    };
    crate::nsorigin::namespace_of_host(host, &bases)
}

/// SEC-100 (#100 review): the bases a namespace host can sit under — every
/// configured `environments.*.subdomain_base`, PLUS the registrable form of
/// `server.public_url`, the fallback SEC-88's `is_user_origin` already takes.
/// Without it a deployment that never set `subdomain_base` has no namespace
/// host at all, so the whole gate silently does not exist while nginx keeps
/// serving the wildcard vhost.
pub(crate) fn namespace_bases(cfg: &crate::store::Config) -> Vec<String> {
    let configured: Vec<String> = cfg
        .environments
        .values()
        .filter_map(|e| e.subdomain_base.clone())
        .collect();
    namespace_bases_for(configured, &crate::api::auth_routes::registrable_of(cfg))
}

/// The pure half of `namespace_bases`: the configured bases plus the
/// registrable fallback, which is dropped when empty or already covered.
fn namespace_bases_for(configured: Vec<String>, registrable: &str) -> Vec<String> {
    let registrable = crate::nsorigin::normalize_host(registrable);
    let mut bases = configured;
    if !registrable.is_empty()
        && !bases
            .iter()
            .any(|b| crate::nsorigin::normalize_host(b) == registrable)
    {
        bases.push(registrable);
    }
    bases
}

/// SEC-100: refusal of a cookie identity that is not the namespace owner.
/// Fixed body: it names neither the session nor the user, and does not say
/// whether the session exists at all.
fn namespace_refusal() -> AuthError {
    AuthError {
        status: StatusCode::FORBIDDEN,
        location: None,
        message: "forbidden: platform session not accepted on this namespace host"
            .to_string(),
    }
}

/// Session id from a raw Cookie header value, if present.
pub fn session_id_from_cookie_header(cookie_header: &str) -> Option<String> {
    for pair in cookie_header.split(';') {
        let pair = pair.trim();
        if let Some(v) = pair.strip_prefix("on-internet_session=") {
            return Some(v.to_string());
        }
    }
    None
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
    if !ct_eq(&hmac_hex(secret, &payload), parts[3]) {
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

/// Valeurs du cookie de session présentes dans un header Cookie, dans
/// l'ordre. Un navigateur peut porter DEUX cookies homonymes : un host-only
/// (posé avant que le Domain=<racine> existe) et le Domain actuel — le
/// clear/logout ne supprime jamais la variante host-only, qui survit donc
/// indéfiniment. Tout consommateur doit essayer TOUTES les valeurs.
pub fn session_cookie_values(cookies: &str) -> Vec<&str> {
    let prefix = format!("{SESSION_COOKIE}=");
    cookies
        .split(';')
        .map(|c| c.trim())
        .filter_map(|c| c.strip_prefix(&prefix))
        .collect()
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

/// Résout UNIQUEMENT un header `Authorization: Bearer <token>` en
/// Identity (sans fallback cookie). Utilisé par l'endpoint interne
/// /auth/site-access-bearer : les endpoints MCP des apps exigent un
/// token, jamais une session navigateur (ADR-0013).
pub fn identity_from_bearer(
    state: &crate::store::AppState,
    headers: &axum::http::HeaderMap,
) -> Option<Identity> {
    let value = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    let hash = hash_token(token);
    let now = now_epoch();
    let mut cfg = state.cfg.write().expect("lock config");
    for user in &mut cfg.auth.users {
        if let Some(tok) = user.tokens.iter_mut().find(|t| {
            t.token_hash == hash
                && t.scope.is_none() // les tokens scopés ne sont pas des identities
                && t.expires_at.map(|e| e > now).unwrap_or(false)
        }) {
            if tok.last_used_at.map(|t| now - t > 3600).unwrap_or(true) {
                tok.last_used_at = Some(now);
            }
            return Some(Identity {
                name: user.name.clone(),
                role: user.role.clone(),
            });
        }
    }
    None
}

/// Vrai si le header Authorization contient un token SCOPÉ valide qui
/// couvre ce site : scope "site#<owner>#<site>#<email>" (ADR-0013).
/// Utilisé par les endpoints d'accès interne (site_access*) en plus des
/// tokens utilisateur complets.
pub fn scoped_site_token_allows(
    state: &crate::store::AppState,
    headers: &axum::http::HeaderMap,
    owner: &str,
    site: &str,
    channel: &str,
) -> bool {
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let hash = hash_token(token);
    let now = now_epoch();
    let prefix = format!("site#{owner}#{site}#");
    let suffix = format!("#{channel}");
    let cfg = state.cfg.read().expect("lock config");
    cfg.auth.users.iter().flat_map(|u| &u.tokens).any(|t| {
        t.token_hash == hash
            && t.expires_at.map(|e| e > now).unwrap_or(false)
            && t.scope
                .as_deref()
                .map(|s| s.starts_with(&prefix) && s.ends_with(&suffix))
                .unwrap_or(false)
    })
}

/// The ONLY path exempt from the #21 forced-change gate: the forced
/// change itself (set_password). Kept as a constant so the extractor and
/// tests cannot drift apart.
pub const FORCED_CHANGE_PATH: &str = "/auth/set-password";
/// Browser landing page for a flagged account (Location header of the
/// gate response). Served WITHOUT identity (own CSRF embedded from the
/// raw cookie, same pattern as the anonymous panel shell).
pub const FORCED_CHANGE_PAGE: &str = "/auth/change-password";

/// #21 (G4/gate): rejection of the identity extractors. Carries an
/// optional Location header so a flagged BROWSER caller is directed to
/// the forced-change form (cookie callers never see a bare 403).
#[derive(Debug, Clone)]
pub struct AuthError {
    pub status: StatusCode,
    pub location: Option<String>,
    pub message: String,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let mut resp = (self.status, self.message).into_response();
        if let Some(loc) = self.location {
            if let Ok(v) = axum::http::HeaderValue::from_str(&loc) {
                resp.headers_mut().insert(axum::http::header::LOCATION, v);
            }
        }
        resp
    }
}

/// SEC-100 (#100 review): the forced-change landing page. On a namespace
/// host the relative page would 404 (the form is a credential surface),
/// so the Location points at the platform host there. Computed by callers
/// that already hold the config lock — the gate must not re-lock it.
fn forced_change_page(namespace: Option<&str>, cfg: &crate::store::Config) -> String {
    if namespace.is_some() {
        format!("{}/auth/change-password", crate::api::platform_base(cfg))
    } else {
        FORCED_CHANGE_PAGE.to_string()
    }
}

/// #21 gate: a flagged account may do NOTHING except the forced change.
/// Uniform for cookie (UI), Bearer (agents) and MCP callers — the only
/// exception is the change endpoint itself, so its handler is the sole
/// place a flagged identity resolves successfully. Token EMISSION is
/// inside the gate for free (minting routes extract this same identity,
/// RQ-3 condition (i)). Hosted-content reads via SCOPED site tokens
/// (nginx auth_request internal path) are NOT account actions and stay
/// allowed (ADR-0022).
fn forced_change_gate(flagged: bool, path: &str, forced_page: &str) -> Result<(), AuthError> {
    if flagged && path != FORCED_CHANGE_PATH {
        Err(AuthError {
            status: StatusCode::FORBIDDEN,
            location: Some(forced_page.to_string()),
            message: "password_change_required: this account was created with a password it did not choose - set a new one via POST /auth/set-password before any other action".to_string(),
        })
    } else {
        Ok(())
    }
}

impl FromRequestParts<crate::store::AppState> for Identity {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        let err = |msg: &str| AuthError {
            status: StatusCode::UNAUTHORIZED,
            location: None,
            message: msg.to_string(),
        };
        // SEC-100: namespace label of this request, resolved ONCE — the
        // bearer branch below holds the config lock across its loop, so
        // the gate and forced_change_page must not re-resolve it.
        let namespace = request_namespace(state, &parts.headers);

        // 1) Bearer : tokens d'agents (tokens[] + legacy token_hash).
        // Si le Bearer est invalide, on NE REJETTE PAS immédiatement : un
        // navigateur peut porter un token périmé en localStorage (rotation)
        // ALORS que sa session cookie est valide — on retombe sur le cookie.
        // Un agent (curl/SDK) n'a pas de cookie : le refus final est le même.
        let mut had_bearer = false;
        if let Some(value) = parts.headers.get(axum::http::header::AUTHORIZATION) {
            if let Ok(header) = value.to_str() {
                had_bearer = true;
                if let Some(token) = header.strip_prefix("Bearer ") {
                    let hash = hash_token(token);
                    let now = now_epoch();
                    let mut cfg = state.cfg.write().expect("lock config");
                    // Forced-change Location, computed under the lock we
                    // already hold (SEC-100 review).
                    let forced_page = forced_change_page(namespace.as_deref(), &cfg);
                    for user in &mut cfg.auth.users {
                        // Fin de vie OBLIGATOIRE (issue #11) : un token
                        // expiré (ou sans date, fail-closed) est refusé —
                        // pas de bearer permanent.
                        if let Some(tok) = user.tokens.iter_mut().find(|t| {
                            t.token_hash == hash
                                && t.scope.is_none() // scopé = pas une identity
                                && t.expires_at.map(|e| e > now).unwrap_or(false)
                        }) {
                            // last_used rafraîchi au maximum toutes les heures (mémoire,
                            // persisté à la prochaine sauvegarde de la config).
                            if tok.last_used_at.map(|t| now_epoch() - t > 3600).unwrap_or(true) {
                                tok.last_used_at = Some(now_epoch());
                            }
                            forced_change_gate(
                                user.must_change_password,
                                parts.uri.path(),
                                &forced_page,
                            )?;
                            return Ok(Identity {
                                name: user.name.clone(),
                                role: user.role.clone(),
                            });
                        }
                        if user.token_hash.as_deref() == Some(hash.as_str()) {
                            forced_change_gate(
                                user.must_change_password,
                                parts.uri.path(),
                                &forced_page,
                            )?;
                            return Ok(Identity {
                                name: user.name.clone(),
                                role: user.role.clone(),
                            });
                        }
                    }
                }
            }
        }

        // 2) Cookie de session : humains. Sessions révocables côté serveur ;
        //    les anciens cookies HMAC restent acceptés jusqu'à expiration.
        //    Plusieurs cookies homonymes peuvent coexister (host-only
        //    historique + Domain=<racine>) : on essaie chaque valeur, la
        //    première qui résout gagne — cf. session_cookie_values.
        if let Some(value) = parts.headers.get(axum::http::header::COOKIE) {
            let cookies = value.to_str().map_err(|_| err("cookie invalide"))?;
            let candidates = session_cookie_values(cookies);
            // SEC-100: on a user subdomain a COOKIE identity is accepted only
            // for that namespace's owner — a hosted page shares the origin,
            // so every other ambient session (admins included: they belong
            // on admin.<base>) is refused here, before any handler runs.
            // Page-visibility subrequests keep resolving the visitor.
            // Review fix: a refusing candidate does NOT end the search — a
            // jar can carry a foreign cookie in front of the owner's own —
            // so the next candidate is tried; 403 only when NO candidate is
            // acceptable AND at least one was refused for the namespace.
            let exempt = crate::nsorigin::is_exempt_path(parts.uri.path());
            let mut refused_for_namespace = false;
            let mut gate_ok = |user: &str| -> bool {
                match namespace.as_deref() {
                    Some(ns) if !exempt && user != ns => {
                        refused_for_namespace = true;
                        false
                    }
                    _ => true,
                }
            };
            // a) Sessions serveur (B1a) : identifiants opaques dans le store.
            for token in &candidates {
                if let Some(session) = crate::sessions::lookup(state, token) {
                    let cfg = state.cfg.read().expect("lock config");
                    if let Some(user) = cfg.auth.users.iter().find(|u| u.name == session.user) {
                        if !gate_ok(&user.name) {
                            continue;
                        }
                        forced_change_gate(
                            user.must_change_password,
                            parts.uri.path(),
                            &forced_change_page(namespace.as_deref(), &cfg),
                        )?;
                        return Ok(Identity {
                            name: user.name.clone(),
                            role: user.role.clone(),
                        });
                    }
                }
            }
            // b) Legacy HMAC : accepté jusqu'à expiration naturelle (≤ TTL).
            //    Sans secret configuré, pas de fallback sur une clé vide (L2).
            for token in &candidates {
                let cfg = state.cfg.read().expect("lock config");
                if let Some(secret) = session_secret(&cfg) {
                    if let Some((purpose, user_name)) = verify_token(&secret, token) {
                        if purpose == "session" {
                            if let Some(user) = cfg.auth.users.iter().find(|u| u.name == user_name) {
                                if !gate_ok(&user.name) {
                                    continue;
                                }
                                forced_change_gate(
                                    user.must_change_password,
                                    parts.uri.path(),
                                    &forced_change_page(namespace.as_deref(), &cfg),
                                )?;
                                return Ok(Identity {
                                    name: user.name.clone(),
                                    role: user.role.clone(),
                                });
                            }
                        }
                    }
                }
            }
            if refused_for_namespace {
                return Err(namespace_refusal());
            }
        }

        // Refus final : message distinct selon qu'un Bearer (invalide) était
        // présent ou pas — aide au diagnostic côté UI.
        if had_bearer {
            Err(err("token invalide (ou session expirée)"))
        } else {
            Err(err("authentification requise (Bearer ou session)"))
        }
    }
}

/// Identité avec privilèges admin exigés.
pub struct AdminOnly(pub Identity);

impl FromRequestParts<crate::store::AppState> for AdminOnly {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        let id = Identity::from_request_parts(parts, state).await?;
        if id.is_admin() {
            Ok(AdminOnly(id))
        } else {
            Err(AuthError {
                status: StatusCode::FORBIDDEN,
                location: None,
                message: "admin privileges required".to_string(),
            })
        }
    }
}

/// Identité optionnelle : None si l'appelant est anonyme (pas d'erreur).
/// Utilisé pour les checks de visibilité des sites (auth_request nginx).
pub struct OptionalIdentity(pub Option<Identity>);

impl FromRequestParts<crate::store::AppState> for OptionalIdentity {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::store::AppState,
    ) -> Result<Self, Self::Rejection> {
        match Identity::from_request_parts(parts, state).await {
            Ok(id) => Ok(OptionalIdentity(Some(id))),
            // ANONYMOUS (401) stays anonymous — the whole point of the
            // optional extractor (site visibility, anonymous panel shell).
            Err(e) if e.status == StatusCode::UNAUTHORIZED => Ok(OptionalIdentity(None)),
            // F2 (goldfish round 2 on PR #48): every OTHER refusal —
            // today the #21 gate 403 — PROPAGATES. Swallowing it made
            // /oauth/authorize serve the login form to a flagged session
            // and handed the rest of the optional surfaces a silent
            // None; the EARS letter demands the same gate everywhere.
            Err(e) => Err(e),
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

/// Vérifie un code TOTP (fenêtre ±1). Retourne le compteur correspondant
/// si le code est valide (pour l'anti-replay côté appelant).
pub fn verify_totp(secret: &str, code: &str) -> Option<i64> {
    let bytes = base32_decode(secret);
    let now = now_epoch();
    let counter = now / TOTP_STEP_SECS;
    let Ok(code) = code.trim().parse::<u32>() else {
        return None;
    };
    (-TOTP_WINDOW..=TOTP_WINDOW)
        .map(|w| counter + w)
        .find(|&c| hotp(&bytes, c as u64) == code)
}

/// Génère les codes de récupération (format xxxx-xxxx-xxxx, hashés au stockage).
pub fn generate_recovery_codes() -> Vec<(String, String)> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let raw = generate_token();
            let display = format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..12]);
            let hash = hash_token(&display);
            (display, hash)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_compares_without_early_exit_semantics() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert!(!ct_eq("abcd", "abc"));
        assert!(!ct_eq("", "a"));
        assert!(!ct_eq("a", ""));
    }

    #[test]
    fn dummy_hash_parses_and_rejects() {
        // SEC-6: the dummy must verify like a real hash would (cost paid),
        // and never authenticate anything.
        assert!(!verify_password(DUMMY_HASH, "anything"));
        assert!(!verify_password(DUMMY_HASH, "on-internet-dummy-verify-x"));
        assert!(argon2::PasswordHash::new(DUMMY_HASH).is_ok());
    }

    /// SEC-100 (ac159): the session handle is deterministic per session, is
    /// distinct per session, is one-way, and is a DIFFERENT value from the
    /// CSRF token of the same session (separate derived keys), so a handle a
    /// hosted page may read never becomes a CSRF token.
    #[test]
    fn session_handle_is_stable_distinct_and_not_the_csrf_token() {
        let secret = "test-secret-0123456789";
        let sid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let h = session_handle(secret, sid);
        assert_eq!(h, session_handle(secret, sid), "stable for the session");
        assert_ne!(h, session_handle(secret, other), "distinct per session");
        assert_ne!(h, sid, "never the cookie value");
        assert_ne!(h, session_csrf(secret, sid), "separate key from CSRF");
        assert_ne!(h, session_csrf(secret, other), "separate key from CSRF");
        assert_eq!(h.len(), 64, "lowercase hex HMAC-SHA256");
        assert!(h.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(h, session_handle(secret, sid), "deterministic across calls");
        assert_ne!(h, session_handle("another-secret", sid), "keyed");
        assert_ne!(
            derived_handle_key(secret),
            derived_csrf_key(secret),
            "handle and CSRF keys are separated"
        );
    }

    /// SEC-100 (#100 review, deepseek finding 5): a config that never set
    /// `subdomain_base` must still be gated — the registrable form of
    /// `server.public_url` is appended, as SEC-88's `is_user_origin` does,
    /// and an empty/failing public_url appends nothing (fail-closed is the
    /// configured base's job, not a bogus `""` host).
    #[test]
    fn namespace_bases_take_the_registrable_fallback() {
        // Nothing configured: the fallback is the only base.
        assert_eq!(
            namespace_bases_for(vec![], "on-internet.cloud"),
            vec!["on-internet.cloud".to_string()]
        );
        // Already covered, whatever the spelling of the configured base.
        for same in [".on-internet.cloud", "ON-INTERNET.cloud", "on-internet.cloud."] {
            assert_eq!(
                namespace_bases_for(vec![same.to_string()], "on-internet.cloud"),
                vec![same.to_string()],
                "no duplicate for {same:?}"
            );
        }
        // An IP literal / single label leaves registrable_of empty: nothing added.
        assert_eq!(namespace_bases_for(vec!["e2e.local".to_string()], ""), vec!["e2e.local".to_string()]);
        assert!(namespace_bases_for(vec![], "").is_empty());
        // Both kept, in order.
        assert_eq!(
            namespace_bases_for(vec!["e2e.local".to_string()], "example.com"),
            vec!["e2e.local".to_string(), "example.com".to_string()]
        );
    }

    #[test]
    fn password_hash_roundtrip_argon2id() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "correct horse battery staple"));
        assert!(!verify_password(&hash, "wrong password"));
        // Deux hachages du même mot de passe diffèrent (sel aléatoire).
        assert_ne!(hash, hash_password("correct horse battery staple").unwrap());
    }

    #[test]
    fn recovery_codes_format_and_uniqueness() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let mut hashes = std::collections::HashSet::new();
        for (display, hash) in &codes {
            // format xxxx-xxxx-xxxx
            let parts: Vec<&str> = display.split('-').collect();
            assert_eq!(parts.len(), 3);
            assert!(parts.iter().all(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_alphanumeric())));
            assert!(hashes.insert(hash.as_str()));
            assert_eq!(hash, &hash_token(display));
        }
    }

    #[test]
    fn totp_verifies_and_returns_counter() {
        let secret = generate_totp_secret();
        let bytes = base32_decode(&secret);
        let counter = now_epoch() / TOTP_STEP_SECS;
        let code = format!("{:06}", hotp(&bytes, counter as u64));
        assert_eq!(verify_totp(&secret, &code), Some(counter));
        // Hors fenêtre : refusé. Non numérique : refusé.
        let far = format!("{:06}", hotp(&bytes, (counter + 100) as u64));
        assert!(verify_totp(&secret, &far).is_none());
        assert!(verify_totp(&secret, "not-a-code").is_none());
    }

    #[test]
    fn session_secret_fail_closed() {
        let cfg: crate::store::Config = serde_json::from_value(serde_json::json!({
            "server": {"listen": "127.0.0.1:8180"},
            "kubernetes": {"namespace": "mssf", "site_image": "nginx:alpine", "node_ip": "127.0.0.1", "max_html_bytes": 900000}
        }))
        .unwrap();
        // Absent -> None (fail closed, jamais de secret vide).
        assert!(session_secret(&cfg).is_none());
        let mut cfg = cfg;
        cfg.auth.session_secret = Some("s3cret".to_string());
        assert_eq!(session_secret(&cfg).as_deref(), Some("s3cret"));
        cfg.auth.session_secret = Some("".to_string());
        assert!(session_secret(&cfg).is_none());
    }

    #[test]
    fn validate_email_rejects_dangerous_input() {
        assert!(validate_email("clement.boulanger@icloud.com"));
        assert!(validate_email("a@b.co"));
        // CRLF (injection d'en-tête), HTML, espaces, sans @, trop long.
        assert!(!validate_email("a@b.co\r\nBcc: x@y.z"));
        assert!(!validate_email("<script>@b.co"));
        assert!(!validate_email("a b@c.co"));
        assert!(!validate_email("not-an-email"));
        assert!(!validate_email(&format!("{}@b.co", "a".repeat(250))));
    }

    #[test]
    fn token_expiry_from_age() {
        // Issue #11 : fin de vie calculée depuis l'âge RÉEL du token.
        let now = now_epoch();
        assert_eq!(AuthToken::expiry_from(Some(now - 3600), 7200), now - 3600 + 7200);
        // Token hérité sans created_at : bail complet depuis maintenant.
        let e = AuthToken::expiry_from(None, 100);
        assert!(e >= now + 100 && e <= now_epoch() + 100);
        // Un token ancien au-delà du TTL est déjà mort à la migration.
        let dead = AuthToken::expiry_from(Some(now - TOKEN_TTL_SECS - 1), TOKEN_TTL_SECS);
        assert!(dead < now, "les tokens infinis hérités meurent selon leur âge");
    }

    #[test]
    fn signed_token_roundtrip_and_expiry() {
        let secret = "test-secret";
        let tok = sign_token(secret, "invite", "clement", 3600);
        assert_eq!(verify_token(secret, &tok), Some(("invite".to_string(), "clement".to_string())));
        // Secret différent : rejeté. Payload altéré : rejeté.
        assert!(verify_token("other", &tok).is_none());
        let mut bad = tok.clone();
        bad.push('x');
        assert!(verify_token(secret, &bad).is_none());
        // Expiré : rejeté.
        let expired = sign_token(secret, "invite", "clement", -1);
        assert!(verify_token(secret, &expired).is_none());
    }
}
