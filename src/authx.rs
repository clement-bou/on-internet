//! Auth: users, passwords (argon2), HMAC-signed cookie sessions,
//! magic links (invitations / resets) and Bearer tokens for agents.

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
/// #37 — UI session idle timeout: 5 h without a request = session
/// expired server-side (the SESSION_TTL_SECS absolute cap still applies).
pub const SESSION_IDLE_TTL_SECS: i64 = 5 * 3600;
/// Max lifetime of an agent token (bearer). NO token is
/// permanent (issue #11): at expiration the agent must be reconfigured
/// (rollout) or go through the OAuth refresh again, which renews the pair.
pub const TOKEN_TTL_SECS: i64 = 90 * 24 * 3600;
pub const INVITE_TTL_SECS: i64 = 24 * 3600;
pub const RESET_TTL_SECS: i64 = 3600;
/// Contextual MCP magic login (ADR-0018): very short.
pub const MCP_LOGIN_TTL_SECS: i64 = 300;
/// Share link (grants, ADR-0008): same TTL as invites.
pub const SHARE_TTL_SECS: i64 = 24 * 3600;

/// Share token (ADR-0008/0009): purpose "share", payload
/// "<user>#<site>#<email>#<nonce>". The `#` separator appears in neither
/// usernames/page names ([a-z0-9-]) nor in emails validated by
/// validate_email — the parsing is unambiguous. The nonce is compared to
/// `pending_shares[email]` in the site meta: consumed on first
/// use, replaced on re-share (one-shot link).
pub fn sign_share(secret: &str, user: &str, site: &str, email: &str, nonce: &str) -> String {
    sign_token(secret, "share", &format!("{user}#{site}#{email}#{nonce}"), SHARE_TTL_SECS)
}

/// Decodes a share token -> (user, site, email, nonce).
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

/// Agent token attached to a user (one per agent/device).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthToken {
    pub name: String,
    pub token_hash: String,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub last_used_at: Option<i64>,
    /// Hash of the associated OAuth refresh token (MCP clients such as claude.ai).
    /// Rotated on every refresh: the old one is invalidated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hash: Option<String>,
    /// SEC-8: OAuth client the token was minted for — a refresh grant must
    /// match it (public clients: the only identifying credential left).
    /// None = UI-created token (not refreshable) or pre-SEC-8 legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Restrictive scope (ADR-0013): a "site#<owner>#<site>#<email>"-scoped token
    /// only opens THAT site as bearer (exposed API/MCP endpoints) — it
    /// never yields a full Identity (extractors ignore it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Token end of life (epoch seconds) — ALWAYS set at creation
    /// (created_at + auth.token_ttl_secs). An expired token is rejected at
    /// bearer; pre-existing date-less tokens (pre-TTL) get theirs at
    /// boot (main.rs migration, real age taken into account).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl AuthToken {
    /// Computes a token's end of life: known age + TTL, else now
    /// + TTL (migration of inherited tokens without created_at).
    pub fn expiry_from(created_at: Option<i64>, ttl_secs: i64) -> i64 {
        created_at.unwrap_or_else(crate::authx::now_epoch) + ttl_secs
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUser {
    pub name: String,
    /// E7-S1b (ac290, #152): immutable internal account id, minted ONCE
    /// by the single constructor in module userid at every creation site
    /// and backfilled at boot (ac291) before the listener binds. None
    /// only on a pre-S1b config not yet backfilled. NEVER returned by
    /// any API/MCP/UI — apps only ever see the pairwise derivation
    /// (ac296). Rename and role change keep it (ac295); a recreated name
    /// gets a FRESH id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<crate::userid::UserId>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: String,
    /// argon2 hash of the password (None = not yet registered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    /// Agent tokens (multiple per user).
    #[serde(default)]
    pub tokens: Vec<AuthToken>,
    /// Legacy: single token from before v2, migrated into tokens[] at boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    /// Hash of the in-progress reset magic link (single-use).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_token_hash: Option<String>,
    /// Hash of the in-progress MCP magic login (ADR-0018 — single-use, only one
    /// active link per user: a new link invalidates the previous one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_login_hash: Option<String>,
    /// Quota: max number of sites (None = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites: Option<usize>,
    /// Assigned quota profile (ADR-0012) — None = default profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Enabled TOTP secret (base32) — None = 2FA disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    /// TOTP secret pending confirmation (setup started, not validated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_pending_secret: Option<String>,
    /// Hashes of unconsumed recovery codes.
    #[serde(default)]
    pub totp_recovery: Vec<String>,
    /// The admin requires 2FA for this user (UI banner until enabled).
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
    /// Last accepted TOTP counter (anti-replay: an already used code
    /// is rejected, even within its validity window).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_last_counter: Option<i64>,
    /// SEC-88: a password holder vouched for the enrolled seed (enrolment
    /// with the password, or a password + TOTP login) — only then does a
    /// TOTP code count as a step-up proof.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub totp_step_up: bool,
    /// Default visibility of this user's NEW sites (grants/ADR-0008:
    /// private by default = safe default, per-site override at creation).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_public: bool,
    /// Traceability: name of the user who invited this account
    /// (direct admin, or approved requester).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by: Option<String>,
}

/// Constant-time comparison (avoids side channels on HMACs and
/// recovery codes).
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

/// Session secret: never falls back to an empty string (fail-closed).
pub fn session_secret(cfg: &crate::store::Config) -> Option<String> {
    cfg.auth.session_secret.clone().filter(|s| !s.is_empty())
}

/// E7-S1b (ac292, #152): the pairwise key is well-formed only as 64
/// lowercase hex chars — the format generated at boot (32 random
/// bytes hex, the deploy/install.sh `openssl rand -hex 32` pattern).
pub fn is_valid_pairwise_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The platform pairwise key, only when present and well-formed.
/// Missing, empty or malformed -> None (fail closed: no identity is
/// derived, ac292). Never exposed by any API/MCP/log — read from the
/// config (0600) only.
// Used by the S1c emission path (and unit tests) — not yet by a handler.
#[allow(dead_code)]
pub fn pairwise_key(cfg: &crate::store::Config) -> Option<String> {
    cfg.auth
        .pairwise_key
        .clone()
        .filter(|k| is_valid_pairwise_key(k))
}

/// Strict email validation (invites, resets, grants): no
/// whitespace or HTML/CRLF injection chars, a single @, a domain
/// with a dot.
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

/// SHA-256 hash of a token, prefixed to identify the scheme.
pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    format!("sha256${digest:x}")
}

/// Generates a random token (32 bytes from /dev/urandom, hex).
pub fn generate_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("lecture /dev/urandom");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Readable, strong bootstrap password (20 chars without
/// ambiguous ones, 4 groups of 5): the admin retypes it once, then changes it.
pub fn generate_bootstrap_password() -> String {
    use std::io::Read;
    // Alphabet without confusables (0/O, 1/l/I, u/v separated).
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

// ---------- Passwords (argon2) ----------

/// Password hash (argon2id, explicit params: 64 MiB / 3
/// iterations — above the OWASP minimum. Verification stays
/// agnostic: old hashes (19 MiB) still verify).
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

// ---------- HMAC-signed values: sessions + magic links ----------

type HmacSha256 = Hmac<Sha256>;

fn hmac_hex(secret: &str, payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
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

/// Signed value: "<purpose>:<user>:<exp>:<hmac>".
pub fn sign_token(secret: &str, purpose: &str, user: &str, ttl_secs: i64) -> String {
    let exp = now_epoch() + ttl_secs;
    let payload = format!("{purpose}:{user}:{exp}");
    format!("{payload}:{}", hmac_hex(secret, &payload))
}

/// Verifies a signed value → (purpose, user). None if invalid or expired.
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

/// Session cookie values present in a Cookie header, in
/// order. A browser may carry TWO same-named cookies: a host-only
/// (set before Domain=<root> existed) and the current Domain one — the
/// clear/logout never deletes the host-only variant, so it survives
/// indefinitely. Every consumer must try ALL values.
pub fn session_cookie_values(cookies: &str) -> Vec<&str> {
    let prefix = format!("{SESSION_COOKIE}=");
    cookies
        .split(';')
        .map(|c| c.trim())
        .filter_map(|c| c.strip_prefix(&prefix))
        .collect()
}

/// Authenticated identity of a request (Bearer agent or human session).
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

/// E7-S1b (ac294, #152): the credential kind a resolution used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityVia {
    /// Server session, or a legacy HMAC cookie.
    Session,
    /// Agent token in `tokens[]` without a client_id (UI-created), or a
    /// legacy `token_hash` credential.
    Token,
    /// A stored token carrying an OAuth `client_id` (src/oauth.rs).
    Oauth,
}

/// E7-S1b (ac294, #152): the single credential resolution —
/// (internal id, name, role, via, token name). Both internal auth
/// endpoints (/auth/site-access and /auth/site-access-bearer) call
/// [`resolve_identity_and_context`] and their access decision (and, in
/// S1c, the emitted identity headers) is driven by its result.
#[derive(Debug, Clone)]
pub struct ResolvedIdentity {
    pub user_id: crate::userid::UserId,
    pub name: String,
    pub role: String,
    pub via: IdentityVia,
    pub token_name: Option<String>,
}

/// ac294 fail-closed core: a must_change_password account (#21) or an
/// account without an internal id yet (pre-backfill) resolves to NO
/// identity. The id lookup reads cfg.auth.users by the RESOLVED name
/// only (ac298) — never by anything taken from the request.
fn resolved_from_user(
    cfg: &crate::store::Config,
    user: &AuthUser,
    via: IdentityVia,
    token_name: Option<String>,
) -> Option<ResolvedIdentity> {
    if user.must_change_password {
        return None;
    }
    let user_id = user.user_id.clone()?;
    Some(ResolvedIdentity {
        user_id,
        name: user.name.clone(),
        role: user.role.clone(),
        via,
        token_name,
    })
}

/// E7-S1b (ac294, #152): ONE resolution of the request credential.
/// Precedence: Bearer first — a valid SCOPED token yields NO account
/// identity (even with a valid cookie present: no fallback); a valid
/// account token resolves via=oauth when it carries a client_id, else
/// via=token with its name; a legacy `token_hash` credential resolves
/// via=token with NO token name; an INVALID or non-matching Bearer plus
/// a valid cookie falls back to the cookie (via=session — the former
/// `identity_from_bearer` + extractor behavior, src/authx.rs:604-675).
/// Then the cookie: server sessions, then legacy HMAC cookies (every
/// homonymous cookie value is tried). Anonymous -> None.
/// Both /auth/site-access endpoints are exempt from the namespace gate
/// (nsorigin::is_exempt_path), so no namespace check runs here.
pub fn resolve_identity_and_context(
    state: &crate::store::AppState,
    headers: &axum::http::HeaderMap,
) -> Option<ResolvedIdentity> {
    // 1) Bearer: agent tokens (tokens[] + legacy token_hash). The WRITE
    //    lock carries the last_used_at refresh, as the extractor did.
    if let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = value.strip_prefix("Bearer ") {
            let hash = hash_token(token);
            let now = now_epoch();
            // (resolved name, via, token name) of the matching credential.
            let mut matched: Option<(String, IdentityVia, Option<String>)> = None;
            let mut scoped = false;
            {
                let mut cfg = state.cfg.write().expect("lock config");
                for user in &mut cfg.auth.users {
                    if let Some(tok) = user.tokens.iter_mut().find(|t| t.token_hash == hash) {
                        if tok.scope.is_some() {
                            // Scoped share token: never an account
                            // identity, and NO cookie fallback (ac294).
                            scoped = true;
                            break;
                        }
                        if tok.expires_at.map(|e| e > now).unwrap_or(false) {
                            if tok.last_used_at.map(|t| now - t > 3600).unwrap_or(true) {
                                tok.last_used_at = Some(now);
                            }
                            let via = if tok.client_id.is_some() {
                                IdentityVia::Oauth
                            } else {
                                IdentityVia::Token
                            };
                            matched = Some((user.name.clone(), via, Some(tok.name.clone())));
                        }
                        break;
                    }
                    if user.token_hash.as_deref() == Some(hash.as_str()) {
                        // Legacy single token: via=token, NO token name.
                        matched = Some((user.name.clone(), IdentityVia::Token, None));
                        break;
                    }
                }
            }
            if scoped {
                return None;
            }
            if let Some((name, via, token_name)) = matched {
                let cfg = state.cfg.read().expect("lock config");
                let user = cfg.auth.users.iter().find(|u| u.name == name)?;
                return resolved_from_user(&cfg, user, via, token_name);
            }
            // Invalid/non-matching Bearer: fall through to the cookie.
        }
    }
    // 2) Cookie fallback: server sessions, then legacy HMAC cookies.
    if let Some(value) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        let candidates = session_cookie_values(value);
        for token in &candidates {
            if let Some(session) = crate::sessions::lookup(state, token) {
                let cfg = state.cfg.read().expect("lock config");
                if let Some(user) = cfg.auth.users.iter().find(|u| u.name == session.user) {
                    return resolved_from_user(&cfg, user, IdentityVia::Session, None);
                }
            }
        }
        for token in &candidates {
            let cfg = state.cfg.read().expect("lock config");
            if let Some(secret) = session_secret(&cfg) {
                if let Some((purpose, user_name)) = verify_token(&secret, token) {
                    if purpose == "session" {
                        if let Some(user) = cfg.auth.users.iter().find(|u| u.name == user_name) {
                            return resolved_from_user(&cfg, user, IdentityVia::Session, None);
                        }
                    }
                }
            }
        }
    }
    None
}

/// E7-S1b (ac297/ac298, #152): the owner half of the pairwise id is
/// `meta.owner` (Option, src/access.rs) resolved to the owner's
/// internal id from cfg.auth.users — by NAME only. When meta.owner is
/// absent or the owner record is missing -> None (fail closed: no
/// identity is emitted).
// Used by the S1c emission path (and unit tests) — not yet by a handler.
#[allow(dead_code)]
pub fn owner_id_of(
    cfg: &crate::store::Config,
    meta_owner: Option<&str>,
) -> Option<crate::userid::UserId> {
    let owner = meta_owner?;
    cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == owner)?
        .user_id
        .clone()
}

/// True if the Authorization header holds a valid SCOPED token that
/// covers this site: scope "site#<owner>#<site>#<email>" (ADR-0013).
/// Used by the internal access endpoints (site_access*) in addition to the
/// full user tokens.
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

        // 1) Bearer: agent tokens (tokens[] + legacy token_hash).
        // If the Bearer is invalid, we do NOT reject immediately: a
        // browser may carry an expired token in localStorage (rotation)
        // even though its cookie session is valid — we fall back to the cookie.
        // An agent (curl/SDK) has no cookie: the final refusal is the same.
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
                        // Mandatory end of life (issue #11): an expired token
                        // (or date-less, fail-closed) is rejected —
                        // no permanent bearer.
                        if let Some(tok) = user.tokens.iter_mut().find(|t| {
                            t.token_hash == hash
                                && t.scope.is_none() // scoped = not an identity
                                && t.expires_at.map(|e| e > now).unwrap_or(false)
                        }) {
                            // last_used refreshed at most once per hour (memory,
                            // persisted at the next config save).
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

        // 2) Session cookie: humans. Server-side revocable sessions;
        //    old HMAC cookies stay accepted until natural expiration.
        //    Multiple homonymous cookies can coexist (host-only
        //    history + Domain=<root>): we try each value, the
        //    first that resolves wins — see session_cookie_values.
        if let Some(value) = parts.headers.get(axum::http::header::COOKIE) {
            let cookies = value.to_str().map_err(|_| err("invalid cookie"))?;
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
            // a) Server sessions (B1a): opaque identifiers in the store.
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
            // b) Legacy HMAC: accepted until natural expiration (≤ TTL).
            //    Without a configured secret, no fallback to an empty key (L2).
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

        // Final refusal: distinct message depending on whether an (invalid) Bearer was
        // present or not — helps diagnosis on the UI side.
        if had_bearer {
            Err(err("invalid token (or expired session)"))
        } else {
            Err(err("authentication required (Bearer or session)"))
        }
    }
}

/// Identity with required admin privileges.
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

/// Optional identity: None if the caller is anonymous (not an error).
/// Used for site visibility checks (nginx auth_request).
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

// ---------- TOTP (RFC 6238) — optional 2FA, workstream B1b ----------

const TOTP_STEP_SECS: i64 = 30;
const TOTP_DIGITS: u32 = 6;
/// ±1 window tolerance (slightly skewed clock).
const TOTP_WINDOW: i64 = 1;
const RECOVERY_CODE_COUNT: usize = 10;

/// Base32 encoding (RFC 4648, no padding) for TOTP secrets.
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

/// Decodes a TOTP secret's Base32 (lenient: ignores spaces and case).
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

/// TOTP code for a given counter (RFC 4226 dynamic truncation).
fn hotp(secret: &[u8], counter: u64) -> u32 {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;
    let mut msg = [0u8; 8];
    msg.copy_from_slice(&counter.to_be_bytes());
    let mut mac = HmacSha1::new_from_slice(secret).expect("hmac key");
    mac.update(&msg);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    code % 10_u32.pow(TOTP_DIGITS)
}

/// Generates a TOTP secret (20 bytes, base32).
pub fn generate_totp_secret() -> String {
    let secret = generate_token(); // 32 hex bytes: entropy source
    let bytes: Vec<u8> = secret
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .take(20)
        .collect();
    base32_encode(&bytes)
}

/// otpauth:// URI for the apps (QR code on the UI side).
pub fn otpauth_uri(user: &str, secret: &str) -> String {
    format!("otpauth://totp/on-internet:{user}?secret={secret}&issuer=on-internet&digits={TOTP_DIGITS}&period={TOTP_STEP_SECS}")
}

/// Verifies a TOTP code (±1 window). Returns the matching counter
/// if the code is valid (for anti-replay on the caller side).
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

/// Generates recovery codes (format xxxx-xxxx-xxxx, hashed at rest).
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
        // Two hashes of the same password differ (random salt).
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
        // Out of window: rejected. Non-numeric: rejected.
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
        // Absent -> None (fail closed, never an empty secret).
        assert!(session_secret(&cfg).is_none());
        let mut cfg = cfg;
        cfg.auth.session_secret = Some("s3cret".to_string());
        assert_eq!(session_secret(&cfg).as_deref(), Some("s3cret"));
        cfg.auth.session_secret = Some("".to_string());
        assert!(session_secret(&cfg).is_none());
    }

    #[test]
    fn validate_email_rejects_dangerous_input() {
        assert!(validate_email("first.last@example.com"));
        assert!(validate_email("a@b.co"));
        // CRLF (header injection), HTML, spaces, no @, too long.
        assert!(!validate_email("a@b.co\r\nBcc: x@y.z"));
        assert!(!validate_email("<script>@b.co"));
        assert!(!validate_email("a b@c.co"));
        assert!(!validate_email("not-an-email"));
        assert!(!validate_email(&format!("{}@b.co", "a".repeat(250))));
    }

    #[test]
    fn token_expiry_from_age() {
        // Issue #11: end of life computed from the token's REAL age.
        let now = now_epoch();
        assert_eq!(AuthToken::expiry_from(Some(now - 3600), 7200), now - 3600 + 7200);
        // Inherited token without created_at: full lease from now.
        let e = AuthToken::expiry_from(None, 100);
        assert!(e >= now + 100 && e <= now_epoch() + 100);
        // An old token past the TTL is already dead at migration.
        let dead = AuthToken::expiry_from(Some(now - TOKEN_TTL_SECS - 1), TOKEN_TTL_SECS);
        assert!(dead < now, "inherited non-expiring tokens die by age");
    }

    #[test]
    fn signed_token_roundtrip_and_expiry() {
        let secret = "test-secret";
        let tok = sign_token(secret, "invite", "clement", 3600);
        assert_eq!(verify_token(secret, &tok), Some(("invite".to_string(), "clement".to_string())));
        // Different secret: rejected. Tampered payload: rejected.
        assert!(verify_token("other", &tok).is_none());
        let mut bad = tok.clone();
        bad.push('x');
        assert!(verify_token(secret, &bad).is_none());
        // Expired: rejected.
        let expired = sign_token(secret, "invite", "clement", -1);
        assert!(verify_token(secret, &expired).is_none());
    }

    // ---------- E7-S1b (#152, ac292/ac294/ac297) ----------

    /// Builds a real AppState in a temp dir (config_path + sessions file
    /// live there). Users are built by DESERIALIZATION, never by a
    /// literal, so the ac290 ratchet over the AuthUser sites stays exact.
    fn s1b_state(auth_users_yaml: &str) -> crate::store::AppState {
        let dir = std::env::temp_dir().join(format!("oi-authx-s1b-{}", generate_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_yaml = format!(
            "server:\n  listen: 127.0.0.1:0\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\nauth:\n  session_secret: {}\n  users:\n{auth_users_yaml}",
            generate_token()
        );
        let cfg: crate::store::Config = serde_yaml::from_str(&cfg_yaml).unwrap();
        crate::store::AppState {
            cfg: std::sync::Arc::new(std::sync::RwLock::new(cfg)),
            config_path: dir.join("config.yaml").display().to_string(),
            sessions: std::sync::Arc::new(std::sync::RwLock::new(crate::sessions::SessionFile::default())),
            audit: std::sync::Arc::new(crate::audit::AuditLog::default()),
        }
    }

    fn s1b_headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn s1b_users_yaml() -> String {
        let agent_hash = hash_token("agent-tok");
        let oauth_hash = hash_token("oauth-tok");
        let legacy_hash = hash_token("legacy-tok");
        let flagged_hash = hash_token("flagged-tok");
        let scoped_hash = hash_token("scoped-tok");
        let expired_hash = hash_token("expired-tok");
        let noid_hash = hash_token("noid-tok");
        let future = now_epoch() + 3600;
        format!(
            "    - name: mia\n      role: user\n      user_id: u_aaaaaaaaaaaaaaaaaaaaaaaaaa\n      tokens:\n        - {{ name: agent, token_hash: \"{agent_hash}\", expires_at: {future} }}\n        - {{ name: oauth, token_hash: \"{oauth_hash}\", expires_at: {future}, client_id: \"cc-xyz\" }}\n        - {{ name: scoped, token_hash: \"{scoped_hash}\", expires_at: {future}, scope: \"site#mia#todo#x@y.z#api\" }}\n        - {{ name: expired, token_hash: \"{expired_hash}\", expires_at: 1 }}\n    - name: legacy\n      role: user\n      user_id: u_bbbbbbbbbbbbbbbbbbbbbbbbbb\n      token_hash: \"{legacy_hash}\"\n    - name: flagged\n      role: user\n      user_id: u_cccccccccccccccccccccccccc\n      must_change_password: true\n      tokens:\n        - {{ name: ftok, token_hash: \"{flagged_hash}\", expires_at: {future} }}\n    - name: noid\n      role: user\n      tokens:\n        - {{ name: ntok, token_hash: \"{noid_hash}\", expires_at: {future} }}\n"
        )
    }

    /// ac294: the full resolution matrix — session, agent token, oauth
    /// token, legacy token_hash, scoped token (no identity even with a
    /// valid cookie), invalid bearer + valid cookie fallback, expired
    /// token fallback, must_change_password and missing id fail closed,
    /// anonymous.
    #[test]
    fn ac294_resolve_identity_and_context_matrix() {
        let state = s1b_state(&s1b_users_yaml());
        let mia_session = crate::sessions::create(&state, "mia", None).expect("session").id;
        let cookie = format!("{SESSION_COOKIE}={mia_session}");
        let bearer = |t: &str| {
            let v = format!("Bearer {t}");
            s1b_headers(&[("authorization", v.as_str())])
        };
        let cookie_h = s1b_headers(&[("cookie", cookie.as_str())]);
        let both = s1b_headers(&[("authorization", "Bearer nope"), ("cookie", cookie.as_str())]);

        // session
        let r = resolve_identity_and_context(&state, &cookie_h).expect("session identity");
        assert_eq!(r.name, "mia");
        assert_eq!(r.role, "user");
        assert_eq!(r.via, IdentityVia::Session);
        assert_eq!(r.token_name, None);
        assert_eq!(r.user_id.as_str(), "u_aaaaaaaaaaaaaaaaaaaaaaaaaa");
        // agent token
        let r = resolve_identity_and_context(&state, &bearer("agent-tok")).unwrap();
        assert_eq!((r.name.as_str(), r.via, r.token_name.as_deref()), ("mia", IdentityVia::Token, Some("agent")));
        // oauth token (client_id set)
        let r = resolve_identity_and_context(&state, &bearer("oauth-tok")).unwrap();
        assert_eq!((r.name.as_str(), r.via, r.token_name.as_deref()), ("mia", IdentityVia::Oauth, Some("oauth")));
        // legacy token_hash: via=token, NO token name
        let r = resolve_identity_and_context(&state, &bearer("legacy-tok")).unwrap();
        assert_eq!((r.name.as_str(), r.via, r.token_name), ("legacy", IdentityVia::Token, None));
        // scoped bearer: NO identity even with a valid cookie present
        let scoped_with_cookie = s1b_headers(&[("authorization", "Bearer scoped-tok"), ("cookie", cookie.as_str())]);
        assert!(resolve_identity_and_context(&state, &bearer("scoped-tok")).is_none(), "scoped alone");
        assert!(resolve_identity_and_context(&state, &scoped_with_cookie).is_none(), "scoped + valid cookie: still none");
        // invalid bearer + valid cookie -> cookie fallback (via=session)
        let r = resolve_identity_and_context(&state, &both).expect("fallback");
        assert_eq!(r.via, IdentityVia::Session);
        assert_eq!(r.name, "mia");
        // expired token + no cookie -> none; expired + cookie -> session
        assert!(resolve_identity_and_context(&state, &bearer("expired-tok")).is_none());
        let exp_both = s1b_headers(&[("authorization", "Bearer expired-tok"), ("cookie", cookie.as_str())]);
        assert_eq!(resolve_identity_and_context(&state, &exp_both).unwrap().via, IdentityVia::Session);
        // must_change_password -> NO identity (token and cookie alike)
        assert!(resolve_identity_and_context(&state, &bearer("flagged-tok")).is_none());
        let flagged_session = crate::sessions::create(&state, "flagged", None).unwrap().id;
        let flagged_cookie = s1b_headers(&[("cookie", format!("{SESSION_COOKIE}={flagged_session}").as_str())]);
        assert!(resolve_identity_and_context(&state, &flagged_cookie).is_none());
        // account without an internal id (pre-backfill) -> NO identity
        assert!(resolve_identity_and_context(&state, &bearer("noid-tok")).is_none());
        // anonymous -> None
        assert!(resolve_identity_and_context(&state, &s1b_headers(&[])).is_none());
        assert!(resolve_identity_and_context(&state, &s1b_headers(&[("authorization", "Bearer unknown")])).is_none());
    }

    /// ac292: the pairwise key accessor fails closed on missing, empty
    /// or malformed values; a boot-generated 64-hex key is accepted.
    #[test]
    fn ac292_pairwise_key_fail_closed() {
        let mut state = s1b_state(&s1b_users_yaml());
        {
            let cfg = state.cfg.read().unwrap();
            assert!(pairwise_key(&cfg).is_none(), "absent key -> None");
        }
        for bad in ["", "abcd", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"] {
            state.cfg.write().unwrap().auth.pairwise_key = Some(bad.to_string());
            assert!(pairwise_key(&state.cfg.read().unwrap()).is_none(), "key {bad:?} -> None");
            assert!(!is_valid_pairwise_key(bad));
        }
        let good = generate_token();
        state.cfg.write().unwrap().auth.pairwise_key = Some(good.clone());
        assert_eq!(pairwise_key(&state.cfg.read().unwrap()).as_deref(), Some(good.as_str()));
        assert!(is_valid_pairwise_key(&good));
    }

    /// ac297/ac298: the owner half is meta.owner resolved BY NAME to the
    /// owner's internal id; absent owner or missing record -> None.
    #[test]
    fn ac297_owner_id_of_meta_owner() {
        let state = s1b_state(&s1b_users_yaml());
        let cfg = state.cfg.read().unwrap();
        assert_eq!(
            owner_id_of(&cfg, Some("mia")).map(|i| i.as_str().to_string()),
            Some("u_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())
        );
        assert!(owner_id_of(&cfg, None).is_none(), "absent meta.owner -> None");
        assert!(owner_id_of(&cfg, Some("ghost")).is_none(), "missing owner record -> None");
        assert!(owner_id_of(&cfg, Some("noid")).is_none(), "owner without an id -> None");
    }
}
