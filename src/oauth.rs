//! OAuth 2.1 provider: authorization code + PKCE (S256) and dynamic client
//! registration (RFC 7591). Goal: let hosted MCP clients
//! (claude.ai, Cowork, mobile apps — all the interfaces that do not accept
//! a static Bearer) connect via a real sign-in.
//!
//! Flow: the client registers (public client, no secret), opens
//! /oauth/authorize → the user logs in with their existing account
//! (argon2 + TOTP, shared with the REST API via `login_core`) → consent
//! → single-use code (2 min) → /oauth/token checks the PKCE and mints a
//! standard agent token (visible/revocable in the UI, like the others).
//!
//! No plaintext refresh at rest: only hashes are persisted, and the
//! refresh token is rotated on every use (the old one is invalidated).

use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect};
use axum::Json;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::api::auth_routes::{login_core, urlencoding_compat, LoginRequest};
use crate::authx::{self, OptionalIdentity};
use crate::store::{AppState, Config, OAuthClient};

/// Pending authorization codes: ephemeral, memory only (the
/// server stores nothing durable for an in-progress flow). Short TTL.
struct AuthzCode {
    code: String,
    client_id: String,
    redirect_uri: String,
    user: String,
    code_challenge: String,
    expires_at: i64,
}

static PENDING_CODES: Mutex<Vec<AuthzCode>> = Mutex::new(Vec::new());
const CODE_TTL_SECS: i64 = 120;

fn take_code(code: &str) -> Option<AuthzCode> {
    let now = authx::now_epoch();
    let mut pending = PENDING_CODES.lock().unwrap_or_else(|e| e.into_inner());
    pending.retain(|c| c.expires_at > now);
    let idx = pending.iter().position(|c| authx::ct_eq(&c.code, code))?;
    Some(pending.remove(idx))
}

fn push_code(c: AuthzCode) {
    let now = authx::now_epoch();
    let mut pending = PENDING_CODES.lock().unwrap_or_else(|e| e.into_inner());
    pending.retain(|c| c.expires_at > now);
    pending.push(c);
}

// ---------- PKCE ----------

/// base64url WITHOUT padding (RFC 7636: the challenge is encoded without '=').
fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(T[(b[2] & 0x3f) as usize] as char);
        }
    }
    out
}

fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    if verifier.is_empty() || verifier.len() > 256 {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = b64url(&digest);
    authx::ct_eq(&computed, challenge.trim_end_matches('='))
}

// ---------- Well-known ----------

pub(crate) async fn protected_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let base = crate::api::auth_routes::apex_base(&cfg);
    Json(serde_json::json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
    }))
}

pub(crate) async fn authorization_server(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let base = crate::api::auth_routes::apex_base(&cfg);
    Json(serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    }))
}

// ---------- Dynamic client registration (RFC 7591) ----------

#[derive(Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
}

/// SEC-8/F6: dynamic-client-registration is an UNAUTHENTICATED write
/// endpoint (each call persists a client into config) — unthrottled it is
/// a config-churn / persist-spam DoS. Bounded by per-IP (3/h) and global
/// (10/h) gates, checked BEFORE any validation side effect or persist;
/// the maps are swept on every hit (SEC-9, 24 h retention).
static REGISTER_IP_HITS: Mutex<BTreeMap<String, Vec<i64>>> = Mutex::new(BTreeMap::new());
static REGISTER_GLOBAL_HITS: Mutex<Vec<i64>> = Mutex::new(Vec::new());
const REGISTER_IP_MAX_HITS: usize = 3;
const REGISTER_GLOBAL_MAX_HITS: usize = 10;
const REGISTER_WINDOW_SECS: i64 = 3600;
const REGISTER_SWEEP_SECS: i64 = 24 * 3600;

fn register_throttled(ip: &str) -> bool {
    let now = authx::now_epoch();
    {
        let mut m = REGISTER_IP_HITS.lock().unwrap_or_else(|e| e.into_inner());
        let mut mm = std::mem::take(&mut *m);
        mm.retain(|_, v| v.iter().any(|t| now - *t < REGISTER_SWEEP_SECS));
        *m = mm;
        let v = m.entry(ip.to_string()).or_default();
        v.retain(|t| now - *t < REGISTER_WINDOW_SECS);
        if v.len() >= REGISTER_IP_MAX_HITS {
            return true;
        }
        v.push(now);
    }
    let mut g = REGISTER_GLOBAL_HITS.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|t| now - *t < REGISTER_WINDOW_SECS);
    if g.len() >= REGISTER_GLOBAL_MAX_HITS {
        return true;
    }
    g.push(now);
    false
}

pub(crate) async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let ip = crate::api::auth_routes::trusted_ip(&headers);
    if register_throttled(&ip) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many registrations, try again later".to_string(),
        ));
    }
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 5 {
        return Err((StatusCode::BAD_REQUEST, "redirect_uris: 1 to 5 URIs required".into()));
    }
    for uri in &req.redirect_uris {
        if !uri.starts_with("https://") || uri.len() > 512 || uri.contains(' ') {
            return Err((StatusCode::BAD_REQUEST, "invalid redirect_uri (https required)".into()));
        }
    }
    let client = OAuthClient {
        client_id: format!("cc-{}", &authx::generate_token()[..24]),
        client_name: req
            .client_name
            .as_deref()
            .map(|n| n.chars().filter(|c| !c.is_control()).take(80).collect())
            .filter(|n: &String| !n.trim().is_empty()),
        redirect_uris: req.redirect_uris.clone(),
        created_at: authx::now_epoch(),
    };
    // SEC-batch-2 (#70): the registration runs under the WRITE lock with
    // persist_or_revert — no read-clone/persist window.
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.auth.oauth_clients.push(client.clone());
        // Bound: the last 50 clients are kept (agents re-register,
        // dead entries do not accumulate).
        let excess = cfg.auth.oauth_clients.len().saturating_sub(50);
        let dropped: Vec<_> = cfg.auth.oauth_clients.drain(0..excess).collect();
        crate::api::persist_or_revert(&state, &mut cfg, |c| {
            c.auth.oauth_clients.pop();
            for d in dropped.iter().rev() {
                c.auth.oauth_clients.insert(0, d.clone());
            }
        })?;
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "client_id": client.client_id,
            "client_id_issued_at": client.created_at,
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
        })),
    ))
}

// ---------- /oauth/authorize: login + consent ----------

/// OAuth params passed from step to step (query, then hidden fields
/// of the login/consent forms).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizeParams {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    /// Signed consent (anti-CSRF for POST /oauth/approve, synchronizer
    /// pattern): the consent page embeds a short-TTL HMAC token bound to
    /// the signed-in user + client + callback + PKCE. Browser headers
    /// (Origin, Sec-Fetch-Site) are unusable in a third-party popup
    /// (Origin: null observed on Firefox).
    #[serde(default)]
    pub consent: String,
}

/// Digest of the consent-bound params (client, callback, PKCE).
fn consent_digest(p: &AuthorizeParams) -> String {
    let payload = format!("{}|{}|{}", p.client_id, p.redirect_uri, p.code_challenge);
    let d = Sha256::digest(payload.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect::<String>()[..32].to_string()
}

/// Consent token for this user and these parameters (TTL 10 min). The
/// signed subject is "<user>|<client_id>|<digest>": the token is bound to
/// the account whose consent page emitted it, not to whoever presents it.
fn consent_token(secret: &str, user: &str, p: &AuthorizeParams) -> String {
    authx::sign_token(
        secret,
        "consent",
        &format!("{}|{}|{}", user, p.client_id, consent_digest(p)),
        600,
    )
}

/// Checks the consent token submitted by the form: it must have been
/// signed for THIS user — one issued on another account's page is
/// refused, as is any pre-user-binding legacy token (its subject has one
/// field fewer and never matches). The subject is unambiguous: usernames
/// are DNS-1123 ([a-z0-9-], domain::validate_name), client ids are
/// "cc-<hex>" and the digest is hex, so no part contains '|' or ':' — a
/// name that would carry a separator is refused fail-closed.
fn consent_valid(secret: &str, user: &str, p: &AuthorizeParams) -> bool {
    if user.contains('|') || user.contains(':') {
        return false;
    }
    match authx::verify_token(secret, &p.consent) {
        Some((purpose, subject)) if purpose == "consent" => {
            authx::ct_eq(&subject, &format!("{}|{}|{}", user, p.client_id, consent_digest(p)))
        }
        _ => false,
    }
}

fn validate_authorize(cfg: &Config, p: &AuthorizeParams) -> Result<OAuthClient, String> {
    if p.response_type != "code" {
        return Err("unsupported_response_type".into());
    }
    let client = cfg
        .auth
        .oauth_clients
        .iter()
        .find(|c| c.client_id == p.client_id)
        .ok_or_else(|| "unknown client".to_string())?;
    if !client.redirect_uris.iter().any(|u| u == &p.redirect_uri) {
        return Err("redirect_uri not registered".into());
    }
    if p.code_challenge.is_empty() {
        return Err("PKCE required".into());
    }
    if !p.code_challenge_method.eq_ignore_ascii_case("S256") {
        return Err("code_challenge_method S256 required".into());
    }
    Ok(client.clone())
}

/// Rebuilds the original query (redirect after successful login).
fn params_query(p: &AuthorizeParams) -> String {
    let e = urlencoding_compat;
    format!(
        "response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
        e(&p.client_id),
        e(&p.redirect_uri),
        e(&p.state),
        e(&p.code_challenge),
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Page (style of the existing landings) with a centered card.
fn page(lang_fr: bool, title: &str, body_html: &str) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html><html lang="{}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title>
<style>body{{margin:0;background:#f2f2f7;font-family:-apple-system,'Segoe UI',sans-serif;color:#1c1c1e;display:flex;min-height:100vh;align-items:center;justify-content:center}}.card{{max-width:420px;background:#fff;border-radius:16px;padding:36px;margin:16px;text-align:center}}h1{{font-size:22px;margin:0 0 12px}}p{{font-size:15px;line-height:1.6;color:#555;margin:0 0 20px}}label{{display:block;text-align:left;font-size:13px;color:#777;margin:14px 0 6px}}input{{width:100%;box-sizing:border-box;border:1px solid #d1d1d6;border-radius:10px;padding:12px;font-size:15px}}.btn{{display:block;width:100%;border:0;background:#007aff;color:#fff;text-decoration:none;border-radius:12px;padding:13px 28px;font-size:15px;font-weight:600;margin-top:20px;cursor:pointer}}.sub{{font-size:13px;color:#999;margin-top:16px}}</style>
</head><body><div class="card"><h1>{}</h1>{}</div></body></html>"#,
        if lang_fr { "fr" } else { "en" },
        esc(title),
        esc(title),
        body_html,
    ))
}

/// Hidden fields preserving the OAuth params across the forms.
fn hidden_params(p: &AuthorizeParams) -> String {
    format!(
        r#"<input type="hidden" name="response_type" value="code"><input type="hidden" name="client_id" value="{}"><input type="hidden" name="redirect_uri" value="{}"><input type="hidden" name="state" value="{}"><input type="hidden" name="code_challenge" value="{}"><input type="hidden" name="code_challenge_method" value="S256">"#,
        esc(&p.client_id),
        esc(&p.redirect_uri),
        esc(&p.state),
        esc(&p.code_challenge),
    )
}

fn lang_fr(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.to_ascii_lowercase().starts_with("fr"))
        .unwrap_or(false)
}

/// Login form of the OAuth flow, in TWO steps (like the SPA UI):
/// 1. credentials only; 2. the 2FA field appears ONLY if the account has
/// 2FA enabled ("totp_required" response from the first attempt). The field
/// names (username / current-password / one-time-code) follow the
/// password manager conventions for autofill.
fn login_form(
    p: &AuthorizeParams,
    fr: bool,
    prefill: Option<&str>,
    error: Option<&str>,
    show_totp: bool,
) -> Html<String> {
    let (t, sub, u, p_, btn, totp_lbl, totp_hint) = if fr {
        (
            "Connexion", // no_french: allow — lang_fr (Accept-Language) branch of the server-rendered page, same role as ui/i18n-*.js
            "Connecte-toi pour autoriser cette application.", // no_french: allow — lang_fr branch, see above
            "Email ou nom d'utilisateur", // no_french: allow — lang_fr branch, see above
            "Mot de passe", // no_french: allow — lang_fr branch, see above
            "Se connecter", // no_french: allow — lang_fr branch, see above
            "Code 2FA", // no_french: allow — lang_fr branch, see above
            "Ce compte a une 2FA activée. Entre le code de ton app, ou un code de récupération.", // no_french: allow — lang_fr branch, see above
        )
    } else {
        (
            "Sign in",
            "Sign in to authorize this application.",
            "Email or username",
            "Password",
            "Sign in",
            "2FA code",
            "This account has 2FA enabled. Enter the code from your app, or a recovery code.",
        )
    };
    let err_html = error
        .map(|e| format!(r#"<p style="color:#c00">{}</p>"#, esc(e)))
        .unwrap_or_default();
    let value = prefill.map(|v| format!(r#" value="{}""#, esc(v))).unwrap_or_default();
    let totp_html = if show_totp {
        format!(
            r#"<label for="totp">{}</label><input id="totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" required><p class="sub">{}</p>"#,
            esc(totp_lbl),
            esc(totp_hint),
        )
    } else {
        String::new()
    };
    page(
        fr,
        t,
        &format!(
            r#"<p>{}</p>{err_html}<form method="post" action="/oauth/login">{hidden}
            <label for="username">{}</label><input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false"{value} required>
            <label for="password">{}</label><input id="password" name="password" type="password" autocomplete="current-password" required>
            {totp_html}
            <button class="btn" type="submit">{}</button></form>"#,
            sub,
            esc(u),
            esc(p_),
            esc(btn),
            err_html = err_html,
            value = value,
            totp_html = totp_html,
            hidden = hidden_params(p),
        ),
    )
}

/// #112: user subdomains host pages whose scripts are SAME-ORIGIN with
/// these routes — refuse before any consent token, login or code.
fn oauth_user_origin_refused(state: &AppState, headers: &HeaderMap) -> Option<axum::response::Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if crate::api::auth_routes::is_user_origin(&state.cfg.read().expect("lock config"), host) {
        Some(
            (
                StatusCode::FORBIDDEN,
                "oauth_wrong_origin: the OAuth pages are not served on user subdomains",
            )
                .into_response(),
        )
    } else {
        None
    }
}

pub(crate) async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalIdentity(identity): OptionalIdentity,
    Query(p): Query<AuthorizeParams>,
) -> axum::response::Response {
    // Return type widens to Response in the forced-change era (#21/F2,
    // goldfish round 2): a flagged session gets the SAME gate as every
    // other authenticated surface — 403 + Location — instead of the
    // consent page (whose SIGNED token must not be handed out while the
    // account still owes its own password).

    if let Some(resp) = oauth_user_origin_refused(&state, &headers) {
        return resp;
    }
    let fr = lang_fr(&headers);
    let cfg = state.cfg.read().expect("lock config").clone();
    let client = match validate_authorize(&cfg, &p) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("oauth authorize refused: {e}");
            return page(
                fr,
                if fr { "Connexion impossible" } else { "Cannot connect" }, // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
                &format!("<p>{}</p>", esc(&e)),
            )
            .into_response();
        }
    };
    match identity {
        None => login_form(&p, fr, None, None, false).into_response(),
        Some(id) => {
            // #21/F2 (goldfish round 2 on PR #48): the gate applies HERE
            // too — a flagged session must not receive the consent page
            // (the signed consent token is an authenticator grant). The
            // mint itself cannot proceed afterwards, but the EARS letter
            // and the browser UX both demand the same refusal everywhere.
            let flagged = cfg
                .auth
                .users
                .iter()
                .find(|u| u.name == id.name)
                .map(|u| u.must_change_password)
                .unwrap_or(false);
            if flagged {
                return (
                    StatusCode::FORBIDDEN,
                    [(axum::http::header::LOCATION, authx::FORCED_CHANGE_PAGE)],
                    "password_change_required: set your own password via POST /auth/set-password before authorizing third-party clients",
                )
                    .into_response();
            }
            // Valid session: consent page. The form carries
            // a signed consent token: only a client that has READ
            // this page (thus with the session) can submit the approve.
            let app = esc(client.client_name.as_deref().unwrap_or("MCP client"));
            let (t, ask, grant, deny) = if fr {
                (
                    "Autoriser la connexion", // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
                    format!("L'application <b>{}</b> demande l'accès à ton compte <b>{}</b>.", app, esc(&id.name)), // no_french: allow — lang_fr branch, see above
                    "Autoriser", // no_french: allow — lang_fr branch, see above
                    "Refuser", // no_french: allow — lang_fr branch, see above
                )
            } else {
                (
                    "Authorize connection",
                    format!("The app <b>{}</b> requests access to your account <b>{}</b>.", app, esc(&id.name)),
                    "Authorize",
                    "Deny",
                )
            };
            let consent = authx::session_secret(&cfg)
                .filter(|s| !s.is_empty())
                .map(|s| consent_token(&s, &id.name, &p))
                .unwrap_or_default();
            page(
                fr,
                &t,
                &format!(
                    r#"<p>{}</p><form method="post" action="/oauth/approve">{hidden}<input type="hidden" name="consent" value="{}">
                    <button class="btn" type="submit">{}</button></form>
                    <form method="post" action="/oauth/deny">{hidden}
                    <button class="btn" type="submit" style="background:#d1d1d6;color:#1c1c1e;margin-top:12px">{}</button></form>"#,
                    ask,
                    esc(&consent),
                    esc(grant),
                    esc(deny),
                    hidden = hidden_params(&p),
                ),
            )
            .into_response()
        }
    }
}

/// OAuth flow login form: login fields + OAuth params
/// hidden (explicit fields — no serde(flatten), poorly supported by
/// serde_urlencoded). Success → session + redirect to /oauth/authorize.
#[derive(Deserialize)]
pub struct OAuthLoginForm {
    /// Accepts "username" (password managers) and the "login" alias.
    #[serde(default, alias = "login")]
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
}

impl OAuthLoginForm {
    fn oauth_params(&self) -> AuthorizeParams {
        AuthorizeParams {
            response_type: self.response_type.clone(),
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            state: self.state.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            consent: String::new(),
        }
    }
}

pub(crate) async fn oauth_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<OAuthLoginForm>,
) -> axum::response::Response {
    if let Some(resp) = oauth_user_origin_refused(&state, &headers) {
        return resp;
    }
    let fr = lang_fr(&headers);
    let req = LoginRequest {
        login: form.username.clone(),
        password: form.password.clone(),
        totp_code: form.totp_code.clone(),
        recovery_code: form.recovery_code.clone(),
    };
    match login_core(&state, &headers, &req) {
        Ok(ok) => {
            let location = format!("/oauth/authorize?{}", params_query(&form.oauth_params()));
            (
                StatusCode::SEE_OTHER,
                [(header::SET_COOKIE, ok.cookie), (header::LOCATION, location)],
            )
                .into_response()
        }
        Err((status, msg)) => {
            let params = form.oauth_params();
            // Two steps: 2FA is asked ONLY on "totp_required"
            // (account with TOTP enabled). The username is pre-filled for
            // the second step, never the password.
            let (error, show_totp, form_status) = if msg == "totp_required" {
                (
                    if fr {
                        "Entre ton code 2FA ou un code de récupération." // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
                    } else {
                        "Enter your 2FA code or a recovery code."
                    },
                    true,
                    StatusCode::UNAUTHORIZED,
                )
            } else if status == StatusCode::TOO_MANY_REQUESTS {
                (
                    if fr {
                        "Trop de tentatives, réessaie plus tard." // no_french: allow — lang_fr branch, see above
                    } else {
                        "Too many attempts, try again later."
                    },
                    false,
                    StatusCode::TOO_MANY_REQUESTS,
                )
            } else {
                (
                    if fr {
                        "Identifiants invalides." // no_french: allow — lang_fr branch, see above
                    } else {
                        "Invalid credentials."
                    },
                    false,
                    StatusCode::UNAUTHORIZED,
                )
            };
            let prefill = if show_totp {
                Some(form.username.as_str())
            } else {
                None
            };
            (
                form_status,
                login_form(&params, fr, prefill, Some(error), show_totp),
            )
                .into_response()
        }
    }
}

/// Consent: session required. Mints the single-use code and
/// redirects to the client callback with code + state.
pub(crate) async fn oauth_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalIdentity(identity): OptionalIdentity,
    Form(p): Form<AuthorizeParams>,
) -> axum::response::Response {
    if let Some(resp) = oauth_user_origin_refused(&state, &headers) {
        return resp;
    }
    let fr = lang_fr(&headers);
    let Some(id) = identity else {
        return Redirect::to(&format!("/oauth/authorize?{}", params_query(&p))).into_response();
    };
    let cfg = state.cfg.read().expect("lock config").clone();
    if let Err(e) = validate_authorize(&cfg, &p) {
        tracing::warn!("oauth approve refused: {e}");
        return page(fr, if fr { "Connexion impossible" } else { "Cannot connect" }, // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
            &format!("<p>{}</p>", esc(&e))).into_response();
    }
    // Consent anti-CSRF: signed token issued ONLY inside the consent page
    // (which needs the session) and bound to the user of that very page.
    // A POST forged from a third-party site cannot know it — independent
    // of browser headers (Origin: null in popups, Sec-Fetch-Site
    // unreliable).
    let consent_ok = authx::session_secret(&cfg)
        .filter(|s| !s.is_empty())
        .map(|s| consent_valid(&s, &id.name, &p))
        .unwrap_or(false);
    if !consent_ok {
        tracing::warn!("oauth approve: invalid/missing consent token");
        return (
            StatusCode::FORBIDDEN,
            page(
                fr,
                "Cannot connect",
                &format!("<p>{}</p>", esc(if fr {
                    "Consentement invalide ou expiré. Recommence la connexion depuis l'application." // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
                } else {
                    "Consent invalid or expired. Restart the connection from the application."
                })),
            ),
        )
            .into_response();
    }
    let code = authx::generate_token();
    push_code(AuthzCode {
        code: code.clone(),
        client_id: p.client_id.clone(),
        redirect_uri: p.redirect_uri.clone(),
        user: id.name,
        code_challenge: p.code_challenge.clone(),
        expires_at: authx::now_epoch() + CODE_TTL_SECS,
    });
    let sep = if p.redirect_uri.contains('?') { '&' } else { '?' };
    let location = format!(
        "{}{sep}code={}&state={}",
        p.redirect_uri,
        urlencoding_compat(&code),
        urlencoding_compat(&p.state),
    );
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

/// Explicit refusal: we do NOT redirect to the client with a code,
/// we show the refusal page (the client stays pending then fails).
pub(crate) async fn oauth_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalIdentity(identity): OptionalIdentity,
    Form(p): Form<AuthorizeParams>,
) -> Html<String> {
    let fr = lang_fr(&headers);
    let cfg = state.cfg.read().expect("lock config").clone();
    let _ = validate_authorize(&cfg, &p);
    let _ = identity;
    let (t, msg) = if fr {
        (
            "Connexion refusée", // no_french: allow — lang_fr branch of the server-rendered page, same role as ui/i18n-*.js
            "Tu as refusé l'accès. Tu peux fermer cette fenêtre.", // no_french: allow — lang_fr branch, see above
        )
    } else {
        ("Connection denied", "You denied access. You can close this window.")
    };
    page(fr, t, &format!("<p>{}</p>", esc(msg)))
}

// ---------- /oauth/token ----------

#[derive(Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub code_verifier: String,
    #[serde(default)]
    pub refresh_token: String,
}

fn token_err(status: StatusCode, code: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": code })))
}

/// UI-readable token name: cleaned-up OAuth client name
/// (ex: "Claude" → "claude").
fn sanitize_token_name(cfg: &Config, client_id: &str) -> String {
    let raw = cfg
        .auth
        .oauth_clients
        .iter()
        .find(|c| c.client_id == client_id)
        .and_then(|c| c.client_name.clone())
        .unwrap_or_else(|| "mcp-client".to_string());
    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    // Collapse consecutive dashes then trim the edges.
    let mut collapsed = String::new();
    for c in cleaned.chars() {
        if c == '-' && collapsed.ends_with('-') {
            continue;
        }
        collapsed.push(c);
    }
    let trimmed = collapsed.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "mcp-client".to_string()
    } else {
        trimmed.chars().take(28).collect()
    }
}

/// Mints an access/refresh pair attached to the user (one per agent, like
/// the tokens created from the UI).
fn mint_agent_token(
    state: &AppState,
    user_name: &str,
    base_name: &str,
    client_id: &str,
) -> Result<(String, String), (StatusCode, String)> {
    // SEC-batch-2 (#70): the mint runs under the WRITE lock with
    // persist_or_revert — no read-clone/persist window. Sync fn, no guard
    // crosses an .await.
    let mut cfg = state.cfg.write().expect("lock config");
    // Hoisted: reading these through the guard would conflict with the
    // mutable user borrow below.
    let (max_tokens, token_ttl) = (cfg.auth.max_tokens_per_user, cfg.auth.token_ttl_secs);
    let user = cfg
        .auth
        .users
        .iter_mut()
        .find(|u| u.name == user_name)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "user disparu".to_string()))?;
    // Token quota (auth.max_tokens_per_user): the OAuth flow mints
    // one per connection — unbounded, a client reconnecting in a loop
    // would saturate the account with revocable tokens.
    if user.tokens.len() >= max_tokens {
        return Err((StatusCode::TOO_MANY_REQUESTS, "token quota reached".to_string()));
    }
    let mut name = base_name.to_string();
    let mut n = 1;
    while user.tokens.iter().any(|t| t.name == name) {
        n += 1;
        name = format!("{base_name}-{n}");
    }
    let access = authx::generate_token();
    let refresh = authx::generate_token();
    let minted = name.clone();
    user.tokens.push(crate::authx::AuthToken {
        name,
        token_hash: authx::hash_token(&access),
        created_at: Some(authx::now_epoch()),
        last_used_at: None,
        refresh_hash: Some(authx::hash_token(&refresh)),
        expires_at: Some(authx::now_epoch() + token_ttl),
        scope: None,
        client_id: Some(client_id.to_string()),
    });
    crate::api::persist_or_revert(state, &mut cfg, |c| {
        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == user_name) {
            u.tokens.retain(|t| t.name != minted);
        }
    })?;
    Ok((access, refresh))
}

pub(crate) async fn token(
    State(state): State<AppState>,
    Form(req): Form<TokenRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = state.cfg.read().expect("lock config").clone();
    match req.grant_type.as_str() {
        "authorization_code" => {
            let Some(rec) = take_code(&req.code) else {
                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_grant"));
            };
            if rec.client_id != req.client_id || rec.redirect_uri != req.redirect_uri {
                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_grant"));
            }
            if !pkce_s256_matches(&req.code_verifier, &rec.code_challenge) {
                tracing::warn!("oauth token: invalid PKCE");
                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_grant"));
            }
            let base_name = sanitize_token_name(&cfg, &rec.client_id);
            // #35: a reconnection from the SAME OAuth client replaces its
            // old connections — otherwise each reconnect mints one more
            // token and the quota saturates (429 "quota reached",
            // incident 2026-11-02). We revoke this client's tokens
            // BEFORE minting: the new one is issued right after, so
            // no gap even if the revocation fails.
            // SEC-batch-2 (#70): the reconnection revocation runs under the
            // WRITE lock with persist_or_revert (a failed write reverts the
            // revocation — memory == disk; the mint below still proceeds,
            // the old tokens merely stay valid as before the request).
            {
                let mut cfg2 = state.cfg.write().expect("lock config");
                if let Some(u) = cfg2.auth.users.iter_mut().find(|u| u.name == rec.user) {
                    let before = u.tokens.len();
                    let prefix = format!("{base_name}-");
                    let removed_tokens: Vec<_> = u
                        .tokens
                        .iter()
                        .filter(|t| t.name != base_name && !t.name.starts_with(&prefix))
                        .cloned()
                        .collect();
                    u.tokens
                        .retain(|t| t.name != base_name && !t.name.starts_with(&prefix));
                    let removed = before - u.tokens.len();
                    if removed > 0 {
                        tracing::info!(
                            "oauth: {removed} old token(s) of client \"{base_name}\" revoked (reconnection of {})",
                            rec.user
                        );
                        if let Err(e) = crate::api::persist_or_revert(&state, &mut cfg2, |c| {
                            if let Some(u) = c.auth.users.iter_mut().find(|u| u.name == rec.user) {
                                u.tokens.extend(removed_tokens.iter().cloned());
                            }
                        }) {
                            tracing::warn!("oauth revocation persist: {e:?}");
                        }
                    }
                }
            }
            let (access, refresh) =
                mint_agent_token(&state, &rec.user, &base_name, &rec.client_id)
                    .map_err(|(s, m)| token_err(s, &m))?;
            tracing::info!("oauth: token '{base_name}' minted for {}", rec.user);
            Ok(Json(serde_json::json!({
                "access_token": access,
                "token_type": "Bearer",
                "refresh_token": refresh,
                "scope": "mcp",
            })))
        }
        "refresh_token" => {
            if req.refresh_token.is_empty() {
                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_request"));
            }
            // SEC-8/F5: a refresh token is BOUND to the client it was
            // issued to. A request without client_id, or presenting a
            // refresh token minted for ANOTHER client (mismatch), is
            // rejected with invalid_grant (fail closed: no rotation, the
            // legitimate holder re-authorizes from /oauth/authorize).
            if req.client_id.is_empty() {
                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_request"));
            }
            let rhash = authx::hash_token(&req.refresh_token);
            // SEC-batch-2 (#70): the rotation runs under the WRITE lock with
            // persist_or_revert — no read-clone/persist window. On a failed
            // disk write the OLD couple is restored (memory == disk; the
            // fresh one dies with the error).
            let (parts, rotated) = {
                let mut cfg2 = state.cfg.write().expect("lock config");
                let token_ttl = cfg2.auth.token_ttl_secs;
                let mut found: Option<String> = None;
                let mut old_token: Option<(String, crate::authx::AuthToken)> = None;
                for user in cfg2.auth.users.iter_mut() {
                    for t in user.tokens.iter_mut() {
                        if t.refresh_hash.as_deref() == Some(rhash.as_str()) {
                            if t.client_id.as_deref() != Some(req.client_id.as_str()) {
                                // Fail closed on mismatch OR legacy token with no
                                // binding: one documented re-auth, no rotation for
                                // the attacker.
                                tracing::warn!(
                                    "oauth refresh: client_id mismatch or unbound token, rejected"
                                );
                                return Err(token_err(StatusCode::BAD_REQUEST, "invalid_grant"));
                            }
                            // Rotation: fresh access + refresh, the old
                            // pair is invalidated (a stolen refresh
                            // is detectable by the legitimate holder at the next refresh).
                            // The refresh RENEWS the lifetime (#11): the
                            // active client never dies, the abandoned token does.
                            let access = authx::generate_token();
                            let refresh = authx::generate_token();
                            old_token = Some((user.name.clone(), t.clone()));
                            t.token_hash = authx::hash_token(&access);
                            t.refresh_hash = Some(authx::hash_token(&refresh));
                            t.expires_at = Some(authx::now_epoch() + token_ttl);
                            found = Some(format!("{}|{access}|{refresh}", user.name));
                            break;
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                let Some(parts) = found else {
                    return Err(token_err(StatusCode::BAD_REQUEST, "invalid_grant"));
                };
                crate::api::persist_or_revert(&state, &mut cfg2, |c| {
                    if let Some((owner, old)) = &old_token {
                        if let Some(u) = c.auth.users.iter_mut().find(|u| u.name.as_str() == owner.as_str()) {
                            if let Some(t) = u.tokens.iter_mut().find(|t| t.name == old.name) {
                                *t = old.clone();
                            }
                        }
                    }
                })
                .map_err(|(s, m)| token_err(s, &m))?;
                (parts, old_token)
            };
            let _ = &rotated;
            let mut it = parts.splitn(3, '|');
            let user = it.next().unwrap_or_default();
            let access = it.next().unwrap_or_default();
            let refresh = it.next().unwrap_or_default();
            tracing::info!("oauth: token refreshed for {user}");
            Ok(Json(serde_json::json!({
                "access_token": access,
                "token_type": "Bearer",
                "refresh_token": refresh,
                "scope": "mcp",
            })))
        }
        other => {
            tracing::warn!("oauth token: unknown grant_type {other}");
            Err(token_err(StatusCode::BAD_REQUEST, "unsupported_grant_type"))
        }
    }
}

