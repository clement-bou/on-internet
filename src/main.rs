#![recursion_limit = "512"]
mod access;
mod api;
mod audit;
mod authx;
mod backup;
mod cli;
mod deploy;
mod feedback;
mod domain;
mod git;
mod isolation;
mod lake;
mod lake_runtime;
mod lake_sql;
mod mail;
mod manifest;
mod nsorigin;
mod ops;
mod mcp;
mod oauth;
mod providers;
mod secrets;
mod sessions;
mod storage;
mod store;
mod userid;

use std::sync::{Arc, OnceLock, RwLock};

use anyhow::Result;
use axum::response::IntoResponse;
use kube::Client;


/// Internal auth secret (config auth_request_secret), for the per-session
/// CSRF token (ADR-0020 v2). Captured once at boot: csrf_guard fails CLOSED
/// when it is absent.
static CSRF_SECRET: OnceLock<String> = OnceLock::new();

/// Per-session CSRF token embedded in server-rendered panel surfaces
/// (ADR-0020 v2). Empty string when no secret or no session cookie: the
/// placeholder replacement then neutralizes the header in the UI.
pub(crate) fn csrf_embed(cookie_header: Option<&str>) -> String {
    match (CSRF_SECRET.get(), cookie_header.and_then(authx::session_id_from_cookie_header)) {
        (Some(secret), Some(sid)) => authx::session_csrf(secret, &sid),
        _ => String::new(),
    }
}

/// scheme://authority lowercased, with the scheme default port stripped
/// (:80 for http, :443 for https) so a proxy forwarding `Host: host:port`
/// matches a browser Origin that omits the default port.
fn norm_origin(scheme: &str, authority: &str) -> String {
    let https = scheme.eq_ignore_ascii_case("https");
    let default_port = if https { ":443" } else { ":80" };
    let mut a = authority
        .trim()
        .trim_start_matches("//")
        .to_ascii_lowercase();
    if let Some(stripped) = a.strip_suffix(default_port) {
        if !stripped.is_empty() {
            a = stripped.to_string();
        }
    }
    format!("{}://{}", scheme.to_ascii_lowercase(), a)
}

#[tokio::main]
async fn main() -> Result<()> {
    // IaC subcommands: on-internet apply -f sites.yaml [--dry-run] [--prune]
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("apply") {
        let opts = cli::parse_args(&args[2..])?;
        return cli::apply(&opts).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "on-internet=info,kube=warn".into()),
        )
        .init();

    let (cfg, config_path) = store::Config::load()?;
    let cfg = Arc::new(RwLock::new(cfg));

    // CSRF per-session secret (ADR-0020 v3): derived key (separated from
    // the X-OI-Internal-Auth header secret per review), fail-closed in
    // csrf_guard.
    if let Some(secret) = cfg.read().expect("lock config").auth_request_secret.clone() {
        let _ = CSRF_SECRET.set(authx::derived_csrf_key(&secret));
    }

    // Auth seam: only the "local" method is implemented. Refuse
    // the others explicitly rather than ignoring them silently.
    match cfg.read().expect("lock config").auth.method.as_str() {
        "local" => {}
        other => anyhow::bail!(
            "auth.method = {other:?} : backend not implemented (currently: local ; upcoming: oidc, ldap)"
        ),
    }

    // Bootstrap: initial admin if no user, legacy token migration
    // (token_hash -> tokens[]), and auto-generated session secret.
    {
        let mut c = cfg.write().expect("lock config");
        let mut changed = false;
        let token_ttl = c.auth.token_ttl_secs;
        // Profiles (ADR-0012): a pre-profiles deployment falls back to the
        // default "basic" profile (5 sites / 50 MB).
        if c.auth.profiles.is_empty() {
            c.auth.profiles = store::default_profiles_pub();
            changed = true;
        }
        // ADR-0013 migration: a v1 profile (max_sites only, read via alias)
        // gets the default app quota of "basic" if it has none.
        // E5 (#28): same migration for the secrets quota (ADR-0024 §7).
        for p in &mut c.auth.profiles {
            if p.max_apps.is_none() && p.max_sites_static.is_some() {
                p.max_apps = Some(store::DEFAULT_PROFILE_MAX_APPS);
                changed = true;
            }
            if p.max_secrets.is_none() && p.max_sites_static.is_some() {
                p.max_secrets = Some(store::DEFAULT_PROFILE_MAX_SECRETS);
                changed = true;
            }
        }
        if c.auth.profile_of(&c.auth.default_profile).is_none() {
            c.auth.default_profile = store::DEFAULT_PROFILE_NAME.to_string();
            changed = true;
        }
        if c.auth.users.is_empty() {
            let token = authx::generate_token();
            // Human login from the first minute (ADR-0003): the admin
            // is born with a generated PASSWORD (argon2), written once
            // in a 0600 file — never in the logs. The token stays
            // for the first API/MCP calls and the e2e harness.
            let password = authx::generate_bootstrap_password();
            let password_hash = match authx::hash_password(&password) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("bootstrap admin: password hash failed: {e}");
                    String::new()
                }
            };
            c.auth.users.push(authx::AuthUser {
                name: "admin".to_string(),
                // E7-S1b (ac290, #152): the internal id is minted by the
                // ONE constructor at every creation site.
                user_id: Some(userid::UserId::mint()),
                email: None,
                role: authx::ROLE_ADMIN.to_string(),
                password_hash: (!password_hash.is_empty()).then_some(password_hash),
                tokens: vec![authx::AuthToken {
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
                max_sites: None,
                profile: None,
                        totp_secret: None,
                totp_pending_secret: None,
                totp_recovery: vec![],
                required_totp: false,
                totp_last_counter: None,
                totp_step_up: false,

                invited_by: None,

                default_public: false,

                // #21 (E2 ops hardening): the bootstrap password is
                // SYSTEM-generated — the account is flagged so the very
                // first session is forced to replace it (every other
                // authenticated action 403s until the operator chooses
                // their own password; RQ-3: the bootstrap API token is
                // NOT revoked and keeps working after the change).
                must_change_password: true,

            });
            changed = true;
            // Neither the token nor the password is ever logged (journald
            // is readable by the adm group): each is written only
            // once in a 0600 file.
            let bootstrap_path = format!("{config_path}.bootstrap-token");
            if let Err(e) = store::write_private(&bootstrap_path, &format!("{token}\n")) {
                tracing::warn!("writing the bootstrap token: {e}");
            }
            let password_path = format!("{config_path}.bootstrap-password");
            if let Err(e) = store::write_private(&password_path, &format!("{password}\n")) {
                tracing::warn!("writing the bootstrap password: {e}");
            }
            eprintln!("\n==========================================");
            eprintln!("ADMIN BOOTSTRAP");
            eprintln!("Admin credentials (written once to 0600 files):");
            eprintln!("  user: admin");
            eprintln!("  password: {password_path}");
            eprintln!("  token API/MCP: {bootstrap_path}");
            eprintln!("You MUST change this password at the first login (forced: every other action stays blocked until then, #21).");
            eprintln!("==========================================\n");
        }
        for user in &mut c.auth.users {
            if let Some(hash) = user.token_hash.take() {
                user.tokens.push(authx::AuthToken {
                    name: "principal".to_string(),
                    token_hash: hash,
                    created_at: None,
                    last_used_at: None,
                    refresh_hash: None,
                    expires_at: Some(authx::AuthToken::expiry_from(None, token_ttl)),
                    scope: None,
                                    client_id: None,
});
                changed = true;
            }
            // Retroactive end of life (issue #11): any token without a date
            // (created before the TTL) gets one based on its REAL age —
            // old tokens die at boot, not in 90 days.
            for tok in &mut user.tokens {
                if tok.expires_at.is_none() {
                    tok.expires_at = Some(authx::AuthToken::expiry_from(
                        tok.created_at,
                        token_ttl,
                    ));
                    changed = true;
                }
            }
        }
        // Storage backend (ADR-0011): "hosted" is implemented (Garage
    // on the VPS, native quotas); any other value is rejected at boot —
    // no option silently ignored.
    if !c.storage.backend.is_empty() && c.storage.backend != "hosted" {
        eprintln!(
            "unsupported storage backend: {} (implemented: hosted)",
            c.storage.backend
        );
        std::process::exit(1);
    }
        if c.auth.session_secret.is_none() {
            c.auth.session_secret = Some(authx::generate_token());
            changed = true;
        }
        // E7-S1b (ac291/ac292, #152): backfill a stable internal id for
        // every pre-existing account and generate the pairwise key when
        // missing — idempotent, under THIS write lock, BEFORE the
        // listener binds (TcpListener::bind below). The persist is
        // ATOMIC (tmp 0600 in the same dir + fsync + rename) and a
        // failure ABORTS the boot (`?`): the platform never serves
        // with unpersisted ids.
        if store::backfill_stable_ids_and_pairwise_key(&mut c) {
            changed = true;
        }
        if changed {
            c.save(&config_path)?;
        }
    }

    // E5 (#28, ADR-0024): boot the secrets vault FAIL-CLOSED — a non-builtin
    // backend, a missing/wrong key (canary check) or a store/key path
    // confined inside the git mirror / snapshot dir / Garage data dir all
    // refuse the boot with an explicit error (ac77).
    {
        let cfg_read = cfg.read().expect("lock config");
        match secrets::boot(&cfg_read) {
            Ok(store) => secrets::init_global(store),
            Err(e) => {
                eprintln!("secrets vault boot refused: {e:#}");
                std::process::exit(1);
            }
        }
    }

    // Kube client and namespace only if a kubernetes environment is configured
    // (a VPS-only instance does not need a kubeconfig).
    let has_kubernetes_env = cfg
        .read()
        .expect("lock config")
        .environments
        .values()
        .any(|e| e.type_ == store::ENV_KUBERNETES);
    if has_kubernetes_env {
        let kube = Client::try_default().await?;
        let namespace = cfg.read().expect("lock config").kubernetes.namespace.clone();
        providers::k8s::ensure_namespace(&kube, &namespace).await?;
    }

    let listen = cfg.read().expect("lock config").server.listen.clone();
    let sessions_path = format!("{config_path}.sessions.json");
    // Ops notifications (#24): periodic cert/storage checks. Must be armed
    // AFTER config load, BEFORE the serve loop. Deploy-failure alerts
    // hook inside deploy.rs instead (no task needed).
    ops::spawn_periodic_task(cfg.clone());
    let state = store::AppState {
        cfg,
        sessions: Arc::new(RwLock::new(sessions::load(&sessions_path))),
        config_path,
        audit: Arc::new(audit::AuditLog::default()),
    };
    audit::set_global_audit(state.audit.clone());
    // E7-S1a (ac281/ac286/ac289): per-env previews dirs + isolation store
    // boot load (empty/unparsable = all flags FALSE, boot does NOT abort),
    // the boot `-pv` detection (listed for owner rename), the reconcile
    // task (REGARDLESS of ops.enabled) and a best-effort initial
    // reconcile — a failure sets flags false and is surfaced, NEVER
    // aborts the boot.
    {
        let c = state.cfg.read().expect("lock config").clone();
        let mut boot_envs: Vec<(String, store::Environment)> = Vec::new();
        for (env_name, env) in &c.environments {
            if env.type_ != store::ENV_VPS || env.host.is_empty() {
                continue;
            }
            if let Err(e) = providers::vps::ensure_previews_dirs(env) {
                tracing::warn!("E7-S1a ac281: cannot create the previews dirs of {env_name}: {e:#}");
            }
            isolation::load_env_from_file(env_name, &isolation::load_file(env));
            boot_envs.push((env_name.clone(), env.clone()));
        }
        let cfg2 = state.cfg.clone();
        isolation::spawn_reconcile_task(cfg2.clone());
        tokio::spawn(async move {
            for (env_name, env) in &boot_envs {
                // ac289: boot `-pv` detection (ALL site metas, any kind) —
                // listed for owner rename (admin panel + ops notification).
                match providers::vps::list_pv_sites(env).await {
                    Ok(list) => {
                        let n = list.len();
                        isolation::set_pv_sites(list.into_iter().map(|(u, nm)| (env_name.clone(), u, nm)).collect());
                        if n > 0 {
                            tracing::warn!(
                                "E7-S1a ac289: {n} site(s) ending in -pv detected on {env_name} — listed for owner rename (admin panel + ops notification); their owners' previews are suppressed"
                            );
                        }
                    }
                    Err(e) => tracing::warn!("E7-S1a ac289: boot -pv detection failed on {env_name}: {e:#}"),
                }
                let cc = cfg2.read().expect("lock config").clone();
                if let Err(e) = isolation::reconcile_env(&cc, env_name).await {
                    tracing::warn!("E7-S1a ac286: boot reconcile of {env_name} failed — flags false, surfaced (boot NOT aborted): {e:#}");
                }
            }
        });
    }
    // E4 (#17): nightly Garage-data snapshot beside the git mirror (armed
    // only when backup.enabled). Needs the full state (audit ring), so it
    // is armed after the state exists, before the serve loop.
    backup::spawn_nightly_task(state.clone());
    let app = api::router(state.clone())
        .layer(axum::middleware::from_fn(security_headers))
        .layer(axum::middleware::from_fn(csrf_guard))
        // SEC-100: outermost, so a namespace host gets its opaque 404 before
        // any credential parsing (and before the CSRF guard's own refusal).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            namespace_origin_guard,
        ));

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!("on-internet listening on {listen} (UI: http://{listen}/)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("signal ctrl_c");
        })
        .await?;
    Ok(())
}

/// SEC-100 (issue #100): credential, consent and CSRF-bearing-shell surfaces
/// exist on the PLATFORM hosts only (apex, admin.<base>). On a user subdomain
/// they answer an opaque 404 — no form, no Set-Cookie, no credential check at
/// all (so no lockout either). The cookie identity gate for everything else
/// lives in `authx::Identity`; the owner's own dashboard (/home) stays served
/// there, while /panel redirects to the platform host (below).
async fn namespace_origin_guard(
    axum::extract::State(state): axum::extract::State<store::AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_ascii_uppercase();
    if let Some(ns) = authx::request_namespace(&state, req.headers()).as_deref() {
        if crate::nsorigin::is_credential_surface(&method, &path) {
            tracing::warn!("SEC-100: {method} {path} refused on namespace host {ns}");
            return (axum::http::StatusCode::NOT_FOUND, "not found").into_response();
        }
        // SEC-100 (#100 review): the panel shell embeds the session CSRF
        // token and most of its account actions 404 here — /panel lives on
        // the platform host, so EVERY request (owner, foreign session or
        // anonymous) is redirected there, path and query preserved.
        if path == "/panel" || path.starts_with("/panel/") {
            let pq = req
                .uri()
                .path_and_query()
                .map(|v| v.as_str().to_string())
                .unwrap_or_default();
            let cfg = state.cfg.read().expect("lock config");
            let target = format!("{}{}", api::platform_base(&cfg), pq);
            if let Ok(loc) = axum::http::HeaderValue::from_str(&target) {
                let mut resp = axum::http::StatusCode::FOUND.into_response();
                resp.headers_mut().insert(axum::http::header::LOCATION, loc);
                return resp;
            }
        }
    }
    next.run(req).await
}

/// Security headers on all responses (anti-clickjacking + nosniff).
/// True when the origin shares the registrable domain of the public URL
/// (e.g. https://site.on-internet.cloud shares on-internet.cloud with
/// https://api.on-internet.cloud).
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    // SEC-88 (ac142): on platform hosts /home carries password fields — it
    // takes the deny-framing default below.
    let label = host.split('.').next().unwrap_or("").to_ascii_lowercase();
    let platform_host = domain::RESERVED_NAMESPACES.contains(&label.as_str());
    if path == "/home" && !platform_host {
        // The dashboard is embedded as an iframe in the panel's Home tab,
        // served on api.<domain> AND <user>.<domain>: allow same-site.
        // frame-ancestors (CSP) takes precedence over X-Frame-Options in
        // modern browsers; we drop XFO here since it cannot do wildcards.
        let registrable = host
            .rsplitn(3, '.')
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(".");
        let fa = format!("frame-ancestors 'self' https://*.{registrable}");
        h.remove(axum::http::header::X_FRAME_OPTIONS);
        h.insert(
            axum::http::header::CONTENT_SECURITY_POLICY,
            axum::http::HeaderValue::from_str(&fa).unwrap_or(axum::http::HeaderValue::from_static("frame-ancestors 'none'")),
        );
        h.insert(axum::http::header::X_CONTENT_TYPE_OPTIONS, axum::http::HeaderValue::from_static("nosniff"));
        h.insert(axum::http::header::REFERRER_POLICY, axum::http::HeaderValue::from_static("no-referrer"));
        return res;
    }
    h.insert(axum::http::header::X_FRAME_OPTIONS, axum::http::HeaderValue::from_static("DENY"));
    h.insert(axum::http::header::X_CONTENT_TYPE_OPTIONS, axum::http::HeaderValue::from_static("nosniff"));
    h.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    res
}

/// True when the request carries no `Origin` (native clients) or one that
/// designates the host being addressed. nginx always sets
/// X-Forwarded-Proto in production; when it is present, Origin must match
/// scheme://authority EXACTLY (ADR-0020), with both sides normalized:
/// lowercase + the scheme default port stripped, so a proxy forwarding
/// `Host: host:port` matches a browser Origin that omits it.
fn origin_matches_host(req: &axum::extract::Request) -> bool {
    let Some(o) = req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let xf_proto = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok());
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host.is_empty() {
        return false;
    }
    let o_scheme = o.split("://").next().unwrap_or("");
    let o_host = o.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    if let Some(proto) = xf_proto {
        authx::ct_eq(&norm_origin(proto, host), &norm_origin(o_scheme, o_host))
    } else {
        authx::ct_eq(&o_host.to_ascii_lowercase(), &host.to_ascii_lowercase())
    }
}

/// SEC-100: `/oauth/login` must be reachable from a client's popup, where
/// the Origin is absent (native client) or `null` (observed on Firefox), and
/// from our own consent page (the request host). Any other Origin — a page of
/// a sibling host of the base above all — is refused. `null` is accepted
/// HERE ONLY: the general guard keeps refusing it with the CSRF token check.
fn oauth_login_origin_ok(req: &axum::extract::Request) -> bool {
    match req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        None => true,
        Some(o) if o.eq_ignore_ascii_case("null") => true,
        Some(_) => origin_matches_host(req),
    }
}

/// CSRF guard: any mutating request carrying a session cookie must be
/// same-origin (ADR-0020 — exact Origin match; the registrable-domain
/// fallback was the SEC-1 hole, closed 2026-11-18). Hosted pages live on the
/// same site (subdomains of on-internet.cloud), and the session cookie
/// (Domain=., SameSite=Lax) travels same-site — only same-origin requests
/// may mutate with a session cookie.
///
/// Rules:
/// - Sec-Fetch-Site must be same-origin, none (no browser), or absent
///   (non-browser client: curl, SDK);
/// - if an Origin header is present it must match the request's
///   scheme://host exactly (scheme read from X-Forwarded-Proto since
///   nginx terminates TLS).
async fn csrf_guard(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::http::{Method, StatusCode};

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let is_mutating = matches!(method, Method::POST | Method::PUT | Method::DELETE | Method::PATCH);
    let has_session_cookie = req
        .headers()
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|c| c.contains("on-internet_session="))
        .unwrap_or(false);

    // SEC-100: /oauth/login is a credential form the platform serves for a
    // client's popup, and it must not be drivable by a page of another
    // origin — the base's own user subdomains most of all: same site, so the
    // visitor's Domain cookie rides along, and the result would be the
    // visitor's browser bound to the attacker's account. The check applies
    // whether or not a session cookie is present. Sec-Fetch-Site stays
    // unusable here (a popup reports it unreliably), so the Origin decides;
    // absent or `null` is the popup / native-client case and stays accepted.
    if is_mutating && path == "/oauth/login" && !oauth_login_origin_ok(&req) {
        tracing::warn!("SEC-100: /oauth/login refused from a foreign Origin");
        return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
    }

    // OAuth flow exemption (/oauth/login + /oauth/approve): the routes live in
    // a popup opened by a third-party client, where the browser headers are
    // unusable for CSRF (Origin: null observed on Firefox in a popup;
    // Sec-Fetch-Site misleading) and the form carries no session CSRF token.
    // What protects them:
    // - /oauth/login: the Origin check above, which applies to EVERY caller
    //   (cookie or not) and refuses a page served by a sibling host;
    // - /oauth/approve: the SIGNED consent token, emitted only inside the
    //   consent page (synchronizer pattern) AND bound to the account that
    //   presents it (#114) — a token minted on the attacker's page does not
    //   validate against the victim's session (src/oauth.rs, ac200).
    if is_mutating && has_session_cookie && (path == "/oauth/login" || path == "/oauth/approve") {
        return next.run(req).await;
    }

    if is_mutating && has_session_cookie {
        let sec_fetch_site = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        // Same-origin ONLY (ADR-0020): hosted content on any user subdomain
        // shares the panel's origin, so same-site would re-open the CSRF
        // hole. The panels are served by the backend on their own host and
        // call the API relatively (nginx proxies the API prefixes on user
        // subdomains), so no legitimate cross-origin caller remains.
        let same_origin = matches!(sec_fetch_site.as_str(), "same-origin" | "none" | "");

        let cookie_raw = req
            .headers()
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|c| c.to_string());
        let origin_ok = origin_matches_host(&req);

        if !same_origin || !origin_ok {
            tracing::warn!(
                "csrf_guard: request blocked on {path} (sec-fetch-site={sec_fetch_site:?}, origin={:?})",
                req.headers().get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok())
            );
            return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
        }

        // ADR-0020 v3 token check: same-origin only is NOT enough — the
        // user subdomain also hosts the user's own content, which is
        // SAME-ORIGIN with its own panel API. EVERY cookie-bearing mutating
        // request must carry the per-session CSRF token embedded in the
        // panel surfaces. The token cannot be skipped by omitting Fetch
        // Metadata (WebKit never implemented Sec-Fetch-*, pre-2019
        // browsers and many WebViews never send it) — the guard fails
        // CLOSED when the header is missing. Non-browser clients that carry
        // a session cookie are expected to present the token too (tests and
        // scripts do); MCP/API bearer flows carry no cookie and are
        // unaffected.
        {
            let Some(secret) = CSRF_SECRET.get() else {
                tracing::warn!("csrf_guard: CSRF secret missing, failing closed on {path}");
                return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
            };
            let sid = cookie_raw.as_deref().and_then(authx::session_id_from_cookie_header);
            let given = req
                .headers()
                .get("x-oi-csrf")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let token_ok = match sid {
                Some(sid) if !given.is_empty() => {
                    authx::ct_eq(given, &authx::session_csrf(secret, &sid))
                }
                _ => false,
            };
            if !token_ok {
                tracing::warn!(
                    "csrf_guard: missing/invalid CSRF token on {path} (sec-fetch-site={sec_fetch_site:?})"
                );
                return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
            }
        }
    }

    next.run(req).await
}
