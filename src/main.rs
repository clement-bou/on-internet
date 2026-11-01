#![recursion_limit = "512"]
mod access;
mod api;
mod authx;
mod cli;
mod deploy;
mod feedback;
mod domain;
mod git;
mod mail;
mod manifest;
mod mcp;
mod oauth;
mod providers;
mod sessions;
mod storage;
mod store;

use std::sync::{Arc, RwLock};

use anyhow::Result;
use axum::response::IntoResponse;
use kube::Client;

#[tokio::main]
async fn main() -> Result<()> {
    // Sous-commandes IaC : on-internet apply -f sites.yaml [--dry-run] [--prune]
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
    // Hôte public pour le CORS same-site (user panel <user>.<domain>/ -> API).
    if let Some(p) = cfg.server.public_url.as_ref().filter(|p| !p.is_empty()) {
        let host = p.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_string();
        let _ = PUBLIC_HOST.set(host);
    }
    let cfg = Arc::new(RwLock::new(cfg));

    // Seam d'auth : seule la méthode "local" est implémentée. Refuser
    // explicitement les autres plutôt que les ignorer en silence.
    match cfg.read().expect("lock config").auth.method.as_str() {
        "local" => {}
        other => anyhow::bail!(
            "auth.method = {other:?} : backend non implémenté (actuellement : local ; à venir : oidc, ldap)"
        ),
    }

    // Bootstrap : admin initial si aucun user, migration des tokens legacy
    // (token_hash -> tokens[]), et secret de session auto-généré.
    {
        let mut c = cfg.write().expect("lock config");
        let mut changed = false;
        let token_ttl = c.auth.token_ttl_secs;
        // Profils (ADR-0012) : un déploiement pré-profils retombe sur le
        // profil par défaut « basic » (5 sites / 50 Mo).
        if c.auth.profiles.is_empty() {
            c.auth.profiles = store::default_profiles_pub();
            changed = true;
        }
        // Migration ADR-0013 : un profil v1 (max_sites seul, lu via alias)
        // reçoit le quota d'apps par défaut de « basic » s'il n'en a pas.
        for p in &mut c.auth.profiles {
            if p.max_apps.is_none() && p.max_sites_static.is_some() {
                p.max_apps = Some(store::DEFAULT_PROFILE_MAX_APPS);
                changed = true;
            }
        }
        if c.auth.profile_of(&c.auth.default_profile).is_none() {
            c.auth.default_profile = store::DEFAULT_PROFILE_NAME.to_string();
            changed = true;
        }
        if c.auth.users.is_empty() {
            let token = authx::generate_token();
            // Connexion humaine dès la première minute (ADR-0003) : l'admin
            // naît avec un MOT DE PASSE généré (argon2), écrit une seule fois
            // dans un fichier 0600 — jamais dans les logs. Le token reste
            // pour les premiers appels API/MCP et l'harnais e2e.
            let password = authx::generate_bootstrap_password();
            let password_hash = match authx::hash_password(&password) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("bootstrap admin : hash du mot de passe impossible: {e}");
                    String::new()
                }
            };
            c.auth.users.push(authx::AuthUser {
                name: "admin".to_string(),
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

                invited_by: None,

                default_public: false,

            });
            changed = true;
            // Ni le token ni le mot de passe ne sont jamais loggés (journald
            // est lisible par le groupe adm) : chacun est écrit une seule
            // fois dans un fichier 0600.
            let bootstrap_path = format!("{config_path}.bootstrap-token");
            if let Err(e) = store::write_private(&bootstrap_path, &format!("{token}\n")) {
                tracing::warn!("écriture du token bootstrap: {e}");
            }
            let password_path = format!("{config_path}.bootstrap-password");
            if let Err(e) = store::write_private(&password_path, &format!("{password}\n")) {
                tracing::warn!("écriture du mot de passe bootstrap: {e}");
            }
            eprintln!("\n==========================================");
            eprintln!("ADMIN BOOTSTRAP");
            eprintln!("Identifiants admin (écrits une seule fois dans des fichiers 0600) :");
            eprintln!("  utilisateur : admin");
            eprintln!("  mot de passe: {password_path}");
            eprintln!("  token API/MCP: {bootstrap_path}");
            eprintln!("Changez le mot de passe après la première connexion.");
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
                });
                changed = true;
            }
            // Fin de vie rétroactive (issue #11) : tout token sans date
            // (créé avant le TTL) en reçoit une selon son âge RÉEL — les
            // tokens anciens meurent dès le boot, pas dans 90 jours.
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
        // Backend de stockage (ADR-0011) : "hosted" est implémenté (Garage
    // sur le VPS, quotas natifs) ; tout autre valeur est refusée au boot —
    // jamais d'option silencieusement ignorée.
    if !c.storage.backend.is_empty() && c.storage.backend != "hosted" {
        eprintln!(
            "backend de stockage non supporté : {} (implémenté : hosted)",
            c.storage.backend
        );
        std::process::exit(1);
    }
    if c.auth.session_secret.is_none() {
            c.auth.session_secret = Some(authx::generate_token());
            changed = true;
        }
        if changed {
            c.save(&config_path)?;
        }
    }

    // Client kube et namespace uniquement si un environnement kubernetes est configuré
    // (une instance VPS-only n'a pas besoin de kubeconfig).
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
    let state = store::AppState {
        cfg,
        sessions: Arc::new(RwLock::new(sessions::load(&sessions_path))),
        config_path,
    };
    let app = api::router(state)
        .layer(axum::middleware::from_fn(cors_same_site))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(axum::middleware::from_fn(csrf_guard));

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!("on-internet écoute sur {listen} (UI : http://{listen}/)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("signal ctrl_c");
        })
        .await?;
    Ok(())
}

/// En-têtes de sécurité sur toutes les réponses (anti-clickjacking + nosniff).
/// CORS restreint : autorise uniquement les origins même site que l'URL
/// publique (api.<domaine> et <user>.<domaine>), avec credentials — le user
/// panel servi sur <user>.<domain>/ appelle l'API en cross-origin.
static PUBLIC_HOST: std::sync::OnceLock<String> = std::sync::OnceLock::new();

async fn cors_same_site(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::http::header as H;
    let origin = req.headers().get(H::ORIGIN).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let method = req.method().clone();
    // Preflight
    if method == axum::http::Method::OPTIONS {
        let mut res = axum::response::Response::new(axum::body::Body::empty());
        if let Some(o) = &origin {
            if origin_same_site(o) {
                let h = res.headers_mut();
                h.insert(H::ACCESS_CONTROL_ALLOW_ORIGIN, axum::http::HeaderValue::from_str(o).unwrap());
                h.insert(H::ACCESS_CONTROL_ALLOW_CREDENTIALS, axum::http::HeaderValue::from_static("true"));
                h.insert(H::ACCESS_CONTROL_ALLOW_HEADERS, axum::http::HeaderValue::from_static("Content-Type, Authorization"));
                h.insert(H::ACCESS_CONTROL_ALLOW_METHODS, axum::http::HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"));
                h.insert(H::ACCESS_CONTROL_MAX_AGE, axum::http::HeaderValue::from_static("600"));
            }
        }
        return res;
    }
    let mut res = next.run(req).await;
    if let Some(o) = &origin {
        if origin_same_site(o) {
            let h = res.headers_mut();
            if let Ok(v) = axum::http::HeaderValue::from_str(o) {
                h.insert(H::ACCESS_CONTROL_ALLOW_ORIGIN, v);
                h.insert(H::ACCESS_CONTROL_ALLOW_CREDENTIALS, axum::http::HeaderValue::from_static("true"));
            }
        }
    }
    res
}

/// Vrai si l'origin partage le domaine registrable de l'URL publique
/// (ex. https://clement.on-internet.cloud partage on-internet.cloud avec
/// https://api.on-internet.cloud).
fn origin_same_site(origin: &str) -> bool {
    let Some(host) = origin.split("://").nth(1).map(|s| s.split('/').next().unwrap_or("")) else {
        return false;
    };
    let host = host.split(':').next().unwrap_or("");
    let registrable = |h: &str| {
        let parts: Vec<&str> = h.split('.').collect();
        if parts.len() >= 2 { parts[parts.len()-2..].join(".") } else { h.to_string() }
    };
    let api_host = PUBLIC_HOST.get().map(|s| s.as_str()).unwrap_or("");
    // Sans URL publique configurée (tests), on autorise localhost.
    if api_host.is_empty() {
        // Tests/e2e sans URL publique : autoriser localhost / 127.*.
        return host == "localhost" || host.starts_with("127.");
    }
    registrable(host) == registrable(api_host)
}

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
    if path == "/home" {
        // Le dashboard est embarqué en iframe dans l'onglet Home du panel,
        // servi sur api.<domaine> ET <user>.<domaine> : autoriser le same-site.
        // frame-ancestors (CSP) prime sur X-Frame-Options dans les navigateurs
        // modernes ; on retire XFO ici car il ne sait pas faire de wildcard.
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

/// Garde CSRF : toute requête mutante (POST/PUT/DELETE/PATCH) qui porte un
/// cookie de session doit être same-origin. Les sites hébergés vivent sur le
/// même site (sous-domaines de on-internet.cloud), donc un site compromis
/// pourrait sinon forger des requêtes authentifiées (SameSite=Lax ne protège
/// que contre le cross-site, pas le same-site).
///
/// Règles :
/// - Sec-Fetch-Site doit être same-origin, none (pas de navigateur), ou absent
///   (client non navigateur : curl, SDK) ;
/// - si un header Origin est présent, il doit correspondre exactement au
///   scheme://host de la requête (scheme lu depuis X-Forwarded-Proto, car
///   nginx termine le TLS).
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

    // Exemption du flow OAuth (/oauth/login + /oauth/approve) : il vit dans
    // un popup ouvert par un client tiers — les en-têtes navigateurs y
    // sont inutilisables pour le CSRF (Origin: null constaté sur Firefox
    // en popup ; Sec-Fetch-Site trompeur). Protections effectives :
    // - /oauth/login : les identifiants (argon2) font autorité, le cookie
    //   ne joue aucun rôle ;
    // - /oauth/approve : token de consentement SIGNÉ émis uniquement dans
    //   la page de consentement (pattern synchronizer) — un site tiers ne
    //   peut pas le lire, donc pas de CSRF possible (cf. src/oauth.rs).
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
        // Le user panel est servi sur <user>.<domain>/ et appelle l'API en
        // cross-origin same-site (PANEL_KIND=user, CORS same-site) : accepter
        // « same-site » (les sous-domaines partagent le site). Le cross-SITE
        // reste bloqué (les cookies SameSite=Lax ne partent pas cross-site).
        let same_origin = matches!(sec_fetch_site.as_str(), "same-origin" | "same-site" | "none" | "");

        let origin = req.headers().get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok());
        let origin_ok = match origin {
            Some(o) => {
                let scheme = req
                    .headers()
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("https");
                let host = req
                    .headers()
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                !host.is_empty() && {
                    let o_host = o.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").split(':').next().unwrap_or("");
                    let reg = |h: &str| { let p: Vec<&str> = h.split('.').collect(); if p.len() >= 2 { p[p.len()-2..].join(".") } else { h.to_string() } };
                    authx::ct_eq(o, &format!("{scheme}://{host}")) || reg(o_host) == reg(host)
                }
            }
            None => true,
        };

        if !same_origin || !origin_ok {
            tracing::warn!(
                "csrf_guard: requête bloquée sur {path} (sec-fetch-site={sec_fetch_site:?}, origin={:?})",
                req.headers().get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok())
            );
            return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
        }
    }

    next.run(req).await
}
