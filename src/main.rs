mod access;
mod api;
mod authx;
mod cli;
mod deploy;
mod domain;
mod git;
mod mail;
mod manifest;
mod mcp;
mod providers;
mod sessions;
mod store;

use std::sync::{Arc, RwLock};

use anyhow::Result;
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
        if c.auth.users.is_empty() {
            let token = authx::generate_token();
            c.auth.users.push(authx::AuthUser {
                name: "admin".to_string(),
                email: None,
                role: authx::ROLE_ADMIN.to_string(),
                password_hash: None,
                tokens: vec![authx::AuthToken {
                    name: "principal".to_string(),
                    token_hash: authx::hash_token(&token),
                    created_at: Some(authx::now_epoch()),
                    last_used_at: None,
                }],
                token_hash: None,
                reset_token_hash: None,
                max_sites: None,
                totp_secret: None,
                totp_pending_secret: None,
                totp_recovery: vec![],
                required_totp: false,
            });
            changed = true;
            eprintln!("\n==========================================");
            eprintln!("ADMIN BOOTSTRAP");
            eprintln!("Token admin (affiché une seule fois) :");
            eprintln!("{token}");
            eprintln!("==========================================\n");
        }
        for user in &mut c.auth.users {
            if let Some(hash) = user.token_hash.take() {
                user.tokens.push(authx::AuthToken {
                    name: "principal".to_string(),
                    token_hash: hash,
                    created_at: None,
                    last_used_at: None,
                });
                changed = true;
            }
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
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!("on-internet écoute sur {listen} (UI : http://{listen}/)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("signal ctrl_c");
        })
        .await?;
    Ok(())
}
