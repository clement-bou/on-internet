mod api;
mod auth;
mod cli;
mod config;
mod deploy;
mod k8s;
mod manifest;
mod mcp;
mod vps;

use std::sync::{Arc, RwLock};

use anyhow::Result;
use kube::Client;

#[tokio::main]
async fn main() -> Result<()> {
    // Sous-commandes IaC : deployman apply -f sites.yaml [--dry-run] [--prune]
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("apply") {
        let opts = cli::parse_args(&args[2..])?;
        return cli::apply(&opts).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "deployman=info,kube=warn".into()),
        )
        .init();

    let (cfg, config_path) = config::Config::load()?;
    let cfg = Arc::new(RwLock::new(cfg));

    // Bootstrap : si aucun user, on crée un admin avec un token affiché une seule fois.
    {
        let mut c = cfg.write().expect("lock config");
        if c.auth.users.is_empty() {
            let token = auth::generate_token();
            c.auth.users.push(auth::AuthUser {
                name: "admin".to_string(),
                token_hash: auth::hash_token(&token),
                role: auth::ROLE_ADMIN.to_string(),
            });
            c.save(&config_path)?;
            eprintln!("\n==========================================");
            eprintln!("ADMIN BOOTSTRAP");
            eprintln!("Token admin (affiché une seule fois) :");
            eprintln!("{token}");
            eprintln!("==========================================\n");
        }
    }

    // Client kube et namespace uniquement si un environnement kubernetes est configuré
    // (une instance VPS-only n'a pas besoin de kubeconfig).
    let has_kubernetes_env = cfg
        .read()
        .expect("lock config")
        .environments
        .values()
        .any(|e| e.type_ == config::ENV_KUBERNETES);
    if has_kubernetes_env {
        let kube = Client::try_default().await?;
        let namespace = cfg.read().expect("lock config").kubernetes.namespace.clone();
        k8s::ensure_namespace(&kube, &namespace).await?;
    }

    let listen = cfg.read().expect("lock config").server.listen.clone();
    let state = api::AppState {
        cfg,
        config_path,
    };
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!("deployman écoute sur {listen} (UI : http://{listen}/)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("signal ctrl_c");
        })
        .await?;
    Ok(())
}
