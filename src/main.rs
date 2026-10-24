mod api;
mod config;
mod k8s;

use anyhow::Result;
use kube::Client;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "deployman=info,kube=warn".into()),
        )
        .init();

    let cfg = config::Config::load()?;
    let kube = Client::try_default().await?;

    k8s::ensure_namespace(&kube, &cfg.kubernetes.namespace).await?;

    let state = api::AppState { kube, cfg: cfg.clone() };
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&cfg.server.listen).await?;
    tracing::info!("deployman écoute sur {}", cfg.server.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("signal ctrl_c");
        })
        .await?;
    Ok(())
}
