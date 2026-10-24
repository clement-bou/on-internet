use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub kubernetes: KubernetesConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KubernetesConfig {
    pub namespace: String,
    pub site_image: String,
    pub node_ip: String,
    pub max_html_bytes: usize,
}

impl Config {
    /// Charge la config depuis le chemin donné par DEPLOYMAN_CONFIG,
    /// sinon ./config.yaml.
    pub fn load() -> Result<Self> {
        let path = std::env::var("DEPLOYMAN_CONFIG").unwrap_or_else(|_| "config.yaml".to_string());
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("impossible de lire la config {path}"))?;
        let cfg: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("config invalide: {path}"))?;
        Ok(cfg)
    }
}
