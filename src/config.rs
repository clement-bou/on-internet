use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub kubernetes: KubernetesConfig,
    #[serde(default)]
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KubernetesConfig {
    pub namespace: String,
    pub site_image: String,
    pub node_ip: String,
    pub max_html_bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub users: Vec<AuthUser>,
}

impl Config {
    /// Charge la config depuis le chemin donné par DEPLOYMAN_CONFIG,
    /// sinon ./config.yaml. Retourne (config, chemin) pour pouvoir
    /// persister les modifications (users) ultérieurement.
    pub fn load() -> Result<(Self, String)> {
        let path = std::env::var("DEPLOYMAN_CONFIG").unwrap_or_else(|_| "config.yaml".to_string());
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("impossible de lire la config {path}"))?;
        let cfg: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("config invalide: {path}"))?;
        Ok((cfg, path))
    }

    /// Réécrit le fichier de config complet (après ajout/suppression d'un user).
    pub fn save(&self, path: &str) -> Result<()> {
        let raw = serde_yaml::to_string(self).context("sérialisation config")?;
        std::fs::write(path, raw).with_context(|| format!("écriture config {path}"))?;
        Ok(())
    }
}
