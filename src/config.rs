use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub kubernetes: KubernetesConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    /// Environnement utilisé quand la requête n'en précise pas.
    #[serde(default = "default_environment")]
    pub default_environment: String,
    /// Cibles de déploiement : type kubernetes ou vps.
    #[serde(default)]
    pub environments: std::collections::BTreeMap<String, Environment>,
}

fn default_environment() -> String {
    "kubernetes".to_string()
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
    /// Secret HMAC des sessions et magic links (auto-généré au boot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_secret: Option<String>,
}

pub const ENV_KUBERNETES: &str = "kubernetes";
pub const ENV_VPS: &str = "vps";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    #[serde(rename = "type")]
    pub type_: String,
    /// VPS : hôte SSH (IP ou domaine)
    #[serde(default)]
    pub host: String,
    /// VPS : utilisateur SSH
    #[serde(default = "default_vps_user")]
    pub user: String,
    /// VPS : racine des sites sur le serveur
    #[serde(default = "default_webroot")]
    pub webroot: String,
    /// VPS : base de l'URL publique (défaut : http://<host>/)
    #[serde(default)]
    pub base_url: Option<String>,
    /// VPS : si défini, les URLs sont <path_base>/<site>/ — sites servis
    /// sur une route du domaine principal (un seul certificat requis).
    /// Prioritaire sur subdomain_base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_base: Option<String>,
    /// VPS : si défini, les URLs sont https://<site>.<subdomain_base>/
    #[serde(default)]
    pub subdomain_base: Option<String>,
    /// VPS : clé privée SSH à utiliser (optionnel)
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Kubernetes : chemin de kubeconfig dédié (défaut : kubeconfig de la machine)
    #[serde(default)]
    pub kubeconfig: Option<String>,
    /// Kubernetes : contexte à utiliser dans le kubeconfig
    #[serde(default)]
    pub context: Option<String>,
    /// Capacité : nombre maximum de sites hébergés (None = illimité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites_per_host: Option<usize>,
    /// Capacité : refuser tout déploiement sous ce seuil d'espace disque
    /// libre (Mo). Défaut si absent : 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_disk_mb: Option<u64>,
}

fn default_vps_user() -> String {
    "deploy".to_string()
}

fn default_webroot() -> String {
    "/var/www/on-internet".to_string()
}

impl Environment {
    pub fn url_for(&self, name: &str) -> String {
        // Path-based : une route par site sur le domaine principal.
        if let Some(base) = &self.path_base {
            return format!("{}/{name}/", base.trim_end_matches('/'));
        }
        if let Some(base) = &self.subdomain_base {
            return format!("https://{name}.{}", base.trim_end_matches('/'));
        }
        let base = self
            .base_url
            .clone()
            .unwrap_or_else(|| format!("http://{}/", self.host));
        let base = base.trim_end_matches('/');
        format!("{base}/{name}/")
    }
}

impl Config {
    /// Charge la config depuis le chemin donné par ON_INTERNET_CONFIG,
    /// sinon ./config.yaml. Retourne (config, chemin) pour pouvoir
    /// persister les modifications (users) ultérieurement.
    pub fn load() -> Result<(Self, String)> {
        let path = std::env::var("ON_INTERNET_CONFIG").unwrap_or_else(|_| "config.yaml".to_string());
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
