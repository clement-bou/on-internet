//! Modèles du domaine, partagés par les providers (k8s, vps), l'orchestrateur
//! (deploy), les règles d'accès (access), l'API et le MCP. Ce module ne dépend
//! d'aucune infrastructure : c'est la frontière entre le cœur et les adapters.

use anyhow::{anyhow, Result};
use serde::Serialize;

/// Site déployé, tel que listé par un provider.
#[derive(Debug, Serialize)]
pub struct SiteInfo {
    pub name: String,
    /// Namespace du site (username du propriétaire, ADR-0009) —
    /// https://<user>.<domain>/<name>/.
    pub user: String,
    pub url: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Visibilité : false = réservé au owner/admin (non appliqué sur k8s).
    pub public: bool,
}

/// Statut détaillé d'un site (répliques pour kubernetes).
#[derive(Debug, Serialize)]
pub struct SiteStatus {
    pub name: String,
    /// Namespace du site (username du propriétaire).
    pub user: String,
    pub url: String,
    pub environment: String,
    pub ready_replicas: i32,
    pub replicas: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Métriques de capacité d'un hôte — polymorphes par type d'environnement :
/// `data` contient les champs propres au provider (vps : cpu/mem/disk/load ;
/// kubernetes : à venir — nodes, pods, capacité du cluster).
#[derive(Debug, Serialize)]
pub struct HostMetrics {
    pub environment: String,
    pub env_type: String,
    pub data: serde_json::Value,
}

/// Activité d'un site (dernier accès, visites du jour).
#[derive(Debug, Serialize)]
pub struct SiteActivity {
    pub name: String,
    /// Namespace du site (username du propriétaire).
    pub user: String,
    pub environment: String,
    pub last_access: Option<i64>,
    pub hits_today: i64,
}

/// Valide un nom de site (DNS-1123 : minuscules, chiffres, tirets).
pub fn validate_name(name: &str) -> Result<()> {
    let ok_len = (1..=40).contains(&name.len());
    let ok_chars = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let ok_edges = name
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false);
    if ok_len && ok_chars && ok_edges {
        Ok(())
    } else {
        Err(anyhow!(
            "nom invalide : minuscules/chiffres/tirets, 1-40 caractères, bornes alphanumériques"
        ))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn validate_name_rules() {
        assert!(crate::domain::validate_name("site").is_ok());
        assert!(crate::domain::validate_name("a-b-c-1").is_ok());
        assert!(crate::domain::validate_name("a").is_ok());
        assert!(crate::domain::validate_name("../etc/passwd").is_err());
        assert!(crate::domain::validate_name("a/b").is_err());
        assert!(crate::domain::validate_name("a b").is_err());
        assert!(crate::domain::validate_name("A").is_err());
        assert!(crate::domain::validate_name("-a").is_err());
        assert!(crate::domain::validate_name("a-").is_err());
        assert!(crate::domain::validate_name("").is_err());
        assert!(crate::domain::validate_name("a'b").is_err());
        assert!(crate::domain::validate_name(&"a".repeat(41)).is_err());
    }
}
