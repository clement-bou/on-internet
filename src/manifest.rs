//! Manifest déclaratif de sites — l'état désiré versionné dans Git.
//!
//! ```yaml
//! sites:
//!   - name: anniversaire-automne
//!     environment: k3s-local
//!     html_file: ./sites/anniversaire.html
//!   - name: doc
//!     environment: vps-ovh
//!     html: "<h1>inline</h1>"
//! ```

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub sites: Vec<ManifestSite>,
    /// E4 (#17): backup record written by the snapshot job (snapshot id,
    /// taken_at, bucket names + sizes at snapshot time). Parsed but NEVER
    /// applied — bucket DATA is not in git (ADR-0011); it is the restore
    /// reference (restore = mirror + snapshot dir).
    #[serde(default)]
    pub storage: Option<serde_yaml::Value>,
}

#[derive(Debug, Deserialize)]
pub struct ManifestSite {
    pub name: String,
    /// Namespace du site (username du propriétaire, ADR-0009). Défaut : owner.
    #[serde(default)]
    pub user: Option<String>,
    /// Environnement cible (défaut : celui de la config).
    #[serde(default)]
    pub environment: Option<String>,
    /// Propriétaire du site (défaut : aucun — visible admins uniquement).
    #[serde(default)]
    pub owner: Option<String>,
    /// Contenu HTML inline.
    #[serde(default)]
    pub html: Option<String>,
    /// Chemin vers un fichier HTML (relatif au manifest).
    #[serde(default)]
    pub html_file: Option<String>,
    /// Visibilité : false = privé (owner/admin). Défaut : public.
    #[serde(default)]
    pub public: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ResolvedSite {
    pub name: String,
    pub user: String,
    pub environment: String,
    pub public: Option<bool>,
    pub html: String,
}

impl Manifest {
    pub fn load(path: &str, default_environment: &str) -> Result<(Self, Vec<ResolvedSite>)> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("lecture du manifest {path}"))?;
        let manifest: Manifest =
            serde_yaml::from_str(&raw).with_context(|| format!("manifest invalide: {path}"))?;

        let base_dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
        let mut resolved = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for site in &manifest.sites {
            let environment = site
                .environment
                .clone()
                .unwrap_or_else(|| default_environment.to_string());
            let html = match (&site.html, &site.html_file) {
                (Some(h), None) => h.clone(),
                (None, Some(f)) => {
                    let file = if Path::new(f).is_absolute() {
                        Path::new(f).to_path_buf()
                    } else {
                        base_dir.join(f)
                    };
                    std::fs::read_to_string(&file)
                        .with_context(|| format!("lecture {} (site {})", file.display(), site.name))?
                }
                _ => {
                    return Err(anyhow!(
                        "site {} : préciser html ou html_file (un seul des deux)",
                        site.name
                    ))
                }
            };
            let key = (environment.clone(), site.name.clone());
            if !seen.insert(key) {
                return Err(anyhow!("site {} déclaré plusieurs fois", site.name));
            }
            let user = site
                .user
                .clone()
                .or_else(|| site.owner.clone())
                .unwrap_or_default();
            resolved.push(ResolvedSite {
                name: site.name.clone(),
                user,
                environment,
                public: site.public,
                html,
            });
        }
        Ok((manifest, resolved))
    }
}
