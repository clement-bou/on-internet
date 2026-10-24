//! Dispatch des opérations de site vers le bon environnement
//! (kubernetes ou vps), selon la config.

use anyhow::{anyhow, Result};
use kube::Client;

use crate::config::{Config, Environment, ENV_KUBERNETES, ENV_VPS};
use crate::k8s::{self, SiteInfo, SiteStatus};

/// Nom d'environnement résolu, avec ses paramètres.
pub struct Target<'a> {
    pub name: &'a str,
    pub env: &'a Environment,
}

impl<'a> Target<'a> {
    /// Résout l'environnement demandé (None = défaut).
    pub fn resolve(cfg: &'a Config, requested: Option<&'a str>) -> Result<Self> {
        let name = requested.unwrap_or(&cfg.default_environment);
        let env = cfg
            .environments
            .get(name)
            .ok_or_else(|| anyhow!("environnement inconnu: {name} (disponibles: {})",
                cfg.environments.keys().cloned().collect::<Vec<_>>().join(", ")))?;
        Ok(Target { name, env })
    }
}

/// Crée un site sur l'environnement indiqué.
pub async fn create_site(
    client: &Client,
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    html: &str,
) -> Result<SiteInfo> {
    let target = Target::resolve(cfg, requested_env)?;
    k8s::validate_name(name)?;
    if html.len() > cfg.kubernetes.max_html_bytes {
        return Err(anyhow!("html trop volumineux (> {} octets)", cfg.kubernetes.max_html_bytes));
    }

    let mut info = match target.env.type_.as_str() {
        ENV_KUBERNETES => {
            k8s::create_site(client, &cfg.kubernetes, name, html).await?
        }
        ENV_VPS => {
            if target.env.host.is_empty() {
                return Err(anyhow!("environnement {} : host non configuré", target.name));
            }
            crate::vps::create_site(target.env, name, html).await?;
            SiteInfo {
                name: name.to_string(),
                url: target.env.url_for(name),
                environment: String::new(),
            }
        }
        other => return Err(anyhow!("type d'environnement inconnu: {other}")),
    };
    info.environment = target.name.to_string();
    Ok(info)
}

/// Liste les sites de tous les environnements configurés.
pub async fn list_sites(client: &Client, cfg: &Config) -> Result<Vec<SiteInfo>> {
    let mut sites = Vec::new();
    for (env_name, env) in &cfg.environments {
        match env.type_.as_str() {
            ENV_KUBERNETES => {
                for mut s in k8s::list_sites(client, &cfg.kubernetes).await? {
                    s.environment = env_name.clone();
                    sites.push(s);
                }
            }
            ENV_VPS => {
                if env.host.is_empty() {
                    continue;
                }
                if let Ok(names) = crate::vps::list_sites(env).await {
                    for name in names {
                        sites.push(SiteInfo {
                            url: env.url_for(&name),
                            name,
                            environment: env_name.clone(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(sites)
}

/// Statut d'un site, cherché dans tous les environnements.
pub async fn site_status(client: &Client, cfg: &Config, name: &str) -> Result<SiteStatus> {
    let mut last_err: Option<anyhow::Error> = None;
    for (env_name, env) in &cfg.environments {
        match env.type_.as_str() {
            ENV_KUBERNETES => match k8s::site_status(client, &cfg.kubernetes, name).await {
                Ok(mut s) => {
                    s.environment = env_name.clone();
                    return Ok(s);
                }
                Err(e) => last_err = Some(e),
            },
            ENV_VPS => {
                if env.host.is_empty() {
                    continue;
                }
                match crate::vps::site_exists(env, name).await {
                    Ok(true) => {
                        return Ok(SiteStatus {
                            name: name.to_string(),
                            url: env.url_for(name),
                            environment: env_name.clone(),
                            ready_replicas: 1,
                            replicas: 1,
                        })
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("site {name} introuvable")))
}

/// Supprime un site, cherché dans tous les environnements. Idempotent.
pub async fn delete_site(client: &Client, cfg: &Config, name: &str) -> Result<()> {
    for (_env_name, env) in &cfg.environments {
        match env.type_.as_str() {
            ENV_KUBERNETES => {
                let _ = k8s::delete_site(client, &cfg.kubernetes, name).await;
            }
            ENV_VPS => {
                if env.host.is_empty() {
                    continue;
                }
                let _ = crate::vps::delete_site(env, name).await;
            }
            _ => {}
        }
    }
    Ok(())
}
