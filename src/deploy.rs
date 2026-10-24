//! Dispatch des opérations de site vers le bon environnement
//! (kubernetes ou vps), selon la config. Chaque environnement kubernetes
//! peut pointer sur son propre kubeconfig/contexte (host-agnostic).

use anyhow::{anyhow, Context, Result};
use kube::Client;

use crate::config::{Config, Environment, ENV_KUBERNETES, ENV_VPS};
use crate::k8s::{self, SiteInfo, SiteStatus};

/// Client Kubernetes pour un environnement donné :
/// kubeconfig/context dédiés si configurés, sinon celui de la machine.
async fn kube_client_for(env: &Environment) -> Result<Client> {
    let mut options = kube::config::KubeConfigOptions::default();
    if let Some(context) = &env.context {
        options.context = Some(context.clone());
    }
    let config = match &env.kubeconfig {
        Some(path) => {
            let kubeconfig = kube::config::Kubeconfig::read_from(path)
                .with_context(|| format!("lecture kubeconfig {path}"))?;
            kube::Config::from_custom_kubeconfig(kubeconfig, &options)
                .await
                .context("kubeconfig invalide")?
        }
        None => match &options.context {
            Some(_) => kube::Config::from_kubeconfig(&options)
                .await
                .context("contexte introuvable dans le kubeconfig par défaut")?,
            None => return Ok(Client::try_default().await?),
        },
    };
    Ok(Client::try_from(config)?)
}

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

/// Crée un site sur l'environnement indiqué, appartenant à `owner`.
pub async fn create_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    owner: Option<&str>,
    html: &str,
) -> Result<SiteInfo> {
    let target = Target::resolve(cfg, requested_env)?;
    k8s::validate_name(name)?;
    if html.len() > cfg.kubernetes.max_html_bytes {
        return Err(anyhow!("html trop volumineux (> {} octets)", cfg.kubernetes.max_html_bytes));
    }

    let mut info = match target.env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(target.env).await?;
            k8s::create_site(&client, &cfg.kubernetes, name, owner, html).await?
        }
        ENV_VPS => {
            if target.env.host.is_empty() {
                return Err(anyhow!("environnement {} : host non configuré", target.name));
            }
            crate::vps::create_site(target.env, name, html, owner).await?;
            SiteInfo {
                name: name.to_string(),
                url: target.env.url_for(name),
                environment: String::new(),
                owner: owner.map(str::to_string),
            }
        }
        other => return Err(anyhow!("type d'environnement inconnu: {other}")),
    };
    info.environment = target.name.to_string();
    Ok(info)
}

/// Environnement d'un site : explicite si demandé, sinon celui où le site vit.
/// Sans environnement explicite, erreur si le site est introuvable.
async fn resolve_site_env<'a>(
    cfg: &'a Config,
    requested_env: Option<&'a str>,
    name: &str,
) -> Result<&'a Environment> {
    match requested_env {
        Some(_) => Ok(Target::resolve(cfg, requested_env)?.env),
        None => {
            let status = site_status(cfg, name).await?;
            cfg.environments
                .get(&status.environment)
                .ok_or_else(|| anyhow!("environnement inconnu: {}", status.environment))
        }
    }
}

/// Met à jour le HTML d'un site existant. Sans environnement explicite,
/// la mise à jour cible l'environnement où le site vit (pas celui par défaut).
pub async fn update_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    html: &str,
) -> Result<()> {
    k8s::validate_name(name)?;
    if html.len() > cfg.kubernetes.max_html_bytes {
        return Err(anyhow!("html trop volumineux (> {} octets)", cfg.kubernetes.max_html_bytes));
    }
    let env = resolve_site_env(cfg, requested_env, name).await?;
    match env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(env).await?;
            k8s::update_site(&client, &cfg.kubernetes, name, html).await
        }
        ENV_VPS => {
            if env.host.is_empty() {
                return Err(anyhow!("host non configuré pour cet environnement"));
            }
            crate::vps::update_site(env, name, html).await
        }
        other => Err(anyhow!("type d'environnement inconnu: {other}")),
    }
}

/// HTML courant d'un site sur un environnement précis (None si absent).
pub async fn get_site_html(cfg: &Config, env_name: &str, name: &str) -> Result<Option<String>> {
    let env = cfg
        .environments
        .get(env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    match env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(env).await?;
            k8s::get_site_html(&client, &cfg.kubernetes, name).await
        }
        ENV_VPS => {
            if env.host.is_empty() {
                return Ok(None);
            }
            crate::vps::get_site_html(env, name).await
        }
        other => Err(anyhow!("type d'environnement inconnu: {other}")),
    }
}

/// Liste les sites de tous les environnements configurés.
pub async fn list_sites(cfg: &Config) -> Result<Vec<SiteInfo>> {
    let mut sites = Vec::new();
    for (env_name, env) in &cfg.environments {
        match env.type_.as_str() {
            ENV_KUBERNETES => {
                if let Ok(client) = kube_client_for(env).await {
                    if let Ok(found) = k8s::list_sites(&client, &cfg.kubernetes).await {
                        for mut s in found {
                            s.environment = env_name.clone();
                            sites.push(s);
                        }
                    }
                }
            }
            ENV_VPS => {
                if env.host.is_empty() {
                    continue;
                }
                if let Ok(entries) = crate::vps::list_sites(env).await {
                    for (name, owner) in entries {
                        sites.push(SiteInfo {
                            url: env.url_for(&name),
                            name,
                            environment: env_name.clone(),
                            owner,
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
pub async fn site_status(cfg: &Config, name: &str) -> Result<SiteStatus> {
    let mut last_err: Option<String> = None;
    for (env_name, env) in &cfg.environments {
        match env.type_.as_str() {
            ENV_KUBERNETES => {
                let client = match kube_client_for(env).await {
                    Ok(c) => c,
                    Err(e) => {
                        last_err = Some(e.to_string());
                        continue;
                    }
                };
                match k8s::site_status(&client, &cfg.kubernetes, name).await {
                    Ok(mut s) => {
                        s.environment = env_name.clone();
                        return Ok(s);
                    }
                    Err(e) => last_err = Some(e.to_string()),
                }
            }
            ENV_VPS => {
                if env.host.is_empty() {
                    continue;
                }
                if crate::vps::site_exists(env, name).await.unwrap_or(false) {
                    return Ok(SiteStatus {
                        name: name.to_string(),
                        url: env.url_for(name),
                        environment: env_name.clone(),
                        ready_replicas: 1,
                        replicas: 1,
                        owner: crate::vps::site_owner(env, name).await.unwrap_or(None),
                    });
                }
            }
            _ => {}
        }
    }
    Err(anyhow!("{}", last_err.unwrap_or_else(|| format!("site {name} introuvable"))))
}

/// Supprime un site, uniquement sur l'environnement où il vit (ou celui
/// explicitement demandé). Idempotent, jamais cross-environnement.
pub async fn delete_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
) -> Result<()> {
    let env = match requested_env {
        Some(_) => Target::resolve(cfg, requested_env)?.env,
        None => match site_status(cfg, name).await {
            Ok(status) => cfg
                .environments
                .get(&status.environment)
                .ok_or_else(|| anyhow!("environnement inconnu: {}", status.environment))?,
            Err(_) => return Ok(()), // introuvable : idempotent
        },
    };
    match env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(env).await?;
            k8s::delete_site(&client, &cfg.kubernetes, name).await
        }
        ENV_VPS => {
            if env.host.is_empty() {
                return Err(anyhow!("host non configuré pour cet environnement"));
            }
            crate::vps::delete_site(env, name).await
        }
        other => Err(anyhow!("type d'environnement inconnu: {other}")),
    }
}

/// Renomme un site sur son environnement — le nouveau nom devient l'URL,
/// le propriétaire est conservé. Sans environnement explicite : là où le site vit.
pub async fn rename_site(
    cfg: &Config,
    requested_env: Option<&str>,
    from: &str,
    to: &str,
) -> Result<SiteInfo> {
    k8s::validate_name(from)?;
    k8s::validate_name(to)?;
    let env_name = match requested_env {
        Some(r) => r.to_string(),
        None => site_status(cfg, from).await?.environment,
    };
    let env = cfg
        .environments
        .get(&env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    let owner = match env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(env).await?;
            if k8s::get_site_html(&client, &cfg.kubernetes, to).await?.is_some() {
                return Err(anyhow!("le nom {to} existe déjà sur {env_name}"));
            }
            let html = k8s::get_site_html(&client, &cfg.kubernetes, from)
                .await?
                .ok_or_else(|| anyhow!("site {from} introuvable sur {env_name}"))?;
            let owner = k8s::site_status(&client, &cfg.kubernetes, from).await?.owner;
            k8s::create_site(&client, &cfg.kubernetes, to, owner.as_deref(), &html).await?;
            k8s::delete_site(&client, &cfg.kubernetes, from).await?;
            owner
        }
        ENV_VPS => {
            if env.host.is_empty() {
                return Err(anyhow!("host non configuré pour cet environnement"));
            }
            let owner = crate::vps::site_owner(env, from).await?;
            crate::vps::rename_site(env, from, to).await?;
            owner
        }
        other => return Err(anyhow!("type d'environnement inconnu: {other}")),
    };
    Ok(SiteInfo {
        name: to.to_string(),
        url: env.url_for(to),
        environment: env_name,
        owner,
    })
}

/// Vérifie que l'identité peut opérer ce site (admin ou propriétaire)
/// et retourne son statut. Err si introuvable ou accès refusé.
pub async fn require_site_access(
    cfg: &Config,
    identity: &crate::auth::Identity,
    name: &str,
) -> Result<SiteStatus> {
    let status = site_status(cfg, name).await?;
    if identity.is_admin() || status.owner.as_deref() == Some(identity.name.as_str()) {
        Ok(status)
    } else {
        Err(anyhow!("accès refusé : site {name} appartenant à un autre utilisateur"))
    }
}

/// Sites visibles par une identité (admin : tout, sinon les siens).
pub fn visible_sites(identity: &crate::auth::Identity, sites: Vec<SiteInfo>) -> Vec<SiteInfo> {
    if identity.is_admin() {
        sites
    } else {
        sites
            .into_iter()
            .filter(|s| s.owner.as_deref() == Some(identity.name.as_str()))
            .collect()
    }
}

/// Quota de création : err si l'utilisateur a atteint son maximum de sites.
pub async fn check_quota(cfg: &Config, identity: &crate::auth::Identity) -> Result<()> {
    if identity.is_admin() {
        return Ok(());
    }
    let max = cfg
        .auth
        .users
        .iter()
        .find(|u| u.name == identity.name)
        .and_then(|u| u.max_sites);
    if let Some(max) = max {
        let owned = list_sites(cfg)
            .await?
            .iter()
            .filter(|s| s.owner.as_deref() == Some(identity.name.as_str()))
            .count();
        if owned >= max {
            return Err(anyhow!("quota atteint : {max} sites maximum"));
        }
    }
    Ok(())
}
