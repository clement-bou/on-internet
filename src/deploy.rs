//! Dispatch des opérations de site vers le bon environnement
//! (kubernetes ou vps), selon la config. Chaque environnement kubernetes
//! peut pointer sur son propre kubeconfig/contexte (host-agnostic).

use anyhow::{anyhow, Context, Result};
use kube::Client;

use crate::store::{Config, Environment, ENV_KUBERNETES, ENV_VPS};
use crate::domain::{HostMetrics, SiteActivity, SiteInfo, SiteStatus, validate_name};
use crate::providers::k8s;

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

/// Contrôle d'admission par hôte : refuse le déploiement si la pool est
/// pleine (nombre de sites) ou à court de disque, en invitant au ménage.
/// Polymorphe par type d'environnement — kubernetes : à venir
/// (resource requests/limits du pod + capacité des nodes).
async fn ensure_host_capacity(_cfg: &Config, env_name: &str, env: &Environment) -> Result<()> {
    match env.type_.as_str() {
        ENV_VPS => {
            if env.host.is_empty() {
                return Ok(());
            }
            if let Some(max) = env.max_sites_per_host {
                let count = crate::providers::vps::list_sites(env).await?.len();
                if count >= max {
                    return Err(anyhow!(
                        "quota hôte atteint : {count} sites déjà hébergés sur {env_name} (max {max}) — supprimez les sites inutiles"
                    ));
                }
            }
            let min_free_kb = env.min_free_disk_mb.unwrap_or(1024) * 1024;
            if let Ok((_, _, _, disk, _)) = crate::providers::vps::host_metrics(env).await {
                if let Some((total, used)) = disk.split_once('/')
                    .and_then(|(t, u)| Some((t.parse::<u64>().ok()?, u.parse::<u64>().ok()?)))
                {
                    let free = total.saturating_sub(used);
                    if free < min_free_kb {
                        return Err(anyhow!(
                            "espace disque insuffisant sur {env_name} : {} Mo libres (minimum {} Mo) — supprimez les sites inutiles",
                            free / 1024,
                            min_free_kb / 1024
                        ));
                    }
                }
            }
            Ok(())
        }
        // kubernetes : contrôle d'admission à venir (pod requests/limits,
        // capacité des nodes) — le seam est ici.
        ENV_KUBERNETES => Ok(()),
        _ => Ok(()),
    }
}

/// Crée un site sur l'environnement indiqué, appartenant à `owner`.
/// Visibilité et style d'URL : explicites si fournis, sinon les défauts de
/// l'owner — privé + "path" (ADR-0008 : safe default, l'agent propose les
/// variantes et le user tranche, ses défauts vivent dans ses settings).
pub async fn create_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    owner: Option<&str>,
    html: &str,
    public: Option<bool>,
    url_style: Option<&str>,
) -> Result<SiteInfo> {
    let target = Target::resolve(cfg, requested_env)?;
    validate_name(name)?;
    if html.len() > cfg.kubernetes.max_html_bytes {
        return Err(anyhow!("html trop volumineux (> {} octets)", cfg.kubernetes.max_html_bytes));
    }
    ensure_host_capacity(cfg, target.name, target.env).await?;

    // Défauts de l'owner (privé + path si inconnu).
    let (def_public, def_style) = owner
        .and_then(|o| cfg.auth.users.iter().find(|u| u.name == o))
        .map(|u| (u.default_public, u.default_url_style.clone()))
        .unwrap_or((false, crate::authx::URL_STYLE_PATH.to_string()));
    let public = public.unwrap_or(def_public);
    let style = match url_style.filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => def_style,
    };
    let style_opt = (style == crate::authx::URL_STYLE_SUBDOMAIN)
        .then(|| crate::authx::URL_STYLE_SUBDOMAIN.to_string());

    let mut info = match target.env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(target.env).await?;
            k8s::create_site(&client, &cfg.kubernetes, name, owner, html).await?
        }
        ENV_VPS => {
            if target.env.host.is_empty() {
                return Err(anyhow!("environnement {} : host non configuré", target.name));
            }
            crate::providers::vps::create_site(
                target.env,
                name,
                html,
                owner,
                public,
                style_opt.as_deref(),
            )
            .await?;
            SiteInfo {
                name: name.to_string(),
                url: target.env.url_for_style(name, style_opt.as_deref()),
                environment: String::new(),
                owner: owner.map(str::to_string),
                created_at: Some(crate::authx::now_epoch()),
                public,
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
    validate_name(name)?;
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
            crate::providers::vps::update_site(env, name, html).await
        }
        other => Err(anyhow!("type d'environnement inconnu: {other}")),
    }
}

/// HTML courant d'un site sur un environnement précis (None si absent).
pub async fn get_site_html(cfg: &Config, env_name: &str, name: &str) -> Result<Option<String>> {
    validate_name(name)?;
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
            crate::providers::vps::get_site_html(env, name).await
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
                if let Ok(entries) = crate::providers::vps::list_sites(env).await {
                    for site in entries {
                        sites.push(SiteInfo {
                            url: env.url_for_style(&site.name, site.url_style.as_deref()),
                            name: site.name,
                            environment: env_name.clone(),
                            owner: site.owner,
                            created_at: site.created_at,
                            public: site.public,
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
    validate_name(name)?;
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
                if crate::providers::vps::site_exists(env, name).await.unwrap_or(false) {
                    let meta = crate::providers::vps::site_meta(env, name).await.unwrap_or(None);
                    let owner = meta.as_ref().and_then(|m| m.owner.clone());
                    let created_at = meta.as_ref().and_then(|m| m.created_at);
                    let public = meta.as_ref().map(|m| m.public).unwrap_or(true);
                    let url_style = meta.as_ref().and_then(|m| m.url_style.clone());
                    return Ok(SiteStatus {
                        name: name.to_string(),
                        url: env.url_for_style(name, url_style.as_deref()),
                        environment: env_name.clone(),
                        ready_replicas: 1,
                        replicas: 1,
                        owner,
                        created_at,
                        public,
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
    validate_name(name)?;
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
            crate::providers::vps::delete_site(env, name).await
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
    validate_name(from)?;
    validate_name(to)?;
    let env_name = match requested_env {
        Some(r) => r.to_string(),
        None => site_status(cfg, from).await?.environment,
    };
    let env = cfg
        .environments
        .get(&env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    let (owner, created_at, public, url_style) = match env.type_.as_str() {
        ENV_KUBERNETES => {
            let client = kube_client_for(env).await?;
            if k8s::get_site_html(&client, &cfg.kubernetes, to).await?.is_some() {
                return Err(anyhow!("le nom {to} existe déjà sur {env_name}"));
            }
            let html = k8s::get_site_html(&client, &cfg.kubernetes, from)
                .await?
                .ok_or_else(|| anyhow!("site {from} introuvable sur {env_name}"))?;
            let old = k8s::site_status(&client, &cfg.kubernetes, from).await?;
            k8s::create_site(&client, &cfg.kubernetes, to, old.owner.as_deref(), &html).await?;
            k8s::delete_site(&client, &cfg.kubernetes, from).await?;
            (old.owner, old.created_at, old.public, None)
        }
        ENV_VPS => {
            if env.host.is_empty() {
                return Err(anyhow!("host non configuré pour cet environnement"));
            }
            let meta = crate::providers::vps::site_meta(env, from)
                .await?
                .unwrap_or_default();
            crate::providers::vps::rename_site(env, from, to).await?;
            crate::access::invalidate_meta(&env_name, from);
            (meta.owner, meta.created_at, meta.public, meta.url_style.clone())
        }
        other => return Err(anyhow!("type d'environnement inconnu: {other}")),
    };
    Ok(SiteInfo {
        name: to.to_string(),
        url: env.url_for_style(to, url_style.as_deref()),
        environment: env_name,
        owner,
        created_at,
        public,
    })
}

/// Change la visibilité d'un site (owner/admin via l'API).
pub async fn set_site_visibility(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    public: bool,
) -> Result<()> {
    validate_name(name)?;
    let env_name = match requested_env {
        Some(r) => r.to_string(),
        None => site_status(cfg, name).await?.environment,
    };
    let env = cfg
        .environments
        .get(&env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    match env.type_.as_str() {
        ENV_VPS => {
            if env.host.is_empty() {
                return Err(anyhow!("host non configuré pour cet environnement"));
            }
            crate::providers::vps::set_public(env, name, public).await?;
            crate::access::invalidate_meta(&env_name, name);
            Ok(())
        }
        ENV_KUBERNETES => Err(anyhow!("visibilité non supportée sur kubernetes pour l'instant")),
        other => Err(anyhow!("type d'environnement inconnu: {other}")),
    }
}

// ---------- Partage / grants (ADR-0008) ----------
//
// Le grant vit dans la méta du site (shares[]) ; il n'est appliqué qu'à la
// consommation du lien one-shot (preuve de la boîte email), jamais au
// partage lui-même. Environnement : celui demandé, sinon là où le site vit.

/// Environnement + méta d'un site, résolus comme set_site_visibility.
async fn share_target<'a>(
    cfg: &'a Config,
    requested_env: Option<&str>,
    name: &str,
) -> Result<(String, &'a crate::store::Environment, crate::providers::vps::VpsMeta)> {
    let env_name = match requested_env {
        Some(r) => r.to_string(),
        None => site_status(cfg, name).await?.environment,
    };
    let env = cfg
        .environments
        .get(&env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    if env.type_.as_str() != ENV_VPS || env.host.is_empty() {
        return Err(anyhow!("partage non supporté sur cet environnement"));
    }
    let meta = crate::providers::vps::site_meta(env, name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    Ok((env_name, env, meta))
}

/// Grants d'un site : emails autorisés + partages en attente (UI).
pub async fn site_shares(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let (_, _, meta) = share_target(cfg, requested_env, name).await?;
    let mut pending = meta.pending_shares.keys().cloned().collect::<Vec<_>>();
    pending.sort();
    Ok((meta.shares.clone(), pending))
}

/// Partage un site privé : génère le nonce + le lien one-shot (24 h) et
/// envoie l'email. Retourne l'adresse destinataire. Le grant N'EST PAS
/// appliqué ici — il le sera à la consommation du lien (ADR-0008).
pub async fn share_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    email: &str,
    public_base: &str,
) -> Result<String> {
    let email = email.trim().to_lowercase();
    if !crate::authx::validate_email(&email) {
        return Err(anyhow!("email invalide"));
    }
    let (env_name, env, mut meta) = share_target(cfg, requested_env, name).await?;
    let nonce = crate::authx::generate_token();
    meta.pending_shares.insert(email.clone(), nonce.clone());
    crate::providers::vps::write_meta(env, name, &meta).await?;
    crate::access::invalidate_meta(&env_name, name);
    let secret = crate::authx::session_secret(cfg)
        .ok_or_else(|| anyhow!("secret de session absent"))?;
    let token = crate::authx::sign_share(&secret, name, &email, &nonce);
    // Le token contient des `#` (séparateur site/email/nonce) : dans une URL,
    // un # ouvre le fragment — non envoyé par le navigateur. Encodage % obligatoire.
    let encoded: String = token
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let url = format!("{}/auth/share?token={encoded}", public_base.trim_end_matches('/'));
    crate::mail::send_share(cfg, &email, name, &url).await?;
    Ok(email)
}

/// Retire un grant (et le partage en attente éventuel). Perte d'accès
/// immédiate : le cache méta est invalidé.
pub async fn unshare_site(
    cfg: &Config,
    requested_env: Option<&str>,
    name: &str,
    email: &str,
) -> Result<()> {
    let email = email.trim().to_lowercase();
    let (env_name, env, mut meta) = share_target(cfg, requested_env, name).await?;
    let before = meta.shares.len();
    meta.shares.retain(|s| !s.eq_ignore_ascii_case(&email));
    meta.pending_shares.remove(&email);
    if meta.shares.len() == before && !meta.pending_shares.contains_key(&email) {
        // idempotent : rien à faire si l'email n'était ni granté ni en attente
        return Ok(());
    }
    crate::providers::vps::write_meta(env, name, &meta).await?;
    crate::access::invalidate_meta(&env_name, name);
    Ok(())
}

/// Applique un ensemble de grants (restauration d'archive, miroir git).
/// Read-modify-write : owner/visibilité/url_style conservés.
pub async fn set_site_shares(
    cfg: &Config,
    env_name: &str,
    name: &str,
    shares: Vec<String>,
) -> Result<()> {
    let env = cfg
        .environments
        .get(env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    if env.type_.as_str() != ENV_VPS || env.host.is_empty() {
        return Err(anyhow!("partage non supporté sur cet environnement"));
    }
    let mut meta = crate::providers::vps::site_meta(env, name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    meta.shares = shares;
    crate::providers::vps::write_meta(env, name, &meta).await?;
    crate::access::invalidate_meta(env_name, name);
    Ok(())
}

/// Consomme un lien de partage : vérifie le nonce (one-shot), applique le
/// grant, consomme le nonce. Retourne (environnement, url du site).
pub async fn accept_share(
    cfg: &Config,
    name: &str,
    email: &str,
    nonce: &str,
) -> Result<(String, String)> {
    let email = email.to_lowercase();
    let status = site_status(cfg, name).await?;
    let env_name = status.environment.clone();
    let env = cfg
        .environments
        .get(&env_name)
        .ok_or_else(|| anyhow!("environnement inconnu: {env_name}"))?;
    let mut meta = crate::providers::vps::site_meta(env, name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    // One-shot : le nonce doit correspondre à celui stocké au partage.
    let expected = meta
        .pending_shares
        .get(&email)
        .ok_or_else(|| anyhow!("lien invalide ou déjà utilisé"))?;
    if !crate::authx::ct_eq(expected, nonce) {
        return Err(anyhow!("lien invalide ou déjà utilisé"));
    }
    meta.pending_shares.remove(&email);
    if !meta.shares.iter().any(|s| s.eq_ignore_ascii_case(&email)) {
        meta.shares.push(email);
    }
    crate::providers::vps::write_meta(env, name, &meta).await?;
    crate::access::invalidate_meta(&env_name, name);
    let url = env.url_for_style(name, meta.url_style.as_deref());
    Ok((env_name, url))
}

// ---------- Métriques ----------
//
// Les métriques de capacité sont polymorphes PAR TYPE D'ENVIRONNEMENT :
// le dispatch se fait ici (le seam existant) et chaque adapter expose ses
// propres champs dans `data`. Le provider kubernetes (nodes, pods, capacité
// du cluster) se branchera ici sans toucher ni à l'API ni à l'UI, qui
// rendent selon `env_type`.

/// Métriques de capacité pour chaque environnement configuré.
pub async fn host_metrics(cfg: &Config) -> Result<Vec<HostMetrics>> {
    let mut out = Vec::new();
    for (env_name, env) in &cfg.environments {
        let data = match env.type_.as_str() {
            ENV_VPS if !env.host.is_empty() => {
                match crate::providers::vps::host_metrics(env).await {
                    Ok((cores, mem_total, mem_avail, disk, load)) => {
                        let (disk_total, disk_used) = disk
                            .split_once('/')
                            .map(|(t, u)| (t.to_string(), u.to_string()))
                            .unwrap_or((String::new(), String::new()));
                        Some(serde_json::json!({
                            "cpu_cores": cores,
                            "mem_total_kb": mem_total,
                            "mem_available_kb": mem_avail,
                            "disk_total_kb": disk_total,
                            "disk_used_kb": disk_used,
                            "load": load,
                        }))
                    }
                    Err(_) => None,
                }
            }
            // kubernetes : à venir — node count, pods, capacité du cluster.
            ENV_KUBERNETES => None,
            _ => None,
        };
        if let Some(data) = data {
            out.push(HostMetrics {
                environment: env_name.clone(),
                env_type: env.type_.clone(),
                data,
            });
        }
    }
    Ok(out)
}

/// Activité par site (dernier accès, visites du jour), tous environnements.
pub async fn sites_activity(cfg: &Config) -> Result<Vec<SiteActivity>> {
    let mut out = Vec::new();
    for (env_name, env) in &cfg.environments {
        if env.type_.as_str() != ENV_VPS || env.host.is_empty() {
            continue;
        }
        if let Ok(entries) = crate::providers::vps::site_activity(env).await {
            for (name, last, hits) in entries {
                out.push(SiteActivity {
                    name,
                    environment: env_name.clone(),
                    last_access: last,
                    hits_today: hits,
                });
            }
        }
    }
    Ok(out)
}
