//! Règles d'accès et d'isolation entre utilisateurs : propriété des sites,
//! visibilité (public/privé), quotas par user, cache des méta hôtes.
//!
//! C'est LE point d'entrée unique pour "qui peut voir/faire quoi" — c'est ici
//! que les grants (accès partagé par email + liens d'invitation à usage
//! unique) seront ajoutés, sans toucher aux providers ni aux handlers.
//! Les opérations (déploiement, suppression) restent dans `deploy`, qui
//! appelle ces règles avant d'agir.

use anyhow::{anyhow, Result};

use crate::authx::Identity;
use crate::domain::{SiteInfo, SiteStatus};
use crate::store::{Config, ENV_VPS};

// ---------- Visibilité & cache méta ----------

/// Cache mémoire des méta de sites (TTL court) : le auth_request nginx
/// déclenche un appel API par page vue, on ne doit pas SSH à chaque fois.
static META_CACHE: std::sync::Mutex<
    Option<std::collections::HashMap<(String, String), (std::time::Instant, Option<crate::providers::vps::VpsMeta>)>>,
> = std::sync::Mutex::new(None);

const META_TTL_SECS: u64 = 30;

pub(crate) fn invalidate_meta(env_name: &str, site: &str) {
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    if let Some(map) = guard.as_mut() {
        map.remove(&(env_name.to_string(), site.to_string()));
    }
}

async fn cached_meta(cfg: &Config, env_name: &str, site: &str) -> Result<Option<crate::providers::vps::VpsMeta>, String> {
    let key = (env_name.to_string(), site.to_string());
    {
        let guard = META_CACHE.lock().expect("lock meta cache");
        if let Some(map) = guard.as_ref() {
            if let Some((at, meta)) = map.get(&key) {
                if at.elapsed().as_secs() < META_TTL_SECS {
                    return Ok(meta.clone());
                }
            }
        }
    }
    let env = match cfg.environments.get(env_name) {
        Some(e) => e,
        None => return Ok(None),
    };
    // Fail-closed : une erreur du provider (SSH en panne, etc.) ne doit
    // JAMAIS être traitée comme "pas de méta = public". Seuls les Ok sont
    // mis en cache (pas de cache négatif des erreurs).
    let meta = if env.type_.as_str() == ENV_VPS && !env.host.is_empty() {
        match crate::providers::vps::site_meta(env, site).await {
            Ok(m) => m,
            Err(e) => return Err(e.to_string()),
        }
    } else {
        None
    };
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    guard
        .get_or_insert_with(Default::default)
        .insert(key, (std::time::Instant::now(), meta.clone()));
    Ok(meta)
}

/// Le contenu servi du site peut-il être délivré à cette identité ?
/// (utilisé par le auth_request nginx ; None = anonyme)
///
/// Règles (ADR-0008) : public = tout le monde ; privé = owner, admins,
/// et users dont l'EMAIL figure dans les grants du site (case-insensitive —
/// un user sans email ne peut pas être granté).
///
/// Site sans méta connue -> autorisé : défaut public, et nginx rendra
/// un 404 naturel si le répertoire n'existe pas. En revanche, une
/// ERREUR de lecture de la méta -> Err (fail-closed : nginx refuse).
pub async fn site_access_allowed(
    cfg: &Config,
    identity: Option<&Identity>,
    name: &str,
) -> Result<bool> {
    if crate::domain::validate_name(name).is_err() {
        return Ok(false);
    }
    for (env_name, _env) in &cfg.environments {
        match cached_meta(cfg, env_name, name).await {
            Ok(Some(meta)) => {
                if meta.public {
                    return Ok(true);
                }
                let Some(id) = identity else {
                    return Ok(false);
                };
                if id.is_admin() || meta.owner.as_deref() == Some(id.name.as_str()) {
                    return Ok(true);
                }
                // Grant : l'email de l'utilisateur (pas son nom) doit
                // figurer dans les shares du site.
                let email = cfg
                    .auth
                    .users
                    .iter()
                    .find(|u| u.name == id.name)
                    .and_then(|u| u.email.as_deref());
                if let Some(email) = email {
                    if meta.shares.iter().any(|s| s.eq_ignore_ascii_case(email)) {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            Ok(None) => continue,
            Err(e) => return Err(anyhow!("méta illisible pour {name}: {e}")),
        }
    }
    Ok(true)
}

/// Vérifie que l'identité peut opérer ce site (admin ou propriétaire)
/// et retourne son statut. Err si introuvable ou accès refusé.
pub async fn require_site_access(
    cfg: &Config,
    identity: &Identity,
    name: &str,
) -> Result<SiteStatus> {
    crate::domain::validate_name(name)?;
    let status = crate::deploy::site_status(cfg, name).await?;
    if identity.is_admin() || status.owner.as_deref() == Some(identity.name.as_str()) {
        Ok(status)
    } else {
        Err(anyhow!("accès refusé : site {name} appartenant à un autre utilisateur"))
    }
}

/// Sites visibles par une identité (admin : tout, sinon les siens).
pub fn visible_sites(identity: &Identity, sites: Vec<SiteInfo>) -> Vec<SiteInfo> {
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
pub async fn check_quota(cfg: &Config, identity: &Identity) -> Result<()> {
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
        let owned = crate::deploy::list_sites(cfg)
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

