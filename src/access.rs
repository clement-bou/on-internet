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
    Option<std::collections::HashMap<(String, String, String), (std::time::Instant, Option<crate::providers::vps::VpsMeta>)>>,
> = std::sync::Mutex::new(None);

const META_TTL_SECS: u64 = 30;

pub(crate) fn invalidate_meta(env_name: &str, user: &str, site: &str) {
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    if let Some(map) = guard.as_mut() {
        map.remove(&(env_name.to_string(), user.to_string(), site.to_string()));
    }
}

/// Invalide tout le cache (renommage de namespace : toutes les pages du
/// user changent d'identifiant).
pub(crate) fn invalidate_all() {
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    *guard = None;
}

pub(crate) async fn cached_meta(cfg: &Config, env_name: &str, user: &str, site: &str) -> Result<Option<crate::providers::vps::VpsMeta>, String> {
    let key = (env_name.to_string(), user.to_string(), site.to_string());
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
        match crate::providers::vps::site_meta(env, user, site).await {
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
    user: &str,
    name: &str,
) -> Result<bool> {
    if crate::domain::validate_name(user).is_err() || crate::domain::validate_name(name).is_err() {
        return Ok(false);
    }
    for (env_name, _env) in &cfg.environments {
        match cached_meta(cfg, env_name, user, name).await {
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
            Err(e) => return Err(anyhow!("méta illisible pour {user}/{name}: {e}")),
        }
    }
    Ok(true)
}

/// SEC-107: the names whose access rules apply to the page `/<site>/`.
/// `<base>-pv` can be a real site or the preview of `<base>`: check both,
/// except when one of the names cannot bear a site (invalid or too long).
pub(crate) fn page_names(site: &str) -> Vec<&str> {
    let Some(base) = site.strip_suffix("-pv") else {
        return vec![site];
    };
    let (exact_ok, base_ok) = (
        crate::domain::validate_name(site).is_ok(),
        crate::domain::validate_name(base).is_ok(),
    );
    match (exact_ok, base_ok) {
        (true, true) => vec![site, base],
        // Exact name impossible (too long): the base only.
        (false, true) => vec![base],
        // Base impossible: the exact name only (refused later if invalid too).
        (_, false) => vec![site],
    }
}

/// Does a site of this name have metadata? Err: it could not be read.
pub(crate) async fn site_has_meta(cfg: &Config, user: &str, name: &str) -> Result<bool, String> {
    for env_name in cfg.environments.keys() {
        if cached_meta(cfg, env_name, user, name).await?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Vérifie que l'identité peut opérer ce site (admin ou propriétaire)
/// et retourne son statut. Err si introuvable ou accès refusé.
/// Vérifie que l'identité peut opérer ce site. Le namespace `user` est
/// celui du PROPRIÉTAIRE : un non-admin ne peut viser que son propre
/// namespace (son username) ; un admin peut opérer n'importe lequel.
pub async fn require_site_access(
    cfg: &Config,
    identity: &Identity,
    user: &str,
    name: &str,
) -> Result<SiteStatus> {
    crate::domain::validate_name(user)?;
    crate::domain::validate_name(name)?;
    if !identity.is_admin() && user != identity.name {
        return Err(anyhow!("accès refusé : site {user}/{name} appartenant à un autre utilisateur"));
    }
    let status = crate::deploy::site_status(cfg, user, name).await?;
    if identity.is_admin()
        || status.owner.as_deref() == Some(identity.name.as_str())
        || user == identity.name
    {
        Ok(status)
    } else {
        Err(anyhow!("accès refusé : site {user}/{name} appartenant à un autre utilisateur"))
    }
}

/// Sites visibles par une identité (admin : tout, sinon les siens).
pub fn visible_sites(identity: &Identity, sites: Vec<SiteInfo>) -> Vec<SiteInfo> {
    if identity.is_admin() {
        sites
    } else {
        sites
            .into_iter()
            .filter(|s| s.user == identity.name || s.owner.as_deref() == Some(identity.name.as_str()))
            .collect()
    }
}

/// Quota de création : err si l'utilisateur a atteint son maximum de sites.
/// Quota par KIND (ADR-0013) : sites statiques et apps sont comptés
/// séparément, chacun borné par le profil du user (override legacy
/// max_sites = statiques). Admins exemptés.
pub async fn check_quota(cfg: &Config, identity: &Identity, kind: &str) -> Result<()> {
    if identity.is_admin() {
        return Ok(());
    }
    let user = cfg.auth.users.iter().find(|u| u.name == identity.name);
    let (max, label) = if kind == crate::domain::KIND_APP {
        (
            user.and_then(|u| crate::store::effective_max_apps(cfg, u)),
            "apps",
        )
    } else {
        (
            user.and_then(|u| crate::store::effective_max_sites_static(cfg, u)),
            "sites statiques",
        )
    };
    if let Some(max) = max {
        // PR #73 round-1 LOW-1: never propagate provider errors (SSH stderr)
        // through the quota error — log server-side, return a generic one.
        let sites = crate::deploy::list_sites(cfg).await.map_err(|e| {
            tracing::warn!("check_quota: list_sites failed: {e:#}");
            anyhow!("quota check unavailable")
        })?;
        let owned = sites
            .iter()
            .filter(|s| {
                (s.user == identity.name || s.owner.as_deref() == Some(identity.name.as_str()))
                    && s.kind == kind
            })
            .count();
        if owned >= max {
            return Err(anyhow!("quota atteint : {max} {label} maximum"));
        }
        // PR #73 round-1 MED-1: cap the per-app S3 keys at the same max (one
        // key per allowed app) — a key without its app must not accumulate.
        if kind == crate::domain::KIND_APP && app_key_count(cfg, &identity.name) >= max {
            return Err(anyhow!("quota reached: {max} app keys maximum"));
        }
    }
    Ok(())
}

/// PR #73 round-1 MED-1: number of per-app S3 keys owned by a user.
pub fn app_key_count(cfg: &Config, user: &str) -> usize {
    cfg.storage.app_keys.iter().filter(|k| k.owner == user).count()
}

#[cfg(test)]
mod s6_tests {
    use super::*;

    fn cfg_with_keys(user: &str, n: usize) -> Config {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        for i in 0..n {
            cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
                owner: user.to_string(),
                site: format!("app-{i}"),
                access_key: format!("GK{i}"),
                secret_key: None,
                created_at: 0,
            });
        }
        cfg
    }

    #[test]
    fn page_names_keep_only_valid_names() {
        assert_eq!(page_names("shop"), ["shop"]);
        assert_eq!(page_names("shop-pv"), ["shop-pv", "shop"]);
        // Invalid base (trailing dash): the exact name only.
        assert_eq!(page_names("x--pv"), ["x--pv"]);
        // Both invalid: the exact name, refused later.
        assert_eq!(page_names("-pv"), ["-pv"]);
        // Exact name too long (preview of a 40-char site): the base only.
        let long = "a".repeat(40);
        let got: Vec<String> = page_names(&format!("{long}-pv")).into_iter().map(String::from).collect();
        assert_eq!(got, vec![long]);
    }

    #[test]
    fn app_key_count_is_per_owner() {
        let mut cfg = cfg_with_keys("mia", 2);
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "admin".into(),
            site: "other".into(),
            access_key: "GKX".into(),
            secret_key: None,
            created_at: 0,
        });
        assert_eq!(app_key_count(&cfg, "mia"), 2);
        assert_eq!(app_key_count(&cfg, "admin"), 1);
        assert_eq!(app_key_count(&cfg, "nobody"), 0);
    }
}

