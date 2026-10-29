//! Stockage object (ADR-0011 phase 3) : buckets S3 par user.
//!
//! Garage (S3-compatible, tourné vers l'auto-hébergement) tourne sur le
//! VPS de l'environnement par défaut. La plateforme pilote la CLI garage
//! par SSH : ni les identifiants admin du store ni le rpc_secret ne
//! transitent jamais par le processus — ils vivent dans garage.toml sur
//! le VPS (0600), lu par la CLI distante.
//!
//! Le registre `storage.buckets` de la config est la source de vérité de
//! l'APPARTENANCE (le préfixe <user>- du nom complet serait ambigu à
//! parser : les usernames contiennent des '-'). Le store S3 reste la
//! source de vérité des DONNÉES ; une divergence est réconciliée à la
//! suppression (bucket absent → entrée purgée).

use anyhow::{anyhow, Context, Result};

use crate::store::{AppState, BucketEntry, Config, Environment};

/// Le stockage est-il actif sur cette instance ? Exige un environnement
/// VPS par défaut + un garage.toml configuré.
pub fn storage_env(cfg: &Config) -> Result<&Environment> {
    let name = cfg
        .default_environment
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if name.is_empty() {
        return Err(anyhow!("stockage : aucun environnement par défaut"));
    }
    let env = cfg
        .environments
        .get(&name)
        .ok_or_else(|| anyhow!("stockage : environnement {name} inconnu"))?;
    if env.type_ != "vps" || env.host.is_empty() {
        return Err(anyhow!("stockage : nécessite un environnement VPS"));
    }
    if cfg.storage.garage_config.as_deref().unwrap_or("").is_empty() {
        return Err(anyhow!(
            "stockage désactivé : configurez storage.garage_config (chemin du garage.toml sur le VPS)"
        ));
    }
    Ok(env)
}

/// Nom court de bucket : DNS-safe, distinct du namespace user.
pub fn validate_bucket_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name.len() >= 3
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(anyhow!("nom de bucket invalide : 3-40 caractères [a-z0-9-]"))
    }
}

/// Commande garage distante : le binaire + garage.toml vivent sur le VPS.
async fn garage(
    env: &Environment,
    cfg: &Config,
    args: &str,
) -> Result<String> {
    let bin = &cfg.storage.garage_bin;
    let toml = cfg.storage.garage_config.as_deref().unwrap_or_default();
    let remote = format!("{bin} -c {} {}", crate::providers::vps::shq(toml), args);
    crate::providers::vps::run_ssh(env, &remote, None)
        .await
        .with_context(|| format!("garage {args}"))
}

/// Crée un bucket pour un user : quota de NOMBRE d'abord, puis le bucket
/// S3 avec sa QUOTA DE TAILLE (hard limit côté store, défaut 100 Mo).
pub async fn create_bucket(
    state: &AppState,
    owner: &str,
    name: &str,
) -> Result<BucketEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    validate_bucket_name(name)?;
    let owned = cfg0.storage.buckets.iter().filter(|b| b.owner == owner).count();
    if owned >= cfg0.storage.max_buckets_per_user {
        return Err(anyhow!(
            "quota de buckets atteint ({}/{}) — supprimez-en un avant",
            owned,
            cfg0.storage.max_buckets_per_user
        ));
    }
    let full_name = format!("{owner}-{name}");
    if cfg0.storage.buckets.iter().any(|b| b.full_name == full_name) {
        return Err(anyhow!("ce bucket existe déjà"));
    }
    let quota_bytes = cfg0.storage.bucket_quota_mb * 1024 * 1024;
    garage(env, &cfg0, &format!("bucket create {}", crate::providers::vps::shq(&full_name))).await?;
    garage(
        env,
        &cfg0,
        &format!(
            "bucket set-quotas {} --max-size {quota_bytes} --max-objects none",
            crate::providers::vps::shq(&full_name)
        ),
    )
    .await?;
    let entry = BucketEntry {
        full_name,
        name: name.to_string(),
        owner: owner.to_string(),
        created_at: crate::authx::now_epoch(),
    };
    let mut cfg = cfg0;
    cfg.storage.buckets.push(entry.clone());
    crate::store::persist(state, cfg.clone()).map_err(|e| anyhow!("persistance config : {e}"))?;
    Ok(entry)
}

/// Buckets d'un user (tous si `None`) — lecture du registre.
pub fn list_buckets(cfg: &Config, owner: Option<&str>) -> Vec<BucketEntry> {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| owner.map_or(true, |o| b.owner == o))
        .cloned()
        .collect()
}

/// Supprime un bucket : le store d'abord (données), puis le registre.
/// Si le bucket a déjà disparu du store, l'entrée est purgée quand même
/// (réconciliation) — la suppression reste idempotente.
pub async fn delete_bucket(state: &AppState, owner: &str, name: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    let full_name = format!("{owner}-{name}");
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.full_name == full_name)
        .cloned()
    else {
        return Err(anyhow!("bucket introuvable"));
    };
    if entry.owner != owner {
        return Err(anyhow!("accès refusé : bucket d'un autre utilisateur"));
    }
    garage(
        env,
        &cfg0,
        &format!(
            "bucket delete --yes {}",
            crate::providers::vps::shq(&full_name)
        ),
    )
    .await?;
    let mut cfg = cfg0;
    cfg.storage.buckets.retain(|b| b.full_name != full_name);
    crate::store::persist(state, cfg.clone()).map_err(|e| anyhow!("persistance config : {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_names_validated() {
        assert!(validate_bucket_name("todo-data").is_ok());
        assert!(validate_bucket_name("ab").is_err(), "trop court");
        assert!(validate_bucket_name("a-b-c").is_ok());
        assert!(validate_bucket_name("UPPER").is_err(), "minuscules only");
        assert!(validate_bucket_name("-abc").is_err(), "tiret initial");
        assert!(validate_bucket_name("abc-").is_err(), "tiret final");
        assert!(validate_bucket_name("a b").is_err(), "pas d'espace");
        assert!(validate_bucket_name(&"x".repeat(41)).is_err(), "trop long");
        assert!(validate_bucket_name("../etc").is_err(), "pas de traversal");
    }
}
