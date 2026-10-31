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

use crate::store::{AppState, BucketEntry, Config, Environment, S3KeyEntry};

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
    // Quota AGRÉGÉ par user dérivé du PROFIL (ADR-0012) : chaque bucket
    // reçoit min(cap par bucket, espace restant du user) — la somme des
    // écritures est donc bornée durement par le quota du profil.
    let cap_bytes = cfg0.storage.bucket_quota_mb * 1024 * 1024;
    let mut quota_bytes = cap_bytes;
    if let Some(user_quota) = cfg0
        .auth
        .users
        .iter()
        .find(|u| u.name == owner)
        .and_then(|u| crate::store::effective_storage_quota_bytes(&cfg0, u))
    {
        let usage = buckets_usage(&cfg0).await.unwrap_or_default();
        let used: u64 = cfg0
            .storage
            .buckets
            .iter()
            .filter(|b| b.owner == owner)
            .filter_map(|b| usage.get(&b.full_name).copied())
            .sum();
        if used >= user_quota {
            return Err(anyhow!(
                "quota de stockage atteint ({} / {} Mo, profil) — libérez de l'espace ou changez de profil",
                used / (1024 * 1024),
                user_quota / (1024 * 1024)
            ));
        }
        quota_bytes = quota_bytes.min(user_quota - used);
    }
    garage(env, &cfg0, &format!("bucket create {}", crate::providers::vps::shq(&full_name))).await?;
    // #14 : la clé S3 du user (créée à la demande) accède à SON bucket.
    ensure_user_key(state, owner).await?;
    allow_key_on_bucket(state, owner, &full_name).await?;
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

    #[test]
    fn human_sizes_parsed() {
        assert_eq!(parse_human_size("Size:            0 B (0 B)"), 0);
        assert_eq!(parse_human_size("Size:            1.2 kB (1.2 kB)"), 1200);
        assert_eq!(parse_human_size("Size:            12.3 MB (12.9 MB)"), 12_300_000);
        assert_eq!(parse_human_size("Size:            2.0 GB (2.1 GB)"), 2_000_000_000);
    }
}

/// Usage réel (octets) de CHAQUE bucket du registre — une seule passe SSH
/// sur la CLI garage (bucket info par bucket). Les tailles garage sont en
/// unités décimales : « 12.3 MB » = 12.3e6 octets.
pub async fn buckets_usage(cfg: &Config) -> Result<std::collections::BTreeMap<String, u64>> {
    use std::collections::BTreeMap;
    let env = storage_env(cfg)?;
    if cfg.storage.buckets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let names: Vec<String> = cfg
        .storage
        .buckets
        .iter()
        .map(|b| b.full_name.clone())
        .collect();
    let script = names
        .iter()
        .map(|n| {
            format!(
                "{b} -c {c} bucket info {q} 2>/dev/null | grep '^Size:' | head -1",
                b = cfg.storage.garage_bin,
                c = crate::providers::vps::shq(cfg.storage.garage_config.as_deref().unwrap_or_default()),
                q = crate::providers::vps::shq(n)
            )
        })
        .collect::<Vec<_>>()
        .join("; echo '---'; ");
    let out = crate::providers::vps::run_ssh(env, &script, None).await?;
    let mut map = BTreeMap::new();
    for (chunk, name) in out.split("---").zip(names.iter()) {
        map.insert(name.clone(), parse_human_size(chunk));
    }
    Ok(map)
}

/// « Size: 12.3 MB (12.9 MB) » -> 12.3e6 octets. Les affichages garage
/// portent la valeur décimale puis la binaire entre parenthèses — on ne
/// garde que la première paire valeur+unité.
pub fn parse_human_size(text: &str) -> u64 {
    let mut value = 0.0f64;
    let mut unit = 1u64;
    for tok in text.split_whitespace() {
        if tok.starts_with('(') {
            break;
        }
        if let Ok(n) = tok.parse::<f64>() {
            value = n;
            continue;
        }
        // Seuls les vrais tokens d'unité comptent (« kB », « MB »…) —
        // « Size: » et autres labels sont ignorés.
        let u = tok.strip_suffix('B').unwrap_or(tok);
        let next = match u {
            "K" | "k" => Some(1_000u64),
            "M" | "m" => Some(1_000_000),
            "G" | "g" => Some(1_000_000_000),
            "T" | "t" => Some(1_000_000_000_000),
            "" => Some(1), // « B » nu (octets)
            _ => None,
        };
        if let Some(u) = next {
            unit = u;
            break;
        }
    }
    (value * unit as f64) as u64
}

/// Quota de stockage TOTAL d'un user : max_buckets * bucket_quota_mb.
pub fn user_storage_quota(cfg: &Config) -> u64 {
    cfg.storage.max_buckets_per_user as u64 * cfg.storage.bucket_quota_mb * 1024 * 1024
}

// ---------- Clés S3 par user (#14) ----------
//
// Option du mode VPS standalone : si le stockage est configuré
// (storage.garage_config), CHAQUE app reçoit les credentials S3 de son
// owner dans son environnement (S3_ENDPOINT/S3_ACCESS_KEY/S3_SECRET_KEY
// [+S3_BUCKET_NAME? non : l'app liste ses buckets]). Sans stockage
// configuré, aucune injection — l'option est OFF par défaut.

/// La clé S3 d'un user (réutilisée), créée à la première app s'il
/// n'en a pas. Sortie de `garage key create` :
///   Key ID:       GKxxxxxxxx
///   Secret key:   <hex>
pub async fn ensure_user_key(state: &AppState, owner: &str) -> Result<S3KeyEntry> {
    crate::domain::validate_name(owner)?;
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if let Some(entry) = cfg0.storage.user_keys.iter().find(|k| k.owner == owner) {
        return Ok(entry.clone());
    }
    let env = storage_env(&cfg0)?;
    let out = garage(env, &cfg0, &format!("key create {}", crate::providers::vps::shq(owner))).await?;
    let access = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key ID:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create : Key ID introuvable"))?
        .to_string();
    let secret = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Secret key:").map(str::trim))
        .ok_or_else(|| anyhow!("garage key create : Secret key introuvable"))?
        .to_string();
    let entry = S3KeyEntry {
        owner: owner.to_string(),
        access_key: access.clone(),
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
    };
    // La clé est NOUVELLE : Garage scope les permissions PAR BUCKET, or les
    // buckets déjà créés par ce user référencent l'ancienne clé. Sans ce
    // re-grant, une clé recréée (audit, rotation) coupe l'accès S3 de TOUTES
    // les apps existantes (vu en prod : PutObject AccessDenied).
    let owned: Vec<String> = cfg0
        .storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner)
        .map(|b| b.full_name.clone())
        .collect();
    for full_name in owned {
        garage(
            env,
            &cfg0,
            &format!(
                "bucket allow --read --write {} --key {}",
                crate::providers::vps::shq(&full_name),
                crate::providers::vps::shq(&access)
            ),
        )
        .await?;
    }
    let mut cfg = cfg0;
    cfg.storage.user_keys.push(entry.clone());
    crate::store::persist(state, cfg.clone()).map_err(|e| anyhow!("persistance config : {e}"))?;
    tracing::info!("clé S3 créée pour {owner}");
    Ok(entry)
}

/// Accorde la clé du user sur son nouveau bucket (read + write) — Garage
/// scope les clés PAR BUCKET, pas par préfixe.
pub async fn allow_key_on_bucket(state: &AppState, owner: &str, full_name: &str) -> Result<()> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let entry = cfg
        .storage
        .user_keys
        .iter()
        .find(|k| k.owner == owner)
        .ok_or_else(|| anyhow!("clé S3 absente pour {owner}"))?;
    let env = storage_env(&cfg)?;
    garage(
        env,
        &cfg,
        &format!(
            "bucket allow --read --write {} --key {}",
            crate::providers::vps::shq(full_name),
            crate::providers::vps::shq(&entry.access_key)
        ),
    )
    .await?;
    Ok(())
}

/// Variables d'environnement S3 à injecter dans le conteneur d'une app
/// (mode VPS standalone + stockage configuré). None = option OFF.
/// La clé S3 n'est JAMAIS exposée ailleurs que dans le conteneur.
pub async fn app_s3_env(state: &AppState, owner: &str) -> Option<Vec<(String, String)>> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg).is_err() {
        return None;
    }
    let entry = ensure_user_key(state, owner).await.ok()?;
    let secret = entry.secret_key.clone()?;
    Some(vec![
        ("S3_ENDPOINT".into(), cfg.storage.app_s3_endpoint.clone()),
        ("S3_ACCESS_KEY".into(), entry.access_key.clone()),
        ("S3_SECRET_KEY".into(), secret),
        ("S3_REGION".into(), "on-internet".into()),
    ])
}

/// Supprime la clé S3 d'un user (suppression du compte) : le store puis
/// le registre. Idempotent.
pub async fn delete_user_key(state: &AppState, owner: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg0.storage.user_keys.iter().find(|k| k.owner == owner).cloned() else {
        return Ok(());
    };
    if let Ok(env) = storage_env(&cfg0) {
        let _ = garage(env, &cfg0, &format!("key delete --yes {}", crate::providers::vps::shq(&entry.access_key))).await;
    }
    let mut cfg = cfg0;
    cfg.storage.user_keys.retain(|k| k.owner != owner);
    crate::store::persist(state, cfg.clone()).map_err(|e| anyhow!("persistance config : {e}"))?;
    Ok(())
}
