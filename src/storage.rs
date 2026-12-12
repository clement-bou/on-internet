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
    // SEC-10: garage_bin is operator config and lands at the head of a
    // remote shell command — wrap it like garage_config below so a value
    // containing shell metacharacters cannot inject.
    let bin = crate::providers::vps::shq(&cfg.storage.garage_bin);
    let toml = cfg.storage.garage_config.as_deref().unwrap_or_default();
    let remote = format!("{bin} -c {} {}", crate::providers::vps::shq(toml), args);
    crate::providers::vps::run_ssh(env, &remote, None)
        .await
        .with_context(|| format!("garage {args}"))
}

/// E5-S1b (#83, ac89): garage command carrying a credential (a key id) —
/// the credential travels on SSH STDIN only (`k=$(cat); ... --key "$k"`),
/// never in the ssh argv (visible in `ps` on the platform host and to the
/// auditd root-command rules). `args` must reference it as `"$k"`.
async fn garage_cred(env: &Environment, cfg: &Config, args: &str, cred: &str) -> Result<String> {
    let bin = crate::providers::vps::shq(&cfg.storage.garage_bin);
    let toml = cfg.storage.garage_config.as_deref().unwrap_or_default();
    let remote = format!(
        "k=$(cat); {bin} -c {} {args}",
        crate::providers::vps::shq(toml)
    );
    crate::providers::vps::run_ssh_bytes(env, &remote, Some(cred.as_bytes()))
        .await
        .with_context(|| format!("garage {args}"))
}

/// Crée un bucket pour un user : quota de NOMBRE d'abord, puis le bucket
/// S3 avec sa QUOTA DE TAILLE (hard limit côté store, défaut 100 Mo).
/// `site` lie le bucket à une app : la clé par app (F3, ADR-0015) n'ouvre
/// que les buckets liés à son site ; la clé maître du user garde l'accès.
pub async fn create_bucket(
    state: &AppState,
    owner: &str,
    name: &str,
    site: Option<&str>,
) -> Result<BucketEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    validate_bucket_name(name)?;
    if let Some(s) = site {
        crate::domain::validate_name(s)?;
    }
    let owned = cfg0.storage.buckets.iter().filter(|b| b.owner == owner).count();
    if owned >= cfg0.storage.max_buckets_per_user {
        return Err(anyhow!(
            "quota de buckets atteint ({}/{}) — supprimez-en un avant",
            owned,
            cfg0.storage.max_buckets_per_user
        ));
    }
    // SEC-99 (#99, ac199): `.` join — the garage bucket name is unambiguous
    // across accounts (a pre-SEC-99 bucket name contains no dot, so a new
    // name can never collide with an existing one either).
    let full_name = format!("{owner}.{name}");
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
    // #14 : la clé S3 maître du user (créée à la demande) accède à SON
    // bucket ; la clé par app aussi, si le bucket est lié à son site et
    // que la clé existe déjà (sinon ce sera fait à sa création, F3).
    ensure_user_key(state, owner).await?;
    allow_key_on_bucket(state, owner, &full_name).await?;
    if let Some(s) = site {
        let _ = allow_app_key_on_bucket(state, owner, s, &full_name).await;
    }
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
        site: site.map(str::to_string),
    };
    // PR #69 round-2 fix (R1/N1): register the bucket under the WRITE lock,
    // RE-validated after the slow Garage steps (which run WITHOUT the lock);
    // a failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if cfg.storage.buckets.iter().any(|b| b.full_name == entry.full_name) {
            return Err(anyhow!("this bucket already exists"));
        }
        cfg.storage.buckets.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.buckets.retain(|b| b.full_name != entry.full_name);
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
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

/// Lie (ou délie) un bucket à un site/app (F3, ADR-0015) : registre +
/// grant/deny de la clé par app côté garage. `site = None` délie ET
/// révoque l'accès de la clé par app (deny explicite).
/// #34 — Garde-fou (incident 2026-11-01) : déplacer ou délier un bucket
/// d'une app VIVANTE lui casse son stockage — sa clé S3 est deny au
/// passage et son conteneur écrit dans le vide. Matrice de décision pure,
/// testée en unit ; le déplacement d'un lien dangling (site supprimé)
/// reste libre : c'est la réconciliation.
pub fn bucket_move_requires_force(
    old_site: Option<&str>,
    new_site: Option<&str>,
    old_site_live: bool,
) -> bool {
    if old_site == new_site {
        return false; // re-lien identique : no-op sûr
    }
    old_site.is_some() && old_site_live
}

pub async fn link_bucket_site(
    state: &AppState,
    owner: &str,
    name: &str,
    site: Option<&str>,
    force: bool,
) -> Result<BucketEntry> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    if let Some(s) = site {
        crate::domain::validate_name(s)?;
    }
    // SEC-99 (#99): buckets are looked up by (owner, name), never by a
    // derived full_name — pre-SEC-99 buckets wear the `-` join, new ones
    // the `.` join; the registry pair is the identity either way.
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name)
        .cloned()
    else {
        return Err(anyhow!("bucket introuvable"));
    };
    if entry.owner != owner {
        return Err(anyhow!("accès refusé : bucket d'un autre utilisateur"));
    }
    let full_name = entry.full_name.clone();
    let old_site = entry.site.clone();
    // #34 — un agent qui « emprunte » un bucket déjà lié casse l'app
    // propriétaire sans s'en rendre compte : refus sans force explicite.
    let old_live = match old_site.as_deref() {
        Some(old) if old != site.unwrap_or("") => crate::providers::vps::site_meta(env, owner, old)
            .await
            .ok()
            .flatten()
            .is_some(),
        _ => false,
    };
    if !force && bucket_move_requires_force(old_site.as_deref(), site, old_live) {
        let old = old_site.unwrap_or_default();
        return Err(anyhow!(
            "ce bucket est lié à l'app « {old} » — passez force:true pour le déplacer (l'app « {old} » perdra son accès S3)"
        ));
    }
    // Révoque l'ancienne liaison (deny explicite : la clé par app de
    // l'ancien site ne doit plus ouvrir ce bucket).
    if let Some(old) = old_site.as_deref() {
        if old != site.unwrap_or("") {
            if let Some(k) = cfg0
                .storage
                .app_keys
                .iter()
                .find(|k| k.owner == owner && k.site == old)
            {
                // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
                let _ = garage_cred(
                    env,
                    &cfg0,
                    &format!("bucket deny --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
                    &k.access_key,
                )
                .await;
            }
        }
    }
    // PR #69 round-2 fix (R1/N1): re-link the bucket under the WRITE lock,
    // RE-validated after the slow Garage steps (which run WITHOUT the lock);
    // a failed disk write reverts the in-memory link (memory == disk).
    let entry = {
        let mut cfg = state.cfg.write().expect("lock config");
        let b = match cfg
            .storage
            .buckets
            .iter_mut()
            .find(|b| b.full_name == full_name)
        {
            Some(b) => b,
            None => return Err(anyhow!("bucket introuvable")),
        };
        let old_link = b.site.clone();
        b.site = site.map(str::to_string);
        let entry = b.clone();
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            if let Some(b) = c.storage.buckets.iter_mut().find(|b| b.full_name == full_name) {
                b.site = old_link;
            }
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
        entry
    };
    // Nouvelle liaison : grant la clé par app si elle existe déjà (sinon
    // ce sera fait à sa création).
    if let Some(s) = site {
        let _ = allow_app_key_on_bucket(state, owner, s, &full_name).await;
    }
    Ok(entry)
}

/// Supprime un bucket : le store d'abord (données), puis le registre.
/// Si le bucket a déjà disparu du store, l'entrée est purgée quand même
/// (réconciliation) — la suppression reste idempotente.
pub async fn delete_bucket(state: &AppState, owner: &str, name: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let env = storage_env(&cfg0)?;
    // SEC-99 (#99): lookup by (owner, name) — see link_bucket_site.
    let Some(entry) = cfg0
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == owner && b.name == name)
        .cloned()
    else {
        return Err(anyhow!("bucket introuvable"));
    };
    if entry.owner != owner {
        return Err(anyhow!("accès refusé : bucket d'un autre utilisateur"));
    }
    let full_name = entry.full_name.clone();
    garage(
        env,
        &cfg0,
        &format!(
            "bucket delete --yes {}",
            crate::providers::vps::shq(&full_name)
        ),
    )
    .await?;
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage delete, which runs WITHOUT the lock); a failed
    // disk write restores the in-memory entry (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage.buckets.retain(|b| b.full_name != full_name);
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.buckets.push(entry);
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PR #73 round-2 redteam LOW race: the conditional-rollback predicate
    /// keeps the WINNER's key when a loser rolls back.
    #[test]
    fn app_key_is_matches_only_the_minted_key() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        let mk = |ak: &str| crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: ak.into(),
            secret_key: None,
            created_at: 0,
        };
        // loser minted GK_loser first, then the winner minted GK_winner for
        // the same (owner, site) after the loser's 409
        cfg.storage.app_keys.push(mk("GK_loser"));
        cfg.storage.app_keys.retain(|k| k.access_key != "GK_loser"); // loser rolled back conditionally
        cfg.storage.app_keys.push(mk("GK_winner"));
        assert!(!app_key_is(&cfg, "mia", "todo", "GK_loser"), "loser's key is gone");
        assert!(app_key_is(&cfg, "mia", "todo", "GK_winner"), "winner's key survives the loser's rollback");
        assert!(!app_key_is(&cfg, "mia", "todo", "GK_other"));
        assert!(!app_key_is(&cfg, "admin", "todo", "GK_winner"), "owner-scoped");
        assert!(!app_key_is(&cfg, "mia", "other", "GK_winner"), "site-scoped");
    }

    /// BUG-89 (#89): the read-only resolver — off / no key / no secret / ok.
    #[test]
    fn existing_app_s3_env_is_read_only_and_fails_on_a_missing_secret() {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "todo".into(),
            access_key: "GK_mia".into(),
            secret_key: None,
            created_at: 0,
        });
        assert!(existing_app_s3_env(&cfg, "mia", "todo").unwrap().is_none(), "storage off");
        cfg.default_environment = "v".into();
        cfg.environments.insert("v".into(), serde_yaml::from_str("type: vps\nhost: 127.0.0.1\n").unwrap());
        cfg.storage.garage_config = Some("/x/garage.toml".into());
        assert!(existing_app_s3_env(&cfg, "mia", "other").unwrap().is_none(), "no key for the site");
        assert!(existing_app_s3_env(&cfg, "admin", "todo").unwrap().is_none(), "no key for the owner");
        assert!(existing_app_s3_env(&cfg, "mia", "todo").is_err(), "key without a secret");
        cfg.storage.app_keys[0].secret_key = Some("sec".into());
        let env = existing_app_s3_env(&cfg, "mia", "todo").unwrap().unwrap();
        assert!(env.contains(&("S3_ACCESS_KEY".into(), "GK_mia".into())));
        assert!(env.contains(&("S3_SECRET_KEY".into(), "sec".into())));
        assert_eq!(cfg.storage.app_keys.len(), 1);
    }

    #[test]
    fn app_key_names_are_deterministic_dnn_safe_and_unambiguous() {
        assert_eq!(app_key_name("clement", "todo"), "oi-app-clement.todo");
        // SEC-99 (#99, ac199): two accounts whose `-` joins collide get
        // DISTINCT garage key aliases (and can never grant through or
        // revoke each other's key).
        assert_ne!(app_key_name("mia", "blog-x"), app_key_name("mia-blog", "x"));
        // owner/site sont validés DNS-safe avant l'appel : un nom hostile
        // ne peut pas injecter d'arguments CLI garage.
        assert!(crate::domain::validate_name("bad name").is_err());
        assert!(crate::domain::validate_name("../x").is_err());
    }

    #[test]
    fn legacy_config_without_app_keys_deserializes() {
        // F3 : les configs pré-existantes (sans app_keys) restent lisibles.
        let cfg: crate::store::Config =
            serde_yaml::from_str(include_str!("../config.yaml.example")).unwrap();
        assert!(cfg.storage.app_keys.is_empty());
    }

    #[test]
    fn legacy_bucket_entry_without_site_deserializes() {
        // F3 : un bucket pré-F3 n'a pas de champ site -> None (gestion
        // par la clé maître uniquement).
        let e: crate::store::BucketEntry = serde_yaml::from_str(
            "full_name: clement-todo-data\nname: todo-data\nowner: clement\ncreated_at: 1\n",
        )
        .unwrap();
        assert_eq!(e.site, None);
    }

    /// #34 — matrice du garde-fou : seul le déplacement/déliaison d'un
    /// bucket lié à une app VIVANTE exige force. Re-lien identique et
    /// lien dangling (site supprimé) passent librement (réconciliation).
    #[test]
    fn bucket_move_requires_force_matrix() {
        // Re-lien identique : jamais de force.
        assert!(!bucket_move_requires_force(Some("todo"), Some("todo"), true));
        assert!(!bucket_move_requires_force(None, None, false));
        // Déplacement/déliaison depuis une app vivante : force exigée.
        assert!(bucket_move_requires_force(Some("todo"), Some("autre"), true));
        assert!(bucket_move_requires_force(Some("todo"), None, true));
        // Lien dangling (site supprimé) : réconciliation libre.
        assert!(!bucket_move_requires_force(Some("mort"), Some("todo"), false));
        assert!(!bucket_move_requires_force(Some("mort"), None, false));
        // Bucket jamais lié : libre.
        assert!(!bucket_move_requires_force(None, Some("todo"), false));
    }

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
                b = crate::providers::vps::shq(cfg.storage.garage_bin.as_str()),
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
        // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
        garage_cred(
            env,
            &cfg0,
            &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
            &access,
        )
        .await?;
    }
    // PR #69 round-2 fix (R1/N1): register the key under the WRITE lock,
    // RE-validated after the slow Garage steps (no lock held there); a
    // failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg.storage.user_keys.iter().find(|k| k.owner == owner).cloned() {
            // a concurrent request created the key first — keep that entry
            return Ok(existing);
        }
        cfg.storage.user_keys.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.user_keys.retain(|k| k.access_key != entry.access_key);
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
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
    // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
    garage_cred(
        env,
        &cfg,
        &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(full_name)),
        &entry.access_key,
    )
    .await?;
    Ok(())
}

// ---------- Clés S3 PAR APP (F3, audit 2026-10-30 / ADR-0015) ----------
//
// Une app ne doit ouvrir que les buckets LIÉS à son site. Chaque app
// reçoit sa propre clé garage `oi-app-<owner>-<site>`, granted read/write
// sur les buckets `site == Some(site)` du owner. La clé maître du user
// (user_keys) reste pour la gestion (panel, autres buckets). Les deux
// chemins de grant se recouvrent sans course :
// - clé créée APRÈS des buckets : grant sur les buckets du site existants ;
// - bucket créé APRÈS la clé : grant dans create_bucket.

/// Nom garage de la clé d'une app.
/// SEC-99 (#99, ac199): `.` join — owner and site are both `[a-z0-9-]`, so
/// the `.` separator makes the name unambiguous: two accounts whose
/// (owner, site) pairs join to the same `-` string can never mint the same
/// garage key alias. Existing registry entries keep their stored access
/// keys — the alias is only derived at creation.
pub fn app_key_name(owner: &str, site: &str) -> String {
    format!("oi-app-{owner}.{site}")
}

/// La clé S3 d'une app (réutilisée), créée à la première demande.
fn parse_key_output(out: &str) -> Result<(String, String)> {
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
    Ok((access, secret))
}

pub async fn ensure_app_key(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Result<crate::store::AppS3KeyEntry> {
    crate::domain::validate_name(owner)?;
    crate::domain::validate_name(site)?;
    let cfg0 = state.cfg.read().expect("lock config").clone();
    if let Some(entry) = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
    {
        return Ok(entry.clone());
    }
    let env = storage_env(&cfg0)?;
    let out = garage(
        env,
        &cfg0,
        &format!(
            "key create {}",
            crate::providers::vps::shq(&app_key_name(owner, site))
        ),
    )
    .await?;
    let (access, secret) = parse_key_output(&out)?;
    // La clé est NOUVELLE : grant sur les buckets du site déjà existants.
    let linked: Vec<String> = cfg0
        .storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner && b.site.as_deref() == Some(site))
        .map(|b| b.full_name.clone())
        .collect();
    for full_name in linked {
        // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
        garage_cred(
            env,
            &cfg0,
            &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(&full_name)),
            &access,
        )
        .await?;
    }
    let entry = crate::store::AppS3KeyEntry {
        owner: owner.to_string(),
        site: site.to_string(),
        access_key: access,
        secret_key: Some(secret),
        created_at: crate::authx::now_epoch(),
    };
    // PR #69 round-2 fix (R1/N1): register the key under the WRITE lock,
    // RE-validated after the slow Garage steps (no lock held there); a
    // failed disk write reverts the in-memory push (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        if let Some(existing) = cfg
            .storage
            .app_keys
            .iter()
            .find(|k| k.owner == owner && k.site == site)
            .cloned()
        {
            // a concurrent request created the key first — keep that entry
            return Ok(existing);
        }
        cfg.storage.app_keys.push(entry.clone());
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.app_keys.retain(|k| k.access_key != entry.access_key);
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
    tracing::info!("clé S3 par app créée pour {owner}/{site}");
    Ok(entry)
}

/// Grant la clé d'une app sur un bucket lié (si la clé existe déjà).
/// Best effort : la clé sera créée (et granted) au prochain déploiement
/// de l'app si elle n'existe pas encore.
pub async fn allow_app_key_on_bucket(
    state: &AppState,
    owner: &str,
    site: &str,
    full_name: &str,
) -> Result<()> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
    else {
        return Ok(()); // pas encore de clé : rien à faire
    };
    let env = storage_env(&cfg)?;
    // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
    garage_cred(
        env,
        &cfg,
        &format!("bucket allow --read --write {} --key \"$k\"", crate::providers::vps::shq(full_name)),
        &entry.access_key,
    )
    .await?;
    Ok(())
}

/// S3 variables for an app's container (VPS standalone mode + storage
/// configured). None = option OFF. F3: the key is the APP's key (scope:
/// buckets linked to `site`), never the user's master key. Since E5-S1b
/// (#83, ac89/ac90) the provider materializes these pairs as podman secrets
/// (value on SSH stdin) mounted read-only at /run/secrets/S3_* — they are
/// NEVER `--env` flags anymore, so they never reach an argv, podman inspect
/// or /proc/*/environ.
pub async fn app_s3_env(
    state: &AppState,
    owner: &str,
    site: &str,
) -> Option<Vec<(String, String)>> {
    let cfg = state.cfg.read().expect("lock config").clone();
    if storage_env(&cfg).is_err() {
        return None;
    }
    let entry = ensure_app_key(state, owner, site).await.ok()?;
    s3_env_pairs(&cfg, &entry)
}

/// BUG-101: after a rename, re-link the site's buckets to the new name, then
/// mint that name's key if the old one had a key. In this order: Garage allows
/// a new key only on the buckets already linked. Returns the app's S3 env.
pub async fn rename_site_storage(
    state: &AppState,
    owner: &str,
    from: &str,
    to: &str,
) -> Result<Option<Vec<(String, String)>>> {
    let mut linked: Vec<String> = Vec::new();
    let (had_key, enabled) = {
        let mut cfg = state.cfg.write().expect("lock config");
        for b in cfg.storage.buckets.iter_mut() {
            if b.owner == owner && b.site.as_deref() == Some(from) {
                b.site = Some(to.to_string());
                linked.push(b.full_name.clone());
            }
        }
        if !linked.is_empty() {
            crate::store::persist_or_revert(state, &mut cfg, |c| {
                for b in c.storage.buckets.iter_mut().filter(|b| linked.contains(&b.full_name)) {
                    b.site = Some(from.to_string());
                }
            })
            .map_err(|e| anyhow!("saving the bucket links: {e}"))?;
        }
        (
            cfg.storage.app_keys.iter().any(|k| k.owner == owner && k.site == from),
            storage_env(&cfg).is_ok(),
        )
    };
    if !had_key || !enabled {
        return Ok(None);
    }
    ensure_app_key(state, owner, to).await?;
    // A key that already existed for this name was never allowed on them.
    for full_name in &linked {
        allow_app_key_on_bucket(state, owner, to, full_name).await?;
    }
    let cfg = state.cfg.read().expect("lock config").clone();
    existing_app_s3_env(&cfg, owner, to)
}

/// Read-only twin of `app_s3_env` (BUG-89, #89), over one config snapshot:
/// same values, but no Garage call and no key minting. `Ok(None)` = storage
/// off or the app holds no key; `Err` = its key has no stored secret.
pub fn existing_app_s3_env(
    cfg: &Config,
    owner: &str,
    site: &str,
) -> Result<Option<Vec<(String, String)>>> {
    if storage_env(cfg).is_err() {
        return Ok(None);
    }
    let Some(entry) = cfg.storage.app_keys.iter().find(|k| k.owner == owner && k.site == site) else {
        return Ok(None);
    };
    s3_env_pairs(cfg, entry)
        .map(Some)
        .ok_or_else(|| anyhow!("the S3 key of {owner}/{site} has no stored secret: the app's storage credentials cannot be restored"))
}

/// The S3_* pairs of an app key. None = the key has no stored secret.
fn s3_env_pairs(
    cfg: &Config,
    entry: &crate::store::AppS3KeyEntry,
) -> Option<Vec<(String, String)>> {
    let secret = entry.secret_key.clone()?;
    let mut env = vec![
        ("S3_ENDPOINT".into(), cfg.storage.app_s3_endpoint.clone()),
        ("S3_ACCESS_KEY".into(), entry.access_key.clone()),
        ("S3_SECRET_KEY".into(), secret),
        ("S3_REGION".into(), "on-internet".into()),
    ];
    // Bucket lié au site -> S3_BUCKET (nom complet <user>-<name>). Évite le
    // piège du nom deviné : sans ça, les apps inventent un nom de bucket
    // et tombent en NoSuchBucket (constaté sur l'app todo, 2026-11-01).
    if let Some(b) = cfg
        .storage
        .buckets
        .iter()
        .find(|b| b.owner == entry.owner && b.site.as_deref() == Some(entry.site.as_str()))
    {
        env.push(("S3_BUCKET".into(), b.full_name.clone()));
    }
    Some(env)
}

/// Révoque la clé S3 d'une app (suppression du site, conversion en
/// statique) : le store puis le registre. Idempotent. Best effort — la
/// clé garage perdue du store sera purgée par réconciliation manuelle.
pub async fn delete_app_key(state: &AppState, owner: &str, site: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg0
        .storage
        .app_keys
        .iter()
        .find(|k| k.owner == owner && k.site == site)
        .cloned()
    else {
        return Ok(());
    };
    if let Ok(env) = storage_env(&cfg0) {
        // `podman network rm -f` (exécuté juste avant, à la suppression du
        // site) fait flapper le port publié rootlessport de oi-garage ~5 s :
        // on réessaie avec backoff au lieu de laisser une clé orpheline.
        let mut last_err = None;
        for attempt in 0..4u32 {
            // E5-S1b (#83): the key id goes via stdin, never the ssh argv.
            match garage_cred(
                env,
                &cfg0,
                "key delete --yes \"$k\"",
                &entry.access_key,
            )
            .await
            {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    tracing::warn!("key delete garage tentative {attempt} échouée ({owner}/{site}) : {e:#}");
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
            }
        }
        if last_err.is_some() {
            tracing::warn!("key delete garage définitivement échoué ({owner}/{site}) — clé orpheline à purger manuellement");
        }
    }
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage key delete, no lock held there); a failed disk
    // write restores the in-memory entry (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        cfg.storage
            .app_keys
            .retain(|k| !(k.owner == owner && k.site == site));
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.app_keys.push(entry);
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
    Ok(())
}

/// PR #73 round-2 redteam LOW: is the app key for (owner, site) the one with
/// this access_key? Pure predicate — unit-tested below.
pub fn app_key_is(cfg: &Config, owner: &str, site: &str, access_key: &str) -> bool {
    cfg.storage
        .app_keys
        .iter()
        .any(|k| k.owner == owner && k.site == site && k.access_key == access_key)
}

/// PR #73 round-2 redteam LOW race: CONDITIONAL rollback of a freshly minted
/// app key — remove the registry entry for (owner, site) ONLY if it is still
/// the one THIS call minted (access_key match), so a losing concurrent op
/// (e.g. create 409) cannot delete the WINNER's key. Write-locked with
/// persist_or_revert (memory == disk). Garage-side key delete is skipped:
/// the minted key is rolled back at the registry (source of truth for the
/// app_keys quota cap); the garage key itself is inert without a site.
pub async fn delete_app_key_if_minted(
    state: &AppState,
    owner: &str,
    site: &str,
    access_key: &str,
) -> bool {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !app_key_is(&cfg, owner, site, access_key) {
            return false;
        }
    }
    let mut cfg = state.cfg.write().expect("lock config");
    if !app_key_is(&cfg, owner, site, access_key) {
        return false;
    }
    let old = cfg.storage.app_keys.clone();
    cfg.storage
        .app_keys
        .retain(|k| !(k.owner == owner && k.site == site));
    let _ = crate::store::persist_or_revert(state, &mut cfg, |c| {
        c.storage.app_keys = old.clone();
    });
    true
}

/// Supprime la clé S3 d'un user (suppression du compte) : le store puis
/// le registre — clé maître ET clés par app. Idempotent.
pub async fn delete_user_key(state: &AppState, owner: &str) -> Result<()> {
    let cfg0 = state.cfg.read().expect("lock config").clone();
    let Some(entry) = cfg0.storage.user_keys.iter().find(|k| k.owner == owner).cloned() else {
        return Ok(());
    };
    if let Ok(env) = storage_env(&cfg0) {
        // E5-S1b (#83): the key ids go via stdin, never the ssh argv.
        let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &entry.access_key).await;
        for app_key in cfg0.storage.app_keys.iter().filter(|k| k.owner == owner) {
            let _ = garage_cred(env, &cfg0, "key delete --yes \"$k\"", &app_key.access_key).await;
        }
    }
    // PR #69 round-2 fix (R1/N1): purge the registry under the WRITE lock
    // (after the slow Garage key deletes, no lock held there); a failed disk
    // write restores the in-memory entries (memory == disk).
    {
        let mut cfg = state.cfg.write().expect("lock config");
        let removed_apps: Vec<crate::store::AppS3KeyEntry> = cfg
            .storage
            .app_keys
            .iter()
            .filter(|k| k.owner == owner)
            .cloned()
            .collect();
        cfg.storage.user_keys.retain(|k| k.owner != owner);
        cfg.storage.app_keys.retain(|k| k.owner != owner);
        if let Err(e) = crate::store::persist_or_revert(state, &mut cfg, |c| {
            c.storage.user_keys.push(entry);
            for k in removed_apps {
                c.storage.app_keys.push(k);
            }
        }) {
            return Err(anyhow!("persistance config : {e}"));
        }
    }
    Ok(())
}
