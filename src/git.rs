//! Miroir Git des sites publiés (ADR-0005) : le repo est l'interface,
//! pas le moteur. Après chaque mutation de site, un snapshot COMPLET
//! (pages + manifest `sites.yaml` consommable par `on-internet apply`)
//! est commité puis poussé — best-effort, jamais bloquant : un échec
//! de push n'affecte pas le déploiement, le commit local sera repoussé
//! au sync suivant.
//!
//! Layout du repo :
//!   sites.yaml                        # manifest d'état désiré
//!   sites/<env>/<name>/index.html     # pages
//!
//! Snapshot complet à chaque sync (pas incrémental) : auto-réparant,
//! soigne la dérive et les suppressions hors bandes.

use anyhow::{anyhow, Context, Result};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tokio::process::Command;

use crate::store::{AppState, Config};

/// Statut du dernier sync (en mémoire : le panel l'affiche).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SyncStatus {
    pub last_sync_at: Option<i64>,
    /// "ok" | "error" | "syncing"
    pub last_result: String,
    pub last_error: Option<String>,
    pub last_commit: Option<String>,
    pub sites_synced: usize,
}

static STATUS: Mutex<Option<SyncStatus>> = Mutex::new(None);
/// Une seule sync à la fois (verrou asynchrone) ; les demandes pendant
/// une sync en cours marquent `pending` pour que la sync relance un tour.
static PENDING: AtomicBool = AtomicBool::new(false);
static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn status() -> SyncStatus {
    STATUS
        .lock()
        .expect("lock sync status")
        .clone()
        .unwrap_or_default()
}

fn set_status(f: impl FnOnce(&mut SyncStatus)) {
    let mut guard = STATUS.lock().expect("lock sync status");
    let st = guard.get_or_insert_with(Default::default);
    f(st);
}

/// Exécute `git` dans le workdir (ou hors workdir si None).
async fn git(workdir: Option<&str>, args: &[&str], cfg: &Config) -> Result<String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    if let Some(key) = &cfg.git.identity_file {
        // MEDIUM-8 : le chemin est admin-editable et finit dans une commande
        // shell (GIT_SSH_COMMAND exécuté via sh par git) — single-quote strict.
        cmd.env(
            "GIT_SSH_COMMAND",
            format!(
                "ssh -i {} -o StrictHostKeyChecking=accept-new -o BatchMode=yes",
                crate::providers::vps::shq(key)
            ),
        );
    }
    cmd.args(args);
    let out = cmd
        .output()
        .await
        .with_context(|| format!("lancement git {}", args.first().unwrap_or(&"")))?;
    if !out.status.success() {
        return Err(anyhow!(
            "git {} : {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Valide un remote Git : schémas autorisés uniquement, jamais de transport
/// `ext::` (exécution de commande arbitraire par git) ni de métacaractères
/// shell (MEDIUM-8).
pub(crate) fn validate_remote(remote: &str) -> Result<()> {
    let r = remote.trim();
    let ok_scheme = r.starts_with("git@")
        || r.starts_with("ssh://")
        || r.starts_with("https://")
        || r.starts_with("http://");
    // Charset strict : le remote finit dans des commandes git/ssh.
    let ok_chars = !r.is_empty()
        && r.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '@' | ':' | '/' | '.' | '_' | '-' | '~' | '+' | '?' | '=')
        });
    if !ok_scheme || !ok_chars || r.contains("ext::") {
        return Err(anyhow!(
            "remote invalide : schéma attendu git@, ssh://, https:// ou http:// (sans espace ni métacaractères, sans ext::)"
        ));
    }
    Ok(())
}

/// Clone le remote dans workdir, ou fast-forward s'il existe déjà.
/// Repo vide (aucun commit) : init local + remote add, le push initial
/// créera la branche.
async fn ensure_clone(cfg: &Config) -> Result<()> {
    validate_remote(&cfg.git.remote)?;
    let dir = cfg.git.resolved_workdir();
    if Path::new(&format!("{dir}/.git")).exists() {
        git(Some(dir), &["fetch", "origin"], cfg).await?;
        // fast-forward si la branche existe côté remote
        let _ = git(
            Some(dir),
            &["pull", "--ff-only", "origin", &cfg.git.branch],
            cfg,
        )
        .await;
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("création {dir}"))?;
    match git(
        None,
        &["clone", "--branch", &cfg.git.branch, &cfg.git.remote, dir],
        cfg,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(_) => {
            // repo vide ou branche absente : init + remote
            git(None, &["init", "-b", &cfg.git.branch, dir], cfg).await?;
            git(Some(dir), &["remote", "add", "origin", &cfg.git.remote], cfg).await?;
            Ok(())
        }
    }
}

/// Écrit le snapshot complet dans le workdir et retourne le manifest.
/// Archivage : avant de réécrire le snapshot, chaque site qui vit dans le
/// répertoire sites/ mais plus dans l'état réel est déplacé vers
/// archive/<env>/<name>/ (page + méta owner/date). Le manifest ne liste
/// QUE le vivant ; l'archive est consultable et restaurable.
fn archive_disappeared(dir: &str, live: &[(String, String)]) {
    let sites_dir = format!("{dir}/sites");
    let Ok(entries) = std::fs::read_dir(&sites_dir) else {
        return;
    };
    for env_entry in entries.flatten() {
        let env_path = env_entry.path();
        let Some(env) = env_path.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let Ok(sub) = std::fs::read_dir(&env_path) else {
            continue;
        };
        for site_entry in sub.flatten() {
            let Some(name) = site_entry
                .path()
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            if live.contains(&(env.clone(), name.clone())) {
                continue;
            }
            let src = site_entry.path().join("index.html");
            if !src.exists() {
                continue;
            }
            let dst = format!("{dir}/archive/{env}/{name}");
            if std::fs::create_dir_all(&dst).is_err() {
                continue;
            }
            if std::fs::rename(&src, format!("{dst}/index.html")).is_err() {
                continue;
            }
            // La méta (grants, visibilité, url_style) part avec la page.
            let _ = std::fs::rename(site_entry.path().join("meta.json"), format!("{dst}/meta.json"));
            let meta = format!(
                "{{\"owner\":\"{}\",\"archived_at\":{}}}",
                read_owner_from_manifest(dir, &env, &name).unwrap_or_default(),
                crate::authx::now_epoch()
            );
            let _ = std::fs::write(format!("{dst}/meta.json"), meta);
            let _ = std::fs::remove_dir_all(&src.parent().unwrap());
            tracing::info!("archive: {env}/{name}");
        }
    }
}

/// Owner d'un site dans le manifest précédent (pour la méta d'archive).
fn read_owner_from_manifest(dir: &str, env: &str, name: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct MirrorSite {
        name: String,
        environment: String,
        #[serde(default)]
        owner: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct MirrorManifest {
        #[serde(default)]
        sites: Vec<MirrorSite>,
    }
    let raw = std::fs::read_to_string(format!("{dir}/sites.yaml")).ok()?;
    let manifest: MirrorManifest = serde_yaml::from_str(&raw).ok()?;
    manifest
        .sites
        .into_iter()
        .find(|s| s.name == name && s.environment == env)
        .and_then(|s| s.owner)
}

async fn write_snapshot(cfg: &Config) -> Result<usize> {
    let dir = cfg.git.resolved_workdir();
    let sites_dir = format!("{dir}/sites");

    let sites = crate::deploy::list_sites(cfg).await?;
    // archivage des sites disparus depuis le précédent snapshot
    let live: Vec<(String, String)> = sites
        .iter()
        .map(|s| (s.environment.clone(), s.name.clone()))
        .collect();
    archive_disappeared(dir, &live);
    // reset du répertoire sites : le snapshot fait foi (auto-réparation)
    let _ = std::fs::remove_dir_all(&sites_dir);
    std::fs::create_dir_all(&sites_dir)?;
    let mut manifest = String::from("# Managed by on-internet — desired state of published sites.\n# Restore with: on-internet apply -f sites.yaml\nsites:\n");
    for site in &sites {
        let Some(html) = crate::deploy::get_site_html(cfg, &site.environment, &site.name).await?
        else {
            continue;
        };
        let site_dir = format!("{sites_dir}/{}/{}/", site.environment, site.name);
        std::fs::create_dir_all(&site_dir)?;
        std::fs::write(format!("{site_dir}index.html"), &html)?;

        // Méta complète (owner, visibilité, grants, url_style) : la perte du
        // webroot ne doit perdre ni les partages ni les préférences.
        let mut shares: Vec<String> = Vec::new();
        if let Some(env) = cfg.environments.get(&site.environment) {
            if env.type_.as_str() == "vps" && !env.host.is_empty() {
                if let Ok(Some(meta)) = crate::providers::vps::site_meta(env, &site.name).await {
                    if let Ok(json) = serde_json::to_string(&meta) {
                        let _ = std::fs::write(format!("{site_dir}meta.json"), &json);
                    }
                    shares = meta.shares.clone();
                }
            }
        }

        manifest.push_str(&format!(
            "  - name: {}\n    environment: {}\n    html_file: sites/{}/{}/index.html\n",
            site.name, site.environment, site.environment, site.name
        ));
        if let Some(owner) = &site.owner {
            manifest.push_str(&format!("    owner: {owner}\n"));
        }
        if !site.public {
            manifest.push_str("    public: false\n");
        }
        if !shares.is_empty() {
            manifest.push_str("    shares:\n");
            for s in &shares {
                manifest.push_str(&format!("      - {s}\n"));
            }
        }
    }
    std::fs::write(format!("{dir}/sites.yaml"), manifest)?;
    Ok(sites.len())
}

/// Snapshot + commit + push. Retourne le hash court du commit (None si
/// aucun changement).
async fn run_sync(cfg: &Config) -> Result<Option<String>> {
    ensure_clone(cfg).await?;
    let count = write_snapshot(cfg).await?;
    let dir = cfg.git.resolved_workdir();
    git(Some(dir), &["add", "-A"], cfg).await?;
    let dirty = git(Some(dir), &["status", "--porcelain"], cfg).await?;
    if dirty.is_empty() {
        return Ok(None);
    }
    let now = crate::authx::now_epoch();
    git(
        Some(dir),
        &[
            "-c",
            &format!("user.name={}", cfg.git.author_name),
            "-c",
            &format!("user.email={}", cfg.git.author_email),
            "commit",
            "-m",
            &format!("sync: snapshot of {count} site(s) at {now}"),
        ],
        cfg,
    )
    .await?;
    let hash = git(Some(dir), &["rev-parse", "--short", "HEAD"], cfg).await?;
    git(Some(dir), &["push", "origin", &cfg.git.branch], cfg).await?;
    Ok(Some(hash))
}

/// Applique le résultat d'un run au statut affiché.
fn record(res: Result<Option<String>>) {
    match res {
        Ok(Some(hash)) => set_status(|s| {
            s.last_sync_at = Some(crate::authx::now_epoch());
            s.last_result = "ok".to_string();
            s.last_error = None;
            s.last_commit = Some(hash);
        }),
        Ok(None) => set_status(|s| {
            s.last_sync_at = Some(crate::authx::now_epoch());
            s.last_result = "ok".to_string();
            s.last_error = None;
        }),
        Err(e) => set_status(|s| {
            s.last_sync_at = Some(crate::authx::now_epoch());
            s.last_result = "error".to_string();
            s.last_error = Some(e.to_string());
        }),
    }
}

/// Test de connexion : ls-remote du remote avec la clé configurée.
/// Repo vide autorisé (premier push créera la branche).
pub async fn test_connection(cfg: &Config) -> Result<String, String> {
    if cfg.git.remote.is_empty() {
        return Err("remote Git vide".to_string());
    }
    validate_remote(&cfg.git.remote).map_err(|e| e.to_string())?;
    match git(None, &["ls-remote", "--heads", &cfg.git.remote], cfg).await {
        Ok(out) => Ok(if out.is_empty() {
            "repo joignable, vide (le premier sync créera la branche)".to_string()
        } else {
            format!("repo joignable — {} branche(s)", out.lines().count())
        }),
        Err(e) => Err(e.to_string()),
    }
}

/// Déclenche une sync en tâche de fond (après chaque mutation de site).
/// Non bloquant : le déploiement n'attend jamais le Git.
pub fn schedule_sync(state: &AppState) {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !cfg.git.enabled || cfg.git.remote.is_empty() {
            return;
        }
    }
    PENDING.store(true, Ordering::SeqCst);
    let state = state.clone();
    tokio::spawn(async move {
        let _guard = SYNC_LOCK.lock().await;
        while PENDING.swap(false, Ordering::SeqCst) {
            set_status(|s| s.last_result = "syncing".to_string());
            let cfg = state.cfg.read().expect("lock config").clone();
            let res = run_sync(&cfg).await;
            record(res);
        }
    });
}

/// Sync immédiat et attendu (bouton "Sync now" du panel admin).
pub async fn sync_now(state: &AppState) -> SyncStatus {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !cfg.git.enabled || cfg.git.remote.is_empty() {
            let mut st = status();
            st.last_error = Some("git sync désactivé (enabled=false ou remote vide)".to_string());
            st.last_result = "error".to_string();
            return st;
        }
    }
    let _guard = SYNC_LOCK.lock().await;
    set_status(|s| s.last_result = "syncing".to_string());
    let cfg = state.cfg.read().expect("lock config").clone();
    let res = run_sync(&cfg).await;
    record(res);
    status()
}

// ---------- Archive : consultation, restauration, purge ----------

#[derive(Debug, Clone, serde::Serialize)]
pub struct ArchivedSite {
    pub name: String,
    pub environment: String,
    pub owner: Option<String>,
    pub archived_at: Option<i64>,
}

/// Site archivé (page + méta), lu depuis le workdir du miroir.
/// MEDIUM-6 : env et name sont validés AVANT tout accès disque (l'env doit
/// être un environnement connu, le nom suivre les règles de nommage) —
/// sinon `../` remontait hors de l'archive.
fn read_archived(cfg: &Config, env: &str, name: &str) -> Result<(String, ArchivedSite)> {
    if !cfg.environments.contains_key(env) {
        return Err(anyhow!("environnement inconnu: {env}"));
    }
    crate::domain::validate_name(name)?;
    let dir = cfg.git.resolved_workdir();
    let path = format!("{dir}/archive/{env}/{name}");
    let html = std::fs::read_to_string(format!("{path}/index.html"))
        .with_context(|| format!("site {name} introuvable dans l'archive"))?;
    let meta: Option<serde_json::Value> = std::fs::read_to_string(format!("{path}/meta.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let archived = ArchivedSite {
        name: name.to_string(),
        environment: env.to_string(),
        owner: meta.as_ref().and_then(|m| m["owner"].as_str()).map(str::to_string),
        archived_at: meta.as_ref().and_then(|m| m["archived_at"].as_i64()),
    };
    Ok((html, archived))
}

/// Tous les sites archivés, tous environnements.
pub fn list_archive(cfg: &Config) -> Vec<ArchivedSite> {
    let dir = cfg.git.resolved_workdir();
    let mut out = Vec::new();
    let Ok(envs) = std::fs::read_dir(format!("{dir}/archive")) else {
        return out;
    };
    for env_entry in envs.flatten() {
        let Some(env) = env_entry.path().file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let Ok(names) = std::fs::read_dir(env_entry.path()) else {
            continue;
        };
        for site_entry in names.flatten() {
            let Some(name) = site_entry.path().file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            if site_entry.path().join("index.html").exists() {
                if let Ok((_, archived)) = read_archived(cfg, &env, &name) {
                    out.push(archived);
                }
            }
        }
    }
    out
}

/// Entrée d'archive par nom, tous environnements confondus.
pub fn find_archived(cfg: &Config, name: &str) -> Option<ArchivedSite> {
    if crate::domain::validate_name(name).is_err() {
        return None;
    }
    list_archive(cfg).into_iter().find(|a| a.name == name)
}

/// Restaure un site archivé : owner/admin uniquement, passe le quota et
/// l'admission comme une création. Retire l'entrée d'archive si le déploiement réussit.
pub async fn restore_archived(
    state: &crate::store::AppState,
    identity: &crate::authx::Identity,
    env: &str,
    name: &str,
) -> Result<crate::domain::SiteInfo> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let (html, archived) = read_archived(&cfg, env, name)?;
    if !identity.is_admin() && archived.owner.as_deref() != Some(identity.name.as_str()) {
        return Err(anyhow!("accès refusé : archive appartenant à un autre utilisateur"));
    }
    crate::domain::validate_name(name)?;
    crate::access::check_quota(&cfg, identity).await?;
    // Méta d'archive (grants, visibilité, url_style) : restaurée si présente.
    let meta: Option<crate::providers::vps::VpsMeta> = std::fs::read_to_string(
        format!("{}/archive/{env}/{name}/meta.json", cfg.git.resolved_workdir()),
    )
    .ok()
    .and_then(|raw| serde_json::from_str(&raw).ok());
    let owner = archived.owner.as_deref().or(Some(identity.name.as_str()));
    let info = crate::deploy::create_site(
        &cfg,
        Some(env),
        name,
        owner,
        &html,
        meta.as_ref().map(|m| m.public),
        meta.as_ref().and_then(|m| m.url_style.as_deref()),
    )
    .await?;
    if let Some(m) = &meta {
        if !m.shares.is_empty() {
            let _ = crate::deploy::set_site_shares(&cfg, env, name, m.shares.clone()).await;
        }
    }
    // déploiement réussi : l'entrée d'archive est consommée
    let _ = std::fs::remove_dir_all(format!(
        "{}/archive/{env}/{name}",
        cfg.git.resolved_workdir()
    ));
    schedule_sync(state);
    Ok(info)
}

/// Purge définitive d'une entrée d'archive (owner/admin).
pub fn purge_archived(
    cfg: &Config,
    identity: &crate::authx::Identity,
    env: &str,
    name: &str,
) -> Result<bool> {
    let (_, archived) = read_archived(cfg, env, name)?;
    if !identity.is_admin() && archived.owner.as_deref() != Some(identity.name.as_str()) {
        return Err(anyhow!("accès refusé : archive appartenant à un autre utilisateur"));
    }
    let path = format!("{}/archive/{env}/{name}", cfg.git.resolved_workdir());
    Ok(std::fs::remove_dir_all(path).is_ok())
}

#[cfg(test)]
mod tests {
    use super::validate_remote;

    #[test]
    fn validate_remote_accepts_standard_schemes() {
        assert!(validate_remote("git@github.com:clement-bou/on-internet-sites.git").is_ok());
        assert!(validate_remote("ssh://git@github.com/clement-bou/on-internet-sites.git").is_ok());
        assert!(validate_remote("https://github.com/clement-bou/on-internet-sites.git").is_ok());
        assert!(validate_remote("http://git.internal/repo.git").is_ok());
    }

    #[test]
    fn validate_remote_rejects_dangerous() {
        // ext:: = exécution de commande arbitraire par git (MEDIUM-8).
        assert!(validate_remote("ext::sh -c id").is_err());
        // Espaces / métacaractères shell.
        assert!(validate_remote("git@github.com:a b.git").is_err());
        assert!(validate_remote("git@github.com:a;id.git").is_err());
        // Schéma inconnu ou vide.
        assert!(validate_remote("ftp://example.com/x.git").is_err());
        assert!(validate_remote("/local/path.git").is_err());
        assert!(validate_remote("").is_err());
    }
}
