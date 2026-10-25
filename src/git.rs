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
        cmd.env(
            "GIT_SSH_COMMAND",
            format!("ssh -i {key} -o StrictHostKeyChecking=accept-new -o BatchMode=yes"),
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

/// Clone le remote dans workdir, ou fast-forward s'il existe déjà.
/// Repo vide (aucun commit) : init local + remote add, le push initial
/// créera la branche.
async fn ensure_clone(cfg: &Config) -> Result<()> {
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
async fn write_snapshot(cfg: &Config) -> Result<usize> {
    let dir = cfg.git.resolved_workdir();
    let sites_dir = format!("{dir}/sites");
    // reset du répertoire sites : le snapshot fait foi (auto-réparation)
    let _ = std::fs::remove_dir_all(&sites_dir);
    std::fs::create_dir_all(&sites_dir)?;

    let sites = crate::deploy::list_sites(cfg).await?;
    let mut manifest = String::from("# Managed by on-internet — desired state of published sites.\n# Restore with: on-internet apply -f sites.yaml\nsites:\n");
    for site in &sites {
        let Some(html) = crate::deploy::get_site_html(cfg, &site.environment, &site.name).await?
        else {
            continue;
        };
        let site_dir = format!("{sites_dir}/{}/{}/", site.environment, site.name);
        std::fs::create_dir_all(&site_dir)?;
        std::fs::write(format!("{site_dir}index.html"), &html)?;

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
