//! Git mirror of published sites (ADR-0005): the repo is the interface,
//! not the engine. After each site mutation, a FULL snapshot
//! (pages + manifest `sites.yaml` consommable par `on-internet apply`)
//! (pages + manifest `sites.yaml` consumable by `on-internet apply`) is committed then pushed — best-effort, never blocking: a push
//! failure does not affect the deploy, the local commit will be re-pushed
//! at the next sync.
//!
//! Repo layout:
//!   sites.yaml                        # desired-state manifest
//!   sites/<env>/<name>/index.html     # pages
//!
//! Full snapshot at each sync (not incremental): self-healing,
//! fixes drift and out-of-band deletions.

use anyhow::{anyhow, Context, Result};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tokio::process::Command;

use crate::store::{AppState, Config};

/// Last sync status (in memory: the panel displays it).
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
/// One sync at a time (async lock); requests during
/// a running sync mark `pending` so that the sync runs one more round.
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

/// Runs `git` in the workdir (or outside the workdir if None).
async fn git(workdir: Option<&str>, args: &[&str], cfg: &Config) -> Result<String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    if let Some(key) = &cfg.git.identity_file {
        // MEDIUM-8: the path is admin-editable and ends up in a
        // shell command (GIT_SSH_COMMAND run via sh by git) — strict single-quoting.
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

/// Validates a Git remote: allowed schemes only, never the
/// `ext::` transport (arbitrary command execution by git) nor
/// shell metacharacters (MEDIUM-8).
pub(crate) fn validate_remote(remote: &str) -> Result<()> {
    let r = remote.trim();
    let ok_scheme = r.starts_with("git@")
        || r.starts_with("ssh://")
        || r.starts_with("https://")
        || r.starts_with("http://");
    // Strict charset: the remote ends up in git/ssh commands.
    let ok_chars = !r.is_empty()
        && r.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '@' | ':' | '/' | '.' | '_' | '-' | '~' | '+' | '?' | '=')
        });
    if !ok_scheme || !ok_chars || r.contains("ext::") {
        return Err(anyhow!(
            "invalid remote: expected scheme git@, ssh://, https:// or http:// (no spaces or shell metacharacters, no ext::)"
        ));
    }
    Ok(())
}

/// Clones the remote into workdir, or fast-forwards if it already exists.
/// Empty repo (no commit): local init + remote add, the initial push
/// will create the branch.
async fn ensure_clone(cfg: &Config) -> Result<()> {
    validate_remote(&cfg.git.remote)?;
    let dir = cfg.git.resolved_workdir();
    if Path::new(&format!("{dir}/.git")).exists() {
        git(Some(dir), &["fetch", "origin"], cfg).await?;
        // fast-forward if the branch exists on the remote
        let _ = git(
            Some(dir),
            &["pull", "--ff-only", "origin", &cfg.git.branch],
            cfg,
        )
        .await;
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
    match git(
        None,
        &["clone", "--branch", &cfg.git.branch, &cfg.git.remote, dir],
        cfg,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(_) => {
            // empty repo or missing branch: init + remote
            git(None, &["init", "-b", &cfg.git.branch, dir], cfg).await?;
            git(Some(dir), &["remote", "add", "origin", &cfg.git.remote], cfg).await?;
            Ok(())
        }
    }
}

/// Writes the full snapshot into the workdir and returns the manifest.
/// Archiving: before rewriting the snapshot, each site that lives in the
/// sites/ directory but not in the real state is moved to
/// archive/<env>/<name>/ (page + owner/date metadata). The manifest lists
/// ONLY the live ones; the archive is browsable and restorable.
fn archive_disappeared(dir: &str, live: &[(String, String, String)]) {
    let sites_dir = format!("{dir}/sites");
    let Ok(envs) = std::fs::read_dir(&sites_dir) else {
        return;
    };
    for env_entry in envs.flatten() {
        let env_path = env_entry.path();
        let Some(env) = env_path.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let Ok(users) = std::fs::read_dir(&env_path) else {
            continue;
        };
        for user_entry in users.flatten() {
            let user_path = user_entry.path();
            let Some(user) = user_path.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            let Ok(pages) = std::fs::read_dir(&user_path) else {
                continue;
            };
            for page_entry in pages.flatten() {
                let Some(name) = page_entry
                    .path()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                else {
                    continue;
                };
                if live.contains(&(env.clone(), user.clone(), name.clone())) {
                    continue;
                }
                let dst = format!("{dir}/archive/{env}/{user}/{name}");
                if std::fs::create_dir_all(&dst).is_err() {
                    continue;
                }
                let src = page_entry.path().join("index.html");
                if src.exists() {
                    // Static site: page + metadata move as-is.
                    if std::fs::rename(&src, format!("{dst}/index.html")).is_err() {
                        continue;
                    }
                    let _ = std::fs::rename(page_entry.path().join("meta.json"), format!("{dst}/meta.json"));
                } else if page_entry.path().join("meta.json").exists() {
                    // kind=app (ADR-0011): no index.html — the whole folder
                    // (sources + metadata) goes to the archive.
                    if std::fs::rename(page_entry.path().join("meta.json"), format!("{dst}/meta.json")).is_err() {
                        continue;
                    }
                    if let Ok(entries) = std::fs::read_dir(page_entry.path()) {
                        for e in entries.flatten() {
                            let _ = std::fs::rename(e.path(), format!("{dst}/{}", e.file_name().to_string_lossy()));
                        }
                    }
                } else {
                    continue;
                }
                let _ = std::fs::write(
                    format!("{dst}/archived.json"),
                    format!("{{\"user\":\"{user}\",\"archived_at\":{}}}", crate::authx::now_epoch()),
                );
                let _ = std::fs::remove_dir_all(page_entry.path());
                tracing::info!("archive: {env}/{user}/{name}");
            }
        }
    }
}

async fn write_snapshot(cfg: &Config) -> Result<usize> {
    let dir = cfg.git.resolved_workdir();
    let sites_dir = format!("{dir}/sites");

    let sites = crate::deploy::list_sites(cfg).await?;
    // archiving of sites disappeared since the previous snapshot
    let live: Vec<(String, String, String)> = sites
        .iter()
        .map(|s| (s.environment.clone(), s.user.clone(), s.name.clone()))
        .collect();
    archive_disappeared(dir, &live);
    // reset of the sites directory: the snapshot is authoritative (self-healing)
    let _ = std::fs::remove_dir_all(&sites_dir);
    std::fs::create_dir_all(&sites_dir)?;
    let mut manifest = String::from("# Managed by on-internet — desired state of published sites.\n# Restore with: on-internet apply -f sites.yaml\nsites:\n");
    for site in &sites {
        // kind=app (ADR-0011): the snapshot embeds the full SOURCES FOLDER
        // (fetched from the VPS) — the Git mirror is the code backup
        // of apps as much as the content of static pages.
        if site.kind == crate::domain::KIND_APP {
            let Some(env) = cfg.environments.get(&site.environment) else {
                continue;
            };
            if env.type_.as_str() != "vps" || env.host.is_empty() {
                continue;
            }
            let Some(files) = crate::providers::vps::app_files(env, &site.user, &site.name).await?
            else {
                tracing::warn!("app {}/{} : sources not found, meta snapshot only", site.user, site.name);
                continue;
            };
            let site_dir = format!("{sites_dir}/{}/{}/{}/", site.environment, site.user, site.name);
            std::fs::create_dir_all(&site_dir)?;
            for (path, content) in &files {
                let full = format!("{site_dir}{path}");
                if let Some(parent) = std::path::Path::new(&full).parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&full, content)?;
            }
            if let Ok(meta) = crate::providers::vps::site_meta(env, &site.user, &site.name).await {
                if let Some(meta) = meta {
                    if let Ok(json) = serde_json::to_string(&meta) {
                        let _ = std::fs::write(format!("{site_dir}meta.json"), &json);
                    }
                }
            }
            manifest.push_str(&format!(
                "  - name: {}\n    user: {}\n    environment: {}\n    kind: app\n    files_dir: sites/{}/{}/{}/\n",
                site.name, site.user, site.environment, site.environment, site.user, site.name
            ));
            if let Some(owner) = &site.owner {
                manifest.push_str(&format!("    owner: {owner}\n"));
            }
            if !site.public {
                manifest.push_str("    public: false\n");
            }
            continue;
        }
        let Some(html) = crate::deploy::get_site_html(cfg, &site.environment, &site.user, &site.name).await?
        else {
            continue;
        };
        let site_dir = format!("{sites_dir}/{}/{}/{}/", site.environment, site.user, site.name);
        std::fs::create_dir_all(&site_dir)?;
        std::fs::write(format!("{site_dir}index.html"), &html)?;

        // Full metadata (owner, visibility, grants, url_style): losing the
        // webroot must lose neither the shares nor the preferences.
        let mut shares: Vec<String> = Vec::new();
        if let Some(env) = cfg.environments.get(&site.environment) {
            if env.type_.as_str() == "vps" && !env.host.is_empty() {
                if let Ok(Some(meta)) = crate::providers::vps::site_meta(env, &site.user, &site.name).await {
                    if let Ok(json) = serde_json::to_string(&meta) {
                        let _ = std::fs::write(format!("{site_dir}meta.json"), &json);
                    }
                    shares = meta.shares.clone();
                }
            }
        }

        manifest.push_str(&format!(
            "  - name: {}\n    user: {}\n    environment: {}\n    html_file: sites/{}/{}/{}/index.html\n",
            site.name, site.user, site.environment, site.environment, site.user, site.name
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
    // E4 (#17): preserve the `storage:` section (backup record: bucket names
    // + sizes at snapshot time) across regenerations — a site sync must
    // never erase it; the backup job re-writes it after each snapshot.
    let preserved_storage = std::fs::read_to_string(format!("{dir}/sites.yaml"))
        .ok()
        .and_then(|raw| serde_yaml::from_str::<serde_yaml::Value>(&raw).ok())
        .and_then(|v| v.get("storage").cloned());
    if let Some(storage) = preserved_storage {
        let mut doc = serde_yaml::Mapping::new();
        doc.insert(serde_yaml::Value::String("storage".to_string()), storage);
        if let Ok(tail) = serde_yaml::to_string(&serde_yaml::Value::Mapping(doc)) {
            // single YAML document — no `---` separator (apply parses one doc)
            manifest.push_str("\n# E4 backups (#17): written by the snapshot job, preserved across syncs.\n");
            manifest.push_str(&tail);
        }
    }
    // E5 (#28, ac87): manifest `secrets:` section — METADATA ONLY (owner,
    // name, kind, state, version, agent_linkable, grant sites) so a restore
    // recreates the grants. Values never enter the mirror: the store and
    // key paths are confined outside the workdir at boot (ac77).
    if let Some(entries) = crate::secrets::with(|s| s.manifest_entries()) {
        if !entries.is_empty() {
            manifest.push_str("\n# E5 secrets vault (#28): metadata only — values live in the AEAD store, never in git.\nsecrets:\n");
            for e in &entries {
                manifest.push_str(&format!(
                    "  - owner: {}\n    name: {}\n    kind: {}\n    state: {}\n    version: {}\n    agent_linkable: {}\n",
                    e.owner, e.name, e.kind, e.state, e.version, e.agent_linkable
                ));
                if !e.grants.is_empty() {
                    manifest.push_str("    grants:\n");
                    for g in &e.grants {
                        manifest.push_str(&format!("      - {g}\n"));
                    }
                }
            }
        }
    }
    std::fs::write(format!("{dir}/sites.yaml"), manifest)?;
    Ok(sites.len())
}

/// E4 (#17): refresh the `storage:` section of the manifest (sites.yaml) in
/// the git mirror — bucket names + sizes at snapshot time — then commit and
/// push. Returns the short commit hash (None when the mirror is disabled or
/// nothing changed). With the mirror disabled, the section is still written
/// into the local workdir manifest when it exists (best effort, no commit).
pub(crate) async fn commit_storage_section(
    cfg: &Config,
    section: &serde_yaml::Value,
) -> Result<Option<String>> {
    let dir = cfg.git.resolved_workdir();
    let path = format!("{dir}/sites.yaml");
    let mirror_on = cfg.git.enabled && !cfg.git.remote.is_empty();
    if mirror_on {
        ensure_clone(cfg).await?;
    } else if !Path::new(&path).exists() {
        return Ok(None);
    }
    let mut doc: serde_yaml::Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_yaml::from_str(&raw).ok())
        .unwrap_or_else(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
    if !doc.is_mapping() {
        doc = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }
    if let Some(map) = doc.as_mapping_mut() {
        map.insert(
            serde_yaml::Value::String("storage".to_string()),
            section.clone(),
        );
    }
    let raw = serde_yaml::to_string(&doc).context("manifest serialization")?;
    std::fs::write(&path, raw)?;
    if !mirror_on {
        return Ok(None);
    }
    git(Some(dir), &["add", "-A"], cfg).await?;
    let dirty = git(Some(dir), &["status", "--porcelain"], cfg).await?;
    if dirty.is_empty() {
        return Ok(None);
    }
    let snap = section
        .get("snapshot")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    git(
        Some(dir),
        &[
            "-c",
            &format!("user.name={}", cfg.git.author_name),
            "-c",
            &format!("user.email={}", cfg.git.author_email),
            "commit",
            "-m",
            &format!("backup: storage section for snapshot {snap}"),
        ],
        cfg,
    )
    .await?;
    let hash = git(Some(dir), &["rev-parse", "--short", "HEAD"], cfg).await?;
    git(Some(dir), &["push", "origin", &cfg.git.branch], cfg).await?;
    Ok(Some(hash))
}

/// Snapshot + commit + push. Returns the short commit hash (None if
/// no change).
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
    set_status(|st| st.sites_synced = count);
    Ok(Some(hash))
}

/// Applies a run's result to the displayed status.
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

/// Connection test: ls-remote of the remote with the configured key.
/// Empty repo allowed (first push will create the branch).
pub async fn test_connection(cfg: &Config) -> Result<String, String> {
    if cfg.git.remote.is_empty() {
        return Err("empty Git remote".to_string());
    }
    validate_remote(&cfg.git.remote).map_err(|e| e.to_string())?;
    match git(None, &["ls-remote", "--heads", &cfg.git.remote], cfg).await {
        Ok(out) => Ok(if out.is_empty() {
            "repo reachable, empty (the first sync will create the branch)".to_string()
        } else {
            format!("repo reachable — {} branch(es)", out.lines().count())
        }),
        Err(e) => Err(e.to_string()),
    }
}

/// Triggers a background sync (after each site mutation).
/// Non-blocking: the deploy never waits for Git.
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

/// Immediate, awaited sync ("Sync now" button of the admin panel).
pub async fn sync_now(state: &AppState) -> SyncStatus {
    {
        let cfg = state.cfg.read().expect("lock config");
        if !cfg.git.enabled || cfg.git.remote.is_empty() {
            let mut st = status();
            st.last_error = Some("git sync disabled (enabled=false or empty remote)".to_string());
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
    /// Site namespace (owner's username, ADR-0009).
    pub user: String,
    pub environment: String,
    pub owner: Option<String>,
    pub archived_at: Option<i64>,
}

/// Archived site (page + metadata), read from the mirror's workdir.
/// MEDIUM-6: env and name are validated BEFORE any disk access (env must
/// be a known environment, name must follow the naming rules) —
/// otherwise `../` escaped the archive.
fn read_archived(cfg: &Config, env: &str, user: &str, name: &str) -> Result<(Option<String>, ArchivedSite)> {
    if !cfg.environments.contains_key(env) {
        return Err(anyhow!("unknown environment: {env}"));
    }
    crate::domain::validate_name(name)?;
    crate::domain::validate_name(user)?;
    let dir = cfg.git.resolved_workdir();
    let path = format!("{dir}/archive/{env}/{user}/{name}");
    if !std::path::Path::new(&path).is_dir() {
        return Err(anyhow!("site {user}/{name} not found in the archive"));
    }
    // Static: index.html ; app (ADR-0011): the sources folder.
    let html = std::fs::read_to_string(format!("{path}/index.html")).ok();
    let meta: Option<serde_json::Value> = std::fs::read_to_string(format!("{path}/meta.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let archived = ArchivedSite {
        name: name.to_string(),
        user: user.to_string(),
        environment: env.to_string(),
        owner: meta.as_ref().and_then(|m| m["owner"].as_str()).map(str::to_string),
        archived_at: meta.as_ref().and_then(|m| m["archived_at"].as_i64()),
    };
    Ok((html, archived))
}

/// All archived sites, all environments.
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
        let Ok(users) = std::fs::read_dir(env_entry.path()) else {
            continue;
        };
        for user_entry in users.flatten() {
            let Some(user) = user_entry.path().file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            let Ok(pages) = std::fs::read_dir(user_entry.path()) else {
                continue;
            };
            for page_entry in pages.flatten() {
                let Some(name) = page_entry.path().file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                    continue;
                };
                if page_entry.path().join("index.html").exists() {
                    if let Ok((_, archived)) = read_archived(cfg, &env, &user, &name) {
                        out.push(archived);
                    }
                }
            }
        }
    }
    out
}

/// Archive entry by (user, name), all environments mixed.
pub fn find_archived(cfg: &Config, user: &str, name: &str) -> Option<ArchivedSite> {
    if crate::domain::validate_name(name).is_err() || crate::domain::validate_name(user).is_err() {
        return None;
    }
    list_archive(cfg)
        .into_iter()
        .find(|a| a.name == name && a.user == user)
}

/// Restores an archived site: owner/admin, goes through the quota and admission
/// like a creation. Removes the archive entry if the deploy succeeds.
/// Collects the files of an app archive (recursive, relative paths),
/// excluding meta.json/archived.json (the archive's management entries).
fn collect_archived_files(
    dir: &std::path::Path,
    prefix: &str,
    out: &mut std::collections::BTreeMap<String, String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if prefix.is_empty() && (name == "meta.json" || name == "archived.json") {
            continue;
        }
        let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let path = e.path();
        if path.is_dir() {
            collect_archived_files(&path, &rel, out);
        } else if let Ok(content) = std::fs::read_to_string(&path) {
            out.insert(rel, content);
        }
    }
}

pub async fn restore_archived(
    state: &crate::store::AppState,
    identity: &crate::authx::Identity,
    env: &str,
    user: &str,
    name: &str,
) -> Result<crate::domain::SiteInfo> {
    let cfg = state.cfg.read().expect("lock config").clone();
    let (html, _archived) = read_archived(&cfg, env, user, name)?;
    if !identity.is_admin() && user != identity.name {
        return Err(anyhow!("access denied: archive belongs to another user"));
    }
    crate::domain::validate_name(name)?;
    // E7-S1a (ac289): restoring an archived site whose name ends in
    // `-pv`/`-lake` is REFUSED with a clear message AND a manual recovery
    // note — the suffixes are reserved for new names (the restore goes
    // through create_site, git.rs -> deploy.rs, whose validate_site_name
    // would refuse it anyway; the note is stated here where the archive
    // lives). The archive entry is left UNTOUCHED.
    if let Some(sfx) = crate::domain::RESERVED_SITE_SUFFIXES
        .iter()
        .find(|s| name.ends_with(**s))
    {
        return Err(anyhow!(
            "cannot restore '{name}': names ending in '{sfx}' are reserved (E7-S1a ac289) — the archive is untouched; recover the content manually by creating a new site under a non-reserved name and copying the archived files over"
        ));
    }
    crate::access::check_quota(&cfg, identity, crate::domain::KIND_STATIC).await?;
    // Archive metadata (grants, visibility): restored if present.
    let meta: Option<crate::providers::vps::VpsMeta> = std::fs::read_to_string(
        format!("{}/archive/{env}/{user}/{name}/meta.json", cfg.git.resolved_workdir()),
    )
    .ok()
    .and_then(|raw| serde_json::from_str(&raw).ok());
    // kind=app (ADR-0011): restore the archived SOURCES (whole folder
    // except meta.json/archived.json); the runtime rebuilds the
    // container. Static: index.html required.
    let is_app = meta.as_ref().and_then(|m| m.kind.as_deref()) == Some(crate::domain::KIND_APP);
    let files = if is_app {
        let dir = format!("{}/archive/{env}/{user}/{name}", cfg.git.resolved_workdir());
        let mut m = std::collections::BTreeMap::new();
        collect_archived_files(std::path::Path::new(&dir), "", &mut m);
        Some(m)
    } else {
        None
    };
    let kind = if is_app { Some(crate::domain::KIND_APP) } else { None };
    if !is_app {
        let page = html.as_deref().filter(|h| !h.is_empty());
        if page.is_none() {
            return Err(anyhow!("incomplete archive: no index.html"));
        }
    }
    let info = crate::deploy::create_site(
        &cfg,
        Some(env),
        user,
        name,
        Some(user),
        html.as_deref().unwrap_or(""),
        kind,
        files.as_ref(),
        meta.as_ref().map(|m| m.public),
        meta.as_ref().and_then(|m| m.icon.as_deref()),
        crate::storage::app_s3_env(state, user, name).await.as_deref(),
        meta.as_ref().and_then(|m| m.expose_mcp),
        meta.as_ref().and_then(|m| m.expose_api),
    )
    .await?;
    if let Some(m) = &meta {
        if !m.shares.is_empty() {
            let _ = crate::deploy::set_site_shares(&cfg, env, user, name, m.shares.clone()).await;
        }
    }
    // deploy succeeded: the archive entry is consumed
    let _ = std::fs::remove_dir_all(format!(
        "{}/archive/{env}/{user}/{name}",
        cfg.git.resolved_workdir()
    ));
    schedule_sync(state);
    Ok(info)
}

/// Definitive purge of an archive entry (owner/admin).
pub fn purge_archived(
    cfg: &Config,
    identity: &crate::authx::Identity,
    env: &str,
    user: &str,
    name: &str,
) -> Result<bool> {
    let (_, _archived) = read_archived(cfg, env, user, name)?;
    if !identity.is_admin() && user != identity.name {
        return Err(anyhow!("access denied: archive belongs to another user"));
    }
    let path = format!("{}/archive/{env}/{user}/{name}", cfg.git.resolved_workdir());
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
        // ext:: = arbitrary command execution by git (MEDIUM-8).
        assert!(validate_remote("ext::sh -c id").is_err());
        // Spaces / shell metacharacters.
        assert!(validate_remote("git@github.com:a b.git").is_err());
        assert!(validate_remote("git@github.com:a;id.git").is_err());
        // Unknown or empty scheme.
        assert!(validate_remote("ftp://example.com/x.git").is_err());
        assert!(validate_remote("/local/path.git").is_err());
        assert!(validate_remote("").is_err());
    }
}
