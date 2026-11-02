//! Sous-commande CLI : `on-internet apply -f sites.yaml [--dry-run] [--prune]`
//! Converge l'état réel vers le manifest (pattern Terraform : plan puis apply).

use anyhow::{anyhow, Context, Result};

use crate::store::Config;
use crate::deploy;
use crate::manifest::{Manifest, ResolvedSite};

pub struct ApplyOptions {
    pub file: String,
    pub dry_run: bool,
    pub prune: bool,
}

pub fn parse_args(args: &[String]) -> Result<ApplyOptions> {
    let mut file: Option<String> = None;
    let mut dry_run = false;
    let mut prune = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-f" | "--file" => {
                file = Some(it.next().ok_or_else(|| anyhow!("{arg} exige un chemin"))?.clone())
            }
            "--dry-run" => dry_run = true,
            "--prune" => prune = true,
            other => return Err(anyhow!("option inconnue: {other}")),
        }
    }
    Ok(ApplyOptions {
        file: file.ok_or_else(|| anyhow!("usage: on-internet apply -f <sites.yaml> [--dry-run] [--prune]"))?,
        dry_run,
        prune,
    })
}

/// Diff entre manifest (désiré) et réel, puis convergence.
pub async fn apply(opts: &ApplyOptions) -> Result<()> {
    let (cfg, _config_path) = Config::load()?;
    let (_manifest, desired) = Manifest::load(&opts.file, &cfg.default_environment)?;

    // Environments touchés par le manifest (le prune se limite à ceux-là).
    let touched_envs: Vec<String> = {
        let mut v: Vec<String> = desired.iter().map(|s| s.environment.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    for env_name in &touched_envs {
        if !cfg.environments.contains_key(env_name) {
            return Err(anyhow!("environnement inconnu dans le manifest: {env_name}"));
        }
    }

    let actual = deploy::list_sites(&cfg).await?;
    let actual_in_envs: Vec<(String, String, String)> = actual
        .iter()
        .filter(|s| touched_envs.contains(&s.environment))
        .map(|s| (s.environment.clone(), s.user.clone(), s.name.clone()))
        .collect();

    let desired_keys: Vec<(String, String, String)> = desired
        .iter()
        .map(|s| (s.environment.clone(), s.user.clone(), s.name.clone()))
        .collect();

    // ---- Plan ----
    let mut to_create: Vec<&ResolvedSite> = Vec::new();
    let mut to_update: Vec<&ResolvedSite> = Vec::new();
    let mut unchanged = 0usize;
    for site in &desired {
        let key = (site.environment.clone(), site.user.clone(), site.name.clone());
        if !actual_in_envs.contains(&key) {
            to_create.push(site);
            continue;
        }
        let current = deploy::get_site_html(&cfg, &site.environment, &site.user, &site.name)
            .await
            .with_context(|| format!("lecture du site {}/{}", site.environment, site.name))?;
        if current.as_deref() == Some(site.html.as_str()) {
            unchanged += 1;
        } else {
            to_update.push(site);
        }
    }
    let to_delete: Vec<(String, String, String)> = actual_in_envs
        .iter()
        .filter(|k| !desired_keys.contains(k))
        .cloned()
        .collect();

    println!("Manifest: {} site(s) désiré(s) sur {} environnement(s)", desired.len(), touched_envs.len());
    for site in &to_create {
        println!("  + create  {}/{}/{}", site.environment, site.user, site.name);
    }
    for site in &to_update {
        println!("  ~ update  {}/{}/{}", site.environment, site.user, site.name);
    }
    println!("  = unchanged: {unchanged}");
    if !to_delete.is_empty() {
        if opts.prune {
            for (env, user, name) in &to_delete {
                println!("  - delete  {env}/{user}/{name} (prune)");
            }
        } else {
            println!("  ! {} site(s) orphelin(s) — ignoré(s) (--prune pour supprimer)", to_delete.len());
        }
    }

    if opts.dry_run {
        println!("--dry-run : aucun changement appliqué.");
        return Ok(());
    }

    // ---- Apply ----
    for site in &to_create {
        deploy::create_site(&cfg, Some(&site.environment), &site.user, &site.name, Some(&site.user), &site.html, None, None, site.public, None, None, None, None)
            .await
            .with_context(|| format!("create {}/{}", site.environment, site.name))?;
        if site.public == Some(false) {
            deploy::set_site_visibility(&cfg, Some(&site.environment), &site.user, &site.name, false)
                .await
                .with_context(|| format!("visibility {}/{}", site.environment, site.name))?;
        }
        println!("ok + {}/{}", site.environment, site.name);
    }
    for site in &to_update {
        deploy::update_site(&cfg, Some(&site.environment), &site.user, &site.name, &site.html, None, None, false, None, false, None, None)
            .await
            .with_context(|| format!("update {}/{}", site.environment, site.name))?;
        println!("ok ~ {}/{}", site.environment, site.name);
    }
    if opts.prune {
        for (env, user, name) in &to_delete {
            deploy::delete_site(&cfg, Some(env.as_str()), user, name)
                .await
                .with_context(|| format!("delete {env}/{user}/{name}"))?;
            println!("ok - {env}/{user}/{name}");
        }
    }

    println!(
        "Apply terminé : {} créé(s), {} mis à jour, {} inchangé(s), {} supprimé(s).",
        to_create.len(),
        to_update.len(),
        unchanged,
        if opts.prune { to_delete.len() } else { 0 }
    );
    Ok(())
}
