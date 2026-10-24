//! Adapter VPS : déploie les sites par SSH sur un serveur distant (nginx).
//! Le fichier index.html est poussé via stdin, aucune échappement nécessaire.

use anyhow::{anyhow, Context, Result};
use std::process::Stdio;
use tokio::process::Command;

use crate::config::Environment;

/// Exécute une commande SSH distante. `stdin` alimente le shell distant.
async fn run_ssh(env: &Environment, remote_cmd: &str, stdin: Option<&str>) -> Result<String> {
    let target = format!("{}@{}", env.user, env.host);
    let mut cmd = Command::new("ssh");
    cmd.arg("-o").arg("StrictHostKeyChecking=accept-new")
        .arg("-o").arg("BatchMode=yes")
        .arg("-o").arg("ConnectTimeout=10");
    if let Some(id) = &env.identity_file {
        cmd.arg("-i").arg(id);
    }
    cmd.arg(&target).arg(remote_cmd)
    .stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("lancement ssh vers {}", env.host))?;

    if let Some(html) = stdin {
        use tokio::io::AsyncWriteExt;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(html.as_bytes()).await?;
            pipe.shutdown().await?;
        }
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ssh {} : {} ({})", env.host, err.trim(), output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Crée un site : répertoire webroot/<name>/index.html + méta propriétaire.
pub async fn create_site(env: &Environment, name: &str, html: &str, owner: Option<&str>) -> Result<()> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let meta = match owner {
        Some(o) if o.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) => {
            format!("{{\"owner\":\"{o}\"}}")
        }
        _ => "{\"owner\":null}".to_string(),
    };
    let remote = format!("mkdir -p '{dir}' && printf '%s' '{meta}' > '{dir}/.on-internet.json' && cat > '{dir}/index.html'");
    run_ssh(env, &remote, Some(html)).await?;
    Ok(())
}

/// Propriétaire d'un site (None si la méta est absente).
pub async fn site_owner(env: &Environment, name: &str) -> Result<Option<String>> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!(
        "grep -o '\"owner\":\"[^\"]*\"' '{dir}/.on-internet.json' 2>/dev/null | head -1 | cut -d'\"' -f4"
    );
    let out = run_ssh(env, &remote, None).await?;
    let owner = out.trim();
    Ok(if owner.is_empty() { None } else { Some(owner.to_string()) })
}

/// Liste les sites du webroot avec leur propriétaire (méta .on-internet.json).
pub async fn list_sites(env: &Environment) -> Result<Vec<(String, Option<String>)>> {
    let root = env.webroot.trim_end_matches('/');
    let remote = format!(
        "if [ -d '{root}' ]; then for d in '{root}'/*/; do [ -d \"$d\" ] || continue; n=$(basename \"$d\"); o=$(grep -o '\"owner\":\"[^\"]*\"' \"$d/.on-internet.json\" 2>/dev/null | head -1 | cut -d'\"' -f4); echo \"$n|$o\"; done; fi"
    );
    let out = run_ssh(env, &remote, None).await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            let (name, owner) = l.split_once('|')?;
            Some((
                name.to_string(),
                if owner.is_empty() { None } else { Some(owner.to_string()) },
            ))
        })
        .collect())
}

/// Le site existe-t-il (index.html présent) ?
pub async fn site_exists(env: &Environment, name: &str) -> Result<bool> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!("test -f '{dir}/index.html'");
    match run_ssh(env, &remote, None).await {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Retourne le HTML courant d'un site (None si absent).
pub async fn get_site_html(env: &Environment, name: &str) -> Result<Option<String>> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!("cat '{dir}/index.html' 2>/dev/null");
    let out = run_ssh(env, &remote, None).await?;
    Ok(if out.is_empty() { None } else { Some(out) })
}

/// Met à jour le HTML d'un site (écrase le fichier, la méta owner est conservée).
pub async fn update_site(env: &Environment, name: &str, html: &str) -> Result<()> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!("cat > '{dir}/index.html'");
    run_ssh(env, &remote, Some(html)).await?;
    Ok(())
}

/// Supprime un site. Idempotent.
pub async fn delete_site(env: &Environment, name: &str) -> Result<()> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!("rm -rf '{dir}'");
    run_ssh(env, &remote, None).await?;
    Ok(())
}

/// Renomme un site (répertoire webroot). Erreur si la source est absente
/// ou si la destination existe déjà.
pub async fn rename_site(env: &Environment, from: &str, to: &str) -> Result<()> {
    let root = env.webroot.trim_end_matches('/');
    let from_dir = format!("{root}/{from}");
    let to_dir = format!("{root}/{to}");
    let remote = format!(
        "if [ ! -f '{from_dir}/index.html' ]; then echo \"site {from} introuvable\" >&2; exit 1; fi; \
         if [ -e '{to_dir}' ]; then echo \"le nom {to} existe déjà\" >&2; exit 1; fi; \
         mv '{from_dir}' '{to_dir}'"
    );
    run_ssh(env, &remote, None).await?;
    Ok(())
}
