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

/// Méta d'un site (.on-internet.json) : propriétaire, date de création,
/// visibilité (public = servi à tout le monde, privé = owner/admin uniquement).
#[derive(Debug, Clone)]
pub struct VpsMeta {
    pub owner: Option<String>,
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Site tel que listé sur un VPS.
#[derive(Debug, Clone)]
pub struct VpsSite {
    pub name: String,
    pub owner: Option<String>,
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Crée un site : répertoire webroot/<name>/index.html + méta complète.
pub async fn create_site(env: &Environment, name: &str, html: &str, owner: Option<&str>) -> Result<()> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let owner = match owner {
        Some(o) if o.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) => {
            format!("\"{}\"", o)
        }
        _ => "null".to_string(),
    };
    let meta = format!(
        "{{\"owner\":{owner},\"created_at\":{},\"public\":true}}",
        crate::auth::now_epoch()
    );
    let remote = format!("mkdir -p '{dir}' && printf '%s' '{meta}' > '{dir}/.on-internet.json' && cat > '{dir}/index.html'");
    run_ssh(env, &remote, Some(html)).await?;
    Ok(())
}

/// Méta d'un site (None si la méta ou le site est absent).
pub async fn site_meta(env: &Environment, name: &str) -> Result<Option<VpsMeta>> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let remote = format!(
        "if [ ! -f '{dir}/.on-internet.json' ]; then exit 3; fi; o=$(grep -o '\"owner\":\"[^\"]*\"' '{dir}/.on-internet.json' | head -1 | cut -d'\"' -f4); c=$(grep -o '\"created_at\":[0-9]*' '{dir}/.on-internet.json' | head -1 | cut -d: -f2); p=$(grep -c '\"public\":false' '{dir}/.on-internet.json' || true); echo \"$o|$c|$p\""
    );
    let out = match run_ssh(env, &remote, None).await {
        Ok(out) => out,
        // exit 3 : pas de méta (site absent ou pré-ownership) -> None.
        Err(e) if e.to_string().contains("exit status: 3") => return Ok(None),
        Err(e) => return Err(e),
    };
    let line = out.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let mut it = line.splitn(3, '|');
    let owner = it.next().filter(|s| !s.is_empty()).map(|s| s.to_string());
    let created_at = it.next().and_then(|s| s.parse::<i64>().ok());
    let private = it.next().map(|p| p.trim().parse::<u32>().unwrap_or(0) > 0).unwrap_or(false);
    Ok(Some(VpsMeta { owner, created_at, public: !private }))
}

/// Change la visibilité d'un site en réécrivant sa méta (champs conservés).
pub async fn set_public(env: &Environment, name: &str, public: bool) -> Result<()> {
    let dir = format!("{}/{name}", env.webroot.trim_end_matches('/'));
    let m = format!("{dir}/.on-internet.json");
    let vis = if public { "true" } else { "false" };
    let remote = format!(
        "if [ ! -f '{m}' ]; then echo \"site {name} introuvable\" >&2; exit 1; fi; o=$(grep -o '\"owner\":\"[^\"]*\"' '{m}' | head -1 | cut -d'\"' -f4); c=$(grep -o '\"created_at\":[0-9]*' '{m}' | head -1 | cut -d: -f2); ow=null; [ -n \"$o\" ] && ow=\"\\\"$o\\\"\"; cw=null; [ -n \"$c\" ] && cw=$c; printf '{{\"owner\":%s,\"created_at\":%s,\"public\":{vis}}}' \"$ow\" \"$cw\" > '{m}'"
    );
    run_ssh(env, &remote, None).await?;
    Ok(())
}

/// Métriques de la machine hôte (CPU, RAM, disque du webroot, load).
pub async fn host_metrics(env: &Environment) -> Result<(String, String, String, String, String)> {
    let root = env.webroot.trim_end_matches('/');
    let remote = format!(
        "echo \"$(nproc)|$(awk '/MemTotal/{{print $2}}' /proc/meminfo)|$(awk '/MemAvailable/{{print $2}}' /proc/meminfo)|$(df -k '{root}' | tail -1 | awk '{{print $2\"/\"$3}}')|$(cut -d' ' -f1 /proc/loadavg)\""
    );
    let out = run_ssh(env, &remote, None).await?;
    let parts: Vec<&str> = out.trim().split('|').collect();
    if parts.len() != 5 {
        return Err(anyhow!("métriques host illisibles"));
    }
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
        parts[3].to_string(),
        parts[4].to_string(),
    ))
}

/// Activité par site : dernier accès (epoch) + requêtes du jour,
/// lues dans les logs nginx par sous-domaine.
pub async fn site_activity(env: &Environment) -> Result<Vec<(String, Option<i64>, i64)>> {
    let remote = r#"for f in /var/log/nginx/sites/*.access.log; do [ -f "$f" ] || continue; n=$(basename "$f" .access.log); t=$(tail -1 "$f" | awk '{gsub(/^\[/,"",$4); print $4}'); dd=${t%%/*}; mon=${t#*/}; mon=${mon%%/*}; ymd=${t##*/}; y=${ymd%%:*}; hm=${ymd#*:}; mm=$(echo "$mon" | sed 's/Jan/01/;s/Feb/02/;s/Mar/03/;s/Apr/04/;s/May/05/;s/Jun/06/;s/Jul/07/;s/Aug/08/;s/Sep/09/;s/Oct/10/;s/Nov/11/;s/Dec/12/'); e=$(date -d "$y-$mm-$dd $hm" +%s 2>/dev/null || echo 0); h=$(grep -c "$(date +%d/%b/%Y)" "$f" 2>/dev/null || true); echo "$n|$e|$h"; done"#;
    let out = run_ssh(env, &remote, None).await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            let mut it = l.splitn(3, '|');
            let name = it.next()?.to_string();
            let last = it.next().and_then(|s| s.parse::<i64>().ok()).filter(|v| *v > 0);
            let hits = it.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            Some((name, last, hits))
        })
        .collect())
}

/// Liste les sites du webroot avec leur méta (owner, created_at, public).
pub async fn list_sites(env: &Environment) -> Result<Vec<VpsSite>> {
    let root = env.webroot.trim_end_matches('/');
    let remote = format!(
        "if [ -d '{root}' ]; then for d in '{root}'/*/; do [ -d \"$d\" ] || continue; n=$(basename \"$d\"); o=$(grep -o '\"owner\":\"[^\"]*\"' \"$d/.on-internet.json\" 2>/dev/null | head -1 | cut -d'\"' -f4); c=$(grep -o '\"created_at\":[0-9]*' \"$d/.on-internet.json\" 2>/dev/null | head -1 | cut -d: -f2); p=$(grep -c '\"public\":false' \"$d/.on-internet.json\" 2>/dev/null || true); echo \"$n|$o|$c|$p\"; done; fi"
    );
    let out = run_ssh(env, &remote, None).await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            let mut it = l.splitn(4, '|');
            let name = it.next()?.to_string();
            if name.is_empty() {
                return None;
            }
            let owner = it.next().filter(|s| !s.is_empty()).map(|s| s.to_string());
            let created_at = it.next().and_then(|s| s.parse::<i64>().ok());
            let private = it.next().map(|p| p.trim().parse::<u32>().unwrap_or(0) > 0).unwrap_or(false);
            Some(VpsSite { name, owner, created_at, public: !private })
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
