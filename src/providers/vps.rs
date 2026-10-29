//! Adapter VPS : déploie les sites par SSH sur un serveur distant (nginx).
//! Le fichier index.html est poussé via stdin, aucune échappement nécessaire.
//!
//! Modèle v3 (ADR-0009) : chaque site vit dans le NAMESPACE de son
//! propriétaire — `webroot/<username>/<page>/`. Le sous-domaine est le
//! username, le premier segment du chemin est la page. Deux users peuvent
//! chacun avoir leur `portfolio`.

use anyhow::{anyhow, Context, Result};
use std::process::Stdio;
use tokio::process::Command;

use crate::store::Environment;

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

/// Échappe une valeur pour interpolation dans une commande shell distante
/// entre single quotes : `'` -> `'\''`. Toute valeur interpolée dans un
/// remote_cmd DOIT passer par ici.
pub(crate) fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Garde-fou : username et nom de page sont des labels DNS-1123, jamais
/// des chemins ni des chaînes shell. Appliqué en tête de CHAQUE fonction
/// publique du provider : le provider ne fait confiance à aucun appelant.
fn check_ns(user: &str, name: &str) -> Result<()> {
    crate::domain::validate_name(user)?;
    crate::domain::validate_name(name)
}

/// Chemin d'un site dans le namespace de son owner : webroot/<user>/<name>.
fn site_dir(env: &Environment, user: &str, name: &str) -> String {
    format!("{}/{user}/{name}", env.webroot.trim_end_matches('/'))
}

/// Chemin du namespace d'un user : webroot/<user>.
fn ns_dir(env: &Environment, user: &str) -> String {
    format!("{}/{user}", env.webroot.trim_end_matches('/'))
}

/// Méta d'un site (.on-internet.json) : propriétaire, visibilité, grants
/// (emails autorisés sur un site privé, ADR-0008) et style d'URL historique.
/// Lue et écrite comme JSON complet.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VpsMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    #[serde(default = "default_public")]
    pub public: bool,
    /// Emails grantés (accès à ce site privé). Match case-insensitive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<String>,
    /// Style d'URL historique (v2) — obsolète en v3 (namespace user),
    /// conservé pour compat méta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_style: Option<String>,
    /// Kind d'artefact (ADR-0011) : static (défaut) ou app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Partages en attente de consommation : email -> nonce (ADR-0008).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub pending_shares: std::collections::BTreeMap<String, String>,
}

fn default_public() -> bool {
    true
}

/// Crée un site : webroot/<user>/<name>/index.html + méta complète.
/// Refuse si le site existe déjà (jamais d'écrasement inter-utilisateur).
pub async fn create_site(
    env: &Environment,
    user: &str,
    name: &str,
    html: &str,
    owner: Option<&str>,
    public: bool,
) -> Result<()> {
    check_ns(user, name)?;
    let d = shq(&site_dir(env, user, name));
    let meta = VpsMeta {
        owner: owner
            .filter(|o| o.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
            .map(str::to_string),
        created_at: Some(crate::authx::now_epoch()),
        public,
        ..Default::default()
    };
    let json = serde_json::to_string(&meta)?;
    let remote = format!(
        "if [ -e {d}/index.html ]; then echo \"existe déjà\" >&2; exit 1; fi; mkdir -p {d} && printf '%s' {m} > {d}/.on-internet.json && cat > {d}/index.html",
        m = shq(&json)
    );
    run_ssh(env, &remote, Some(html)).await?;
    Ok(())
}

/// Écrit la méta complète d'un site (JSON généré côté serveur, échappé).
/// Read-modify-write : les appelants lisent via site_meta, modifient,
/// réécrivent — chaque champ (owner, shares…) est conservé.
pub async fn write_meta(env: &Environment, user: &str, name: &str, meta: &VpsMeta) -> Result<()> {
    check_ns(user, name)?;
    let d = shq(&site_dir(env, user, name));
    let json = serde_json::to_string(meta)?;
    let remote = format!(
        "if [ ! -f {d}/index.html ]; then echo \"site {name} introuvable\" >&2; exit 1; fi; printf '%s' {m} > {d}/.on-internet.json",
        m = shq(&json)
    );
    run_ssh(env, &remote, None).await?;
    Ok(())
}

/// Méta d'un site (None si la méta ou le site est absent).
pub async fn site_meta(env: &Environment, user: &str, name: &str) -> Result<Option<VpsMeta>> {
    check_ns(user, name)?;
    let d = shq(&site_dir(env, user, name));
    let remote = format!("if [ ! -f {d}/.on-internet.json ]; then exit 3; fi; cat {d}/.on-internet.json");
    let out = match run_ssh(env, &remote, None).await {
        Ok(out) => out,
        // exit 3 : pas de méta (site absent ou pré-ownership) -> None.
        Err(e) if e.to_string().contains("exit status: 3") => return Ok(None),
        Err(e) => return Err(e),
    };
    if out.trim().is_empty() {
        return Ok(None);
    }
    // JSON illisible -> Err : fail-closed en amont (un site privé dont la
    // méta est corrompue ne devient jamais public par défaut).
    let meta: VpsMeta =
        serde_json::from_str(out.trim()).map_err(|e| anyhow!("méta illisible: {e}"))?;
    Ok(Some(meta))
}

/// Change la visibilité d'un site (read-modify-write : owner, shares
/// sont conservés).
pub async fn set_public(env: &Environment, user: &str, name: &str, public: bool) -> Result<()> {
    check_ns(user, name)?;
    let mut meta = site_meta(env, user, name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    meta.public = public;
    write_meta(env, user, name, &meta).await
}

/// Métriques de la machine hôte (CPU, RAM, disque du webroot, load).
pub async fn host_metrics(env: &Environment) -> Result<(String, String, String, String, String)> {
    let root = shq(env.webroot.trim_end_matches('/'));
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

/// Activité par site : dernier accès (epoch) + requêtes du jour, lues dans
/// les logs nginx. v3 : les fichiers sont nommés <user>.<page>.access.log
/// (le « . » n'existe ni dans les usernames ni dans les noms de pages —
/// le nom composite est non ambigu).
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

/// Site listé depuis le webroot : namespace user + page + méta extraite.
#[derive(Debug, Clone)]
pub struct VpsSite {
    /// Namespace (username du propriétaire).
    pub user: String,
    pub name: String,
    pub owner: Option<String>,
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Liste les sites de tous les namespaces (2 niveaux : user puis page),
/// avec leur méta (owner, created_at, public).
pub async fn list_sites(env: &Environment) -> Result<Vec<VpsSite>> {
    let root = shq(env.webroot.trim_end_matches('/'));
    let remote = format!(
        "if [ -d {root} ]; then for ud in '{root}'/*/; do [ -d \"$ud\" ] || continue; u=$(basename \"$ud\"); for d in \"$ud\"*/; do [ -d \"$d\" ] || continue; n=$(basename \"$d\"); [ -f \"$d/index.html\" ] || continue; o=$(grep -o '\"owner\":\"[^\"]*\"' \"$d/.on-internet.json\" 2>/dev/null | head -1 | cut -d'\"' -f4); c=$(grep -o '\"created_at\":[0-9]*' \"$d/.on-internet.json\" 2>/dev/null | head -1 | cut -d: -f2); p=$(grep -c '\"public\":false' \"$d/.on-internet.json\" 2>/dev/null || true); echo \"$u|$n|$o|$c|$p\"; done; done; fi"
    );
    let out = run_ssh(env, &remote, None).await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            let mut it = l.splitn(5, '|');
            let user = it.next()?.to_string();
            let name = it.next()?.to_string();
            if user.is_empty() || name.is_empty() {
                return None;
            }
            let owner = it.next().filter(|s| !s.is_empty()).map(|s| s.to_string());
            let created_at = it.next().and_then(|s| s.parse::<i64>().ok());
            let private = it.next().map(|p| p.trim().parse::<u32>().unwrap_or(0) > 0).unwrap_or(false);
            Some(VpsSite { user, name, owner, created_at, public: !private })
        })
        .collect())
}

/// Le site existe-t-il (index.html présent) ?
pub async fn site_exists(env: &Environment, user: &str, name: &str) -> Result<bool> {
    check_ns(user, name)?;
    let dir = site_dir(env, user, name);
    let remote = format!("test -f {}/index.html", shq(&dir));
    match run_ssh(env, &remote, None).await {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Retourne le HTML courant d'un site (None si absent).
pub async fn get_site_html(env: &Environment, user: &str, name: &str) -> Result<Option<String>> {
    check_ns(user, name)?;
    let dir = site_dir(env, user, name);
    let remote = format!("cat {}/index.html 2>/dev/null", shq(&dir));
    let out = run_ssh(env, &remote, None).await?;
    Ok(if out.is_empty() { None } else { Some(out) })
}

/// Met à jour le HTML d'un site (écrase le fichier, la méta est conservée).
pub async fn update_site(env: &Environment, user: &str, name: &str, html: &str) -> Result<()> {
    check_ns(user, name)?;
    let dir = site_dir(env, user, name);
    let remote = format!("cat > {}/index.html", shq(&dir));
    run_ssh(env, &remote, Some(html)).await?;
    Ok(())
}

/// Supprime un site. Idempotent.
pub async fn delete_site(env: &Environment, user: &str, name: &str) -> Result<()> {
    check_ns(user, name)?;
    let dir = site_dir(env, user, name);
    let remote = format!("rm -rf {}", shq(&dir));
    run_ssh(env, &remote, None).await?;
    Ok(())
}

/// Renomme une page DANS le namespace de son user. Erreur si la source
/// est absente ou si la destination existe déjà.
pub async fn rename_site(env: &Environment, user: &str, from: &str, to: &str) -> Result<()> {
    check_ns(user, from)?;
    check_ns(user, to)?;
    let from_dir = site_dir(env, user, from);
    let to_dir = site_dir(env, user, to);
    let remote = format!(
        "if [ ! -f {f}/index.html ]; then echo \"site {from} introuvable\" >&2; exit 1; fi; \
         if [ -e {t} ]; then echo \"le nom {to} existe déjà\" >&2; exit 1; fi; \
         mv {f} {t}",
        f = shq(&from_dir),
        t = shq(&to_dir)
    );
    run_ssh(env, &remote, None).await?;
    Ok(())
}

/// Ancien username : charset relâché (les comptes legacy peuvent avoir
/// des majuscules) mais SÉCURISÉ comme segment de chemin : pas de / ni
/// de .. — le nom vient potentiellement d'une requête admin.
pub(crate) fn validate_ns_legacy(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 60
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(anyhow!("nom de namespace invalide: {name}"))
    }
}

/// Préfiltre « shared with me » : pages dont la méta mentionne un email
/// (shares[] ou pending_shares — les faux positifs pending sont filtrés
/// par la relecture de la méta côté appelant). Un seul round-trip SSH.
pub async fn metas_mentioning_email(
    env: &Environment,
    email: &str,
) -> Result<Vec<(String, String)>> {
    if !crate::authx::validate_email(email) {
        return Ok(Vec::new());
    }
    let root = shq(env.webroot.trim_end_matches('/'));
    let needle = shq(&format!("\"{email}\""));
    let remote = format!(
        "grep -rlF {needle} --include=.on-internet.json {root} 2>/dev/null || true"
    );
    let out = run_ssh(env, &remote, None).await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            // <root>/<user>/<page>/.on-internet.json
            let rel = l.trim().strip_prefix(env.webroot.trim_end_matches('/'))?.strip_prefix('/')?;
            let mut it = rel.split('/');
            let user = it.next()?.to_string();
            let page = it.next()?.to_string();
            crate::domain::validate_name(&user).ok()?;
            crate::domain::validate_name(&page).ok()?;
            Some((user, page))
        })
        .collect())
}

/// Renomme le NAMESPACE entier d'un user (username éditable, ADR-0009) :
/// déplace webroot/<old> vers webroot/<new> et met à jour le champ owner
/// de chaque méta. Les pages bougent avec, leurs URLs changent.
///
/// La cible peut déjà exister SANS erreur : cas d'une migration manuelle
/// (pages déjà déplacées sous webroot/<new> alors que l'ancien namespace
/// n'a jamais eu de répertoire). L'erreur ne vaut que pour un VRAI
/// conflit : les deux répertoires existent.
pub async fn rename_namespace(env: &Environment, old: &str, new: &str) -> Result<()> {
    validate_ns_legacy(old)?;
    crate::domain::validate_name(new)?;
    let old_dir = ns_dir(env, old);
    let new_dir = ns_dir(env, new);
    if old == new {
        return Ok(());
    }
    let remote = format!(
        "if [ -d {o} ] && [ -e {t} ]; then echo \"le namespace {new} existe déjà\" >&2; exit 1; fi; \
         if [ -d {o} ] && [ ! -e {t} ]; then mv {o} {t}; fi",
        o = shq(&old_dir),
        t = shq(&new_dir),
    );
    run_ssh(env, &remote, None).await?;
    // Métas : owner = nouveau username (l'accès owner en dépend).
    for site in list_sites(env).await? {
        if site.user != new {
            continue;
        }
        if let Some(mut meta) = site_meta(env, new, &site.name).await? {
            meta.owner = Some(new.to_string());
            write_meta(env, new, &site.name, &meta).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shq_single_quotes_safely() {
        assert_eq!(shq("plain"), "'plain'");
        // La séquence classique d'échappement : ' -> '\''
        assert_eq!(shq("a'b"), "'a'\\''b'");
        assert_eq!(shq("'); rm -rf /; '"), "''\\''); rm -rf /; '\\'''");
        // Invariant : le résultat est un seul mot shell entre single quotes,
        // qui se re-évalue exactement en l'entrée (vérifié via sh -c printf).
        for input in ["", "'", "''", "a'b'c", "$(id)", "`id`", "x; y", "\n", "a\"b"] {
            let q = shq(input);
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf %s {q}"))
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(String::from_utf8_lossy(&out.stdout), input, "round-trip shell pour {input:?}");
        }
    }

    #[test]
    fn check_ns_accepts_labels_only() {
        assert!(check_ns("clement", "anniversaire").is_ok());
        assert!(check_ns("mar-ortiz", "a1-b2").is_ok());
        // Injection shell / traversal / espaces / namespaces invalides : refusés.
        assert!(check_ns("a'; id", "x").is_err());
        assert!(check_ns("x", "a'; id #").is_err());
        assert!(check_ns("../etc", "x").is_err());
        assert!(check_ns("x", "../etc").is_err());
        assert!(check_ns("a b", "x").is_err());
        assert!(check_ns("A", "x").is_err());
        assert!(check_ns("x", "A").is_err());
        assert!(check_ns("", "x").is_err());
        assert!(check_ns(&"a".repeat(41), "x").is_err());
    }
}
