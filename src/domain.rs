//! Modèles du domaine, partagés par les providers (k8s, vps), l'orchestrateur
//! (deploy), les règles d'accès (access), l'API et le MCP. Ce module ne dépend
//! d'aucune infrastructure : c'est la frontière entre le cœur et les adapters.

use anyhow::{anyhow, Result};
use serde::Serialize;

/// Kinds d'artefacts (ADR-0011) : `static` = page HTML servie par nginx,
/// `app` = dossier projet (front + back + Dockerfile) buildé et wrappé en
/// conteneur podman — runtime pas encore implémenté, le contrat d'API est
/// posé (phase 1).
pub const KIND_STATIC: &str = "static";
pub const KIND_APP: &str = "app";

/// Limites du dossier projet d'une app (contrat v1, bornes prudentes).
pub const MAX_PROJECT_FILES: usize = 200;
pub const MAX_PROJECT_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Valide le dossier projet d'une app (ADR-0011) AVANT toute exécution :
/// un Dockerfile à la racine, des chemins relatifs sûrs (pas de traversal,
/// pas de chemin absolu), des tailles bornées. Le contrat est figé dès la
/// phase 1 pour que les agents ne bâtissent pas sur un format qui change.
pub fn validate_project_files(files: &std::collections::BTreeMap<String, String>) -> Result<()> {
    if files.is_empty() {
        return Err(anyhow!("dossier projet vide : kind=app exige des fichiers"));
    }
    if !files.contains_key("Dockerfile") {
        return Err(anyhow!(
            "dossier projet invalide : un Dockerfile est requis à la racine (l'image est buildée par la plateforme)"
        ));
    }
    if files.len() > MAX_PROJECT_FILES {
        return Err(anyhow!(
            "dossier projet : trop de fichiers : {} (max {MAX_PROJECT_FILES})",
            files.len()
        ));
    }
    let mut total = 0usize;
    for (path, content) in files {
        if path.len() > 128 {
            return Err(anyhow!("dossier projet : chemin trop long : {path}"));
        }
        // Chemins relatifs uniquement : charset sûr, pas de traversal, pas
        // de composant vide ou caché qui sortirait du dossier.
        if path.is_empty()
            || path.starts_with('/')
            || path.contains("..")
            || path.contains('\\')
            || path.contains('\0')
            || path.split('/').any(|seg| seg.is_empty() || seg == ".")
            || !path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-/@".contains(c))
            || path.split('/').count() > 8
        {
            return Err(anyhow!("dossier projet : chemin invalide : {path}"));
        }
        total += content.len();
    }
    if total > MAX_PROJECT_TOTAL_BYTES {
        return Err(anyhow!(
            "dossier projet : trop volumineux : {total} octets (max {MAX_PROJECT_TOTAL_BYTES})"
        ));
    }
    Ok(())
}

/// Site déployé, tel que listé par un provider.
#[derive(Debug, Serialize)]
pub struct SiteInfo {
    pub name: String,
    /// Namespace du site (username du propriétaire, ADR-0009) —
    /// https://<user>.<domain>/<name>/.
    pub user: String,
    pub url: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Visibilité : false = réservé au owner/admin (non appliqué sur k8s).
    pub public: bool,
    /// Kind d'artefact (ADR-0011) : static (défaut) ou app.
    #[serde(skip_serializing_if = "is_static_kind")]
    pub kind: String,
    /// App : endpoints exposés (ADR-0013) — mcp = /<site>/mcp, api = routes sous le préfixe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_mcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_api: Option<bool>,
    /// App : un slot preview tourne sur /<name>-pv/.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preview: bool,
    /// Empreinte disque (octets, approx KiB) : page pour un statique,
    /// sources + méta pour une app. None = inconnu (k8s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Uniquement dans /sites/shared (ADR-0013) : canaux grantés à
    /// l'utilisateur courant pour ce site (ui/api/mcp). None ailleurs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<Vec<String>>,
}

fn is_static_kind(k: &str) -> bool {
    k == KIND_STATIC
}

/// Statut détaillé d'un site (répliques pour kubernetes).
#[derive(Debug, Serialize)]
pub struct SiteStatus {
    pub name: String,
    /// Namespace du site (username du propriétaire).
    pub user: String,
    pub url: String,
    pub environment: String,
    pub ready_replicas: i32,
    pub replicas: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Métriques de capacité d'un hôte — polymorphes par type d'environnement :
/// `data` contient les champs propres au provider (vps : cpu/mem/disk/load ;
/// kubernetes : à venir — nodes, pods, capacité du cluster).
#[derive(Debug, Serialize)]
pub struct HostMetrics {
    pub environment: String,
    pub env_type: String,
    pub data: serde_json::Value,
}

/// Activité d'un site (dernier accès, visites du jour).
#[derive(Debug, Serialize)]
pub struct SiteActivity {
    pub name: String,
    /// Namespace du site (username du propriétaire).
    pub user: String,
    pub environment: String,
    pub last_access: Option<i64>,
    pub hits_today: i64,
}

/// Namespaces réservés : ce sont des vhosts dédiés (panel admin sur
/// admin.<domaine>, API sur api.<domaine>, apex www), un user ne peut pas
/// les prendre — sinon son "page user" écraserait le panel admin.
/// Site names that collide with backend path prefixes on user subdomains
/// (ADR-0020): nginx proxies these prefixes to the API, so a hosted site
/// with such a name would be unreachable — refused up front.
pub const RESERVED_SITE_PREFIXES: &[&str] = &[
    "auth", "api", "admin", "users", "sites", "archive", "share", "share-access",
    "buckets", "home", "panel", "oauth", "mcp", "metrics", "healthz", "i18n-a",
    "i18n-b", "i18n-c", "favicon", "well-known",
];

/// Full validation for a site name: DNS form + no reserved prefix.
pub fn validate_site_name(name: &str) -> Result<()> {
    validate_name(name)?;
    if RESERVED_SITE_PREFIXES.contains(&name) {
        anyhow::bail!("site name is reserved by the platform");
    }
    Ok(())
}

/// Why a site rename failed (BUG-101): callers map the variant, not the text.
#[derive(Debug)]
pub enum RenameError {
    Taken,
    Missing,
    Invalid(String),
    /// Partly done or unknown; the message says where things stand.
    State(String),
    Other(anyhow::Error),
}

impl std::fmt::Display for RenameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Taken => f.write_str("a site with this name already exists"),
            Self::Missing => f.write_str("site not found"),
            Self::Invalid(m) | Self::State(m) => f.write_str(m),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<anyhow::Error> for RenameError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

pub const RESERVED_NAMESPACES: &[&str] = &["admin", "api", "www"];

/// Valide un USERNAME (namespace) : DNS-1123 + non réservé.
pub fn validate_username(name: &str) -> Result<()> {
    validate_name(name)?;
    if RESERVED_NAMESPACES.contains(&name) {
        return Err(anyhow!("nom réservé : {name} est un hôte de la plateforme (admin/api/www)"));
    }
    Ok(())
}

/// Valide un nom de site (DNS-1123 : minuscules, chiffres, tirets).
pub fn validate_name(name: &str) -> Result<()> {
    let ok_len = (1..=40).contains(&name.len());
    let ok_chars = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let ok_edges = name
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false);
    if ok_len && ok_chars && ok_edges {
        Ok(())
    } else {
        Err(anyhow!(
            "nom invalide : minuscules/chiffres/tirets, 1-40 caractères, bornes alphanumériques"
        ))
    }
}

/// #36 — Redaction des secrets évidents dans une source avant de la
/// renvoyer à un agent (get_site_files). Sans regex (pas de dépendance) :
/// ligne par ligne pour les `clé: valeur`, balayage pour les blocs PEM et
/// les clés AWS. Conservateur : ne touche qu'aux valeurs longues (>= 8) de
/// clés bien connues — un faux positif ne casse que l'affichage, jamais
/// le code déployé (la redaction ne s'applique qu'à la LECTURE).
pub fn redact_secrets_in_source(path: &str, content: &str) -> (String, Vec<String>) {
    const KEYWORDS: [&str; 10] = [
        "api_key", "apikey", "api-key", "secret", "secret_key", "password", "passwd", "token",
        "access_key", "private_key",
    ];
    let mut warnings: Vec<String> = Vec::new();
    let mut out = String::with_capacity(content.len());
    let mut in_pem = false;
    for line in content.lines() {
        let low = line.to_lowercase();
        // Blocs PEM : on masque tout entre BEGIN et END inclus.
        if low.contains("-----begin") && low.contains("private key-----") {
            in_pem = true;
            warnings.push(format!("{path}: bloc de clé privée redacté"));
        }
        if in_pem {
            out.push_str(&"*".repeat(line.chars().count()));
            out.push('\n');
            if low.contains("-----end") {
                in_pem = false;
            }
            continue;
        }
        // Lignes `clé: valeur` / `clé = valeur` avec une clé connue.
        let redacted = if let Some((key, value)) = line
            .split_once([':', '='])
            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().trim_matches(['"', '\''])))
        {
            if KEYWORDS.iter().any(|kw| key.contains(kw)) && value.len() >= 8 {
                warnings.push(format!("{path}: valeur de « {} » redactée", key));
                line.replacen(value, "***REDACTED***", 1)
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };
        out.push_str(&redacted);
        out.push('\n');
    }
    // Clés AWS style AKIA[0-9A-Z]{16} n'importe où dans le texte.
    // Deux passes : on collecte les plages d'abord (le balayage emprunte
    // la chaîne, on ne peut pas la modifier en même temps).
    let bytes = out.as_bytes();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            ranges.push((i, i + 20));
            i += 20;
        } else {
            i += 1;
        }
    }
    if !ranges.is_empty() {
        warnings.push(format!("{path}: {} clé(s) AWS (AKIA...) redactée(s)", ranges.len()));
        for (start, end) in ranges.into_iter().rev() {
            out.replace_range(start..end, "***REDACTED***");
        }
    }
    // On rend le contenu sans le newline final ajouté en trop si vide.
    let out = out.strip_suffix('\n').map(|s| s.to_string()).unwrap_or(out);
    (out, warnings)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reserved_site_prefixes_rejected() {
        for name in ["auth", "api", "home", "panel", "share", "sites", "archive", "buckets", "mcp", "oauth", "admin", "users", "favicon"] {
            assert!(crate::domain::validate_site_name(name).is_err(), "{name} must be reserved");
        }
        for name in ["todo", "portfolio", "a", "about", "my-auth-page"] {
            assert!(crate::domain::validate_site_name(name).is_ok(), "{name} must be allowed");
        }
    }

    fn reserved_usernames_rejected() {
        for bad in ["admin", "api", "www"] {
            assert!(super::validate_username(bad).is_err(), "{bad} doit être réservé");
        }
        assert!(super::validate_username("clement").is_ok());
        assert!(super::validate_username("mon-site").is_ok());
    }

    #[test]
    fn validate_name_rules() {
        assert!(crate::domain::validate_name("site").is_ok());
        assert!(crate::domain::validate_name("a-b-c-1").is_ok());
        assert!(crate::domain::validate_name("a").is_ok());
        assert!(crate::domain::validate_name("../etc/passwd").is_err());
        assert!(crate::domain::validate_name("a/b").is_err());
        assert!(crate::domain::validate_name("a b").is_err());
        assert!(crate::domain::validate_name("A").is_err());
        assert!(crate::domain::validate_name("-a").is_err());
        assert!(crate::domain::validate_name("a-").is_err());
        assert!(crate::domain::validate_name("").is_err());
        assert!(crate::domain::validate_name("a'b").is_err());
        assert!(crate::domain::validate_name(&"a".repeat(41)).is_err());
    }
}

/// Injecte l'icône (emoji) comme favicon DANS le HTML servi : les
/// navigateurs n'ont pas de convention fiable pour favicon.svg sans
/// balise, et nginx sert les fichiers tels quels. Idempotent : la
/// balise est marquée, une ré-injection remplace au lieu de dupliquer.
pub fn inject_icon(html: &str, icon: Option<&str>) -> String {
    let Some(icon) = icon.map(str::trim).filter(|i| !i.is_empty()) else {
        return html.to_string();
    };
    // URL d'icône (https ou chemin relatif) : injectée telle quelle dans un
    // href — charset strict, jamais de balise/script.
    if icon.starts_with("https://") || icon.starts_with("/") {
        if icon.chars().any(|c| !c.is_ascii_alphanumeric() && !"-_.~/:?#[]@!$&'()*+,;=%".contains(c)) {
            return html.to_string();
        }
        let tag = format!(
            "<link rel=\"icon\" href=\"{icon}\"><!--oi-icon-->"
        );
        if let Some(start) = html.find("<!--oi-icon-->") {
            let line_start = html[..start].rfind("<link rel=\"icon\"").unwrap_or(start);
            let end = html[start..].find('>').map(|e| start + e + 1).unwrap_or(start);
            return format!("{}{}{}", &html[..line_start], tag, &html[end..]);
        }
        return format!("<head>{tag}</head>{html}");
    }
    // Un seul caractère raisonnable (emoji, éventuellement avec
    // variation selector) : jamais de balise ou de script ici.
    let icon: String = icon.chars().take(2).collect();
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\"><text y=\".9em\" font-size=\"90\">{icon}</text></svg>"
    );
    let uri: String = svg
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b" _-.~()<>/=:;#&?\"".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let tag = format!(
        "<link rel=\"icon\" href=\"data:image/svg+xml,{uri}\"><!--oi-icon-->"
    );
    // Balise existante (marqueur oi-icon) : remplacement.
    if let Some(start) = html.find("<!--oi-icon-->") {
        let line_start = html[..start].rfind("<link rel=\"icon\"").unwrap_or(start);
        let mut out = String::from(&html[..line_start]);
        out.push_str(&tag);
        out.push_str(&html[start + "<!--oi-icon-->".len()..]);
        return out;
    }
    // Pas de favicon déclaré : injection en tête de <head>, sinon
    // en tête de document.
    if let Some(head) = html.find("<head") {
        if let Some(gt) = html[head..].find('>') {
            let at = head + gt + 1;
            return format!("{}{}{}", &html[..at], tag, &html[at..]);
        }
    }
    format!("{tag}{html}")
}

#[cfg(test)]
mod icon_tests {
    use super::inject_icon;

    #[test]
    fn icon_url_is_injected_as_link() {
        let out = inject_icon("<html><head><title>x</title></head><body></body></html>", Some("https://cdn.example.com/logo.png"));
        assert!(out.contains("<link rel=\"icon\" href=\"https://cdn.example.com/logo.png\">"), "{out}");
    }

    #[test]
    fn icon_emoji_still_works() {
        let out = inject_icon("<html><head></head><body></body></html>", Some("\u{1F382}"));
        assert!(out.contains("data:image/svg+xml"), "{out}");
        assert!(out.contains("%F0%9F%8E%82"), "{out}");
    }

    #[test]
    fn icon_url_rejects_injection() {
        let evil = "https://x/<script>alert(1)</script>";
        let out = inject_icon("<html><head></head></html>", Some(evil));
        assert!(!out.contains("<script>"), "{out}");
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[test]
    fn redacts_key_value_secrets() {
        let src = "AWS_SECRET_ACCESS_KEY = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\napi_key: 'abcdef1234567890'\npassword = short\nnormal = \"hello world this is long\"\n";
        let (out, warns) = redact_secrets_in_source("config.py", src);
        assert!(out.contains("***REDACTED***"), "{out}");
        assert!(!out.contains("wJalrXUtnFEMI"), "secret AWS divulgué: {out}");
        assert!(!out.contains("abcdef1234567890"), "api key divulguée: {out}");
        assert!(out.contains("password = short"), "valeur courte conservée: {out}");
        assert!(out.contains("normal = \"hello world this is long\""), "clé inconnue intacte: {out}");
        assert_eq!(warns.len(), 2, "deux secrets redactés: {warns:?}");
    }

    #[test]
    fn redacts_pem_and_aws_key() {
        let src = "-----BEGIN PRIVATE KEY-----\nMIIEvwIBADANBgkq\n-----END PRIVATE KEY-----\nkey = \"AKIAIOSFODNN7EXAMPLE\"\n";
        let (out, warns) = redact_secrets_in_source("creds.pem", src);
        assert!(!out.contains("MIIEvwIBADANBgkq"), "contenu PEM divulgué: {out}");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "clé AWS divulguée: {out}");
        assert_eq!(warns.len(), 2, "{warns:?}");
    }

    #[test]
    fn leaves_clean_code_untouched() {
        let src = "BUCKET = os.environ.get(\"S3_BUCKET\", \"todo-data\")\nprint(\"listening\")\n";
        let (out, warns) = redact_secrets_in_source("server.py", src);
        assert_eq!(out, src.trim_end_matches('\n'), "code propre inchangé");
        assert!(warns.is_empty());
    }
}
