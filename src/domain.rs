//! Domain models, shared by the providers (k8s, vps), the orchestrator
//! (deploy), the access rules (access), the API and the MCP. This module depends
//! on no infrastructure: it is the boundary between the core and the adapters.

use anyhow::{anyhow, Result};
use serde::Serialize;

/// Artifact kinds (ADR-0011): `static` = HTML page served by nginx,
/// `app` = project folder (front + back + Dockerfile) built and wrapped in
/// a podman container — runtime not implemented yet, the API contract is
/// set (phase 1).
pub const KIND_STATIC: &str = "static";
pub const KIND_APP: &str = "app";

/// Project folder limits of an app (v1 contract, conservative bounds).
pub const MAX_PROJECT_FILES: usize = 200;
pub const MAX_PROJECT_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Validates an app's project folder (ADR-0011) BEFORE any execution:
/// a Dockerfile at the root, safe relative paths (no traversal,
/// no absolute path), bounded sizes. The contract is frozen from
/// phase 1 so that agents do not build on a format that changes.
pub fn validate_project_files(files: &std::collections::BTreeMap<String, String>) -> Result<()> {
    if files.is_empty() {
        return Err(anyhow!("empty project directory: kind=app requires files"));
    }
    if !files.contains_key("Dockerfile") {
        return Err(anyhow!(
            "invalid project directory: a Dockerfile is required at the root (the image is built by the platform)"
        ));
    }
    if files.len() > MAX_PROJECT_FILES {
        return Err(anyhow!(
            "project directory: too many files: {} (max {MAX_PROJECT_FILES})",
            files.len()
        ));
    }
    let mut total = 0usize;
    for (path, content) in files {
        if path.len() > 128 {
            return Err(anyhow!("project directory: path too long: {path}"));
        }
        // Relative paths only: safe charset, no traversal, no
        // empty or hidden component that would escape the folder.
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
            return Err(anyhow!("project directory: invalid path: {path}"));
        }
        total += content.len();
    }
    if total > MAX_PROJECT_TOTAL_BYTES {
        return Err(anyhow!(
            "project directory: too large: {total} bytes (max {MAX_PROJECT_TOTAL_BYTES})"
        ));
    }
    Ok(())
}

/// Deployed site, as listed by a provider.
#[derive(Debug, Serialize)]
pub struct SiteInfo {
    pub name: String,
    /// Site namespace (owner's username, ADR-0009) —
    /// https://<user>.<domain>/<name>/.
    pub user: String,
    pub url: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Visibility: false = owner/admin only (not enforced on k8s).
    pub public: bool,
    /// Artifact kind (ADR-0011): static (default) or app.
    #[serde(skip_serializing_if = "is_static_kind")]
    pub kind: String,
    /// App: exposed endpoints (ADR-0013) — mcp = /<site>/mcp, api = routes under the prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_mcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expose_api: Option<bool>,
    /// App: a preview slot runs on /<name>-pv/.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preview: bool,
    /// Disk footprint (bytes, approx KiB): page for a static site,
    /// sources + metadata for an app. None = unknown (k8s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Only in /sites/shared (ADR-0013): channels granted to
    /// the current user for this site (ui/api/mcp). None elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<Vec<String>>,
    /// E5 increment 2 (#19, ac217): an app with a per-site lake — the
    /// runtime's file contract, in the deploy response.
    /// None = no lake (static site, app without a lake).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lake: Option<LakeContract>,
}

/// Lake runtime contract (ac217): what the app sees INSIDE its
/// container. Plain data for the agent — credentials are NEVER
/// here (0400 files under /run/secrets, no --env, no argv).
#[derive(Debug, Serialize)]
pub struct LakeContract {
    /// The lake bucket (LAKE_BUCKET secret — S3_BUCKET stays a "plain"
    /// linked bucket; the two contracts are disjoint).
    pub bucket: String,
    /// Container path of the DuckLake catalog (env OI_LAKE_CATALOG).
    pub catalog: String,
    /// Secret files read by the runtime (0400, the app's runtime uid).
    pub secrets: Vec<String>,
    /// Image requirement: POSIX /bin/sh + glibc base (the pinned duckdb
    /// must be able to run); extensions loaded from the ro mount.
    pub note: String,
}

fn is_static_kind(k: &str) -> bool {
    k == KIND_STATIC
}

/// Detailed status of a site (replicas for kubernetes).
#[derive(Debug, Serialize)]
pub struct SiteStatus {
    pub name: String,
    /// Site namespace (owner's username).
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

/// Capacity metrics of a host — polymorphic by environment type:
/// `data` holds the provider-specific fields (vps: cpu/mem/disk/load ;
/// kubernetes: to come — nodes, pods, cluster capacity).
#[derive(Debug, Serialize)]
pub struct HostMetrics {
    pub environment: String,
    pub env_type: String,
    pub data: serde_json::Value,
}

/// A site's activity (last access, today's visits).
#[derive(Debug, Serialize)]
pub struct SiteActivity {
    pub name: String,
    /// Site namespace (owner's username).
    pub user: String,
    pub environment: String,
    pub last_access: Option<i64>,
    pub hits_today: i64,
}

/// Reserved namespaces: these are dedicated vhosts (admin panel on
/// admin.<domain>, API on api.<domain>, apex www), a user cannot
/// take them — otherwise their "user page" would overwrite the admin panel.
/// Site names that collide with backend path prefixes on user subdomains
/// (ADR-0020): nginx proxies these prefixes to the API, so a hosted site
/// with such a name would be unreachable — refused up front.
pub const RESERVED_SITE_PREFIXES: &[&str] = &[
    "auth", "api", "admin", "users", "sites", "archive", "share", "share-access",
    "buckets", "home", "panel", "oauth", "mcp", "metrics", "healthz", "i18n-a",
    "i18n-b", "i18n-c", "favicon", "well-known", "fonts",
];

/// E7-S1a (ac289): suffixes RESERVED for NEW site names and rename
/// targets — `-pv` is the preview slot of `<name>`, `-lake` the lake
/// dirs (which stay under apps_root). The refusal lives ONLY here (and
/// the early pre-quota checks that call this fn): `validate_name` and
/// every existing-name path keep accepting them, so USERNAMES and
/// pre-existing `-pv`/`-lake` sites are unrestricted.
pub const RESERVED_SITE_SUFFIXES: &[&str] = &["-pv", "-lake"];

/// Full validation for a site name: DNS form + no reserved prefix +
/// no reserved suffix (E7-S1a ac289).
pub fn validate_site_name(name: &str) -> Result<()> {
    validate_name(name)?;
    if RESERVED_SITE_PREFIXES.contains(&name) {
        anyhow::bail!("site name is reserved by the platform");
    }
    if let Some(sfx) = RESERVED_SITE_SUFFIXES.iter().find(|s| name.ends_with(**s)) {
        anyhow::bail!(
            "site name ending in '{sfx}' is reserved: '{sfx}' denotes the {}",
            if *sfx == "-pv" { "preview slot of the base name (E7-S1a)" } else { "lake dirs of the base name (E7-S1a)" }
        );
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

/// Validates a USERNAME (namespace): DNS-1123 + not reserved.
pub fn validate_username(name: &str) -> Result<()> {
    validate_name(name)?;
    if RESERVED_NAMESPACES.contains(&name) {
        return Err(anyhow!("reserved name: {name} is a platform host (admin/api/www)"));
    }
    Ok(())
}

/// Validates a site name (DNS-1123: lowercase, digits, hyphens).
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
            "invalid name: lowercase/digits/hyphens, 1-40 characters, alphanumeric edges"
        ))
    }
}

/// #36 — Redaction of obvious secrets in a source before sending it
/// back to an agent (get_site_files). Without regex (no dependency):
/// line by line for `key: value`, scan for PEM blocks and
/// AWS keys. Conservative: only touches long values (>= 8) of
/// well-known keys — a false positive only breaks the display, never
/// the deployed code (redaction applies to READS only).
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
        // PEM blocks: mask everything between BEGIN and END inclusive.
        if low.contains("-----begin") && low.contains("private key-----") {
            in_pem = true;
            warnings.push(format!("{path}: private key block redacted"));
        }
        if in_pem {
            out.push_str(&"*".repeat(line.chars().count()));
            out.push('\n');
            if low.contains("-----end") {
                in_pem = false;
            }
            continue;
        }
        // `key: value` / `key = value` lines with a known key.
        let redacted = if let Some((key, value)) = line
            .split_once([':', '='])
            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().trim_matches(['"', '\''])))
        {
            if KEYWORDS.iter().any(|kw| key.contains(kw)) && value.len() >= 8 {
                warnings.push(format!("{path}: value of \"{}\" redacted", key));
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
    // AWS-style keys AKIA[0-9A-Z]{16} anywhere in the text.
    // Two passes: collect the ranges first (the scan borrows
    // the string, we cannot modify it at the same time).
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
        warnings.push(format!("{path}: {} AWS key(s) (AKIA...) redacted", ranges.len()));
        for (start, end) in ranges.into_iter().rev() {
            out.replace_range(start..end, "***REDACTED***");
        }
    }
    // Return the content without the extra trailing newline if empty.
    let out = out.strip_suffix('\n').map(|s| s.to_string()).unwrap_or(out);
    (out, warnings)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reserved_site_prefixes_rejected() {
        for name in ["auth", "api", "home", "panel", "share", "sites", "archive", "buckets", "mcp", "oauth", "admin", "users", "favicon", "fonts"] {
            assert!(crate::domain::validate_site_name(name).is_err(), "{name} must be reserved");
        }
        for name in ["todo", "portfolio", "a", "about", "my-auth-page"] {
            assert!(crate::domain::validate_site_name(name).is_ok(), "{name} must be allowed");
        }
    }

    fn reserved_usernames_rejected() {
        for bad in ["admin", "api", "www"] {
            assert!(super::validate_username(bad).is_err(), "{bad} must be reserved");
        }
        assert!(super::validate_username("clement").is_ok());
        assert!(super::validate_username("my-site").is_ok());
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

/// Injects the icon (emoji) as favicon INTO the served HTML:
/// browsers have no reliable convention for favicon.svg without a
/// tag, and nginx serves files as-is. Idempotent: the
/// tag is marked, a re-injection replaces instead of duplicating.
pub fn inject_icon(html: &str, icon: Option<&str>) -> String {
    let Some(icon) = icon.map(str::trim).filter(|i| !i.is_empty()) else {
        return html.to_string();
    };
    // Icon URL (https or relative path): injected as-is into an
    // href — strict charset, never a tag/script.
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
    // A single reasonable character (emoji, possibly with a
    // variation selector): never a tag or script here.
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
    // No favicon declared: injection at the top of <head>, else
    // at the top of the document.
    if let Some(head) = html.find("<head") {
        if let Some(gt) = html[head..].find('>') {
            let at = head + gt + 1;
            return format!("{}{}{}", &html[..at], tag, &html[at..]);
        }
    }
    format!("{tag}{html}")
}

#[cfg(test)]
mod s1a_name_tests {
    use super::*;

    /// ac289 UNIT PIN: create and rename targets refuse any name ending
    /// in `-pv` (reserved for the preview slot) or `-lake` (reserved for
    /// the lake dirs) — via `validate_site_name` ONLY.
    #[test]
    fn ac289_validate_site_name_refuses_pv_and_lake_suffixes() {
        for bad in ["foo-pv", "a-pv", "x-lake", "foo-pv-lake", "bar-lake"] {
            assert!(validate_site_name(bad).is_err(), "refused: {bad}");
        }
        // the message names the reservation
        let e = validate_site_name("foo-pv").unwrap_err().to_string();
        assert!(e.contains("-pv") && e.contains("reserved"), "clear message: {e}");
        let e = validate_site_name("foo-lake").unwrap_err().to_string();
        assert!(e.contains("-lake") && e.contains("reserved"), "clear message: {e}");
        // ordinary names pass
        for ok in ["foo", "foo-pv2", "pvv", "foo-lakehouse", "a", "my-app-2"] {
            assert!(validate_site_name(ok).is_ok(), "accepted: {ok}");
        }
    }

    /// ac289: `validate_name` (and `validate_username`, which calls it)
    /// are UNCHANGED — they keep accepting `-pv`/`-lake`, so usernames
    /// and pre-existing `-pv`/`-lake` sites stay valid on every
    /// existing-name path.
    #[test]
    fn ac289_validate_name_still_accepts_suffixes_for_existing_names() {
        assert!(validate_name("foo-pv").is_ok());
        assert!(validate_name("foo-lake").is_ok());
        assert!(validate_username("foo-pv").is_ok(), "usernames are NOT restricted");
        assert!(validate_username("admin").is_err(), "reserved namespace still refused");
    }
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
        assert!(!out.contains("wJalrXUtnFEMI"), "AWS secret leaked: {out}");
        assert!(!out.contains("abcdef1234567890"), "API key leaked: {out}");
        assert!(out.contains("password = short"), "short value kept: {out}");
        assert!(out.contains("normal = \"hello world this is long\""), "unknown key intact: {out}");
        assert_eq!(warns.len(), 2, "two secrets redacted: {warns:?}");
    }

    #[test]
    fn redacts_pem_and_aws_key() {
        let src = "-----BEGIN PRIVATE KEY-----\nMIIEvwIBADANBgkq\n-----END PRIVATE KEY-----\nkey = \"AKIAIOSFODNN7EXAMPLE\"\n";
        let (out, warns) = redact_secrets_in_source("creds.pem", src);
        assert!(!out.contains("MIIEvwIBADANBgkq"), "PEM content leaked: {out}");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "AWS key leaked: {out}");
        assert_eq!(warns.len(), 2, "{warns:?}");
    }

    #[test]
    fn leaves_clean_code_untouched() {
        let src = "BUCKET = os.environ.get(\"S3_BUCKET\", \"todo-data\")\nprint(\"listening\")\n";
        let (out, warns) = redact_secrets_in_source("server.py", src);
        assert_eq!(out, src.trim_end_matches('\n'), "clean code unchanged");
        assert!(warns.is_empty());
    }
}
