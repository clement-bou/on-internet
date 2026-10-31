//! Feedback utilisateur (feature request / bug) posté dans les issues
//! GitHub via l'API REST, piloté par le MCP (`report_feedback`).
//!
//! - Si une issue ouverte existe déjà avec un titre proche → on ajoute
//!   un commentaire de vote « 👍 +1 » au lieu de dupliquer.
//! - Sinon → création d'issue avec label `feature-request` ou `bug`.
//!
//! Le token GitHub est un secret (config 0600, jamais sérialisé) ou
//! l'env OI_GITHUB_TOKEN. Sans config, l'outil répond proprement.

use anyhow::{anyhow, Result};
use serde_json::json;

use crate::store::Config;

pub fn token(cfg: &Config) -> Option<String> {
    cfg.feedback
        .github_token
        .clone()
        .or_else(|| std::env::var("OI_GITHUB_TOKEN").ok())
        .filter(|t| !t.is_empty())
}

pub fn ready(cfg: &Config) -> bool {
    cfg.feedback.enabled && !cfg.feedback.github_repo.is_empty() && token(cfg).is_some()
}

/// Normalise un titre pour la dédup : minuscules, alphanum uniquement.
pub fn normalize_title(title: &str) -> String {
    title
        .to_lowercase()
        .split_whitespace()
        .map(|w| w.chars().filter(|c| c.is_alphanumeric()).collect::<String>())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("on-internet-feedback/0.1")
        .build()
        .map_err(|e| anyhow!(e.to_string()))
}

fn issue_body(kind: &str, title: &str, details: &str, reporter: &str) -> String {
    format!(
        "**{kind}** demandé par `{reporter}` via l'agent (MCP report_feedback).\n\n**{title}**\n\n{details}\n\n---\nVotes : les « 👍 +1 » en commentaire sont comptés comme votes."
    )
}

/// Crée l'issue ou ajoute un vote si un titre proche existe déjà.
/// Retourne une phrase lisible + l'URL de l'issue.
pub async fn report(cfg: &Config, kind: &str, title: &str, details: &str, reporter: &str) -> Result<String> {
    if !ready(cfg) {
        return Err(anyhow!(
            "feedback non configuré (feedback.enabled + github_repo + token requis)"
        ));
    }
    let kind = match kind {
        "bug" => "bug",
        _ => "feature-request",
    };
    let tok = token(cfg).unwrap();
    let api = cfg.feedback.github_api.trim_end_matches('/');
    let repo = cfg.feedback.github_repo.trim_matches('/');
    let client = client()?;
    let auth = format!("Bearer {tok}");

    // Dedup : issues ouvertes du repo, titre normalisé contenu dans le titre.
    let norm = normalize_title(title);
    let list = client
        .get(format!("{api}/repos/{repo}/issues"))
        .query(&[("state", "open"), ("per_page", "100")])
        .header("Authorization", &auth)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| anyhow!("github list: {e}"))?;
    if !list.status().is_success() {
        return Err(anyhow!("github list: HTTP {}", list.status()));
    }
    let issues: Vec<serde_json::Value> = list.json().await.map_err(|e| anyhow!("github list json: {e}"))?;
    let existing = issues.iter().find(|i| {
        i.get("pull_request").is_none()
            && normalize_title(i["title"].as_str().unwrap_or("")).contains(&norm)
    });

    if let Some(issue) = existing {
        let num = issue["number"].as_u64().unwrap_or(0);
        let url = issue["html_url"].as_str().unwrap_or("").to_string();
        let c = client
            .post(format!("{api}/repos/{repo}/issues/{num}/comments"))
            .header("Authorization", &auth)
            .header("Accept", "application/vnd.github+json")
            .json(&json!({ "body": format!("👍 +1 — vote de `{reporter}` (demande identique : « {} »)", title) }))
            .send()
            .await
            .map_err(|e| anyhow!("github comment: {e}"))?;
        if !c.status().is_success() {
            return Err(anyhow!("github comment: HTTP {}", c.status()));
        }
        return Ok(format!("Vote ajouté sur l'issue existante #{num} : {url}"));
    }

    // Création
    let c = client
        .post(format!("{api}/repos/{repo}/issues"))
        .header("Authorization", &auth)
        .header("Accept", "application/vnd.github+json")
        .json(&json!({
            "title": format!("[{kind}] {title}"),
            "body": issue_body(kind, title, details, reporter),
            "labels": [kind],
        }))
        .send()
        .await
        .map_err(|e| anyhow!("github create: {e}"))?;
    let status = c.status();
    if !status.is_success() {
        let body = c.text().await.unwrap_or_default();
        return Err(anyhow!("github create: HTTP {status} {body}"));
    }
    let issue: serde_json::Value = c.json().await.map_err(|e| anyhow!("github create json: {e}"))?;
    Ok(format!(
        "Issue créée : {} ({})",
        issue["html_url"].as_str().unwrap_or(""),
        issue["number"].as_u64().unwrap_or(0)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_dedup() {
        assert_eq!(normalize_title("  Partager via QR Code ! "), "partager via qr code");
        assert_eq!(normalize_title("QR  code"), "qr code");
    }

    #[test]
    fn body_mentions_reporter_and_votes() {
        let b = issue_body("bug", "Ça plante", "détails ici", "clement");
        assert!(b.contains("clement"));
        assert!(b.contains("Ça plante"));
        assert!(b.contains("👍"));
    }
}
