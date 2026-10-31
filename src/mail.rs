//! Envoi des magic links par email (ADR-0003 : livraison des invites,
//! resets — et plus tard des liens de partage grants). Sans SMTP actif,
//! les liens restent affichés à l'admin (fallback actuel).

use anyhow::{anyhow, Context, Result};
use lettre::message::header::ContentType;
use lettre::message::MultiPart;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::store::Config;

/// Envoie un email texte + HTML (le lien HTML est cliquable et ne peut pas
/// être coupé par le client mail ; la version texte reste le fallback).
pub async fn send(cfg: &Config, to: &str, subject: &str, body: &str) -> Result<()> {
    send_multipart(cfg, to, subject, body, None).await
}

pub async fn send_multipart(
    cfg: &Config,
    to: &str,
    subject: &str,
    text_body: &str,
    html_body: Option<String>,
) -> Result<()> {
    let smtp = &cfg.smtp;
    if !smtp.enabled || smtp.host.is_empty() {
        return Err(anyhow!("SMTP désactivé"));
    }
    let builder = Message::builder()
        .from(smtp.from.parse().with_context(|| format!("adresse from invalide: {}", smtp.from))?)
        .to(to.parse().with_context(|| format!("adresse destinataire invalide: {to}"))?)
        .subject(subject);
    let email = match html_body {
        Some(html) => builder.multipart(MultiPart::alternative_plain_html(
            text_body.to_string(),
            html,
        ))?,
        None => builder
            .header(ContentType::TEXT_PLAIN)
            .body(text_body.to_string())?,
    };
    let transport = if smtp.encryption == "tls" {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
            .with_context(|| format!("hôte SMTP invalide: {}", smtp.host))?
    } else if smtp.encryption == "none" {
        // Sans TLS : uniquement pour un relais de confiance (postfix local
        // en self-host, SMTP de test). Jamais sur un réseau non maîtrisé.
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .with_context(|| format!("hôte SMTP invalide: {}", smtp.host))?
    }
    .port(smtp.port);
    // Sans identifiants : jamais d'AUTH (relais local de confiance) —
    // lettre échouerait sinon avec « no compatible authentication
    // mechanism » face à un serveur qui n'annonce pas AUTH.
    let transport = if smtp.username.is_empty() {
        transport.build()
    } else {
        transport
            .credentials(Credentials::new(smtp.username.clone(), smtp.password.clone()))
            .build()
    };
    transport.send(email).await.map_err(|e| anyhow!("envoi SMTP: {e}"))?;
    Ok(())
}

/// Échappe les 5 caractères spéciaux HTML (l'URL et les libellés passent
/// dans un attribut href et du texte : defense in depth).
fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Gabarit HTML commun : carte blanche, bouton, lien de secours en dur.
fn email_html(title: &str, intro: &str, button_label: &str, url: &str, outro: &str) -> String {
    let (title, intro, button_label, url, outro) = (
        esc_html(title),
        esc_html(intro),
        esc_html(button_label),
        esc_html(url),
        esc_html(outro),
    );
    format!(
        r#"<!DOCTYPE html><html><body style="margin:0;background:#f2f2f7;font-family:-apple-system,'Segoe UI',sans-serif;color:#1c1c1e;">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="440" cellpadding="0" cellspacing="0" style="max-width:440px;background:#ffffff;border-radius:16px;padding:32px;">
<tr><td style="padding-bottom:8px;font-size:22px;font-weight:700;">{title}</td></tr>
<tr><td style="padding-bottom:20px;font-size:15px;line-height:1.6;color:#555;">{intro}</td></tr>
<tr><td align="center" style="padding-bottom:24px;">
<a href="{url}" style="display:inline-block;background:#007aff;color:#ffffff;text-decoration:none;border-radius:12px;padding:13px 28px;font-size:15px;font-weight:600;">{button_label}</a>
</td></tr>
<tr><td style="padding-bottom:20px;font-size:12px;color:#8e8e93;word-break:break-all;">{url}</td></tr>
<tr><td style="font-size:13px;line-height:1.6;color:#555;">{outro}</td></tr>
</table></td></tr></table></body></html>"#
    )
}

/// Email d'invitation : présente le produit et porte le magic link.
pub async fn send_invite(cfg: &Config, to: &str, url: &str) -> Result<()> {
    let text = format!(
        "Welcome to on-internet!\n\nYou have been invited to deploy static sites with your AI agent.\n\nOpen this link to create your account (valid for 24 hours, single use):\n\n<{url}>\n\nIf you did not expect this invitation, ignore this email.\n"
    );
    let html = email_html(
        "Your on-internet invitation",
        "You have been invited to deploy static sites with your AI agent.",
        "Create my account",
        url,
        "This link is valid for 24 hours and can be used once. If you did not expect this invitation, ignore this email.",
    );
    send_multipart(cfg, to, "Your on-internet invitation", &text, Some(html)).await
}

/// Email de partage (grants, ADR-0008) : « on t'a partagé une page ».
pub async fn send_share(cfg: &Config, to: &str, site_name: &str, url: &str, access_token: Option<&str>) -> Result<()> {
    let subject = format!("A page has been shared with you: {site_name}");
    let token_section = match access_token {
        Some(t) => format!("\n\nThis site also exposes an API/MCP endpoint. Call it with this bearer token (scoped to this site only, revocable by the owner):\n\nAuthorization: Bearer {t}\n\nExample: curl -H \"Authorization: Bearer {t}\" https://<owner>.on-internet.cloud/{site_name}/mcp\n"),
        None => String::new(),
    };
    let text = format!(
        "A private page \"{site_name}\" has been shared with you on on-internet.\n\nOpen this link to view it (valid for 24 hours, single use — it will sign you in or let you create your account):\n\n<{url}>\n{token_section}\nIf you did not expect this, ignore this email.\n"
    );
    let extra_html = match access_token {
        Some(t) => format!("<p style=\"margin-top:16px\">This site also exposes an <strong>API/MCP endpoint</strong>. Call it with this bearer token (scoped to this site only):</p><pre style=\"background:#f4f4f5;padding:10px;border-radius:8px;overflow:auto\">Authorization: Bearer {t}</pre>"),
        None => String::new(),
    };
    let html = email_html(
        &format!("\u{201c}{site_name}\u{201d} has been shared with you"),
        &format!("Someone shared the private page \u{201c}{site_name}\u{201d} with you."),
        "Open the page",
        url,
        "This link is valid for 24 hours and can be used once. If you do not have an account yet, it will let you create one in one step.",
    ) + &extra_html;
    send_multipart(cfg, to, &subject, &text, Some(html)).await
}

/// Email de réinitialisation de mot de passe.
pub async fn send_reset(cfg: &Config, to: &str, url: &str) -> Result<()> {
    let text = format!(
        "A password reset was requested for your on-internet account.\n\nOpen this link to set a new password (valid for 1 hour, single use):\n\n<{url}>\n\nIf you did not request this, ignore this email.\n"
    );
    let html = email_html(
        "Reset your on-internet password",
        "A password reset was requested for your on-internet account.",
        "Set a new password",
        url,
        "This link is valid for 1 hour and can be used once. If you did not request this, ignore this email.",
    );
    send_multipart(cfg, to, "Reset your on-internet password", &text, Some(html)).await
}
