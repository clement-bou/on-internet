//! Sending magic links by email (ADR-0003: delivery of invites,
//! resets — and later share links for grants). Without active SMTP,
//! the links stay displayed to the admin (current fallback).

use anyhow::{anyhow, Context, Result};
use lettre::message::header::ContentType;
use lettre::message::MultiPart;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::store::Config;

/// Sends a text + HTML email (the HTML link is clickable and cannot be
/// cut off by the mail client; the text version remains the fallback).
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
        return Err(anyhow!("SMTP disabled"));
    }
    let builder = Message::builder()
        .from(smtp.from.parse().with_context(|| format!("invalid from address: {}", smtp.from))?)
        .to(to.parse().with_context(|| format!("invalid recipient address: {to}"))?)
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
            .with_context(|| format!("invalid SMTP host: {}", smtp.host))?
    } else if smtp.encryption == "none" {
        // No TLS: only for a trusted relay (local postfix
        // in self-host, test SMTP). Never on an untrusted network.
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .with_context(|| format!("invalid SMTP host: {}", smtp.host))?
    }
    .port(smtp.port);
    // No credentials: never AUTH (trusted local relay) —
    // the send would otherwise fail with "no compatible authentication
    // mechanism" against a server that does not advertise AUTH.
    let transport = if smtp.username.is_empty() {
        transport.build()
    } else {
        transport
            .credentials(Credentials::new(smtp.username.clone(), smtp.password.clone()))
            .build()
    };
    transport.send(email).await.map_err(|e| anyhow!("SMTP send: {e}"))?;
    Ok(())
}

/// Escapes the 5 special HTML characters (the URL and labels go
/// into an href attribute and as text: defense in depth).
fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Common HTML template: white card, button, hardcoded fallback link.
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

/// Invitation email: presents the product and carries the magic link.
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

/// Share email (grants, ADR-0008): "a page has been shared with you".
pub async fn send_share(cfg: &Config, to: &str, site_name: &str, url: &str, access_url: &str) -> Result<()> {
    let subject = format!("A page has been shared with you: {site_name}");
    // The API/MCP access token is NEVER in the email nor in an API:
    // a link to the platform page, which reveals it via rollout (ADR-0013).
    let token_section = format!("\n\nThis site also exposes an API/MCP endpoint. Get its access token on the platform (never shared in clear):\n\n<{access_url}>\n\nThe page lets you reveal/renew a token scoped to this site only. Example once you have it: curl -H \"Authorization: Bearer <token>\" https://<owner>.on-internet.cloud/{site_name}/mcp\n");
    let text = format!(
        "A private page \"{site_name}\" has been shared with you on on-internet.\n\nOpen this link to view it (valid for 24 hours, single use — it will sign you in or let you create your account):\n\n<{url}>\n{token_section}\nIf you did not expect this, ignore this email.\n"
    );
    let extra_html = format!("<p style=\"margin-top:16px\">This site also exposes an <strong>API/MCP endpoint</strong>. Get its access token on the platform (scoped to this site only):</p><p><a href=\"{access_url}\">{access_url}</a></p>");
    let html = email_html(
        &format!("\u{201c}{site_name}\u{201d} has been shared with you"),
        &format!("Someone shared the private page \u{201c}{site_name}\u{201d} with you."),
        "Open the page",
        url,
        "This link is valid for 24 hours and can be used once. If you do not have an account yet, it will let you create one in one step.",
    ) + &extra_html;
    send_multipart(cfg, to, &subject, &text, Some(html)).await
}

/// Password reset email.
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
