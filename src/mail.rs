//! Envoi des magic links par email (ADR-0003 : livraison des invites,
//! resets — et plus tard des liens de partage grants). Sans SMTP actif,
//! les liens restent affichés à l'admin (fallback actuel).

use anyhow::{anyhow, Context, Result};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::store::Config;

/// Envoie un email texte via le relais configuré.
pub async fn send(cfg: &Config, to: &str, subject: &str, body: &str) -> Result<()> {
    let smtp = &cfg.smtp;
    if !smtp.enabled || smtp.host.is_empty() {
        return Err(anyhow!("SMTP désactivé"));
    }
    let email = Message::builder()
        .from(smtp.from.parse().with_context(|| format!("adresse from invalide: {}", smtp.from))?)
        .to(to.parse().with_context(|| format!("adresse destinataire invalide: {to}"))?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())?;
    let creds = Credentials::new(smtp.username.clone(), smtp.password.clone());
    let transport = if smtp.encryption == "tls" {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
            .with_context(|| format!("hôte SMTP invalide: {}", smtp.host))?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .with_context(|| format!("hôte SMTP invalide: {}", smtp.host))?
    }
    .port(smtp.port)
    .credentials(creds)
    .build();
    transport.send(email).await.map_err(|e| anyhow!("envoi SMTP: {e}"))?;
    Ok(())
}

/// Email d'invitation : présente le produit et porte le magic link.
pub async fn send_invite(cfg: &Config, to: &str, url: &str) -> Result<()> {
    send(
        cfg,
        to,
        "Your on-internet invitation",
        &format!(
            "Welcome to on-internet!\n\nYou have been invited to deploy static sites with your AI agent.\n\nOpen this link to create your account (valid for 24 hours, single use):\n\n{url}\n\nIf you did not expect this invitation, ignore this email.\n"
        ),
    )
    .await
}

/// Email de réinitialisation de mot de passe.
pub async fn send_reset(cfg: &Config, to: &str, url: &str) -> Result<()> {
    send(
        cfg,
        to,
        "Reset your on-internet password",
        &format!(
            "A password reset was requested for your on-internet account.\n\nOpen this link to set a new password (valid for 1 hour, single use):\n\n{url}\n\nIf you did not request this, ignore this email.\n"
        ),
    )
    .await
}
