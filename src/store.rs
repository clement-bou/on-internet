use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

use crate::authx::AuthUser;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub feedback: FeedbackConfig,
    pub server: ServerConfig,
    pub kubernetes: KubernetesConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    /// Sauvegarde / versioning Git des pages publiées (ADR-0005) :
    /// le repo est un miroir + manifest d'état désiré, jamais un moteur.
    #[serde(default)]
    pub git: GitConfig,
    /// Envoi des magic links par email (invites, resets — puis grants).
    /// Désactivé par défaut : sans SMTP, les liens restent affichés à l'admin.
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    /// Ops notifications (#24): email alerts to the admin on deploy
    /// failures, TLS certificate expiry and storage overflow. Disabled
    /// by default — every check is opt-in via this section (see
    /// ../on-internet-doc/specs/E2-ops-hardening.md).
    #[serde(default)]
    pub ops: OpsConfig,
    /// E4 backups (#17): nightly snapshot of the Garage bucket DATA beside
    /// the git mirror (ADR-0011 — bucket data never goes into git). Disabled
    /// by default; every key is defaulted so existing configs parse
    /// byte-identical (see ../on-internet-doc/specs/E4-backup-snapshots.md).
    #[serde(default)]
    pub backup: BackupConfig,
    /// E5 secrets vault (#28, ADR-0024): paths + backend only — the values
    /// live in the AEAD store file, NEVER in config.yaml. All keys defaulted
    /// so existing configs parse byte-identical.
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// Environnement utilisé quand la requête n'en précise pas.
    #[serde(default = "default_environment")]
    pub default_environment: String,
    /// Cibles de déploiement : type kubernetes ou vps.
    #[serde(default)]
    pub environments: std::collections::BTreeMap<String, Environment>,
    /// Demandes d'invitation en attente (tracées : demandeur, date).
    /// Seul un admin peut inviter : un user non-admin qui veut partager
    /// avec un email sans compte demande ici, l'admin approuve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_requests: Vec<InviteRequest>,
    /// Secret partagé avec nginx pour l'endpoint interne d'auth_request
    /// (/auth/site-access) : les appels qui ne portent pas ce header sont
    /// refusés — l'endpoint n'est pas destiné à être appelé directement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_request_secret: Option<String>,
}

/// Demande d'invitation émise par un utilisateur (lui-même non-admin) :
/// seul un admin peut inviter, donc la demande attend son approbation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InviteRequest {
    pub id: String,
    pub email: String,
    /// Nom du user qui demande l'invitation.
    pub requested_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: i64,
}

/// Relais SMTP pour la livraison des magic links (OVH, SendGrid, SMTP perso).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmtpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hôte du relais (ex: ssl0.ovh.net).
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// "starttls" (défaut) ou "tls" (SMTPS implicite, port 465).
    #[serde(default = "default_smtp_encryption")]
    pub encryption: String,
    #[serde(default)]
    pub username: String,
    /// Mot de passe du relais — secret au repos (voir SECURITY.md).
    #[serde(default)]
    pub password: String,
    /// Expéditeur affiché (doit être accepté par le relais).
    #[serde(default)]
    pub from: String,
}

fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_encryption() -> String {
    "starttls".to_string()
}

/// Ops notifications (#24, specs/E2-ops-hardening.md). Level-1 alerting
/// only: minimal checks + one email, no APM. All keys defaulted so any
/// existing config keeps parsing byte-identical; with `ops.enabled`
/// false (the default) nothing is armed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpsConfig {
    /// Master switch. Nothing is armed or sent when false.
    #[serde(default)]
    pub enabled: bool,
    /// Alert recipient. Empty = fall back to the first admin user that
    /// has an email address; if none is resolvable, alerts are logged
    /// (warn) and dropped — they never crash or block the platform.
    #[serde(default)]
    pub notify_email: String,
    /// Periodic-check cadence in seconds (0 = periodic checks off; the
    /// deploy-failure hook stays armed). Default 10 min.
    #[serde(default = "default_ops_interval")]
    pub interval_secs: u64,
    /// Warn when the TLS certificate expires within this many days.
    /// The EARS constant for #24 is 14.
    #[serde(default = "default_ops_cert_warn_days")]
    pub cert_warn_days: u64,
    /// Certificate file checked ON THE DEFAULT VPS ENVIRONMENT over SSH.
    /// Empty = cert check off (never a false alert on envs without it).
    #[serde(default)]
    pub cert_path: String,
    /// Alert when the combined webroot + apps-root usage exceeds this
    /// many megabytes. 0 = storage check off.
    #[serde(default)]
    pub storage_threshold_mb: u64,
    /// Per-condition e-mail dedup window, in seconds: while a condition
    /// stays active, at most one alert per window. Default 15 min.
    #[serde(default = "default_ops_cooldown")]
    pub cooldown_secs: u64,
}

fn default_ops_interval() -> u64 {
    600
}

fn default_ops_cert_warn_days() -> u64 {
    14
}

fn default_ops_cooldown() -> u64 {
    900
}

/// E4 backups (#17, specs/E4-backup-snapshots.md). Nightly rsync snapshot of
/// the Garage data dir on the default VPS into `snapshot_dir/snapshots/<id>/`,
/// hardlink-deduped against the previous snapshot; the git-mirror manifest
/// gains a `storage:` section (bucket names + sizes at snapshot time).
/// Retention: snapshots older than `retention_days` are pruned after each
/// run; when free disk on the snapshot volume drops below
/// `min_free_disk_mb`, the oldest snapshots are pruned (even inside the
/// window) until space is restored or a single snapshot remains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    /// Master switch: arm the nightly snapshot job + the admin endpoints.
    #[serde(default)]
    pub enabled: bool,
    /// Directory on the default VPS holding `snapshots/<id>/`.
    #[serde(default = "default_backup_snapshot_dir")]
    pub snapshot_dir: String,
    /// Retention window in days: snapshots older than this are pruned after
    /// each run (0 = keep only the current window boundary).
    #[serde(default = "default_backup_retention_days")]
    pub retention_days: u64,
    /// Free-disk floor (MB) on the snapshot volume. 0 = space-based pruning off.
    #[serde(default = "default_backup_min_free_disk_mb")]
    pub min_free_disk_mb: u64,
    /// UTC hour of the nightly run, 0-23.
    #[serde(default = "default_backup_hour_utc")]
    pub hour_utc: u64,
}

/// Explicit Default so a programmatically built Config carries the same
/// defaults as a parsed one (same pattern as GitConfig).
impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            snapshot_dir: default_backup_snapshot_dir(),
            retention_days: default_backup_retention_days(),
            min_free_disk_mb: default_backup_min_free_disk_mb(),
            hour_utc: default_backup_hour_utc(),
        }
    }
}

fn default_backup_snapshot_dir() -> String {
    "/var/lib/on-internet/backups".to_string()
}

fn default_backup_retention_days() -> u64 {
    14
}

fn default_backup_min_free_disk_mb() -> u64 {
    1024
}

fn default_backup_hour_utc() -> u64 {
    3
}

/// E5 secrets vault (#28, ADR-0024, specs/E5-secrets-db.md). The store
/// file holds metadata + AEAD ciphertexts (0600); the key file holds the
/// 32-byte instance key (0400). `backend` must be `builtin` — anything
/// else refuses the boot (fail-closed, ADR-0003 pattern).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsConfig {
    #[serde(default = "default_secrets_backend")]
    pub backend: String,
    #[serde(default = "default_secrets_store_file")]
    pub store_file: String,
    #[serde(default = "default_secrets_key_file")]
    pub key_file: String,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            backend: default_secrets_backend(),
            store_file: default_secrets_store_file(),
            key_file: default_secrets_key_file(),
        }
    }
}

fn default_secrets_backend() -> String {
    "builtin".to_string()
}

fn default_secrets_store_file() -> String {
    "/var/lib/on-internet/secrets.json".to_string()
}

fn default_secrets_key_file() -> String {
    "/var/lib/on-internet/secrets.key".to_string()
}

/// Miroir Git des sites (best-effort, jamais bloquant pour un déploiement).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Remote du repo de backup (SSH ou https).
    #[serde(default)]
    pub remote: String,
    #[serde(default = "default_git_branch")]
    pub branch: String,
    /// Clone local de travail (créé au premier sync).
    #[serde(default = "default_git_workdir")]
    pub workdir: String,
    /// Clé SSH dédiée pour le push (optionnelle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default = "default_git_author_name")]
    pub author_name: String,
    #[serde(default = "default_git_author_email")]
    pub author_email: String,
}

/// Default explicite : `#[serde(default)]` sur le champ `git` de Config
/// appelle Default::default() SANS les defaults serde des sous-champs —
/// sans ça, workdir arriverait vide sur une config sans section git.
impl Default for GitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            remote: String::new(),
            branch: default_git_branch(),
            workdir: default_git_workdir(),
            identity_file: None,
            author_name: default_git_author_name(),
            author_email: default_git_author_email(),
        }
    }
}

fn default_git_branch() -> String {
    "main".to_string()
}

fn default_git_workdir() -> String {
    "/var/lib/on-internet/repo".to_string()
}

fn default_git_author_name() -> String {
    "on-internet".to_string()
}

fn default_git_author_email() -> String {
    "bot@on-internet.cloud".to_string()
}

fn default_environment() -> String {
    "kubernetes".to_string()
}

/// Stockage object (ADR-0011 phase 3) : buckets S3 par user, quota en
/// nombre de buckets + taille par bucket. Garage (S3-compatible) tourne
/// sur le VPS de l'environnement par défaut ; le registre ci-dessous est
/// la source de vérité de l'APPERTENANCE (les noms de buckets contiennent
/// le préfixe user, mais le parsing serait ambigu : usernames avec '-').
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Backend de stockage (ADR-0011) : "hosted" (défaut — Garage sur le
    /// VPS de l'environnement par défaut, piloté par SSH, quotas natifs)
    /// ou "external" (object storage S3-compatible distant — pas encore
    /// implémenté, le boot refuse explicitement plutôt que d'ignorer).
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    /// Chemin du garage.toml SUR le VPS de l'environnement par défaut
    /// (backend hosted). Absent = stockage désactivé sur cette instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub garage_config: Option<String>,
    /// E4 (#17): Garage DATA dir on the default VPS (ADR-0011) — the dir
    /// the backup job snapshots. Empty = default (resolved_garage_data_dir).
    #[serde(default = "default_garage_data_dir")]
    pub garage_data_dir: String,
    /// Binaire garage distant (chemin standard).
    #[serde(default = "default_garage_bin")]
    pub garage_bin: String,
    /// Quota de buckets PAR USER.
    #[serde(default = "default_max_buckets")]
    pub max_buckets_per_user: usize,
    /// Taille max d'un bucket (Mo) — appliquée au niveau S3 (hard limit).
    #[serde(default = "default_bucket_quota_mb")]
    pub bucket_quota_mb: u64,
    /// Registre : appartenance et date de création de chaque bucket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketEntry>,
    /// Clés S3 par user (#14) — injectées dans les conteneurs d'apps.
    /// secret_key AU REPOS dans config.yaml (0600) : même classe que le
    /// session_secret et les secrets TOTP. JAMAIS retournée par l'API,
    /// le MCP ou la UI — la clé ne vit que côté serveur et dans le
    /// conteneur de l'app qui l'utilise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_keys: Vec<S3KeyEntry>,
    /// Endpoint S3 VU PAR LES CONTENEURS d'apps (mode VPS standalone) :
    /// le conteneur de stockage `oi-garage`, connecté au réseau interne
    /// de chaque app, résout par le DNS podman (F1+F2, audit 2026-10-30
    /// — plus d'accès au loopback de l'hôte depuis les apps).
    #[serde(default = "default_app_s3_endpoint")]
    pub app_s3_endpoint: String,
    /// Clés S3 par app (F3, ADR-0015) : scoping bucket par site.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_keys: Vec<AppS3KeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3KeyEntry {
    pub owner: String,
    pub access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    pub created_at: i64,
}

/// Clé S3 PAR APP (F3, audit 2026-10-30 / ADR-0015) : une app ne voit
/// que les buckets liés à SON site — plus de clé user qui ouvre tout.
/// Le user garde sa clé maître (user_keys) pour la gestion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppS3KeyEntry {
    pub owner: String,
    /// Nom du site/app : la clé n'ouvre que les buckets
    /// `site == Some(site)` du même owner.
    pub site: String,
    pub access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    pub created_at: i64,
}

fn default_app_s3_endpoint() -> String {
    "http://oi-garage.dns.podman:3900".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketEntry {
    /// Nom complet du bucket : <user>-<name>.
    pub full_name: String,
    /// Nom « court » choisi par le user.
    pub name: String,
    pub owner: String,
    pub created_at: i64,
    /// Site/app auquel le bucket est LIÉ (F3, ADR-0015) : la clé par app
    /// n'ouvre que les buckets liés à son site. None = gestion par la clé
    /// maître du user uniquement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
}

fn default_garage_bin() -> String {
    "/usr/local/bin/garage".to_string()
}

fn default_garage_data_dir() -> String {
    "/var/lib/on-internet/garage/data".to_string()
}

impl StorageConfig {
    /// Effective Garage data dir: the configured value, or the ADR-0011
    /// default when empty (a config persisted before this field, or built
    /// via derive(Default), carries an empty string).
    pub fn resolved_garage_data_dir(&self) -> &str {
        if self.garage_data_dir.is_empty() {
            "/var/lib/on-internet/garage/data"
        } else {
            &self.garage_data_dir
        }
    }
}

fn default_storage_backend() -> String {
    "hosted".to_string()
}

fn default_max_buckets() -> usize {
    5
}

fn default_bucket_quota_mb() -> u64 {
    100
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen: String,
    /// URL publique canonique de l'API (ex: https://api.on-internet.cloud).
    /// Sert à construire les magic links : jamais de Host header (anti
    /// host-header poisoning). Si absent : dérivé de la requête.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KubernetesConfig {
    pub namespace: String,
    pub site_image: String,
    pub node_ip: String,
    pub max_html_bytes: usize,
}

/// Profil de quotas (ADR-0012) : un user est rattaché à un profil, qui
/// borne ses ressources — nombre de sites et stockage object AGRÉGÉ.
/// Le profil par défaut « basic » = 5 sites / 50 Mo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    /// Quota de sites STATIQUES. None = illimité.
    /// (alias max_sites = profils v1 pré-ADR-0013)
    #[serde(default, alias = "max_sites", skip_serializing_if = "Option::is_none")]
    pub max_sites_static: Option<usize>,
    /// Quota d'APPS (conteneurs stateful : web + API + MCP + stockage).
    /// None = illimité. (ADR-0013)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_apps: Option<usize>,
    /// Quota object storage agrégé du user, en Mo. None = illimité.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_mb: Option<u64>,
    /// E5 (#28, ADR-0024 §7): secrets quota per user. None = unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_secrets: Option<usize>,
}

/// Profil par défaut « basic » : 5 sites, 50 Mo de stockage.
pub const DEFAULT_PROFILE_NAME: &str = "basic";
pub const DEFAULT_PROFILE_MAX_SITES_STATIC: usize = 5;
pub const DEFAULT_PROFILE_MAX_APPS: usize = 2;
pub const DEFAULT_PROFILE_STORAGE_MB: u64 = 50;
/// E5 (#28): default secrets quota of the `basic` profile (ADR-0024 §7).
pub const DEFAULT_PROFILE_MAX_SECRETS: usize = 10;

pub fn default_profiles_pub() -> Vec<Profile> { default_profiles() }

fn default_profiles() -> Vec<Profile> {
    vec![Profile {
        name: DEFAULT_PROFILE_NAME.to_string(),
        max_sites_static: Some(DEFAULT_PROFILE_MAX_SITES_STATIC),
        max_apps: Some(DEFAULT_PROFILE_MAX_APPS),
        storage_mb: Some(DEFAULT_PROFILE_STORAGE_MB),
        max_secrets: Some(DEFAULT_PROFILE_MAX_SECRETS),
    }]
}

fn default_profile_name() -> String {
    DEFAULT_PROFILE_NAME.to_string()
}

/// Feedback utilisateur (feature request / bug) posté dans les issues
/// GitHub via l'API — piloté par le MCP (report_feedback). Le token est
/// un secret : jamais sérialisé, lu depuis la config (0600) ou
/// l'env OI_GITHUB_TOKEN.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedbackConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub github_repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_token: Option<String>,
    #[serde(default = "default_feedback_api")]
    pub github_api: String,
}

fn default_feedback_api() -> String {
    "https://api.github.com".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Méthode d'authentification. Seule implémentation actuelle : "local"
    /// (argon2 + sessions signées + tokens Bearer, dans `authx`).
    /// Seam pour les backends à venir : "oidc" (Google/Microsoft/Apple ou
    /// tout IdP), "ldap". Le boot refuse explicitement une méthode non
    /// implémentée (main.rs) plutôt que de l'ignorer en silence.
    #[serde(default = "default_auth_method")]
    pub method: String,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    /// Secret HMAC des sessions et magic links (auto-généré au boot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_secret: Option<String>,
    /// Quota de sites appliqué à tout nouveau user (défaut : 5).
    #[serde(default = "default_user_quota")]
    pub default_max_sites: usize,
    /// Quota de tokens d'agents PAR USER (défaut : 10) — chaque token est
    /// un identifiant révocable, une fuite non bornée multiplie la surface
    /// (le flow OAuth en minte un par reconnexion de client).
    #[serde(default = "default_max_tokens")]
    pub max_tokens_per_user: usize,
    /// Durée de vie des tokens d'agents, en secondes (défaut : 90 jours,
    /// `authx::TOKEN_TTL_SECS`). Aucun token n'est permanent : à
    /// l'expiration, l'agent est reconfiguré (rollout) ou repasse par le
    /// refresh OAuth. Les tokens existants sans date reçoivent la leur au
    /// boot selon leur âge réel.
    #[serde(default = "default_token_ttl")]
    pub token_ttl_secs: i64,
    /// #37 — Timeout d'INACTIVITÉ des sessions UI (cookie) : au-delà, la
    /// session est expirée côté serveur même si le plafond absolu (7 j)
    /// n'est pas atteint. Défaut 5 h (reco compte avec tokens d'agent).
    #[serde(default = "default_session_idle_ttl")]
    pub session_idle_ttl_secs: i64,
    /// Profils de quotas (ADR-0012). Un user sans profil explicite retombe
    /// sur `default_profile`.
    #[serde(default = "default_profiles")]
    pub profiles: Vec<Profile>,
    #[serde(default = "default_profile_name")]
    pub default_profile: String,
    /// Demandes d'invitation en attente (tracées : demandeur, date).
    /// Seul un admin peut inviter : un user non-admin qui veut partager
    /// avec un email sans compte demande ici, l'admin approuve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_requests: Vec<InviteRequest>,
    /// Clients OAuth enregistrés (RFC 7591 dynamic client registration) :
    /// clients publics (PKCE, pas de secret) type claude.ai. Persistés dans
    /// la config : l'enregistrement survit aux redémarrages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_clients: Vec<OAuthClient>,
}

/// Client OAuth public (MCP) : identifié par client_id, callback(s)
/// exacts, PKCE obligatoire côté authorize.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub created_at: i64,
}

fn default_auth_method() -> String {
    "local".to_string()
}

fn default_token_ttl() -> i64 {
    crate::authx::TOKEN_TTL_SECS
}

fn default_session_idle_ttl() -> i64 {
    crate::authx::SESSION_IDLE_TTL_SECS
}

fn default_user_quota() -> usize {
    5
}

fn default_max_tokens() -> usize {
    10
}

pub const ENV_KUBERNETES: &str = "kubernetes";
pub const ENV_VPS: &str = "vps";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    #[serde(rename = "type")]
    pub type_: String,
    /// VPS : hôte SSH (IP ou domaine)
    #[serde(default)]
    pub host: String,
    /// VPS : utilisateur SSH
    #[serde(default = "default_vps_user")]
    pub user: String,
    /// VPS : racine des sites sur le serveur
    #[serde(default = "default_webroot")]
    pub webroot: String,
    /// VPS : base de l'URL publique (défaut : http://<host>/)
    #[serde(default)]
    pub base_url: Option<String>,
    /// VPS : si défini, les URLs sont <path_base>/<site>/ — sites servis
    /// sur une route du domaine principal (un seul certificat requis).
    /// Prioritaire sur subdomain_base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_base: Option<String>,
    /// VPS : si défini, les URLs sont https://<site>.<subdomain_base>/
    #[serde(default)]
    pub subdomain_base: Option<String>,
    /// VPS : clé privée SSH à utiliser (optionnel)
    #[serde(default)]
    pub identity_file: Option<String>,
    /// VPS : racine des SOURCES d'apps kind=app (ADR-0011) — hors webroot :
    /// jamais servies en statique par nginx. Contenu : <user>/<page>/…
    #[serde(default = "default_apps_root")]
    pub apps_root: String,
    /// VPS : chemin du fichier « map » nginx des upstreams d'apps
    /// (généré par la plateforme). Absent = pas de reverse-proxy géré
    /// (e2e, environnements sans nginx).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_nginx_map: Option<String>,
    /// Kubernetes : chemin de kubeconfig dédié (défaut : kubeconfig de la machine)
    #[serde(default)]
    pub kubeconfig: Option<String>,
    /// Kubernetes : contexte à utiliser dans le kubeconfig
    #[serde(default)]
    pub context: Option<String>,
    /// Capacité : nombre maximum de sites hébergés (None = illimité).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites_per_host: Option<usize>,
    /// Capacité : refuser tout déploiement sous ce seuil d'espace disque
    /// libre (Mo). Défaut si absent : 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_disk_mb: Option<u64>,
    /// E5 (#28) config seam (ADR-0001): podman binary used by the remote
    /// commands. Default "podman"; the e2e harness substitutes a fake that
    /// records argv and stdin separately (ac78).
    #[serde(default = "default_podman_bin")]
    pub podman_bin: String,
}

fn default_podman_bin() -> String {
    "podman".to_string()
}

fn default_vps_user() -> String {
    "deploy".to_string()
}

fn default_webroot() -> String {
    "/var/www/on-internet".to_string()
}

fn default_apps_root() -> String {
    "/var/lib/on-internet/apps".to_string()
}

impl Environment {
    /// URL canonique d'un site (ADR-0009) : le sous-domaine est le NAMESPACE
    /// (username du propriétaire), le premier segment du chemin est la page.
    /// https://<user>.<base>/<name>/
    pub fn url_for_user(&self, user: &str, name: &str) -> String {
        let page = name.trim_matches('/');
        let user = user.trim_matches('/');
        if let Some(base) = &self.subdomain_base {
            return format!("https://{user}.{}/{page}/", base.trim_end_matches('.'));
        }
        if let Some(base) = &self.path_base {
            return format!("{}/{user}/{page}/", base.trim_end_matches('/'));
        }
        let base = self
            .base_url
            .clone()
            .unwrap_or_else(|| format!("http://{}/", self.host));
        format!("{}/{user}/{page}/", base.trim_end_matches('/'))
    }
}

impl GitConfig {
    /// Workdir effectif : la valeur de la config, ou le défaut si vide
    /// (sanitise une config persistée avant le fix Default).
    pub fn resolved_workdir(&self) -> &str {
        if self.workdir.is_empty() {
            "/var/lib/on-internet/repo"
        } else {
            &self.workdir
        }
    }
}

impl Config {
    /// Charge la config depuis le chemin donné par ON_INTERNET_CONFIG,
    /// sinon ./config.yaml. Retourne (config, chemin) pour pouvoir
    /// persister les modifications (users) ultérieurement.
    pub fn load() -> Result<(Self, String)> {
        let path = std::env::var("ON_INTERNET_CONFIG").unwrap_or_else(|_| "config.yaml".to_string());
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("impossible de lire la config {path}"))?;
        let mut cfg: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("config invalide: {path}"))?;
        // SEC-low-batch (#47-6): an empty-string auth_request_secret must
        // behave as UNSET — ct_eq("", "") would authenticate an absent
        // header against the internal endpoints.
        if cfg.auth_request_secret.as_deref() == Some("") {
            cfg.auth_request_secret = None;
        }
        // Normalize the git section: a config persisted before the explicit
        // Default may contain empty values (workdir, author, branch).
        if cfg.git.branch.is_empty() {
            cfg.git.branch = default_git_branch();
        }
        if cfg.git.workdir.is_empty() {
            cfg.git.workdir = default_git_workdir();
        }
        if cfg.git.author_name.is_empty() {
            cfg.git.author_name = default_git_author_name();
        }
        if cfg.git.author_email.is_empty() {
            cfg.git.author_email = default_git_author_email();
        }
        if cfg.smtp.encryption.is_empty() {
            cfg.smtp.encryption = default_smtp_encryption();
        }
        if cfg.smtp.port == 0 {
            cfg.smtp.port = default_smtp_port();
        }
        Ok((cfg, path))
    }

    /// Réécrit le fichier de config complet (après ajout/suppression d'un user).
    /// Le fichier contient des secrets : toujours créé/écrit en 0600.
    pub fn save(&self, path: &str) -> Result<()> {
        let raw = serde_yaml::to_string(self).context("sérialisation config")?;
        write_private(path, &raw).with_context(|| format!("écriture config {path}"))?;
        Ok(())
    }
}

/// Écrit un fichier sensible en 0600 (création ET resserrage si le fichier
/// existait déjà avec des droits plus larges).
#[cfg(unix)]
pub(crate) fn write_private(path: &str, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut f = opts.open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content)?;
    Ok(())
}

// ---------- État applicatif partagé ----------

/// État partagé par les handlers : config en mémoire ( RwLock ) + chemin de
/// persistance. Vit dans `store` (et pas dans `api`) pour que authx et les
/// futurs backends d'auth puissent y accéder sans dépendre de la couche HTTP.
#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<RwLock<Config>>,
    pub config_path: String,
    /// Sessions révocables (chantier B1a) — store persisté à côté de la config.
    pub sessions: Arc<RwLock<crate::sessions::SessionFile>>,
    /// E3-S4 (#68): parsed audit events, queryable via GET /admin/audit and
    /// MCP list_audit. The tracing log line stays the durable record.
    pub audit: Arc<crate::audit::AuditLog>,
}

/// Sauvegarde la config sur disque puis remplace l'état en mémoire.
pub fn persist(state: &AppState, cfg: Config) -> Result<(), String> {
    cfg.save(&state.config_path)
        .map_err(|e| e.to_string())?;
    *state.cfg.write().expect("lock config") = cfg;
    Ok(())
}

/// PR #69 review fix (R1, write-lock migration): write the config file to the
/// disk WITHOUT touching the lock. MUST be called while the caller holds the
/// state.cfg WRITE guard, so that the whole critical section (guard checks +
/// mutation + persist) runs under one lock — no read-clone/persist window, no
/// lost update. Live memory is the guarded Config mutated in place; the disk
/// write happens before the guard is released.
pub fn persist_locked(state: &AppState, cfg: &Config) -> Result<(), String> {
    cfg.save(&state.config_path).map_err(|e| e.to_string())
}

/// PR #69 round-2 fix (N1): persist to the disk while the caller STILL holds
/// the WRITE guard; on failure run `revert` to undo the live mutation, so
/// memory == disk again. Without this, a failed disk write would leave the
/// in-memory change alive (e.g. an authenticating token that no restart
/// ever approved) silently flushed by the next persisting request.
pub fn persist_or_revert<F>(state: &AppState, cfg: &mut Config, revert: F) -> Result<(), String>
where
    F: FnOnce(&mut Config),
{
    if let Err(e) = persist_locked(state, cfg) {
        revert(cfg);
        Err(e)
    } else {
        Ok(())
    }
}


impl AuthConfig {
    pub fn profile_of(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Profil effectif d'un user : son profil assigné, sinon le défaut.
    pub fn profile_for_user<'a>(&'a self, user: &crate::authx::AuthUser) -> Option<&'a Profile> {
        user.profile
            .as_deref()
            .and_then(|p| self.profile_of(p))
            .or_else(|| self.profile_of(&self.default_profile))
            .or_else(|| self.profiles.first())
    }
}

/// Quota de sites STATIQUES effectif : l'override legacy par user gagne,
/// sinon le profil (ADR-0012/0013). None = illimité.
pub fn effective_max_sites_static(cfg: &Config, user: &crate::authx::AuthUser) -> Option<usize> {
    user.max_sites
        .or_else(|| cfg.auth.profile_for_user(user).and_then(|p| p.max_sites_static))
        .or_else(|| {
            cfg.auth.profiles.is_empty().then_some(cfg.auth.default_max_sites)
        })
}

/// Quota d'APPS effectif (ADR-0013) : profil uniquement. None = illimité.
pub fn effective_max_apps(cfg: &Config, user: &crate::authx::AuthUser) -> Option<usize> {
    cfg.auth
        .profile_for_user(user)
        .and_then(|p| p.max_apps)
}

/// Quota de stockage object agrégé, en octets. None = illimité ou store
/// non configuré.
pub fn effective_storage_quota_bytes(cfg: &Config, user: &crate::authx::AuthUser) -> Option<u64> {
    cfg.auth
        .profile_for_user(user)
        .and_then(|p| p.storage_mb)
        .map(|mb| mb * 1024 * 1024)
}

/// E5 (#28): effective secrets quota (profile). None = unlimited.
pub fn effective_max_secrets(cfg: &Config, user: &crate::authx::AuthUser) -> Option<usize> {
    cfg.auth.profile_for_user(user).and_then(|p| p.max_secrets)
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    use crate::authx::AuthUser;

    fn user(profile: Option<&str>, max_sites: Option<usize>) -> AuthUser {
        AuthUser {
            name: "u".into(),
            email: None,
            role: "user".into(),
            password_hash: None,
            tokens: vec![],
            token_hash: None,
            reset_token_hash: None,
        mcp_login_hash: None,
            max_sites,
            profile: profile.map(|s| s.to_string()),
            totp_secret: None,
            totp_pending_secret: None,
            totp_recovery: vec![],
            required_totp: false,
        must_change_password: false,
            totp_last_counter: None,
            totp_step_up: false,
            invited_by: None,
            default_public: false,
        }
    }

    fn cfg() -> Config {
        // Config minimale : profiles par défaut via serde defaults.
        serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap()
    }

    #[test]
    fn profile_resolution_and_effective_quotas() {
        let c = cfg();
        // défaut = basic (5 sites / 50 Mo)
        let u = user(None, None);
        assert_eq!(effective_max_sites_static(&c, &u), Some(5));
        assert_eq!(effective_storage_quota_bytes(&c, &u), Some(50 * 1024 * 1024));
        // override legacy max_sites prioritaire sur le profil
        let u2 = user(None, Some(42));
        assert_eq!(effective_max_sites_static(&c, &u2), Some(42));
        // profil assigné
        let mut c2 = c.clone();
        c2.auth.profiles.push(Profile { name: "pro".into(), max_sites_static: Some(2), max_apps: Some(1), storage_mb: Some(10), max_secrets: None });
        let u3 = user(Some("pro"), None);
        assert_eq!(effective_max_sites_static(&c2, &u3), Some(2));
        assert_eq!(effective_max_apps(&c2, &u3), Some(1));
        assert_eq!(effective_storage_quota_bytes(&c2, &u3), Some(10 * 1024 * 1024));
        // profil inconnu -> retombe sur le défaut
        let u4 = user(Some("nope"), None);
        assert_eq!(effective_max_sites_static(&c2, &u4), Some(5));
        assert_eq!(effective_max_apps(&c, &u4), Some(2));
    }
}
