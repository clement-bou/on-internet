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
    /// Git save / versioning of published pages (ADR-0005):
    /// the repo is a mirror + desired-state manifest, never an engine.
    #[serde(default)]
    pub git: GitConfig,
    /// Sending magic links by email (invites, resets — then grants).
    /// Disabled by default: without SMTP, links stay displayed to the admin.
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
    /// Environment used when the request does not specify one.
    #[serde(default = "default_environment")]
    pub default_environment: String,
    /// Deployment targets: kubernetes or vps type.
    #[serde(default)]
    pub environments: std::collections::BTreeMap<String, Environment>,
    /// Pending invite requests (tracked: requester, date).
    /// Only an admin can invite: a non-admin user who wants to share
    /// with an email without an account asks here; the admin approves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_requests: Vec<InviteRequest>,
    /// Secret shared with nginx for the internal auth_request endpoint
    /// (/auth/site-access): calls without this header are
    /// rejected — the endpoint is not meant to be called directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_request_secret: Option<String>,
}

/// Invite request issued by a user (themselves non-admin):
/// only an admin can invite, so the request waits for their approval.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InviteRequest {
    pub id: String,
    pub email: String,
    /// Name of the user requesting the invite.
    pub requested_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: i64,
}

/// SMTP relay for magic link delivery (OVH, SendGrid, personal SMTP).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmtpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Relay host (e.g. ssl0.ovh.net).
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// "starttls" (default) or "tls" (implicit SMTPS, port 465).
    #[serde(default = "default_smtp_encryption")]
    pub encryption: String,
    #[serde(default)]
    pub username: String,
    /// Relay password — secret at rest (see SECURITY.md).
    #[serde(default)]
    pub password: String,
    /// Displayed sender (must be accepted by the relay).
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

/// Git mirror of the sites (best-effort, never blocks a deployment).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Remote of the backup repo (SSH or https).
    #[serde(default)]
    pub remote: String,
    #[serde(default = "default_git_branch")]
    pub branch: String,
    /// Local working clone (created on first sync).
    #[serde(default = "default_git_workdir")]
    pub workdir: String,
    /// Dedicated SSH key for push (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default = "default_git_author_name")]
    pub author_name: String,
    #[serde(default = "default_git_author_email")]
    pub author_email: String,
}

/// Explicit Default: `#[serde(default)]` on Config's `git` field
/// calls Default::default() WITHOUT the serde defaults of sub-fields —
/// without it, workdir would be empty on a config with no git section.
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

/// Object storage (ADR-0011 phase 3): per-user S3 buckets, quota in
/// number of buckets + size per bucket. Garage (S3-compatible) runs
/// on the VPS of the default environment; the registry below is
/// the source of truth for OWNERSHIP (bucket names contain
/// the user prefix, but parsing would be ambiguous: usernames with '-').
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Storage backend (ADR-0011): "hosted" (default — Garage on the
    /// VPS of the default environment, driven over SSH, native quotas)
    /// or "external" (remote S3-compatible object storage — not yet
    /// implemented; boot refuses explicitly rather than ignoring).
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    /// Path of garage.toml ON the VPS of the default environment
    /// (backend hosted). Absent = storage disabled on this instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub garage_config: Option<String>,
    /// E4 (#17): Garage DATA dir on the default VPS (ADR-0011) — the dir
    /// the backup job snapshots. Empty = default (resolved_garage_data_dir).
    #[serde(default = "default_garage_data_dir")]
    pub garage_data_dir: String,
    /// Remote garage binary (standard path).
    #[serde(default = "default_garage_bin")]
    pub garage_bin: String,
    /// Bucket quota PER USER.
    #[serde(default = "default_max_buckets")]
    pub max_buckets_per_user: usize,
    /// Max bucket size (MB) — enforced at the S3 level (hard limit).
    #[serde(default = "default_bucket_quota_mb")]
    pub bucket_quota_mb: u64,
    /// E5 (#19, ADR-0026 §4, owner answer Q4): default allocation of a new
    /// lake bucket, in MB. Absent = half the remaining box with a floor of
    /// 8 MiB. Lake-only — plain buckets keep the regime above untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lake_bucket_quota_mb: Option<u64>,
    /// Registry: ownership and creation date of each bucket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketEntry>,
    /// S3 keys per user (#14) — injected into app containers.
    /// secret_key AT REST in config.yaml (0600): same class as the
    /// session_secret and the TOTP secrets. NEVER returned by the API,
    /// the MCP or the UI — the key only lives server-side and in the
    /// container of the app that uses it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_keys: Vec<S3KeyEntry>,
    /// S3 endpoint SEEN BY app containers (standalone VPS mode):
    /// the `oi-garage` storage container, connected to the internal network
    /// of each app, resolved by podman DNS (F1+F2, audit 2026-10-30
    /// — no more host-loopback access from apps).
    #[serde(default = "default_app_s3_endpoint")]
    pub app_s3_endpoint: String,
    /// S3 keys per app (F3, ADR-0015): bucket scoping per site.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_keys: Vec<AppS3KeyEntry>,
    /// E5 (#19, ADR-0026 §3, ac217): host dir holding the pinned lake
    /// runtime — `litestream`, `duckdb`, `sqlite3` (digest-pinned by the
    /// server before every lake deploy), the platform wrapper
    /// `oi-lake-entrypoint.sh` and the `ext/` extension cache
    /// (zero-egress app containers cannot INSTALL duckdb extensions).
    /// Populated by deploy/install.sh; absence or digest mismatch refuses
    /// the deploy of a lake app.
    #[serde(default = "default_lake_runtime_dir")]
    pub lake_runtime_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3KeyEntry {
    pub owner: String,
    pub access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    pub created_at: i64,
}

/// PER-APP S3 key (F3, audit 2026-10-30 / ADR-0015): an app only sees
/// the buckets linked to ITS site — no more user key opening everything.
/// The user keeps their master key (user_keys) for management.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppS3KeyEntry {
    pub owner: String,
    /// Site/app name: the key only opens the buckets
    /// `site == Some(site)` of the same owner.
    pub site: String,
    pub access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    pub created_at: i64,
    /// E5 (#19, ac236): the slot this key serves (the preview key of the
    /// same (owner, site) coexists with the live one). Old rows deserialize
    /// as `live`.
    #[serde(default)]
    pub slot: BucketSlot,
}

fn default_app_s3_endpoint() -> String {
    "http://oi-garage.dns.podman:3900".to_string()
}

/// Default host dir of the pinned lake runtime (ac217).
fn default_lake_runtime_dir() -> String {
    "/opt/on-internet/lake-runtime".to_string()
}

/// E5 (#19, ADR-0026 §2): the registry class of a bucket. Identity is the
/// registry row — kind and slot are NEVER parsed back out of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BucketKind {
    /// Pre-E5 plain S3 bucket (`<owner>.<name>`, create_bucket path).
    Plain,
    /// Live DuckLake bucket (`lake.<owner>.<site>.<salt6>`).
    Lake,
    /// Preview DuckLake bucket (`lakepv.<owner>.<site>.<salt6>`).
    LakePv,
}

impl Default for BucketKind {
    fn default() -> Self {
        Self::Plain
    }
}

/// E5 (#19, ADR-0026 §2): the slot a bucket or key belongs to. Old rows
/// deserialize as `live` (serde default) with no behavior change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BucketSlot {
    Live,
    Preview,
}

impl Default for BucketSlot {
    fn default() -> Self {
        Self::Live
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketEntry {
    /// Full bucket name: <user>-<name>.
    pub full_name: String,
    /// "Short" name chosen by the user.
    pub name: String,
    pub owner: String,
    pub created_at: i64,
    /// Site/app the bucket is LINKED to (F3, ADR-0015): the per-app key
    /// only opens the buckets linked to its site. None = management via the
    /// user master key only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// E5 (#19, ac236): registry class of the bucket. Old rows deserialize
    /// as `plain` — behavior unchanged.
    #[serde(default)]
    pub kind: BucketKind,
    /// E5 (#19, ac236): slot of the bucket (live lake vs preview). Old rows
    /// deserialize as `live`.
    #[serde(default)]
    pub slot: BucketSlot,
    /// E5 (#19, ADR-0026 §4): allocation held by a lake bucket against the
    /// owner's storage box, in bytes. 0 = none (plain buckets, admins,
    /// box-less profiles).
    #[serde(default)]
    pub quota_bytes: u64,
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
    /// Canonical public URL of the API (e.g. https://api.on-internet.cloud).
    /// Used to build magic links: never the Host header (anti
    /// host-header poisoning). If absent: derived from the request.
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

/// Quota profile (ADR-0012): a user is attached to a profile, which
/// bounds their resources — number of sites and AGGREGATED object storage.
/// Default "basic" profile = 5 sites / 50 MB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    /// STATIC site quota. None = unlimited.
    /// (alias max_sites = pre-ADR-0013 v1 profiles)
    #[serde(default, alias = "max_sites", skip_serializing_if = "Option::is_none")]
    pub max_sites_static: Option<usize>,
    /// APP quota (stateful containers: web + API + MCP + storage).
    /// None = unlimited. (ADR-0013)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_apps: Option<usize>,
    /// Aggregated object storage quota of the user, in MB. None = unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_mb: Option<u64>,
    /// E5 (#28, ADR-0024 §7): secrets quota per user. None = unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_secrets: Option<usize>,
}

/// Default "basic" profile: 5 sites, 50 MB of storage.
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

/// User feedback (feature request / bug) posted to the GitHub issues
/// via the API — driven by the MCP (report_feedback). The token is
/// a secret: never serialized, read from the config (0600) or
/// the OI_GITHUB_TOKEN env var.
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

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Authentication method. Only current implementation: "local"
    /// (argon2 + signed sessions + Bearer tokens, in `authx`).
    /// Seam for future backends: "oidc" (Google/Microsoft/Apple or
    /// any IdP), "ldap". Boot explicitly refuses an unimplemented method
    /// (main.rs) rather than silently ignoring it.
    #[serde(default = "default_auth_method")]
    pub method: String,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    /// HMAC secret for sessions and magic links (auto-generated at boot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_secret: Option<String>,
    /// E7-S1b (ac292, #152): platform pairwise key — the HMAC key of the
    /// per-owner pairwise ids (derived at emission time in S1c, never
    /// stored). 32 random bytes hex, generated at boot when missing.
    /// Stored 0600 with the config and NEVER returned by any API/MCP/UI
    /// or log. Missing/empty -> no identity is emitted (fail closed).
    /// Rotation is BREAKING (every pairwise id changes) and is an
    /// explicit owner action: edit config.yaml + restart (ADR-0013
    /// rev 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairwise_key: Option<String>,
    /// Site quota applied to every new user (default: 5).
    #[serde(default = "default_user_quota")]
    pub default_max_sites: usize,
    /// Agent token quota PER USER (default: 10) — each token is
    /// a revocable identifier; an unbounded leak multiplies the surface
    /// (the OAuth flow mints one per client reconnection).
    #[serde(default = "default_max_tokens")]
    pub max_tokens_per_user: usize,
    /// Agent token lifetime in seconds (default: 90 days,
    /// `authx::TOKEN_TTL_SECS`). No token is permanent: at
    /// expiration, the agent is reconfigured (rollout) or goes back through
    /// the OAuth refresh. Existing date-less tokens get theirs at
    /// boot based on their real age.
    #[serde(default = "default_token_ttl")]
    pub token_ttl_secs: i64,
    /// #37 — IDLE timeout of UI sessions (cookie): beyond it, the
    /// session is expired server-side even if the absolute cap (7 d)
    /// is not reached. Default 5 h (recommended for accounts with agent tokens).
    #[serde(default = "default_session_idle_ttl")]
    pub session_idle_ttl_secs: i64,
    /// Quota profiles (ADR-0012). A user without an explicit profile falls
    /// back on `default_profile`.
    #[serde(default = "default_profiles")]
    pub profiles: Vec<Profile>,
    #[serde(default = "default_profile_name")]
    pub default_profile: String,
    /// Pending invite requests (tracked: requester, date).
    /// Only an admin can invite: a non-admin user who wants to share
    /// with an email without an account asks here; the admin approves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_requests: Vec<InviteRequest>,
    /// Registered OAuth clients (RFC 7591 dynamic client registration):
    /// public clients (PKCE, no secret) such as claude.ai. Persisted in
    /// the config: registration survives restarts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_clients: Vec<OAuthClient>,
}

/// Debug never leaks the secret fields of the auth config (session HMAC
/// secret, E7-S1b pairwise key) — review fix: a derived Debug on this
/// struct would print them into any {:?} formatting of the Config.
impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("method", &self.method)
            .field("users", &self.users)
            .field(
                "session_secret",
                &self.session_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "pairwise_key",
                &self.pairwise_key.as_ref().map(|_| "<redacted>"),
            )
            .field("default_max_sites", &self.default_max_sites)
            .field("max_tokens_per_user", &self.max_tokens_per_user)
            .field("token_ttl_secs", &self.token_ttl_secs)
            .field("session_idle_ttl_secs", &self.session_idle_ttl_secs)
            .field("profiles", &self.profiles)
            .field("default_profile", &self.default_profile)
            .field("invite_requests", &self.invite_requests)
            .field("oauth_clients", &self.oauth_clients)
            .finish_non_exhaustive()
    }
}

/// Public OAuth client (MCP): identified by client_id, exact callback(s),
/// PKCE required on the authorize side.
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
    /// VPS: SSH host (IP or domain)
    #[serde(default)]
    pub host: String,
    /// VPS: SSH user
    #[serde(default = "default_vps_user")]
    pub user: String,
    /// VPS: site root on the server
    #[serde(default = "default_webroot")]
    pub webroot: String,
    /// VPS: base of the public URL (default: http://<host>/)
    #[serde(default)]
    pub base_url: Option<String>,
    /// VPS: if set, URLs are <path_base>/<site>/ — sites served
    /// on a route of the main domain (a single certificate required).
    /// Takes precedence over subdomain_base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_base: Option<String>,
    /// VPS: if set, URLs are https://<site>.<subdomain_base>/
    #[serde(default)]
    pub subdomain_base: Option<String>,
    /// VPS: SSH private key to use (optional)
    #[serde(default)]
    pub identity_file: Option<String>,
    /// VPS: root of app sources kind=app (ADR-0011) — outside the webroot:
    /// never served statically by nginx. Content: <user>/<page>/…
    #[serde(default = "default_apps_root")]
    pub apps_root: String,
    /// VPS: path of the nginx "map" file for app upstreams
    /// (generated by the platform). Absent = no managed reverse-proxy
    /// (e2e, environments without nginx).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_nginx_map: Option<String>,
    /// Kubernetes: path of a dedicated kubeconfig (default: the machine's kubeconfig)
    #[serde(default)]
    pub kubeconfig: Option<String>,
    /// Kubernetes: context to use in the kubeconfig
    #[serde(default)]
    pub context: Option<String>,
    /// Capacity: max number of hosted sites (None = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sites_per_host: Option<usize>,
    /// Capacity: refuse any deployment below this free-disk threshold
    /// free (MB). Default if absent: 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_disk_mb: Option<u64>,
    /// E5 (#28) config seam (ADR-0001): podman binary used by the remote
    /// commands. Default "podman"; the e2e harness substitutes a fake that
    /// records argv and stdin separately (ac78).
    #[serde(default = "default_podman_bin")]
    pub podman_bin: String,
    /// E7-S1a (#152, ac281): root of the preview SOURCES — the preview
    /// sources live at `<previews_root>/<env_salt>/<user>/<name>` (env_salt
    /// the per-env FNV-1a webroot hash formatted `{:08x}`, as in the
    /// container names). An Option RESOLVED at use to
    /// `<apps_root>/../previews` (it cannot be a serde default fn because
    /// it depends on another field). `Config::load` REFUSES a resolved
    /// value EQUAL to, INSIDE, or CONTAINING any env's `apps_root` — boot
    /// aborts with a clear error (round-8 DS1: without this refusal a set
    /// field equal to apps_root would make a preview dir equal an app_dir
    /// and `rm -rf {pd}` could wipe a live app's sources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previews_root: Option<String>,
    /// E7-S1a (#152, ac286): per-env isolation store — ONE FILE PER ENV,
    /// resolved at use to `<previews_root>/<env_salt>/isolation.json`.
    /// Written LOCALLY by the server (atomic tmp+rename at 0600, NEVER
    /// over SSH; the file is only the boot-load mirror of the in-process
    /// snapshot the auth endpoints read under the one lock). A REMOTE-SSH
    /// env SHALL set an explicit path (the default describes the local
    /// host only). The resolved path likewise SHALL NOT be equal to,
    /// inside, or contain any apps_root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_store: Option<String>,
    /// E7-S1a (#152, ac286): isolation reconcile interval in seconds.
    /// Default 300; 0 = deploy/boot only (no periodic task). The reconcile
    /// runs REGARDLESS of ops.enabled.
    #[serde(default = "default_isolation_interval_secs")]
    pub isolation_interval_secs: u64,
}

fn default_podman_bin() -> String {
    "podman".to_string()
}

fn default_isolation_interval_secs() -> u64 {
    300
}

/// Per-environment salt (FNV-1a 32 over the trimmed webroot) — the ONE
/// implementation, shared by the container/network names
/// (src/providers/vps.rs) and the resolved isolation-store env level, so
/// both compute the SAME env tag. Formatted `{:08x}` at use.
pub fn env_salt_u32(webroot: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in webroot.trim_end_matches('/').bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    h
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
    /// E7-S1a (ac281): the resolved previews root — the set value when
    /// non-empty, else the default `<apps_root>/../previews` (next to
    /// apps_root; it cannot be a serde default fn depending on another
    /// field).
    pub fn resolved_previews_root(&self) -> String {
        match self.previews_root.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => p.to_string(),
            None => format!("{}/../previews", self.apps_root.trim_end_matches('/')),
        }
    }

    /// E7-S1a (ac286): the resolved per-env isolation store file —
    /// `<previews_root>/<env_salt>/isolation.json` (one file per env;
    /// env_salt `{:08x}` as in the container names).
    pub fn resolved_isolation_store(&self) -> String {
        match self.isolation_store.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => p.to_string(),
            None => format!(
                "{}/{:08x}/isolation.json",
                self.resolved_previews_root().trim_end_matches('/'),
                env_salt_u32(&self.webroot)
            ),
        }
    }

    /// E7-S1a (ac286): the isolation reconcile interval (0 = deploy/boot
    /// only).
    pub fn isolation_interval(&self) -> u64 {
        self.isolation_interval_secs
    }

    /// Canonical URL of a site (ADR-0009): the subdomain is the NAMESPACE
    /// (owner's username), the first path segment is the page.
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

/// E7-S1a (ac281, rev 10.1): lexical normalization of a path into
/// components — `.` and `..` segments resolved LEXICALLY (no filesystem
/// access), trailing slashes stripped. An absolute path carries a
/// sentinel first component so absolute and relative paths never compare
/// equal. The comparison used by the root refusal is COMPONENT-WISE on
/// this form, NOT textual equality: an `apps_root` written with a
/// trailing slash or a `..` segment must not make the DEFAULT
/// `<apps_root>/../previews` test as "inside".
pub(crate) fn normalize_path_components(p: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if p.starts_with('/') {
        out.push(String::from("\u{0}abs"));
    }
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s.to_string()),
        }
    }
    out
}

/// How two lexically-normalized paths relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathRel {
    Equal,
    /// a is inside b (b is a proper prefix of a).
    AInsideB,
    /// b is inside a.
    BInsideA,
    Disjoint,
}

/// Component-wise path relationship after lexical normalization.
pub(crate) fn path_rel(a: &str, b: &str) -> PathRel {
    let pa = normalize_path_components(a);
    let pb = normalize_path_components(b);
    if pa == pb {
        return PathRel::Equal;
    }
    if pb.len() < pa.len() && pa[..pb.len()] == pb[..] {
        return PathRel::AInsideB;
    }
    if pa.len() < pb.len() && pb[..pa.len()] == pa[..] {
        return PathRel::BInsideA;
    }
    PathRel::Disjoint
}

/// E7-S1a (ac281, round-8 DS1 HIGH): root refusal — `Config::load` (and
/// first use) REFUSES any resolved `previews_root` EQUAL to, INSIDE, or
/// CONTAINING any env's `apps_root` (boot aborts with a clear error), and
/// the resolved `isolation_store` path likewise SHALL NOT lie under (or
/// equal/contain) an apps_root. Only with this refusal is the ac281
/// "collision impossible by construction" proof true.
pub fn validate_env_roots(cfg: &Config) -> anyhow::Result<()> {
    let apps_roots: Vec<&str> = cfg
        .environments
        .values()
        .map(|e| e.apps_root.trim())
        .collect();
    for (name, env) in &cfg.environments {
        let pv = env.resolved_previews_root();
        let iso = env.resolved_isolation_store();
        for ar in &apps_roots {
            for (label, p) in [("previews_root", pv.as_str()), ("isolation_store", iso.as_str())] {
                match path_rel(p, ar) {
                    PathRel::Equal | PathRel::AInsideB | PathRel::BInsideA => {
                        anyhow::bail!(
                            "environment {name}: resolved {label} '{p}' is equal to, inside, or contains apps_root '{ar}' — refused (E7-S1a ac281 root refusal: the previews root must be a different root from every app_dir)"
                        );
                    }
                    PathRel::Disjoint => {}
                }
            }
        }
    }
    Ok(())
}

impl GitConfig {
    /// Effective workdir: the config value, or the default if empty
    /// (sanitizes a config persisted before the Default fix).
    pub fn resolved_workdir(&self) -> &str {
        if self.workdir.is_empty() {
            "/var/lib/on-internet/repo"
        } else {
            &self.workdir
        }
    }
}

impl Config {
    /// Loads the config from the path given by ON_INTERNET_CONFIG,
    /// otherwise ./config.yaml. Returns (config, path) so that
    /// later persist modifications (users).
    pub fn load() -> Result<(Self, String)> {
        let path = std::env::var("ON_INTERNET_CONFIG").unwrap_or_else(|_| "config.yaml".to_string());
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read config {path}"))?;
        let mut cfg: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("invalid config: {path}"))?;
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
        // E7-S1a (ac281, round-8 DS1): root refusal — boot aborts with a
        // clear error when a resolved previews_root / isolation_store is
        // equal to, inside, or contains any env's apps_root.
        validate_env_roots(&cfg).with_context(|| format!("invalid environment roots in config: {path}"))?;
        Ok((cfg, path))
    }

    /// Rewrites the full config file (after adding/removing a user).
    /// The file contains secrets: always written 0600, ATOMICALLY
    /// (E7-S1b ac291): tmp file in the same dir (O_EXCL, 0600,
    /// O_NOFOLLOW) + fsync + rename, so a crash mid-write can never
    /// leave a truncated config behind; when the directory is not
    /// writable or the file is a single-file bind mount, falls back to
    /// the in-place 0600 write with one logged warning (precedent:
    /// src/secrets.rs SecretsStore::save).
    pub fn save(&self, path: &str) -> Result<()> {
        let raw = serde_yaml::to_string(self).context("config serialization")?;
        write_private_atomic(path, &raw).with_context(|| format!("writing config {path}"))?;
        Ok(())
    }
}

/// E7-S1b (ac291/ac292, #152): boot migration, run under the config
/// WRITE lock BEFORE the listener binds (main.rs): every account gets
/// a stable internal id — minted exactly once, IDEMPOTENT (an existing
/// VALID id is kept, a missing or invalid one is minted/re-minted) —
/// and the pairwise key is generated when missing or malformed.
/// Returns true when the config changed; the caller then persists
/// (atomically, Config::save) and a persist failure ABORTS the boot —
/// the platform never serves with unpersisted ids.
pub fn backfill_stable_ids_and_pairwise_key(cfg: &mut Config) -> bool {
    let mut changed = false;
    for user in &mut cfg.auth.users {
        let needs = match &user.user_id {
            Some(id) => !crate::userid::is_valid(id.as_str()),
            None => true,
        };
        if needs {
            user.user_id = Some(crate::userid::UserId::mint());
            changed = true;
        }
    }
    let key_ok = cfg
        .auth
        .pairwise_key
        .as_deref()
        .map(crate::authx::is_valid_pairwise_key)
        .unwrap_or(false);
    if !key_ok {
        // 32 random bytes hex — the deploy/install.sh `openssl rand -hex 32` pattern.
        cfg.auth.pairwise_key = Some(crate::authx::generate_token());
        changed = true;
    }
    changed
}

/// Writes a sensitive file with 0600 (creation AND tightening if the file
/// already existed with broader permissions).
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

/// E7-S1b (ac291): atomic 0600 write — tmp file in the SAME directory,
/// created with O_EXCL (`create_new`, so a stale/planted tmp is
/// refused, not reused) at mode 0600 and with O_NOFOLLOW (a symlink
/// planted at the tmp name is not followed), unique name so concurrent
/// saves never interleave + fsync + rename, then tighten the target's
/// permissions and fsync the parent directory (best effort; a
/// relative path's empty parent maps to ".") so the rename itself is
/// durable. This is the shared config save path (Config::save); the
/// truncate-in-place `write_private` stays for the one-shot bootstrap
/// side files.
///
/// Deploy safety (review fix): when the tmp create OR the rename fails
/// because the DIRECTORY is not writable (PermissionDenied) or the
/// target is a single-file bind mount (cross-device EXDEV / busy
/// EBUSY on the rename), fall back to the previous in-place write
/// (`write_private`, same 0600 handling as before this story) and log
/// ONE warning per process naming the path and the reason — never the
/// content, which is secret. Boot must not abort for that reason
/// alone; it still aborts when the fallback write fails too.
#[cfg(unix)]
pub(crate) fn write_private_atomic(path: &str, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // A config path that is itself a symlink: write the link's target
    // (as the previous in-place write did) instead of replacing the link.
    let resolved = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(path)?
            .to_string_lossy()
            .into_owned(),
        _ => path.to_string(),
    };
    let path = resolved.as_str();
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_CTR: AtomicU64 = AtomicU64::new(0);
    // Random component: a tmp left by a crash can never collide with a
    // later save that reuses the same pid (e.g. PID 1 in a container).
    let tmp = format!(
        "{path}.tmp.{}.{}.{}",
        std::process::id(),
        TMP_CTR.fetch_add(1, Ordering::Relaxed),
        &crate::authx::generate_token()[..16]
    );
    let write = || -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        // O_EXCL: create_new(true) refuses an existing tmp (symlink
        // included) instead of truncating/following it.
        opts.write(true).create_new(true).mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        if fallback_worthy(&e) {
            warn_fallback_once(path, &e);
            // Previous in-place write, same 0600 handling as before this
            // story. If THIS fails too, the error propagates and the
            // boot aborts (Config::save failure).
            return write_private(path, content);
        }
        return Err(e.into());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    // Fsync the parent directory (best effort) so the rename is durable.
    // A relative path's parent is "" — map it to ".".
    let parent = std::path::Path::new(path).parent();
    let dir = match parent {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// True when the atomic write failed for a deploy-layout reason we can
/// safely fall back from: the directory not writable
/// (PermissionDenied) or a single-file bind mount at the target
/// (EXDEV cross-device / EBUSY busy on the rename). Raw OS codes: EXDEV
/// = 18, EBUSY = 16 (kept independent of std's ErrorKind coverage).
#[cfg(unix)]
fn fallback_worthy(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    // EXDEV = 18, EBUSY = 16, EROFS = 30 (read-only directory mount).
    matches!(e.raw_os_error(), Some(18) | Some(16) | Some(30))
}

/// Log ONE warning per process per path when the atomic save falls
/// back to the in-place write — names the path and the reason, never the
/// (secret) content.
#[cfg(unix)]
fn warn_fallback_once(path: &str, e: &std::io::Error) {
    use std::sync::{Mutex, OnceLock};
    static WARNED: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let set = WARNED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let mut set = set.lock().unwrap_or_else(|p| p.into_inner());
    if set.insert(path.to_string()) {
        tracing::warn!(
            "atomic save of {path} fell back to the in-place write (reason: {e}) — the config directory is not writable or the file is a single-file bind mount; fix the deploy layout"
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn write_private_atomic(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content)?;
    Ok(())
}

// ---------- Shared application state ----------

/// State shared by the handlers: in-memory config ( RwLock ) + path of
/// persistence. Lives in `store` (not in `api`) so that authx and the
/// future auth backends can reach it without depending on the HTTP layer.
#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<RwLock<Config>>,
    pub config_path: String,
    /// Revocable sessions (workstream B1a) — store persisted next to the config.
    pub sessions: Arc<RwLock<crate::sessions::SessionFile>>,
    /// E3-S4 (#68): parsed audit events, queryable via GET /admin/audit and
    /// MCP list_audit. The tracing log line stays the durable record.
    pub audit: Arc<crate::audit::AuditLog>,
}

/// Persists the config to disk then swaps the in-memory state.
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

    /// Effective profile of a user: their assigned profile, else the default.
    pub fn profile_for_user<'a>(&'a self, user: &crate::authx::AuthUser) -> Option<&'a Profile> {
        user.profile
            .as_deref()
            .and_then(|p| self.profile_of(p))
            .or_else(|| self.profile_of(&self.default_profile))
            .or_else(|| self.profiles.first())
    }

    /// r3 (bug review HIGH, ac240): does the user's EFFECTIVE profile
    /// resolve to `name`? Quota resolution goes through `profile_for_user`
    /// (assigned, else the default, else the first profile) — the ac240
    /// re-clamp selection must use the SAME resolution, never the raw
    /// `profile` field (a user with `profile: null` on the default
    /// profile must be re-clamped when the default shrinks).
    pub fn user_effective_profile_is(&self, user: &crate::authx::AuthUser, name: &str) -> bool {
        self.profile_for_user(user).is_some_and(|p| p.name == name)
    }
}

/// Effective STATIC site quota: the legacy per-user override wins,
/// else the profile (ADR-0012/0013). None = unlimited.
pub fn effective_max_sites_static(cfg: &Config, user: &crate::authx::AuthUser) -> Option<usize> {
    user.max_sites
        .or_else(|| cfg.auth.profile_for_user(user).and_then(|p| p.max_sites_static))
        .or_else(|| {
            cfg.auth.profiles.is_empty().then_some(cfg.auth.default_max_sites)
        })
}

/// Effective APP quota (ADR-0013): profile only. None = unlimited.
pub fn effective_max_apps(cfg: &Config, user: &crate::authx::AuthUser) -> Option<usize> {
    cfg.auth
        .profile_for_user(user)
        .and_then(|p| p.max_apps)
}

/// Aggregated object storage quota, in bytes. None = unlimited or store
/// not configured.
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
            user_id: Some(crate::userid::UserId::mint()),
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
        // Minimal config: default profiles via serde defaults.
        serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap()
    }

    #[test]
    fn profile_resolution_and_effective_quotas() {
        let c = cfg();
        // default = basic (5 sites / 50 MB)
        let u = user(None, None);
        assert_eq!(effective_max_sites_static(&c, &u), Some(5));
        assert_eq!(effective_storage_quota_bytes(&c, &u), Some(50 * 1024 * 1024));
        // legacy max_sites override wins over the profile
        let u2 = user(None, Some(42));
        assert_eq!(effective_max_sites_static(&c, &u2), Some(42));
        // assigned profile
        let mut c2 = c.clone();
        c2.auth.profiles.push(Profile { name: "pro".into(), max_sites_static: Some(2), max_apps: Some(1), storage_mb: Some(10), max_secrets: None });
        let u3 = user(Some("pro"), None);
        assert_eq!(effective_max_sites_static(&c2, &u3), Some(2));
        assert_eq!(effective_max_apps(&c2, &u3), Some(1));
        assert_eq!(effective_storage_quota_bytes(&c2, &u3), Some(10 * 1024 * 1024));
        // unknown profile -> falls back to the default
        let u4 = user(Some("nope"), None);
        assert_eq!(effective_max_sites_static(&c2, &u4), Some(5));
        assert_eq!(effective_max_apps(&c, &u4), Some(2));
    }

    /// r3 (bug review HIGH, ac240): the re-clamp user selection resolves
    /// the EFFECTIVE profile — the same resolution as the quota
    /// (assigned, else the default), never the raw `profile` field: a
    /// `profile: null` user on the default profile IS re-clamped when the
    /// default shrinks.
    #[test]
    fn effective_profile_selection_follows_quota_resolution() {
        let c = cfg();
        let unassigned = user(None, None);
        assert!(
            c.auth.user_effective_profile_is(&unassigned, "basic"),
            "a profile:null user lives on the default profile"
        );
        assert!(!c.auth.user_effective_profile_is(&unassigned, "pro"));
        let mut c2 = c.clone();
        c2.auth.profiles.push(Profile { name: "pro".into(), max_sites_static: None, max_apps: None, storage_mb: Some(10), max_secrets: None });
        let assigned = user(Some("pro"), None);
        assert!(c2.auth.user_effective_profile_is(&assigned, "pro"));
        assert!(!c2.auth.user_effective_profile_is(&assigned, "basic"));
        // An UNKNOWN assigned profile falls back to the default — the
        // quota resolution does, so the selection must too.
        let dangling = user(Some("nope"), None);
        assert!(c2.auth.user_effective_profile_is(&dangling, "basic"));
    }
}

#[cfg(test)]
mod s1b_tests {
    use super::*;

    fn cfg_with_users(users_yaml: &str) -> Config {
        serde_yaml::from_str(&format!(
            "server:\n  listen: 127.0.0.1:0\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\nauth:\n  session_secret: {}\n  users:\n{users_yaml}",
            crate::authx::generate_token()
        ))
        .unwrap()
    }

    /// ac291: the boot backfill mints a valid id for every pre-existing
    /// account exactly once — idempotent (a second run changes
    /// nothing), a valid existing id is KEPT. (An INVALID id cannot even
    /// be loaded: UserId's Deserialize rejects it, so the config refuses
    /// to boot — the re-mint branch in the backfill is defensive only.)
    #[test]
    fn ac291_backfill_ids_idempotent() {
        let mut cfg = cfg_with_users(
            "    - name: old\n      role: user\n    - name: has\n      role: user\n      user_id: u_aaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        );
        assert!(backfill_stable_ids_and_pairwise_key(&mut cfg), "first run changes");
        let ids: Vec<Option<String>> = cfg
            .auth
            .users
            .iter()
            .map(|u| u.user_id.as_ref().map(|i| i.as_str().to_string()))
            .collect();
        for (u, id) in cfg.auth.users.iter().zip(&ids) {
            let id = id.as_ref().expect("every account has an id after backfill");
            assert!(crate::userid::is_valid(id), "{}: valid id {id}", u.name);
        }
        assert_eq!(ids[1].as_deref(), Some("u_aaaaaaaaaaaaaaaaaaaaaaaaaa"), "valid existing id kept");
        // pairwise key generated
        let key = cfg.auth.pairwise_key.clone().expect("pairwise key generated");
        assert!(crate::authx::is_valid_pairwise_key(&key));
        // idempotent: second run changes nothing
        assert!(!backfill_stable_ids_and_pairwise_key(&mut cfg), "second run is a no-op");
        let ids2: Vec<Option<String>> = cfg
            .auth
            .users
            .iter()
            .map(|u| u.user_id.as_ref().map(|i| i.as_str().to_string()))
            .collect();
        assert_eq!(ids, ids2, "ids stable across backfills");
        assert_eq!(cfg.auth.pairwise_key.as_deref(), Some(key.as_str()), "key stable");
        // an empty/invalid key is regenerated
        cfg.auth.pairwise_key = Some(String::new());
        assert!(backfill_stable_ids_and_pairwise_key(&mut cfg));
        assert!(crate::authx::is_valid_pairwise_key(cfg.auth.pairwise_key.as_ref().unwrap()));
        // all ids distinct
        let mut uniq = std::collections::HashSet::new();
        for id in &ids2 {
            assert!(uniq.insert(id.clone().unwrap()));
        }
        // an invalid stored id refuses to PARSE (fail closed at load)
        assert!(serde_yaml::from_str::<Config>(
            "server:\n  listen: 127.0.0.1:0\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\nauth:\n  users:\n    - name: bad\n      role: user\n      user_id: not-an-id\n"
        )
        .is_err(), "an invalid user_id in config.yaml is a load error");
    }

    /// ac291: the config save is ATOMIC tmp+rename at 0600 — the content
    /// lands whole, the mode is 0600 (tightened even when the previous
    /// file was broader), and no tmp file is left behind.
    #[cfg(unix)]
    #[test]
    fn ac291_config_save_is_atomic_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("oi-store-s1b-{}", crate::authx::generate_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        let p = path.display().to_string();
        // pre-existing broader file
        std::fs::write(&path, "old: true\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let cfg = cfg_with_users("    - name: a\n      role: user\n");
        cfg.save(&p).expect("atomic save");
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("old: true") == false, "old content replaced: {raw}");
        assert!(raw.contains("name: a"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config is 0600");
        // no tmp leftovers
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no tmp file left: {leftovers:?}");
        // a second save replaces atomically again
        cfg.save(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw, "same content");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ac291 deploy safety (review fix): when the config's DIRECTORY is
    /// not writable, the atomic save falls back to the previous
    /// in-place write (same 0600 handling as before this story) instead
    /// of failing — boot must not abort for that reason alone. Uses a
    /// read-only temp dir containing a WRITABLE file. Skipped as root:
    /// root bypasses the read-only directory.
    #[cfg(unix)]
    #[test]
    fn ac291_atomic_save_falls_back_when_the_dir_is_read_only() {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(uid) = std::fs::read_to_string("/proc/self/uid") {
            if uid.trim() == "0" {
                eprintln!("skip: running as root (uid 0), the read-only dir does not block the tmp create");
                return;
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "oi-store-s1b-fallback-{}",
            crate::authx::generate_token()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        // a writable target file inside the soon-read-only directory
        std::fs::write(&path, "old: true\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let p = path.display().to_string();
        let res = write_private_atomic(&p, "new: true\n");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            res.is_ok(),
            "tmp create in the read-only dir fails with PermissionDenied -> the in-place fallback must succeed: {res:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new: true\n", "fallback wrote the content");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the fallback keeps 0600");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ac292 review fix: Debug of the auth config NEVER prints the
    /// pairwise key or the session secret — a derived Debug would leak
    /// them into any {:?} log of the config.
    #[test]
    fn ac292_auth_config_debug_redacts_secrets() {
        let mut cfg = cfg_with_users("    - name: a\n      role: user\n");
        cfg.auth.session_secret = Some("session-secret-value".to_string());
        cfg.auth.pairwise_key = Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string());
        let dbg = format!("{:?}", cfg.auth);
        assert!(!dbg.contains("session-secret-value"), "session secret redacted: {dbg}");
        assert!(!dbg.contains("0123456789abcdef"), "pairwise key redacted: {dbg}");
        assert!(dbg.contains("<redacted>"), "redaction marker present: {dbg}");
        // the whole Config's Debug goes through the redacted AuthConfig
        let dbg_cfg = format!("{:?}", cfg);
        assert!(!dbg_cfg.contains("0123456789abcdef"), "pairwise key redacted at the Config level too: {dbg_cfg}");
        // and the key still round-trips through serde untouched
        let raw = serde_yaml::to_string(&cfg).unwrap();
        assert!(raw.contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    }
}

#[cfg(test)]
mod s1a_tests {
    use super::*;

    fn cfg_with_env(env_yaml: &str) -> Config {
        serde_yaml::from_str(&format!(
            "server:\n  listen: 127.0.0.1:0\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\nauth:\n  users: []\ndefault_environment: vps-test\nenvironments:\n  vps-test:\n{env_yaml}"
        ))
        .unwrap()
    }

    const ENV_BASE: &str = "    type: vps\n    host: 127.0.0.1\n    user: deploy\n    webroot: /var/www/on-internet\n    apps_root: /var/lib/on-internet/apps\n";

    /// ac281 (rev 10.1) UNIT PIN: the DEFAULT `<apps_root>/../previews`
    /// is ACCEPTED (lexical normalization: `..` resolved, so it is the
    /// SIBLING of apps_root, disjoint), and the isolation store default
    /// `<previews_root>/<env_salt>/isolation.json` likewise.
    #[test]
    fn ac281_root_refusal_default_accepted() {
        let cfg = cfg_with_env(ENV_BASE);
        validate_env_roots(&cfg).expect("default previews root accepted");
        let env = &cfg.environments["vps-test"];
        assert_eq!(env.resolved_previews_root(), "/var/lib/on-internet/apps/../previews");
        let salt = env_salt_u32("/var/www/on-internet");
        assert_eq!(
            env.resolved_isolation_store(),
            format!("/var/lib/on-internet/apps/../previews/{salt:08x}/isolation.json")
        );
        assert_eq!(env.isolation_interval(), 300, "default reconcile interval");
    }

    /// ac281 (rev 10.1) UNIT PIN: `<apps_root>/x` is REFUSED (inside), a
    /// previews_root EQUAL to apps_root is refused, and one CONTAINING
    /// apps_root is refused; the isolation_store under apps_root too.
    #[test]
    fn ac281_root_refusal_set_values_refused() {
        for bad in [
            "    previews_root: /var/lib/on-internet/apps/x\n",
            "    previews_root: /var/lib/on-internet/apps\n",
            "    previews_root: /var/lib/on-internet\n",
            "    isolation_store: /var/lib/on-internet/apps/isolation.json\n",
            "    isolation_store: /var/lib/on-internet/apps\n",
        ] {
            let cfg = cfg_with_env(&format!("{ENV_BASE}{bad}"));
            assert!(validate_env_roots(&cfg).is_err(), "refused: {bad}");
        }
        // a disjoint explicit root is accepted, and an explicit
        // isolation_store outside apps_root too
        let cfg = cfg_with_env(&format!(
            "{ENV_BASE}    previews_root: /var/lib/on-internet/previews\n    isolation_store: /var/lib/on-internet/previews/iso.json\n    isolation_interval_secs: 0\n"
        ));
        validate_env_roots(&cfg).expect("disjoint explicit roots accepted");
        let env = &cfg.environments["vps-test"];
        assert_eq!(env.resolved_previews_root(), "/var/lib/on-internet/previews");
        assert_eq!(env.resolved_isolation_store(), "/var/lib/on-internet/previews/iso.json");
        assert_eq!(env.isolation_interval(), 0, "0 = deploy/boot only");
    }

    /// ac281 (rev 10.1): the comparison is COMPONENT-WISE after LEXICAL
    /// normalization — an apps_root written with a trailing slash or a
    /// `..` segment must NOT make the default test as "inside" (boot on a
    /// valid config must not abort).
    #[test]
    fn ac281_root_refusal_lexical_normalization() {
        for ar in [
            "/var/lib/on-internet/apps/",
            "/var/lib/on-internet/b/../apps",
            "/var/lib//on-internet/./apps",
        ] {
            let cfg = cfg_with_env(&format!(
                "    type: vps\n    host: 127.0.0.1\n    user: deploy\n    webroot: /var/www/on-internet\n    apps_root: {ar}\n"
            ));
            validate_env_roots(&cfg).unwrap_or_else(|e| panic!("apps_root {ar} must not abort boot on the default: {e:#}"));
        }
        // component-wise, not textual: /a/apps2 is NOT inside /a/apps
        assert_eq!(path_rel("/a/apps2", "/a/apps"), PathRel::Disjoint);
        assert_eq!(path_rel("/a/apps/x", "/a/apps"), PathRel::AInsideB);
        assert_eq!(path_rel("/a/apps", "/a/apps/x"), PathRel::BInsideA);
        assert_eq!(path_rel("/a/apps/", "/a/apps"), PathRel::Equal);
        assert_eq!(path_rel("/a/b/../apps/../previews", "/a/apps"), PathRel::Disjoint);
        assert_eq!(normalize_path_components("/a//b/./c/../d"), normalize_path_components("/a/b/d"));
    }

    /// E7-S1a: the env salt is the ONE shared FNV-1a implementation —
    /// vps.rs container names and the isolation-store env level compute
    /// the same tag.
    #[test]
    fn s1a_env_salt_is_fnv1a_of_trimmed_webroot() {
        assert_eq!(env_salt_u32("/var/www/on-internet"), env_salt_u32("/var/www/on-internet/"));
        // hand-computed FNV-1a 32 of "x"
        let mut h: u32 = 2166136261;
        h = (h ^ b'x' as u32).wrapping_mul(16777619);
        assert_eq!(env_salt_u32("x"), h);
        assert_eq!(format!("{:08x}", env_salt_u32("/var/www/on-internet")).len(), 8);
    }
}
