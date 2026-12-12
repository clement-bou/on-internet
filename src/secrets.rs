//! E5 secrets vault (#28, ADR-0024, specs/E5-secrets-db.md ac73-ac88).
//!
//! Per-user secrets sealed at rest with XChaCha20-Poly1305 in a dedicated
//! store file (0600) whose key lives in a separate key file (0400). The
//! vault is WRITE-ONLY towards agents/MCP/logs: no code path here ever
//! serializes a value — `SecretValue` has no `Serialize` impl and a
//! redacted `Debug`/`Display` — and values are decrypted only on the
//! injection path (podman secret creation over SSH stdin) or for the
//! redaction of relayed app output.
//!
//! The store is process-global (`SECRETS`, set once at boot after the
//! fail-closed checks in `boot`), mirroring the `CSRF_SECRET` pattern in
//! main.rs: deploy paths only carry `&Config`, so the vault hangs off a
//! `OnceLock` instead of threading `AppState` through every provider call.

use anyhow::{anyhow, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use zeroize::Zeroize;


/// Process-global vault, initialized once at boot by `boot`.
static SECRETS: OnceLock<RwLock<SecretsStore>> = OnceLock::new();

/// Install the booted store as the process-global vault (main.rs only).
pub fn init_global(store: SecretsStore) {
    let _ = SECRETS.set(RwLock::new(store));
}

/// Run `f` with the global vault. `None` when the boot never ran (unit
/// tests use `SecretsStore` directly, so they never touch the global).
pub fn with<R>(f: impl FnOnce(&SecretsStore) -> R) -> Option<R> {
    SECRETS.get().map(|l| f(&l.read().expect("lock secrets store")))
}

/// Same, with a mutable borrow (mutations persist via `save`).
pub fn with_mut<R>(f: impl FnOnce(&mut SecretsStore) -> R) -> Option<R> {
    SECRETS.get().map(|l| f(&mut l.write().expect("lock secrets store")))
}

/// Secret name contract (ac84): `^[A-Z][A-Z0-9_]{0,63}$`.
pub fn validate_secret_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().next().map(|b| b.is_ascii_uppercase()).unwrap_or(false)
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(anyhow!(
            "invalid secret name {name:?}: must match ^[A-Z][A-Z0-9_]{{0,63}}$"
        ))
    }
}

/// Hard cap on a secret value (ac84).
pub const MAX_VALUE_BYTES: usize = 16 * 1024;

/// Min/max entropy of a generated value (ac73: 16..64 bytes).
pub const MIN_GEN_BYTES: usize = 16;
pub const MAX_GEN_BYTES: usize = 64;

/// A decrypted secret value. NEVER serialized, NEVER logged: `Debug` and
/// `Display` print `[redacted]`, and the buffer is zeroized on drop.
pub struct SecretValue(Vec<u8>);

impl SecretValue {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn as_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.0).context("secret value is not UTF-8")
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::fmt::Display for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// ---------- persisted store format (never carries a plaintext value) ----------

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    /// Sealed canary record used at boot to prove the key opens the store
    /// (ac77). owner is the reserved `__canary__`.
    canary: CanaryEntry,
    #[serde(default)]
    records: Vec<SecretRecord>,
}

#[derive(Serialize, Deserialize, Clone)]
struct CanaryEntry {
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SecretRecord {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub kind: String, // "generated" | "filled"
    pub state: String, // "unset" | "set"
    pub version: u64,
    pub agent_linkable: bool,
    /// encoding of the generated value ("hex" | "base64url") — preserved
    /// across rotations (LOW-3, review PR #84). "hex" for filled.
    #[serde(default = "default_rec_encoding")]
    pub encoding: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub ciphertext: String,
    #[serde(default)]
    pub grants: Vec<Grant>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Grant {
    pub id: String,
    pub site: String,
    pub created_at: i64,
}

/// Metadata-only view returned by every surface (ac73/ac75/ac88): no
/// value, no length, no hash, no ciphertext.
#[derive(Serialize, Clone)]
pub struct SecretMeta {
    /// Random record id: a fill names the record its form showed (ac143).
    pub id: String,
    pub name: String,
    pub owner: String,
    pub kind: String,
    pub state: String,
    pub version: u64,
    pub agent_linkable: bool,
    pub grants: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl SecretRecord {
    fn meta(&self) -> SecretMeta {
        SecretMeta {
            id: self.id.clone(),
            name: self.name.clone(),
            owner: self.owner.clone(),
            kind: self.kind.clone(),
            state: self.state.clone(),
            version: self.version,
            agent_linkable: self.agent_linkable,
            grants: self.grants.iter().map(|g| g.site.clone()).collect(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Manifest entry (ac87): metadata only, so a restore recreates the grants.
#[derive(Serialize)]
pub struct ManifestSecret {
    pub owner: String,
    pub name: String,
    pub kind: String,
    pub state: String,
    pub version: u64,
    pub agent_linkable: bool,
    pub grants: Vec<String>,
}

// ---------- crypto ----------

const AAD_PREFIX: &str = "oi-secret-v1";

fn aad(owner: &str, id: &str, version: u64) -> Vec<u8> {
    format!("{AAD_PREFIX}|{owner}|{id}|{version}").into_bytes()
}

fn load_or_create_key(key_file: &Path) -> Result<[u8; 32]> {
    if key_file.exists() {
        let mut raw = std::fs::read(key_file)
            .with_context(|| format!("reading secrets key file {}", key_file.display()))?;
        let mut key = [0u8; 32];
        if raw.len() != 32 {
            raw.zeroize();
            return Err(anyhow!(
                "secrets key file {} is {} bytes, expected 32",
                key_file.display(),
                raw.len()
            ));
        }
        key.copy_from_slice(&raw);
        raw.zeroize();
        // Tighten permissions if the file was created with looser ones.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o400));
        }
        return Ok(key);
    }
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .context("reading /dev/urandom for the secrets key")?;
    // MED-2 (review PR #84): the key file is created with mode 0400 AT
    // CREATION (OpenOptions mode) — never a 0666&~umask window. Binary 32
    // bytes, not the text write_private.
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o400);
        match opts.open(key_file) {
            Ok(mut f) => {
                f.write_all(&key)?;
                f.sync_all()?;
                drop(f);
                let _ = std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o400));
                return Ok(key);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // created concurrently: fall through to the read path
            }
            Err(e) => {
                key.zeroize();
                return Err(e).with_context(|| format!("creating secrets key file {}", key_file.display()));
            }
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::write(key_file, &key)
            .with_context(|| format!("writing secrets key file {}", key_file.display()))?;
    }
    // read back through the canonical path (handles the create_new race)
    let mut raw = std::fs::read(key_file)
        .with_context(|| format!("reading back secrets key file {}", key_file.display()))?;
    let mut out = [0u8; 32];
    if raw.len() != 32 {
        raw.zeroize();
        key.zeroize();
        return Err(anyhow!("secrets key file {} is not 32 bytes", key_file.display()));
    }
    out.copy_from_slice(&raw);
    raw.zeroize();
    key.zeroize();
    Ok(out)
}

fn seal(key: &[u8; 32], owner: &str, id: &str, version: u64, value: &[u8]) -> Result<(String, String)> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce_bytes))
        .context("reading /dev/urandom for the nonce")?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, aead_payload(value, &aad(owner, id, version)))
        .map_err(|_| anyhow!("AEAD seal failed"))?;
    Ok((b64_encode(&nonce_bytes), b64_encode(&ct)))
}

fn open(key: &[u8; 32], owner: &str, id: &str, version: u64, nonce_b64: &str, ct_b64: &str) -> Result<SecretValue> {
    let nonce_raw = b64_decode(nonce_b64)?;
    let ct = b64_decode(ct_b64)?;
    if nonce_raw.len() != 24 {
        return Err(anyhow!("bad nonce length in secrets store"));
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce_raw),
            aead_payload(&ct, &aad(owner, id, version)),
        )
        .map_err(|_| anyhow!("AEAD open failed (wrong key or tampered record)"))?;
    Ok(SecretValue(pt))
}

/// AEAD payload with the AAD bound via the `Payload` struct.
fn aead_payload<'m, 'a>(msg: &'m [u8], aad: &'a [u8]) -> chacha20poly1305::aead::Payload<'m, 'a> {
    chacha20poly1305::aead::Payload { msg, aad }
}

// ---------- tiny base64 (standard alphabet) + hex ----------

pub(crate) fn b64_encode(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TBL[(n >> 18) as usize & 63] as char);
        out.push(TBL[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TBL[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[n as usize & 63] as char } else { '=' });
    }
    out
}

pub(crate) fn b64_decode(s: &str) -> Result<Vec<u8>> {
    crate::providers::vps::b64decode(s)
}

/// base64url (no padding) for `encoding: "base64url"` generation (ac73).
pub(crate) fn b64url_encode(data: &[u8]) -> String {
    b64_encode(data)
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            '=' => '\0',
            c => c,
        })
        .filter(|c| *c != '\0')
        .collect()
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_id() -> String {
    let mut buf = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("reading /dev/urandom");
    hex_encode(&buf)
}

/// CSPRNG value for `generate` (ac73). `encoding`: hex | base64url.
pub fn generate_value(bytes: usize, encoding: &str) -> Result<SecretValue> {
    if !(MIN_GEN_BYTES..=MAX_GEN_BYTES).contains(&bytes) {
        return Err(anyhow!(
            "generate.bytes must be {MIN_GEN_BYTES}..={MAX_GEN_BYTES}, got {bytes}"
        ));
    }
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("reading /dev/urandom for secret generation")?;
    let value = match encoding {
        "hex" => SecretValue(hex_encode(&buf).into_bytes()),
        "base64url" => SecretValue(b64url_encode(&buf).into_bytes()),
        other => return Err(anyhow!("generate.encoding must be \"hex\" or \"base64url\", got {other:?}")),
    };
    Ok(value)
}

// ---------- the store ----------

pub struct SecretsStore {
    path: PathBuf,
    key: [u8; 32],
    file: StoreFile,
}

/// The master key is zeroized when the store is dropped (LOW-1).
impl Drop for SecretsStore {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Debug never leaks the key or any ciphertext material.
impl std::fmt::Debug for SecretsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretsStore")
            .field("path", &self.path)
            .field("records", &self.file.records.len())
            .finish_non_exhaustive()
    }
}

/// Boot checks (ac77) + store load. Any failure is a hard error: the
/// caller (main) refuses to boot with the cause named.
pub fn boot(cfg: &crate::store::Config) -> Result<SecretsStore> {
    let sc = &cfg.secrets;
    if sc.backend != "builtin" {
        return Err(anyhow!(
            "secrets.backend = {:?} is not supported (implemented: builtin; external adapters come later, ADR-0024 §9)",
            sc.backend
        ));
    }
    let store_path = PathBuf::from(&sc.store_file);
    let key_path = PathBuf::from(&sc.key_file);
    // Path confinement (ac77 + review PR #84 MED-3): store/key paths must
    // be ABSOLUTE (a relative path would escape the prefix check), and the
    // prefix test canonicalizes the PARENT (the file itself may not exist
    // yet) so a symlinked parent cannot bypass the confinement.
    fn canon_approx(p: &Path) -> PathBuf {
        if let Ok(c) = p.canonicalize() {
            return c;
        }
        match (p.parent(), p.file_name()) {
            (Some(par), Some(name)) => par
                .canonicalize()
                .unwrap_or_else(|_| par.to_path_buf())
                .join(name),
            _ => p.to_path_buf(),
        }
    }
    for (label, p) in [("secrets.store_file", &store_path), ("secrets.key_file", &key_path)] {
        if !p.is_absolute() {
            return Err(anyhow!(
                "{label} must be an ABSOLUTE path, got {}",
                p.display()
            ));
        }
        let canon = canon_approx(p);
        for (other_label, other) in [
            ("git.workdir", cfg.git.resolved_workdir()),
            ("backup.snapshot_dir", &cfg.backup.snapshot_dir),
            ("storage.garage_data_dir", cfg.storage.resolved_garage_data_dir()),
        ] {
            let other_canon = canon_approx(Path::new(other));
            if canon.starts_with(&other_canon) {
                return Err(anyhow!(
                    "{label} ({}) must not live inside {other_label} ({}) — values would leak into the mirror/snapshot",
                    p.display(),
                    other
                ));
            }
        }
    }
    let key = load_or_create_key(&key_path)?;
    let file = if store_path.exists() {
        let raw = std::fs::read_to_string(&store_path)
            .with_context(|| format!("reading secrets store {}", store_path.display()))?;
        if raw.trim().is_empty() {
            new_store_file(&key)?
        } else {
            let mut f: StoreFile = serde_json::from_str(&raw)
                .with_context(|| format!("invalid secrets store {}", store_path.display()))?;
            // Fail closed (ac77): the key must open the canary record.
            open(
                &key,
                "__canary__",
                "canary",
                1,
                &f.canary.nonce,
                &f.canary.ciphertext,
            )
            .map_err(|e| {
                anyhow!(
                    "secrets store {} present but the key file {} does not open the canary record ({e}) — refusing to boot",
                    store_path.display(),
                    key_path.display()
                )
            })?;
            f.records.retain(|r| r.owner != "__canary__");
            // LOW-4 (review PR #84): a corrupted/tampered store must not
            // boot with invalid names (they end up in argv as mount targets).
            for r in &f.records {
                if let Err(e) = validate_secret_name(&r.name) {
                    return Err(anyhow!(
                        "secrets store {}: invalid record name {:?} ({e}) — refusing to boot",
                        store_path.display(),
                        r.name
                    ));
                }
                if let Err(e) = crate::domain::validate_name(&r.owner) {
                    return Err(anyhow!(
                        "secrets store {}: invalid owner {:?} ({e}) — refusing to boot",
                        store_path.display(),
                        r.owner
                    ));
                }
            }
            f
        }
    } else {
        new_store_file(&key)?
    };
    // Tighten store permissions if the file pre-existed with looser ones.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(SecretsStore {
        path: store_path,
        key,
        file,
    })
}

fn new_store_file(key: &[u8; 32]) -> Result<StoreFile> {
    let canary_value = random_id();
    let (nonce, ciphertext) = seal(key, "__canary__", "canary", 1, canary_value.as_bytes())?;
    Ok(StoreFile {
        version: 1,
        canary: CanaryEntry { nonce, ciphertext },
        records: Vec::new(),
    })
}

impl SecretsStore {
    fn save(&self) -> Result<()> {
        let raw = serde_json::to_string_pretty(&self.file).context("serializing secrets store")?;
        // LOW-g4 (review PR #84): atomic write — temp file (0600) + rename,
        // so a crash mid-write can never leave a truncated store.
        let tmp = self.path.with_extension("json.tmp");
        crate::store::write_private(&tmp.to_string_lossy(), &raw)
            .with_context(|| format!("writing secrets store tmp {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("atomic rename onto {}", self.path.display()))?;
        Ok(())
    }

    fn save_mut(&mut self) -> Result<()> {
        self.save()
    }

    // ----- queries -----

    pub fn list(&self, scope: Option<&str>) -> Vec<SecretMeta> {
        self.file
            .records
            .iter()
            .filter(|r| scope.map_or(true, |o| r.owner == o))
            .map(SecretRecord::meta)
            .collect()
    }

    pub fn get(&self, owner: &str, name: &str) -> Option<&SecretRecord> {
        self.file.records.iter().find(|r| r.owner == owner && r.name == name)
    }

    fn get_mut(&mut self, owner: &str, name: &str) -> Option<&mut SecretRecord> {
        self.file.records.iter_mut().find(|r| r.owner == owner && r.name == name)
    }

    pub fn count_owner(&self, owner: &str) -> usize {
        self.file.records.iter().filter(|r| r.owner == owner).count()
    }

    /// Decrypted value of a set secret (injection/redaction paths only).
    pub fn value_of(&self, owner: &str, name: &str) -> Result<Option<SecretValue>> {
        match self.get(owner, name) {
            None => Ok(None),
            Some(r) if r.state != "set" => Ok(None),
            Some(r) => Ok(Some(open(
                &self.key,
                &r.owner,
                &r.id,
                r.version,
                &r.nonce,
                &r.ciphertext,
            )?)),
        }
    }

    /// Grants of one site with their decrypted values (for podman secret
    /// materialization). Empty when the vault is unused.
    pub fn grants_with_values(&self, owner: &str, site: &str) -> Vec<(String, String, SecretValue)> {
        let mut out = Vec::new();
        for r in &self.file.records {
            if r.owner != owner {
                continue;
            }
            for g in &r.grants {
                if g.site == site && r.state == "set" {
                    if let Ok(v) = open(&self.key, &r.owner, &r.id, r.version, &r.nonce, &r.ciphertext) {
                        out.push((g.id.clone(), r.name.clone(), v));
                    }
                }
            }
        }
        out
    }

    /// All sites holding a grant for this owner (for user purge, ac83).
    pub fn sites_with_grants(&self, owner: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.file.records {
            if r.owner == owner {
                for g in &r.grants {
                    if !out.contains(&g.site) {
                        out.push(g.site.clone());
                    }
                }
            }
        }
        out
    }

    /// Grant ids of one site (for podman secret cleanup on delete/convert).
    pub fn grant_ids_for_site(&self, owner: &str, site: &str) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.file.records {
            if r.owner == owner {
                for g in &r.grants {
                    if g.site == site {
                        out.push(g.id.clone());
                    }
                }
            }
        }
        out
    }

    /// Sites holding a grant on a secret (for rollout on rotate/delete).
    pub fn granted_sites(&self, owner: &str, name: &str) -> Vec<String> {
        self.get(owner, name)
            .map(|r| r.grants.iter().map(|g| g.site.clone()).collect())
            .unwrap_or_default()
    }

    /// Manifest section (ac87): metadata only.
    pub fn manifest_entries(&self) -> Vec<ManifestSecret> {
        self.file
            .records
            .iter()
            .map(|r| ManifestSecret {
                owner: r.owner.clone(),
                name: r.name.clone(),
                kind: r.kind.clone(),
                state: r.state.clone(),
                version: r.version,
                agent_linkable: r.agent_linkable,
                grants: r.grants.iter().map(|g| g.site.clone()).collect(),
            })
            .collect()
    }

    // ----- mutations -----

    /// ac73/ac74: create a secret. With `generate`, seal a CSPRNG value and
    /// return the metadata; without, create an `unset` filled slot (the
    /// value arrives later through the panel fill form only).
    pub fn create(
        &mut self,
        owner: &str,
        name: &str,
        generate: Option<(usize, &str)>,
        link_site: Option<&str>,
    ) -> Result<SecretMeta> {
        validate_secret_name(name)?;
        if self.get(owner, name).is_some() {
            return Err(anyhow!("a secret named {name} already exists for {owner}"));
        }
        if let Some(site) = link_site {
            crate::domain::validate_name(site)?;
        }
        let now = crate::authx::now_epoch();
        let id = random_id();
        let (kind, state, agent_linkable, nonce, ciphertext, encoding): (String, String, bool, String, String, String) = match generate {
            Some((bytes, enc)) => {
                let enc = if enc == "base64url" { "base64url" } else { "hex" };
                let v = generate_value(bytes, enc)?;
                let (n, c) = seal(&self.key, owner, &id, 1, v.as_bytes())?;
                drop(v);
                ("generated".to_string(), "set".to_string(), true, n, c, enc.to_string())
            }
            None => {
                ("filled".to_string(), "unset".to_string(), false, String::new(), String::new(), "hex".to_string())
            }
        };
        let mut grants = Vec::new();
        if let Some(site) = link_site {
            grants.push(Grant {
                id: random_id(),
                site: site.to_string(),
                created_at: now,
            });
        }
        let rec = SecretRecord {
            id,
            owner: owner.to_string(),
            name: name.to_string(),
            kind,
            state,
            version: 1,
            agent_linkable,
            encoding,
            nonce,
            ciphertext,
            grants,
            created_at: now,
            updated_at: now,
        };
        let meta = rec.meta();
        self.file.records.push(rec);
        self.save_mut()?;
        Ok(meta)
    }

    /// ac74: panel fill of an unset/filled secret. Value cap 16 KiB (ac84).
    pub fn fill(&mut self, owner: &str, name: &str, value: &[u8]) -> Result<SecretMeta> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(anyhow!(
                "secret value too large: {} bytes (max {MAX_VALUE_BYTES})",
                value.len()
            ));
        }
        let now = crate::authx::now_epoch();
        let (id, kind, version) = {
            let rec = self
                .get(owner, name)
                .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
            if rec.kind != "filled" {
                return Err(anyhow!("only filled secrets accept a value (generated ones rotate)"));
            }
            (rec.id.clone(), rec.kind.clone(), rec.version + 1)
        };
        let _ = kind;
        let (nonce, ciphertext) = seal(&self.key, owner, &id, version, value)?;
        let rec = self.get_mut(owner, name).expect("checked above");
        rec.nonce = nonce;
        rec.ciphertext = ciphertext;
        rec.state = "set".to_string();
        rec.version = version;
        rec.updated_at = now;
        let meta = rec.meta();
        self.save_mut()?;
        Ok(meta)
    }

    /// SEC-88 (ac143): fill only the record and the apps the human saw on the
    /// form — the slot may have been re-created, pre-linked elsewhere, since.
    pub fn fill_shown(
        &mut self,
        owner: &str,
        name: &str,
        value: &[u8],
        id: Option<&str>,
        apps: Option<&[String]>,
    ) -> Result<SecretMeta> {
        if let Some(rec) = self.get(owner, name) {
            let mut now: Vec<&str> = rec.grants.iter().map(|g| g.site.as_str()).collect();
            let mut shown: Option<Vec<&str>> = apps.map(|a| a.iter().map(String::as_str).collect());
            now.sort_unstable();
            if let Some(s) = shown.as_mut() {
                s.sort_unstable();
            }
            if id != Some(rec.id.as_str()) || shown != Some(now) {
                return Err(anyhow!("secret_changed: this secret or its apps changed since the form was opened, reload it"));
            }
        }
        self.fill(owner, name, value)
    }

    /// ac81: rotate a generated secret — new CSPRNG value, version bump,
    /// ciphertext replaced (no history). Returns the new value for rollout.
    pub fn rotate(&mut self, owner: &str, name: &str) -> Result<(SecretMeta, SecretValue)> {
        let now = crate::authx::now_epoch();
        let (id, encoding, old) = {
            let rec = self
                .get(owner, name)
                .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
            if rec.kind != "generated" {
                return Err(anyhow!(
                    "rotate_secret applies to generated secrets; a filled value is replaced via the panel fill form"
                ));
            }
            if rec.state != "set" {
                return Err(anyhow!("secret {owner}/{name} is unset — nothing to rotate"));
            }
            (rec.id.clone(), rec.encoding.clone(), (rec.version, rec.nonce.clone(), rec.ciphertext.clone()))
        };
        // LOW-3 (review PR #84): keep the ORIGINAL encoding and recover the
        // entropy size correctly for base64url (unpadded 4->3 mapping).
        let bytes = if old.2.is_empty() {
            MIN_GEN_BYTES
        } else {
            let raw = open(&self.key, owner, &id, old.0, &old.1, &old.2)?;
            encoded_len_to_bytes(&encoding, raw.as_bytes().len())
        };
        let bytes = bytes.clamp(MIN_GEN_BYTES, MAX_GEN_BYTES);
        let new_value = generate_value(bytes, &encoding)?;
        let version = old.0 + 1;
        let (nonce, ciphertext) = seal(&self.key, owner, &id, version, new_value.as_bytes())?;
        let rec = self.get_mut(owner, name).expect("checked above");
        rec.nonce = nonce;
        rec.ciphertext = ciphertext;
        rec.version = version;
        rec.updated_at = now;
        let meta = rec.meta();
        self.save_mut()?;
        Ok((meta, new_value))
    }

    /// ac79/ac80: link a secret to an app site of the SAME owner.
    /// `via_agent` = MCP/bearer channel: refused for non-agent-linkable
    /// secrets (403 at the HTTP layer, audit secret_link_denied).
    pub fn link(&mut self, owner: &str, name: &str, site: &str, via_agent: bool) -> Result<SecretMeta> {
        crate::domain::validate_name(site)?;
        let rec = self
            .get_mut(owner, name)
            .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
        if via_agent && !rec.agent_linkable {
            return Err(anyhow!(
                "FORBIDDEN: secret {name} is not agent_linkable — link it from the panel (session) or toggle the flag there"
            ));
        }
        if rec.grants.iter().any(|g| g.site == site) {
            return Err(anyhow!("secret {name} is already granted to site {site}"));
        }
        rec.grants.push(Grant {
            id: random_id(),
            site: site.to_string(),
            created_at: crate::authx::now_epoch(),
        });
        rec.updated_at = crate::authx::now_epoch();
        let meta = rec.meta();
        self.save_mut()?;
        Ok(meta)
    }

    /// ac82: unlink — removes the grant (rollout handled by the caller).
    /// Returns the removed grant id so the caller can drop the podman secret.
    pub fn unlink(&mut self, owner: &str, name: &str, site: &str) -> Result<(SecretMeta, String)> {
        let rec = self
            .get_mut(owner, name)
            .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
        let pos = rec
            .grants
            .iter()
            .position(|g| g.site == site)
            .ok_or_else(|| anyhow!("secret {name} is not granted to site {site}"))?;
        let g = rec.grants.remove(pos);
        rec.updated_at = crate::authx::now_epoch();
        let meta = rec.meta();
        self.save_mut()?;
        Ok((meta, g.id))
    }

    /// ac80: toggle agent_linkable — panel only (enforced by the callers).
    pub fn set_agent_linkable(&mut self, owner: &str, name: &str, enabled: bool) -> Result<SecretMeta> {
        let rec = self
            .get_mut(owner, name)
            .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
        rec.agent_linkable = enabled;
        rec.updated_at = crate::authx::now_epoch();
        let meta = rec.meta();
        self.save_mut()?;
        Ok(meta)
    }

    /// ac83: delete — the caller revokes the grants first (rollout), then
    /// this destroys the ciphertext.
    pub fn delete(&mut self, owner: &str, name: &str) -> Result<SecretMeta> {
        let pos = self
            .file
            .records
            .iter()
            .position(|r| r.owner == owner && r.name == name)
            .ok_or_else(|| anyhow!("secret {owner}/{name} not found"))?;
        let rec = self.file.records.remove(pos);
        self.save_mut()?;
        Ok(rec.meta())
    }

    // ----- lifecycle -----

    /// ac82: site rename carries its grants to the new name.
    pub fn rename_site_grants(&mut self, owner: &str, from: &str, to: &str) -> Result<()> {
        let now = crate::authx::now_epoch();
        for r in &mut self.file.records {
            if r.owner == owner {
                for g in &mut r.grants {
                    if g.site == from {
                        g.site = to.to_string();
                    }
                }
                r.updated_at = now;
            }
        }
        self.save_mut()
    }

    /// ac82: app deleted or converted to static — its grants are removed
    /// (the secrets themselves survive). Returns the removed grant ids.
    pub fn remove_site_grants(&mut self, owner: &str, site: &str) -> Vec<String> {
        let mut removed = Vec::new();
        let now = crate::authx::now_epoch();
        for r in &mut self.file.records {
            if r.owner == owner {
                let before = r.grants.len();
                r.grants.retain(|g| {
                    if g.site == site {
                        removed.push(g.id.clone());
                        false
                    } else {
                        true
                    }
                });
                if r.grants.len() != before {
                    r.updated_at = now;
                }
            }
        }
        let _ = self.save_mut();
        removed
    }

    /// ac83: user deleted — purge all their secrets. Returns the purged
    /// metadata (for audit) and all grant ids (for podman secret cleanup).
    pub fn purge_user(&mut self, owner: &str) -> (Vec<SecretMeta>, Vec<String>) {
        let mut metas = Vec::new();
        let mut grant_ids = Vec::new();
        let mut kept = Vec::new();
        for r in std::mem::take(&mut self.file.records) {
            if r.owner == owner {
                grant_ids.extend(r.grants.iter().map(|g| g.id.clone()));
                metas.push(r.meta());
            } else {
                kept.push(r);
            }
        }
        self.file.records = kept;
        let _ = self.save_mut();
        (metas, grant_ids)
    }

    /// ac83/ac141: an account rename carries secrets and grants over. The
    /// owner is bound into each ciphertext, so values are re-sealed. All or
    /// nothing: on error the store is unchanged.
    pub fn rename_owner(&mut self, from: &str, to: &str) -> Result<()> {
        if self.count_owner(to) > 0 {
            return Err(anyhow!("{to} already owns secrets"));
        }
        let now = crate::authx::now_epoch();
        let mut records = self.file.records.clone();
        for r in records.iter_mut().filter(|r| r.owner == from) {
            if r.state == "set" {
                match open(&self.key, from, &r.id, r.version, &r.nonce, &r.ciphertext) {
                    Ok(v) => (r.nonce, r.ciphertext) = seal(&self.key, to, &r.id, r.version, v.as_bytes())?,
                    // already unreadable: carried over as is
                    Err(_) => tracing::warn!("secret {from}/{} is unreadable, renamed as is", r.name),
                }
            }
            r.owner = to.to_string();
            r.updated_at = now;
        }
        let before = std::mem::replace(&mut self.file.records, records);
        if let Err(e) = self.save_mut() {
            self.file.records = before;
            return Err(e);
        }
        Ok(())
    }

    // ----- redaction (ac85) -----

    /// Replace every current granted value of `owner`/`site` — raw and
    /// base64 — with `[redacted:NAME]` in relayed app output. Since SEC-130
    /// (#130) the source of truth extends past the vault: the caller also
    /// hands in the S3_* credential pairs the platform injected into THIS
    /// app (its own grant — the vault does not hold them), and their values
    /// are redacted by the same mechanism, so an app echoing its own key
    /// material cannot leave it behind in an operational artifact.
    pub fn redact_for_site(
        &self,
        owner: &str,
        site: &str,
        text: &str,
        s3_env: &[(String, String)],
    ) -> String {
        let mut out = text.to_string();
        for r in &self.file.records {
            if r.owner != owner || r.state != "set" {
                continue;
            }
            if !r.grants.iter().any(|g| g.site == site) {
                continue;
            }
            if let Ok(v) = open(&self.key, &r.owner, &r.id, r.version, &r.nonce, &r.ciphertext) {
                if let Ok(s) = std::str::from_utf8(v.as_bytes()) {
                    if !s.is_empty() {
                        out = out.replace(s, &format!("[redacted:{}]", r.name));
                        let b64 = b64_encode(v.as_bytes());
                        if !b64.is_empty() {
                            out = out.replace(&b64, &format!("[redacted:{}]", r.name));
                        }
                    }
                }
            }
        }
        // SEC-130 (#130): the app's own injected S3 credentials — values
        // only (never the /run/secrets/S3_* file names, which are not
        // values and must stay readable), raw + base64 like the vault.
        // Only the pairs granted to THIS site are handed in, so the key of
        // another app never matches.
        for (name, value) in s3_env {
            if value.is_empty() {
                continue;
            }
            out = out.replace(value, &format!("[redacted:{name}]"));
            let b64 = b64_encode(value.as_bytes());
            if !b64.is_empty() {
                out = out.replace(&b64, &format!("[redacted:{name}]"));
            }
        }
        out
    }
}

fn default_rec_encoding() -> String {
    "hex".to_string()
}

/// Entropy size (bytes) of an encoded generated value: hex = 2 chars/byte;
/// base64url unpadded = 4 chars per 3 bytes with 0..2 trailing chars.
fn encoded_len_to_bytes(encoding: &str, len: usize) -> usize {
    match encoding {
        "hex" => len / 2,
        _ => match len % 4 {
            0 => len / 4 * 3,
            2 => len / 4 * 3 + 1,
            3 => len / 4 * 3 + 2,
            _ => len / 4 * 3, // invalid unpadded length — clamped below anyway
        },
    }
}

// ---------- audit (ac86) ----------

/// One `[audit]` line + one ring entry. NEVER carries a value: target is
/// `<owner>/<NAME>`, `new` is a site name or a version.
pub fn audit(
    state: &crate::store::AppState,
    action: &str,
    actor: &str,
    owner: &str,
    name: &str,
    new: Option<&str>,
    source: &str,
) {
    let at = crate::authx::now_epoch();
    let actor_d = crate::api::admin::audit_field(actor);
    let target_d = crate::api::admin::audit_field(&format!("{owner}/{name}"));
    let new_d = new.map(crate::api::admin::audit_field);
    let source_d = crate::api::admin::audit_field(source);
    let mut line = format!("[audit] {action} actor={actor_d} target={target_d}");
    if let Some(n) = &new_d {
        line.push_str(&format!(" new={n}"));
    }
    line.push_str(&format!(" at={at} source={source_d}"));
    tracing::info!("{line}");
    crate::audit::record(
        state,
        crate::audit::event(at, action, &actor_d, &target_d, None, None, new_d.as_deref(), Some(&source_d)),
    );
}

// ---------- unit tests (ac76 portability + redaction, robustness) ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "oi-secrets-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn test_cfg(d: &Path) -> crate::store::Config {
        let mut cfg: crate::store::Config = serde_yaml::from_str(
            "server:\n  listen: 127.0.0.1:0\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n",
        )
        .unwrap();
        cfg.secrets.store_file = d.join("secrets.json").display().to_string();
        cfg.secrets.key_file = d.join("secrets.key").display().to_string();
        cfg
    }

    #[test]
    fn secret_value_is_redacted_and_not_serializable() {
        let v = SecretValue(b"super-secret".to_vec());
        assert_eq!(format!("{v:?}"), "[redacted]");
        assert_eq!(format!("{v}"), "[redacted]");
        let _ = v.as_bytes();
        // LOW-g6 (review PR #84): autoref-specialization pin — if
        // SecretValue ever gains `Serialize`, `(&w).ser()` resolves to the
        // TRAIT method (true) instead of the inherent one (false) and this
        // test FAILS at runtime.
        struct Wrap<'a, T: ?Sized>(&'a T);
        impl<T: ?Sized> Wrap<'_, T> {
            fn ser(&self) -> bool {
                false
            }
        }
        trait SerYes {
            fn ser(&self) -> bool {
                true
            }
        }
        impl<T: serde::Serialize + ?Sized> SerYes for &Wrap<'_, T> {}
        let w = Wrap(&v);
        assert!(!(&w).ser(), "SecretValue must NOT implement Serialize (a value would become JSON-reachable)");
    }

    #[test]
    fn name_validation() {
        assert!(validate_secret_name("API_KEY").is_ok());
        assert!(validate_secret_name("A").is_ok());
        assert!(validate_secret_name("aPI").is_err());
        assert!(validate_secret_name("1API").is_err());
        assert!(validate_secret_name("API-KEY").is_err());
        assert!(validate_secret_name(&"A".repeat(65)).is_err());
        assert!(validate_secret_name("").is_err());
    }

    #[test]
    fn store_roundtrip_and_ciphertext_portability_ac76() {
        let d = tempdir("roundtrip");
        let cfg = test_cfg(&d);
        let mut store = boot(&cfg).unwrap();
        // store file + key file perms
        let _ = store.create("alice", "API_KEY", Some((32, "hex")), None).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let kp = std::fs::metadata(d.join("secrets.key")).unwrap();
            let sp = std::fs::metadata(d.join("secrets.json")).unwrap();
            assert_eq!(sp.permissions().mode() & 0o777, 0o600);
            assert_eq!(kp.permissions().mode() & 0o777, 0o400);
        }
        let meta = store.create("alice", "TOKEN", None, Some("app1")).unwrap();
        assert_eq!(meta.kind, "filled");
        assert_eq!(meta.state, "unset");
        assert!(!meta.agent_linkable);
        assert_eq!(meta.grants, vec!["app1".to_string()]);
        let meta = store.fill("alice", "TOKEN", b"canary-value-123").unwrap();
        assert_eq!(meta.state, "set");
        assert_eq!(meta.version, 2);
        // value roundtrip
        let v = store.value_of("alice", "TOKEN").unwrap().unwrap();
        assert_eq!(v.as_bytes(), b"canary-value-123");
        // canary absent from the store file and from config serialization
        let raw = std::fs::read_to_string(d.join("secrets.json")).unwrap();
        assert!(!raw.contains("canary-value-123"), "plaintext value in the store file: {raw}");
        assert!(!raw.contains("super-secret"));
        // reload from disk (boot re-checks the canary)
        let mut store2 = boot(&cfg).unwrap();
        // rotate bumps version and replaces the value
        let (m, nv) = store2.rotate("alice", "API_KEY").unwrap();
        assert_eq!(m.version, 2);
        let v2 = store2.value_of("alice", "API_KEY").unwrap().unwrap();
        assert_eq!(nv.as_bytes(), v2.as_bytes(), "rotated value roundtrips");
        let old_v = store2.value_of("alice", "TOKEN").unwrap().unwrap();
        assert_eq!(old_v.as_bytes(), b"canary-value-123");
        // ciphertext copied onto another record fails to open (AAD binding, ac76)
        store2.create("alice", "PORT", Some((16, "hex")), None).unwrap();
        let (n, c) = {
            let rec = store2.get("alice", "TOKEN").unwrap();
            (rec.nonce.clone(), rec.ciphertext.clone())
        };
        {
            let rec2 = store2.get_mut("alice", "PORT").unwrap();
            rec2.nonce = n;
            rec2.ciphertext = c;
        }
        assert!(store2.value_of("alice", "PORT").is_err(), "ported ciphertext must not open");
        // link rules
        assert!(store2.link("alice", "TOKEN", "app2", true).is_err(), "agent link of a filled secret refused (ac80)");
        store2.link("alice", "TOKEN", "app2", false).unwrap();
        store2.link("alice", "API_KEY", "app1", true).unwrap();
        // unlink returns the grant id
        let (_, gid) = store2.unlink("alice", "API_KEY", "app1").unwrap();
        assert_eq!(gid.len(), 16);
        // redaction raw + base64 (ac85)
        let text = format!("leak {} and {}", "canary-value-123", b64_encode(b"canary-value-123"));
        let r = store2.redact_for_site("alice", "app2", &text, &[]);
        assert!(r.contains("[redacted:TOKEN]"), "redacted: {r}");
        assert!(!r.contains("canary-value-123"));
        // delete
        let m = store2.delete("alice", "TOKEN").unwrap();
        assert_eq!(m.name, "TOKEN");
        assert!(store2.get("alice", "TOKEN").is_none());
        // purge user
        store2.create("bob", "X", Some((16, "base64url")), None).unwrap();
        let (metas, gids) = store2.purge_user("bob");
        assert_eq!(metas.len(), 1);
        assert!(gids.is_empty());
        assert!(store2.get("bob", "X").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// SEC-130 (#130, ac208/ac210): the redaction filter also covers the
    /// S3 credential pairs the platform injected into THIS app. The caller
    /// hands in key material only (deploy.rs filters); values raw + base64
    /// are replaced with [redacted:NAME], the /run/secrets/S3_* file names
    /// are not values and stay readable, and the key of another app (not
    /// in the pairs) never matches.
    #[test]
    fn redact_for_site_covers_injected_s3_credentials_sec130() {
        let d = tempdir("sec130");
        let mut store = boot(&test_cfg(&d)).unwrap();
        // a granted vault secret: the ac85 path composes with the extension
        store.create("alice", "TOKEN", None, None).unwrap();
        store.fill("alice", "TOKEN", b"canary-value-123").unwrap();
        store.link("alice", "TOKEN", "app2", false).unwrap();
        let access = "GKsec1300000000000000aa";
        let secret = "sec130-secret-0123456789abcdef";
        let s3_env = vec![
            ("S3_ACCESS_KEY".to_string(), access.to_string()),
            ("S3_SECRET_KEY".to_string(), secret.to_string()),
        ];
        // multi-line relayed output: the mounted file path, an error
        // message carrying the value, a bare echo, the base64 twin, and a
        // granted vault value on the same pass
        let text = format!(
            "reading /run/secrets/S3_SECRET_KEY\nerror: S3 auth failed with {access}\nS3_SECRET_KEY={secret}\nb64={}\ntoken=canary-value-123\n",
            b64_encode(secret.as_bytes())
        );
        let r = store.redact_for_site("alice", "app2", &text, &s3_env);
        assert!(r.contains("/run/secrets/S3_SECRET_KEY"), "file path stays readable: {r}");
        assert!(!r.contains(secret), "secret value leaked: {r}");
        assert!(!r.contains(access), "access key leaked: {r}");
        assert!(r.contains("[redacted:S3_SECRET_KEY]"), "secret marker: {r}");
        assert!(r.contains("[redacted:S3_ACCESS_KEY]"), "access marker: {r}");
        assert!(!r.contains(&b64_encode(secret.as_bytes())), "base64 twin leaked: {r}");
        assert!(r.contains("[redacted:TOKEN]"), "vault redaction unchanged: {r}");
        // the key of ANOTHER app is not in this site's pairs: never matches
        let other = "GKotherapp00000000000bb";
        let r2 = store.redact_for_site("alice", "app2", &format!("other app key: {other}"), &s3_env);
        assert!(r2.contains(other), "another app's key must not match: {r2}");
        // an empty value redacts (and mangles) nothing
        let r3 = store.redact_for_site("alice", "app2", "plain line", &[("S3_SECRET_KEY".to_string(), String::new())]);
        assert_eq!(r3, "plain line");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rename_owner_reseals_and_carries_unreadable_records_ac141() {
        let d = tempdir("rename");
        let mut store = boot(&test_cfg(&d)).unwrap();
        store.create("mar", "GOOD", None, None).unwrap();
        store.fill("mar", "GOOD", b"value-1").unwrap();
        store.create("mar", "BROKEN", Some((16, "hex")), None).unwrap();
        // sealed under another owner, as a rename before this fix left it
        let (n, c) = seal(&store.key, "old-mar", &store.get("mar", "BROKEN").unwrap().id, 1, b"lost").unwrap();
        let rec = store.get_mut("mar", "BROKEN").unwrap();
        (rec.nonce, rec.ciphertext) = (n, c.clone());
        store.rename_owner("mar", "marie").unwrap();
        assert_eq!(store.value_of("marie", "GOOD").unwrap().unwrap().as_bytes(), b"value-1");
        assert!(store.value_of("marie", "BROKEN").is_err());
        assert_eq!(store.get("marie", "BROKEN").unwrap().ciphertext, c, "carried over as is");
        // a target that owns records is refused and nothing moves
        store.create("bob", "X", None, None).unwrap();
        assert!(store.rename_owner("marie", "bob").is_err());
        assert_eq!(store.count_owner("marie"), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn boot_refuses_wrong_key_ac77() {
        let d = tempdir("wrongkey");
        let cfg = test_cfg(&d);
        let mut store = boot(&cfg).unwrap();
        store.create("alice", "K", Some((16, "hex")), None).unwrap();
        drop(store);
        // replace the key file with another key -> boot must refuse
        let other = d.join("other.key");
        let mut k = [0u8; 32];
        std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut k).unwrap();
        std::fs::write(&other, &k).unwrap();
        let mut cfg2 = test_cfg(&d);
        cfg2.secrets.key_file = other.display().to_string();
        assert!(boot(&cfg2).is_err(), "boot must refuse a key that does not open the canary");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn boot_refuses_confined_paths_ac77() {
        let d = tempdir("confinement");
        let mut cfg = test_cfg(&d);
        cfg.git.workdir = d.join("repo").display().to_string();
        std::fs::create_dir_all(d.join("repo")).unwrap();
        cfg.secrets.store_file = d.join("repo/secrets.json").display().to_string();
        let err = boot(&cfg).unwrap_err().to_string();
        assert!(err.contains("git.workdir"), "confinement error names the cause: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn boot_refuses_non_builtin_backend_ac77() {
        let d = tempdir("backend");
        let mut cfg = test_cfg(&d);
        cfg.secrets.backend = "vault".to_string();
        let err = boot(&cfg).unwrap_err().to_string();
        assert!(err.contains("builtin"), "backend error: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn value_cap_16kib_ac84() {
        let d = tempdir("cap");
        let cfg = test_cfg(&d);
        let mut store = boot(&cfg).unwrap();
        store.create("a", "BIG", None, None).unwrap();
        assert!(store.fill("a", "BIG", &vec![b'x'; MAX_VALUE_BYTES + 1]).is_err());
        assert!(store.fill("a", "BIG", &vec![b'x'; MAX_VALUE_BYTES]).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
