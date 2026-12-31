//! E5 DuckLake (#19, ADR-0026) — naming, allocation ledger and site
//! resolution for per-app databases. Increment 1 (ac236/ac237/ac216/ac238/
//! ac240/ac241): registry identity, the storage-box ledger and enable_lake.
//! The runtime, query path and sharing land in later increments.
//!
//! Identity is the REGISTRY row, never a name (ADR-0026 §2): kind and slot
//! live in `storage.buckets` / `storage.app_keys` and are never parsed back
//! out of a bucket or key name.

use anyhow::Result;

use crate::store::{BucketEntry, BucketKind, BucketSlot, Config};

/// S3/Garage cap on a bucket name (ADR-0026 §2).
pub const LAKE_NAME_MAX: usize = 63;
/// Floor of the default lake allocation (owner answer Q4: half the
/// remaining box, floor 8 MiB).
pub const LAKE_FLOOR_BYTES: u64 = 8 * 1024 * 1024;
/// Length of the CSPRNG hex salt of a lake bucket name.
pub const LAKE_SALT_LEN: usize = 6;

// ---------- Naming (ac237, ADR-0026 §2) ----------

/// 6 CSPRNG hex chars — the recreation-proof salt of a lake bucket name.
/// `generate_token` reads 32 bytes from /dev/urandom; the first 6 hex
/// chars carry 24 bits of the same CSPRNG stream.
pub fn salt6() -> String {
    crate::authx::generate_token()[..LAKE_SALT_LEN].to_string()
}

/// First 8 hex chars of SHA-256 — the hashed fallback token of a lake name.
pub fn h8(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(s.as_bytes());
    format!("{digest:x}")[..8].to_string()
}

/// Lake bucket name: `<prefix>.<owner>.<site>.<salt6>` (preview:
/// `lakepv.` prefix), DNS-safe dot-joined tokens, total ≤ 63. When the
/// readable form exceeds the S3/Garage cap it falls back to the hashed
/// form `<prefix>.<h8(owner)>.<h8(site)>.<salt6>` (ADR-0026 §2). Pure —
/// callers validate owner/site with `domain::validate_name` first and
/// NEVER run this through `validate_bucket_name` / `create_bucket`.
pub fn lake_bucket_name(slot: BucketSlot, owner: &str, site: &str, salt: &str) -> String {
    let prefix = match slot {
        BucketSlot::Live => "lake",
        BucketSlot::Preview => "lakepv",
    };
    let readable = format!("{prefix}.{owner}.{site}.{salt}");
    if readable.chars().count() <= LAKE_NAME_MAX {
        return readable;
    }
    format!("{prefix}.{}.{}.{salt}", h8(owner), h8(site))
}

/// Garage-valid grammar of a lake bucket name: four DNS-safe tokens joined
/// by dots, total length ≤ 63. Plain-bucket rules (`validate_bucket_name`)
/// forbid dots — this is the dedicated lake grammar (ac237).
pub fn lake_name_is_valid(name: &str) -> bool {
    let tokens: Vec<&str> = name.split('.').collect();
    name.chars().count() <= LAKE_NAME_MAX
        && tokens.len() == 4
        && tokens.iter().all(|t| {
            !t.is_empty()
                && t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && t.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
                && t.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// The live lake registered for (owner, site), if any (ac236: identity is
/// the registry row — kind and slot come from the entry, never the name).
pub fn live_lake<'a>(cfg: &'a Config, owner: &str, site: &str) -> Option<&'a BucketEntry> {
    cfg.storage.buckets.iter().find(|b| {
        b.owner == owner
            && b.site.as_deref() == Some(site)
            && b.kind == BucketKind::Lake
            && b.slot == BucketSlot::Live
    })
}

/// The preview lake registered for (owner, site), if any (ac212).
pub fn preview_lake<'a>(cfg: &'a Config, owner: &str, site: &str) -> Option<&'a BucketEntry> {
    cfg.storage.buckets.iter().find(|b| {
        b.owner == owner
            && b.site.as_deref() == Some(site)
            && b.kind == BucketKind::LakePv
            && b.slot == BucketSlot::Preview
    })
}

/// Any lake (live or preview) for (owner, site).
pub fn any_lake<'a>(cfg: &'a Config, owner: &str, site: &str) -> Option<&'a BucketEntry> {
    cfg.storage.buckets.iter().find(|b| {
        b.owner == owner
            && b.site.as_deref() == Some(site)
            && (b.kind == BucketKind::Lake || b.kind == BucketKind::LakePv)
    })
}

// ---------- Site resolution (enable_lake: kind=app only) ----------

/// Why an enable_lake call cannot proceed on the named site.
#[derive(Debug, PartialEq, Eq)]
pub enum LakeSiteError {
    /// No such site in the caller's namespace — 404, existence not leaked
    /// (ac214).
    NotFound,
    /// The site exists but is not a kind=app site (ac210).
    NotAnApp,
}

/// Resolve the target of a lake operation in the OWNER's own namespace:
/// the site must exist and be kind=app (ac210). Lake routes never target
/// another user's namespace — that refusal (404 + `lake_access_denied`,
/// admin included, ac214) is decided one layer up, before this runs.
pub async fn resolve_lake_site(cfg: &Config, owner: &str, site: &str) -> Result<(), LakeSiteError> {
    if crate::domain::validate_name(owner).is_err() || crate::domain::validate_name(site).is_err() {
        return Err(LakeSiteError::NotFound);
    }
    // Deterministic env order (r1 review, finding 10): a name that exists
    // as `static` in one env and `app` in another must not answer by map
    // iteration order — sorted env names, first hit decides.
    let mut envs: Vec<&String> = cfg.environments.keys().collect();
    envs.sort();
    for env_name in envs {
        // Fail closed on a provider error: an unreadable meta is not a
        // green light (same rule as access::site_access_allowed).
        match crate::access::cached_meta(cfg, env_name, owner, site).await {
            Ok(Some(meta)) => {
                return if meta.kind.as_deref() == Some(crate::domain::KIND_APP) {
                    Ok(())
                } else {
                    Err(LakeSiteError::NotAnApp)
                };
            }
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!("lake: meta unreadable for {owner}/{site} on {env_name}: {e}");
                continue;
            }
        }
    }
    Err(LakeSiteError::NotFound)
}

// ---------- The storage-box ledger (ac216/ac238/ac240/ac241, ADR-0026 §4) ----------

/// The box refused the allocation: names the box and the allocated total
/// (ac216). Lake-only — plain buckets never meet this error.
#[derive(Debug, PartialEq, Eq)]
pub struct LakeQuotaError {
    pub box_bytes: u64,
    pub allocated_bytes: u64,
}

impl std::fmt::Display for LakeQuotaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "lake quota exceeded: the storage box holds {} MB and lake allocations already hold {} MB — release an allocation or raise the profile storage quota",
            self.box_bytes / (1024 * 1024),
            self.allocated_bytes / (1024 * 1024)
        )
    }
}

impl std::error::Error for LakeQuotaError {}

/// Why the ledger refused an enable_lake call. The API maps this to a
/// status by TYPE (downcast, the BUG-101 pattern) — never by message
/// substrings (r1 review, finding 4).
#[derive(Debug, PartialEq, Eq)]
pub enum LakeRefusal {
    /// The box is exhausted (ac216) — 429, the error names the box and
    /// the allocated total.
    Box(LakeQuotaError),
    /// An explicit `quota_mb: 0` (r1 review finding 1): not an allocation
    /// and not "no quota" — 400. The "0 = no quota" magic is gone:
    /// no-quota is the ledger's explicit answer for admins and box-less
    /// profiles only.
    ZeroQuota,
}

impl std::fmt::Display for LakeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LakeRefusal::Box(e) => write!(f, "{e}"),
            LakeRefusal::ZeroQuota => write!(
                f,
                "invalid quota_mb: 0 is not a lake allocation — pass a positive number of MB or omit quota_mb (admins and profiles without a storage box get no Garage quota automatically)"
            ),
        }
    }
}

impl std::error::Error for LakeRefusal {}

/// Σ of the owner's lake allocations (kind lake and lakepv entries — plain
/// buckets stay out of the box, owner answer Q9).
pub fn lake_allocated_bytes(cfg: &Config, owner: &str) -> u64 {
    cfg.storage
        .buckets
        .iter()
        .filter(|b| b.owner == owner && b.kind != BucketKind::Plain)
        .map(|b| b.quota_bytes)
        .sum()
}

/// Decide the allocation of a new lake bucket against the owner's box
/// (ADR-0026 §4): `min(quota_mb override if any, else half the remaining
/// box with a floor of 8 MiB, box − Σ current allocations)`. Returns
/// `Ok(None)` — the EXPLICIT no-quota marker — for admins and box-less
/// profiles (no Garage quota, the ledger never refuses — ac241); refuses
/// (naming the box and the allocated total) only when nothing remains
/// (ac216) and on an explicit `quota_mb: 0` (r1 review finding 1). The
/// config seam `lake_bucket_quota_mb: Some(0)` is treated as unset — an
/// operator misconfiguration cannot turn the default into an unbounded
/// lake either. Pure over one config snapshot — enable_lake calls it
/// under the config WRITE lock so two concurrent creations can never
/// both pass (ac238).
pub fn decide_lake_allocation(
    cfg: &Config,
    owner: &str,
    quota_mb: Option<u64>,
) -> std::result::Result<Option<u64>, LakeRefusal> {
    // An explicit 0 is a client error for EVERYONE (admin included): it is
    // not an allocation and never a request for "no quota".
    if quota_mb == Some(0) {
        return Err(LakeRefusal::ZeroQuota);
    }
    let user = cfg.auth.users.iter().find(|u| u.name == owner);
    // ac241: admins are exempt on lakes — no Garage quota, no refusal.
    if user.map(|u| u.role == "admin").unwrap_or(false) {
        return Ok(None);
    }
    // No box (profile storage_mb absent) — nothing to enforce.
    let box_bytes = match user.and_then(|u| crate::store::effective_storage_quota_bytes(cfg, u)) {
        Some(b) => b,
        None => return Ok(None),
    };
    let allocated = lake_allocated_bytes(cfg, owner);
    let remaining = box_bytes.saturating_sub(allocated);
    if remaining == 0 {
        return Err(LakeRefusal::Box(LakeQuotaError {
            box_bytes,
            allocated_bytes: allocated,
        }));
    }
    let requested = match quota_mb.or_else(|| cfg.storage.lake_bucket_quota_mb.filter(|mb| *mb > 0)) {
        Some(mb) => mb.saturating_mul(1024 * 1024),
        None => (remaining / 2).max(LAKE_FLOOR_BYTES),
    };
    Ok(Some(requested.min(remaining)))
}

/// ac240 — pure re-clamp of the owner's lakes after a profile shrink:
/// entries are re-clamped in `created_at` order, each to
/// `min(quota_i, box − Σ already clamped)`, never below current usage.
/// Input: (created_at, quota_bytes, usage_bytes) per lake, in any order;
/// output: the new quotas aligned with the input. A growth changes
/// nothing (min never raises a quota).
/// Wired (r2 reviews) to the profile-edit paths (REST admin + MCP
/// update_profile / set_user_profile) via storage::plan_reclamp_lakes /
/// reclamp_lakes_under_lock: registry caps under the config write lock,
/// Garage set-quotas after the guard is dropped. r3 (bug review): the
/// usage is the REAL `bucket info` pass (lake_usage_snapshot, read before
/// the lock) — a cap never cuts below current usage; a computed 0-byte
/// cap is refused by the planner (a lake keeps its cap).
pub fn reclamp_lakes(lakes: Vec<(i64, u64, u64)>, box_bytes: u64) -> Vec<u64> {
    let mut order: Vec<usize> = (0..lakes.len()).collect();
    order.sort_by_key(|&i| (lakes[i].0, i));
    let mut budget = box_bytes;
    let mut out = vec![0u64; lakes.len()];
    for &i in &order {
        let (_, quota, usage) = lakes[i];
        let clamped = quota.min(budget).max(usage);
        out[i] = clamped;
        budget = budget.saturating_sub(clamped);
    }
    out
}

// ---------- Unit tests: registry serde, naming grammar, ledger math ----------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AppS3KeyEntry, BucketEntry};

    fn cfg() -> Config {
        serde_yaml::from_str(
            "server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n",
        )
        .unwrap()
    }

    fn entry(kind: BucketKind, slot: BucketSlot, quota: u64, created_at: i64) -> BucketEntry {
        BucketEntry {
            full_name: format!("lake.mia.s{created_at}.salt{created_at:03}"),
            name: format!("s{created_at}"),
            owner: "mia".into(),
            created_at,
            site: Some(format!("s{created_at}")),
            kind,
            slot,
            quota_bytes: quota,
        }
    }

    // ---------- ac236: serde back-compat ----------

    #[test]
    fn legacy_entries_deserialize_plain_live_and_lakes_round_trip() {
        // A pre-E5 bucket row has no kind/slot/quota_bytes: plain/live/0,
        // no behavior change.
        let e: BucketEntry = serde_yaml::from_str(
            "full_name: clement-todo-data\nname: todo-data\nowner: clement\ncreated_at: 1\nsite: todo\n",
        )
        .unwrap();
        assert_eq!(e.kind, BucketKind::Plain);
        assert_eq!(e.slot, BucketSlot::Live);
        assert_eq!(e.quota_bytes, 0);
        // A pre-E5 app key has no slot: live.
        let k: AppS3KeyEntry = serde_yaml::from_str(
            "owner: mia\nsite: todo\naccess_key: GK1\ncreated_at: 1\n",
        )
        .unwrap();
        assert_eq!(k.slot, BucketSlot::Live);
        // A lake entry round-trips its identity fields.
        let l = entry(BucketKind::Lake, BucketSlot::Live, 8 * 1024 * 1024, 1);
        let raw = serde_yaml::to_string(&l).unwrap();
        assert!(raw.contains("kind: lake"), "{raw}");
        assert!(raw.contains("slot: live"), "{raw}");
        assert!(raw.contains("quota_bytes"), "{raw}");
        let back: BucketEntry = serde_yaml::from_str(&raw).unwrap();
        assert_eq!((back.kind, back.slot, back.quota_bytes), (l.kind, l.slot, l.quota_bytes));
    }

    // ---------- ac237: naming grammar ----------

    #[test]
    fn lake_names_are_readable_dns_safe_and_capped() {
        let live = lake_bucket_name(BucketSlot::Live, "mia", "todo", "a1b2c3");
        assert_eq!(live, "lake.mia.todo.a1b2c3");
        assert!(lake_name_is_valid(&live));
        let pv = lake_bucket_name(BucketSlot::Preview, "mia", "todo", "a1b2c3");
        assert_eq!(pv, "lakepv.mia.todo.a1b2c3");
        assert!(lake_name_is_valid(&pv));
        // Long owner + site (40 chars each): the readable form would exceed
        // 63 — the hashed fallback applies (29 chars, still unique by salt).
        let long_owner = "o".repeat(40);
        let long_site = "s".repeat(40);
        let readable = format!("lake.{long_owner}.{long_site}.a1b2c3");
        assert!(readable.chars().count() > LAKE_NAME_MAX);
        let hashed = lake_bucket_name(BucketSlot::Live, &long_owner, &long_site, "a1b2c3");
        assert_eq!(
            hashed,
            format!("lake.{}.{h}.a1b2c3", h8(&long_owner), h = h8(&long_site))
        );
        assert!(lake_name_is_valid(&hashed), "{hashed}");
        assert!(hashed.chars().count() <= LAKE_NAME_MAX);
        // The fallback tokens are deterministic: the same owner and site
        // always map to the same name, and the two tokens of one name are
        // the pair (owner, site) — not two samples of one input. (32-bit
        // h8 collision-freedom is not claimed; the salt carries the
        // uniqueness of the name.)
        assert_eq!(h8(&long_owner), h8(&long_owner));
        assert_ne!(h8(&long_owner), h8(&long_site));
        // The plain-bucket grammar (no dots) rejects lake names — the two
        // paths stay disjoint (a lake name can never pass validate_bucket_name).
        assert!(crate::storage::validate_bucket_name(&live).is_err());
    }

    #[test]
    fn salts_are_six_hex_chars() {
        for _ in 0..8 {
            let s = salt6();
            assert_eq!(s.len(), LAKE_SALT_LEN);
            assert!(s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
    }

    // ---------- ac216/ac238/ac241: ledger math ----------

    fn user_cfg(role: &str, storage_mb: Option<u64>) -> Config {
        let mut c = cfg();
        c.auth.users.push(crate::authx::AuthUser {
            name: "mia".into(),
            email: None,
            role: role.into(),
            password_hash: None,
            tokens: vec![],
            token_hash: None,
            reset_token_hash: None,
            mcp_login_hash: None,
            max_sites: None,
            profile: None,
            totp_secret: None,
            totp_pending_secret: None,
            totp_recovery: vec![],
            required_totp: false,
            must_change_password: false,
            totp_last_counter: None,
            totp_step_up: false,
            invited_by: None,
            default_public: false,
        });
        c.auth.profiles.push(crate::store::Profile {
            name: "p".into(),
            max_sites_static: None,
            max_apps: None,
            storage_mb,
            max_secrets: None,
        });
        c.auth.default_profile = "p".into();
        c
    }

    fn mb(n: u64) -> u64 {
        n * 1024 * 1024
    }

    #[test]
    fn default_allocation_is_half_the_remaining_box_with_a_floor() {
        let mut c = user_cfg("user", Some(50));
        // Fresh box: half of 50 MB.
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(25)));
        // Remaining 10 MB: half would be 5 MB — the 8 MiB floor applies,
        // still bounded by what remains.
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(40), 1));
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(8)));
        // Remaining 4 MB: the floor cannot exceed the box — 4 MB.
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(6), 2));
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(4)));
    }

    #[test]
    fn explicit_override_wins_but_never_exceeds_the_box() {
        let mut c = user_cfg("user", Some(50));
        assert_eq!(decide_lake_allocation(&c, "mia", Some(40)).unwrap(), Some(mb(40)));
        // An override larger than the box is clamped to the box (ADR-0026
        // §4: allocation = min(override, box − Σ)).
        assert_eq!(decide_lake_allocation(&c, "mia", Some(60)).unwrap(), Some(mb(50)));
        // ...and to what remains once other lakes hold allocations.
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(30), 1));
        assert_eq!(decide_lake_allocation(&c, "mia", Some(40)).unwrap(), Some(mb(20)));
        // The config seam (storage.lake_bucket_quota_mb) is the default
        // when no argument is passed.
        c.storage.lake_bucket_quota_mb = Some(10);
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(10)));
        assert_eq!(decide_lake_allocation(&c, "mia", Some(12)).unwrap(), Some(mb(12)));
        // The seam set to 0 is a misconfiguration, not a request for an
        // unbounded lake: it is ignored, the default applies (sec review 1).
        c.storage.lake_bucket_quota_mb = Some(0);
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(10)), "half of what remains");
    }

    /// r1 review finding 1 (both reviewers): an explicit `quota_mb: 0` is
    /// refused for EVERYONE — it is not an allocation, and never a request
    /// for "no quota" (that marker is the ledger's own `Ok(None)`).
    #[test]
    fn explicit_zero_quota_is_refused_for_everyone() {
        let mut c = user_cfg("user", Some(50));
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(40), 1));
        assert_eq!(decide_lake_allocation(&c, "mia", Some(0)), Err(LakeRefusal::ZeroQuota));
        // Admins are exempt from the box, not from the invalid request.
        let a = user_cfg("admin", Some(50));
        assert_eq!(decide_lake_allocation(&a, "mia", Some(0)), Err(LakeRefusal::ZeroQuota));
        // Box-less profiles either.
        let b = user_cfg("user", None);
        assert_eq!(decide_lake_allocation(&b, "mia", Some(0)), Err(LakeRefusal::ZeroQuota));
        // The refusal text names the fix, never a Garage stderr.
        let msg = LakeRefusal::ZeroQuota.to_string();
        assert!(msg.contains("quota_mb") && msg.contains("0"), "{msg}");
    }

    #[test]
    fn overflow_refusal_names_the_box_and_the_allocated_total() {
        let mut c = user_cfg("user", Some(50));
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(50), 1));
        let err = match decide_lake_allocation(&c, "mia", Some(10)).unwrap_err() {
            LakeRefusal::Box(e) => e,
            other => panic!("overflow must refuse with the box error, got {other:?}"),
        };
        assert_eq!(err.box_bytes, mb(50));
        assert_eq!(err.allocated_bytes, mb(50));
        let msg = err.to_string();
        assert!(msg.contains("50 MB") && msg.contains("lake quota"), "{msg}");
    }

    #[test]
    fn admins_and_boxless_profiles_are_exempt() {
        // ac241: an admin gets no Garage quota and never a refusal.
        let mut c = user_cfg("admin", Some(1));
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(1), 1));
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), None);
        assert_eq!(decide_lake_allocation(&c, "mia", Some(9)).unwrap(), None);
        // A profile without storage_mb (unlimited box): no quota either.
        let c2 = user_cfg("user", None);
        assert_eq!(decide_lake_allocation(&c2, "mia", None).unwrap(), None);
    }

    #[test]
    fn plain_buckets_stay_out_of_the_ledger() {
        let mut c = user_cfg("user", Some(16));
        c.storage.buckets.push(entry(BucketKind::Plain, BucketSlot::Live, 0, 1));
        // The plain row holds no allocation: the whole box remains.
        assert_eq!(lake_allocated_bytes(&c, "mia"), 0);
        assert_eq!(decide_lake_allocation(&c, "mia", None).unwrap(), Some(mb(8)));
    }

    /// The LEDGER MATH of ac238: decisions against an evolving config keep
    /// Σ ≤ box after each step and the box refuses once nothing remains.
    /// (The write-lock revalidation, `Locked::Existing`/`Refused` and
    /// persist-or-revert live in `storage::enable_lake` — pinned by the
    /// storage-layer and e2e paths, not by this pure-function test.)
    #[test]
    fn sequential_allocations_against_an_evolving_config_stay_within_the_box() {
        let mut c = user_cfg("user", Some(16));
        let mut total = 0u64;
        // Half of 16 = 8; then half of 8 = 4 is raised to the 8 MiB floor,
        // which is clamped to the 8 MiB remaining.
        for expected in [mb(8), mb(8)] {
            let q = decide_lake_allocation(&c, "mia", None).unwrap().expect("a boxed user always gets a quota");
            assert_eq!(q, expected, "half of what remains, floor 8 MiB, clamped");
            c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, q, total as i64 + 1));
            total += q;
            assert!(total <= mb(16), "Σ allocations ({total}) must stay within the box");
            assert_eq!(lake_allocated_bytes(&c, "mia"), total);
        }
        // The box is exhausted: the ledger refuses, override or not.
        assert!(matches!(
            decide_lake_allocation(&c, "mia", None),
            Err(LakeRefusal::Box(_))
        ));
        assert!(matches!(
            decide_lake_allocation(&c, "mia", Some(1)),
            Err(LakeRefusal::Box(_))
        ));
        // An explicit override is clamped to what remains.
        let mut c2 = user_cfg("user", Some(16));
        c2.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, mb(14), 1));
        assert_eq!(decide_lake_allocation(&c2, "mia", Some(9)).unwrap(), Some(mb(2)));
    }

    /// The LEDGER MATH of ac238 on the PREVIEW path (r2 reviews finding 3):
    /// sequential PREVIEW allocations against an evolving config keep Σ ≤
    /// box — the decision create_preview_lake_internal replays under the
    /// config WRITE lock (revalidated, persist-or-revert) answers exactly
    /// this function against the fresh snapshot.
    #[test]
    fn preview_allocations_against_an_evolving_config_stay_within_the_box() {
        let mut c = user_cfg("user", Some(24));
        // The live lake takes half the box; the preview lake takes half of
        // what remains — Σ stays within the box at every step.
        let q = decide_lake_allocation(&c, "mia", None).unwrap().expect("boxed");
        c.storage.buckets.push(entry(BucketKind::Lake, BucketSlot::Live, q, 1));
        let q2 = decide_lake_allocation(&c, "mia", None).unwrap().expect("boxed");
        c.storage.buckets.push(entry(BucketKind::LakePv, BucketSlot::Preview, q2, 2));
        // The 8 MiB floor bites before the box runs dry: the next draw is
        // bounded by what remains (min(floor, remaining)).
        let q3 = decide_lake_allocation(&c, "mia", None).unwrap().expect("boxed");
        assert_eq!(q3, mb(24) - q - q2, "the last draw takes exactly the remainder");
        c.storage.buckets.push(entry(BucketKind::LakePv, BucketSlot::Preview, q3, 3));
        assert_eq!(lake_allocated_bytes(&c, "mia"), q + q2 + q3);
        assert!(q + q2 + q3 <= mb(24), "Σ lakes ({}) must stay within the box", q + q2 + q3);
        // The box is exhausted: the preview path's fast refusal is the same
        // LakeRefusal the write-lock revalidation replays.
        assert!(matches!(
            decide_lake_allocation(&c, "mia", None),
            Err(LakeRefusal::Box(_))
        ));
    }

    // ---------- ac240: re-clamp ----------

    #[test]
    fn reclamp_runs_in_created_at_order_and_never_cuts_below_usage() {
        // Lakes registered out of order; quotas in created_at order are
        // (30, 10, 20) MB against a 40 MB box: the oldest keeps 30 MB, the
        // middle one is clamped to the 10 MB remainder, the youngest gets
        // 0 — and a quota never cuts below current usage.
        let lakes = vec![(30, mb(20), 0), (10, mb(30), 0), (20, mb(10), mb(5))];
        let out = reclamp_lakes(lakes, mb(40));
        assert_eq!(out, vec![0, mb(30), mb(10)]);
        // Growth changes nothing until the next creation.
        let lakes = vec![(10, mb(30), 0), (20, mb(10), 0)];
        let out = reclamp_lakes(lakes, mb(100));
        assert_eq!(out, vec![mb(30), mb(10)]);
        // A clamp below usage keeps the usage (data cannot be truncated).
        let lakes = vec![(10, mb(30), mb(25))];
        let out = reclamp_lakes(lakes, mb(10));
        assert_eq!(out, vec![mb(25)]);
    }
}
