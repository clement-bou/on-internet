//! Access and isolation rules between users: site ownership,
//! visibility (public/private), per-user quotas, host meta cache.
//!
//! This is THE single entry point for "who can see/do what" — it is here
//! that grants (access shared by email + single-use invite links)
//! will be added, without touching providers or handlers.
//! Operations (deploy, delete) stay in `deploy`, which
//! calls these rules before acting.

use anyhow::{anyhow, Result};

use crate::authx::Identity;
use crate::domain::{SiteInfo, SiteStatus};
use crate::store::{Config, ENV_VPS};

// ---------- Visibility & meta cache ----------

/// In-memory cache of site metadata (short TTL): the nginx auth_request
/// triggers an API call per page view, we must not SSH every time.
///
/// SEC-108 (#108, ac190–ac192): a cached "no metadata" answer used to keep a
/// just-created PRIVATE site readable for up to 30 s. The cache is now
/// generation-guarded: every invalidation bumps a per-key generation (and
/// invalidate_all bumps a global one), and an answer is only stored or
/// served while the generations it was read under still hold — an in-flight
/// reader can never re-insert a stale answer after a create/delete/convert.
/// A `MetaGuard` additionally marks a key BUSY for the whole mutation
/// (create/delete/convert): busy keys are never served from the cache and
/// never stored into it, and dropping the guard invalidates the key
/// (cancellation included).
type MetaKey = (String, String, String);

#[derive(Default)]
struct MetaCacheState {
    /// Per-key generation, bumped by every invalidation of that key.
    gen: std::collections::HashMap<MetaKey, u64>,
    /// Keys currently being mutated (create/delete/convert): no cache use.
    busy: std::collections::HashMap<MetaKey, ()>,
    /// Cached answers, tagged with the (key gen, global gen) they were
    /// stored under; an entry is only served while both still match.
    cache: Option<std::collections::HashMap<MetaKey, (u64, u64, std::time::Instant, Option<crate::providers::vps::VpsMeta>)>>,
}

static META_CACHE: std::sync::LazyLock<std::sync::Mutex<MetaCacheState>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(MetaCacheState::default()));
/// Generation of invalidate_all (namespace rename): entries stored under an
/// older global generation are never served nor re-stored.
static META_GLOBAL_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

const META_TTL_SECS: u64 = 30;

/// Snapshot of the generations a cache answer must match to be used.
#[derive(Clone, Copy, PartialEq, Eq)]
struct MetaGen {
    key: u64,
    global: u64,
}

fn meta_current_gen(state: &MetaCacheState, key: &MetaKey) -> MetaGen {
    MetaGen {
        key: state.gen.get(key).copied().unwrap_or(0),
        global: META_GLOBAL_GEN.load(std::sync::atomic::Ordering::Relaxed),
    }
}

pub(crate) fn invalidate_meta(env_name: &str, user: &str, site: &str) {
    let key: MetaKey = (env_name.to_string(), user.to_string(), site.to_string());
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    if let Some(map) = guard.cache.as_mut() {
        map.remove(&key);
    }
    *guard.gen.entry(key).or_insert(0) += 1;
}

/// Invalidates the whole cache (namespace rename: all pages of the
/// user change identifier). Bumps the GLOBAL generation: in-flight
/// readers of ANY key can never re-insert their pre-rename answer.
pub(crate) fn invalidate_all() {
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    guard.cache = None;
    META_GLOBAL_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// SEC-108: busy guard around a site mutation (create/delete/convert).
/// While held, the key is neither served from nor stored into the cache;
/// dropping it invalidates the key (bumping its generation), cancellation
/// included. Hold it across the whole mutation, awaits included.
pub(crate) struct MetaGuard {
    key: MetaKey,
}

pub(crate) fn meta_guard(env_name: &str, user: &str, site: &str) -> MetaGuard {
    let key: MetaKey = (env_name.to_string(), user.to_string(), site.to_string());
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    guard.busy.insert(key.clone(), ());
    MetaGuard { key }
}

impl Drop for MetaGuard {
    fn drop(&mut self) {
        let mut guard = META_CACHE.lock().expect("lock meta cache");
        guard.busy.remove(&self.key);
        if let Some(map) = guard.cache.as_mut() {
            map.remove(&self.key);
        }
        *guard.gen.entry(std::mem::take(&mut self.key)).or_insert(0) += 1;
    }
}

pub(crate) async fn cached_meta(cfg: &Config, env_name: &str, user: &str, site: &str) -> Result<Option<crate::providers::vps::VpsMeta>, String> {
    let key: MetaKey = (env_name.to_string(), user.to_string(), site.to_string());
    // Busy (mutation in flight): no cache read — fetch fresh below, and
    // remember never to store while busy.
    let gen_before: Option<MetaGen> = {
        let guard = META_CACHE.lock().expect("lock meta cache");
        if guard.busy.contains_key(&key) {
            None
        } else {
            let gen = meta_current_gen(&guard, &key);
            if let Some((kgen, ggen, at, meta)) = guard
                .cache
                .as_ref()
                .and_then(|m| m.get(&key))
            {
                if *kgen == gen.key && *ggen == gen.global && at.elapsed().as_secs() < META_TTL_SECS {
                    return Ok(meta.clone());
                }
            }
            Some(gen)
        }
    };
    let env = match cfg.environments.get(env_name) {
        Some(e) => e,
        None => return Ok(None),
    };
    // Fail-closed: a provider error (SSH down, etc.) must
    // NEVER be treated as "no meta = public". Only Ok values are
    // cached (no negative caching of errors).
    let meta = if env.type_.as_str() == ENV_VPS && !env.host.is_empty() {
        match crate::providers::vps::site_meta(env, user, site).await {
            Ok(m) => m,
            Err(e) => return Err(e.to_string()),
        }
    } else {
        None
    };
    let mut guard = META_CACHE.lock().expect("lock meta cache");
    // SEC-108: store only if the key is not busy and no invalidation
    // (targeted or global) happened since before the read — an in-flight
    // reader cannot resurrect a pre-mutation answer.
    if !guard.busy.contains_key(&key) && Some(meta_current_gen(&guard, &key)) == gen_before {
        guard
            .cache
            .get_or_insert_with(Default::default)
            .insert(key, (gen_before.unwrap().key, gen_before.unwrap().global, std::time::Instant::now(), meta.clone()));
    }
    Ok(meta)
}

/// Can the site's served content be delivered to this identity?
/// (used by the nginx auth_request; None = anonymous)
///
/// Rules (ADR-0008): public = everyone; private = owner, admins,
/// and users whose EMAIL is in the site's grants (case-insensitive —
/// a user without email cannot be granted).
///
/// Site with unknown meta -> allowed: default public, and nginx will
/// render a natural 404 if the directory does not exist. However, a
/// meta read ERROR -> Err (fail-closed: nginx refuses).
pub async fn site_access_allowed(
    cfg: &Config,
    identity: Option<&Identity>,
    user: &str,
    name: &str,
) -> Result<bool> {
    if crate::domain::validate_name(user).is_err() || crate::domain::validate_name(name).is_err() {
        return Ok(false);
    }
    for (env_name, _env) in &cfg.environments {
        match cached_meta(cfg, env_name, user, name).await {
            Ok(Some(meta)) => {
                if meta.public {
                    return Ok(true);
                }
                let Some(id) = identity else {
                    return Ok(false);
                };
                if id.is_admin() || meta.owner.as_deref() == Some(id.name.as_str()) {
                    return Ok(true);
                }
                // Grant: the user's email (not their name) must
                // be listed in the site's shares.
                let email = cfg
                    .auth
                    .users
                    .iter()
                    .find(|u| u.name == id.name)
                    .and_then(|u| u.email.as_deref());
                if let Some(email) = email {
                    if meta.shares.iter().any(|s| s.eq_ignore_ascii_case(email)) {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            Ok(None) => continue,
            Err(e) => return Err(anyhow!("unreadable meta for {user}/{name}: {e}")),
        }
    }
    Ok(true)
}

/// SEC-107: the names whose access rules apply to the page `/<site>/`.
/// `<base>-pv` can be a real site or the preview of `<base>`: check both,
/// except when one of the names cannot bear a site (invalid or too long).
pub(crate) fn page_names(site: &str) -> Vec<&str> {
    let Some(base) = site.strip_suffix("-pv") else {
        return vec![site];
    };
    let (exact_ok, base_ok) = (
        crate::domain::validate_name(site).is_ok(),
        crate::domain::validate_name(base).is_ok(),
    );
    match (exact_ok, base_ok) {
        (true, true) => vec![site, base],
        // Exact name impossible (too long): the base only.
        (false, true) => vec![base],
        // Base impossible: the exact name only (refused later if invalid too).
        (_, false) => vec![site],
    }
}

/// Does a site of this name have metadata? Err: it could not be read.
pub(crate) async fn site_has_meta(cfg: &Config, user: &str, name: &str) -> Result<bool, String> {
    for env_name in cfg.environments.keys() {
        if cached_meta(cfg, env_name, user, name).await?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks that the identity may operate this site (admin or owner)
/// and returns its status. Err if not found or access denied.
/// Checks that the identity may operate this site. The `user` namespace is
/// the OWNER's: a non-admin can only target their own
/// namespace (their username); an admin may operate any of them.
pub async fn require_site_access(
    cfg: &Config,
    identity: &Identity,
    user: &str,
    name: &str,
) -> Result<SiteStatus> {
    crate::domain::validate_name(user)?;
    crate::domain::validate_name(name)?;
    if !identity.is_admin() && user != identity.name {
        return Err(anyhow!("access denied: site {user}/{name} belongs to another user"));
    }
    let status = crate::deploy::site_status(cfg, user, name).await?;
    if identity.is_admin()
        || status.owner.as_deref() == Some(identity.name.as_str())
        || user == identity.name
    {
        Ok(status)
    } else {
        Err(anyhow!("access denied: site {user}/{name} belongs to another user"))
    }
}

/// Sites visible to an identity (admin: all, otherwise their own).
pub fn visible_sites(identity: &Identity, sites: Vec<SiteInfo>) -> Vec<SiteInfo> {
    if identity.is_admin() {
        sites
    } else {
        sites
            .into_iter()
            .filter(|s| s.user == identity.name || s.owner.as_deref() == Some(identity.name.as_str()))
            .collect()
    }
}

/// Creation quota: err if the user has reached their max number of sites.
/// Quota per KIND (ADR-0013): static sites and apps are counted
/// separately, each bounded by the user's profile (legacy override
/// max_sites = static). Admins are exempt.
pub async fn check_quota(cfg: &Config, identity: &Identity, kind: &str) -> Result<()> {
    if identity.is_admin() {
        return Ok(());
    }
    let user = cfg.auth.users.iter().find(|u| u.name == identity.name);
    let (max, label) = if kind == crate::domain::KIND_APP {
        (
            user.and_then(|u| crate::store::effective_max_apps(cfg, u)),
            "apps",
        )
    } else {
        (
            user.and_then(|u| crate::store::effective_max_sites_static(cfg, u)),
            "static sites",
        )
    };
    if let Some(max) = max {
        // PR #73 round-1 LOW-1: never propagate provider errors (SSH stderr)
        // through the quota error — log server-side, return a generic one.
        let sites = crate::deploy::list_sites(cfg).await.map_err(|e| {
            tracing::warn!("check_quota: list_sites failed: {e:#}");
            anyhow!("quota check unavailable")
        })?;
        let owned = sites
            .iter()
            .filter(|s| {
                (s.user == identity.name || s.owner.as_deref() == Some(identity.name.as_str()))
                    && s.kind == kind
            })
            .count();
        if owned >= max {
            return Err(anyhow!("quota reached: {max} {label} maximum"));
        }
        // PR #73 round-1 MED-1: cap the per-app S3 keys at the same max (one
        // key per allowed app) — a key without its app must not accumulate.
        if kind == crate::domain::KIND_APP && app_key_count(cfg, &identity.name) >= max {
            return Err(anyhow!("quota reached: {max} app keys maximum"));
        }
    }
    Ok(())
}

/// PR #73 round-1 MED-1: number of per-app S3 keys owned by a user.
/// r3 (bug review MED): the LIVE slot only — a preview key of the same
/// (owner, site) is a slot of the SAME app, not another app: counting it
/// burned the app-key cap (a previewed lake app was refused its next
/// create_site with "quota reached").
pub fn app_key_count(cfg: &Config, user: &str) -> usize {
    cfg.storage
        .app_keys
        .iter()
        .filter(|k| k.owner == user && k.slot == crate::store::BucketSlot::Live)
        .count()
}

#[cfg(test)]
mod s6_tests {
    use super::*;

    fn cfg_with_keys(user: &str, n: usize) -> Config {
        let mut cfg: Config = serde_yaml::from_str("server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n").unwrap();
        for i in 0..n {
            cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
                owner: user.to_string(),
                site: format!("app-{i}"),
                access_key: format!("GK{i}"),
                secret_key: None,
                created_at: 0,
                slot: crate::store::BucketSlot::Live,
            });
        }
        cfg
    }

    #[test]
    fn page_names_keep_only_valid_names() {
        assert_eq!(page_names("shop"), ["shop"]);
        assert_eq!(page_names("shop-pv"), ["shop-pv", "shop"]);
        // Invalid base (trailing dash): the exact name only.
        assert_eq!(page_names("x--pv"), ["x--pv"]);
        // Both invalid: the exact name, refused later.
        assert_eq!(page_names("-pv"), ["-pv"]);
        // Exact name too long (preview of a 40-char site): the base only.
        let long = "a".repeat(40);
        let got: Vec<String> = page_names(&format!("{long}-pv")).into_iter().map(String::from).collect();
        assert_eq!(got, vec![long]);
    }

    #[test]
    fn app_key_count_is_per_owner() {
        let mut cfg = cfg_with_keys("mia", 2);
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "admin".into(),
            site: "other".into(),
            access_key: "GKX".into(),
            secret_key: None,
            created_at: 0,
            slot: Default::default(),
        });
        assert_eq!(app_key_count(&cfg, "mia"), 2);
        assert_eq!(app_key_count(&cfg, "admin"), 1);
        assert_eq!(app_key_count(&cfg, "nobody"), 0);
    }

    /// r3 (bug review MED): the app-key cap counts the LIVE slot only — a
    /// preview key is a slot of the SAME app, not another app.
    #[test]
    fn app_key_count_counts_the_live_slot_only() {
        let mut cfg = cfg_with_keys("mia", 1);
        // The preview key of that same app must not burn a second slot.
        cfg.storage.app_keys.push(crate::store::AppS3KeyEntry {
            owner: "mia".into(),
            site: "app-0".into(),
            access_key: "GKPV".into(),
            secret_key: None,
            created_at: 1,
            slot: crate::store::BucketSlot::Preview,
        });
        assert_eq!(app_key_count(&cfg, "mia"), 1, "a preview key is not another app");
    }
}


#[cfg(test)]
mod sec108_tests {
    use super::*;

    /// The three tests below share the process-global META_CACHE: they are
    /// serialized (and survive a poisoned lock from a failed sibling).
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn cfg() -> Config {
        // One kubernetes environment: cached_meta fetches no VPS meta (None)
        // and the storage/serving logic is exercised without SSH.
        serde_yaml::from_str(
            "server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users: []\nkubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\nenvironments:\n  k:\n    type: kubernetes\n",
        )
        .unwrap()
    }

    fn reset() {
        let mut st = META_CACHE.lock().expect("lock meta cache");
        *st = MetaCacheState::default();
        META_GLOBAL_GEN.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// SEC-108 (#108, ac190): an answer stored under an older generation is
    /// never served again after an invalidation, and the fetch that follows
    /// re-stores under the CURRENT generation only.
    #[tokio::test]
    async fn stale_generation_is_never_served() {
        let _serial = test_lock();
        reset();
        let key: MetaKey = ("k".into(), "u".into(), "s".into());
        {
            let mut st = META_CACHE.lock().expect("lock meta cache");
            st.cache.get_or_insert_with(Default::default).insert(
                key.clone(),
                (0, 0, std::time::Instant::now(), Some(crate::providers::vps::VpsMeta { public: true, ..Default::default() })),
            );
        }
        invalidate_meta("k", "u", "s"); // bumps the key generation to 1
        // The stale public:true answer must NOT be served: the fresh fetch
        // (kubernetes env -> None) answers instead.
        let got = cached_meta(&cfg(), "k", "u", "s").await.unwrap();
        assert!(got.is_none(), "stale entry must not be served: {got:?}");
        // And the cache now holds the fresh (generation-matching) answer.
        {
            let st = META_CACHE.lock().expect("lock meta cache");
            let (_, _, _, meta) = st.cache.as_ref().unwrap().get(&key).unwrap();
            assert!(meta.is_none());
        }
    }

    /// SEC-108 (ac190/ac192): while a mutation holds the busy guard, the
    /// key is neither served from nor stored into the cache; dropping the
    /// guard invalidates it (cancellation included) and bumps the
    /// generation, so a reader that started before the mutation cannot
    /// re-insert its answer afterwards.
    #[tokio::test]
    async fn busy_guard_blocks_store_and_drop_invalidates() {
        let _serial = test_lock();
        reset();
        let cfg = cfg();
        {
            let _g = meta_guard("k", "u", "s");
            let got = cached_meta(&cfg, "k", "u", "s").await.unwrap();
            assert!(got.is_none());
            let st = META_CACHE.lock().expect("lock meta cache");
            assert!(
                st.cache.as_ref().map(|m| m.is_empty()).unwrap_or(true),
                "busy key must not be stored"
            );
        } // guard dropped: invalidation
        let gen_after = {
            let st = META_CACHE.lock().expect("lock meta cache");
            assert!(st.busy.is_empty(), "guard drop must clear busy");
            st.gen.get(&("k".into(), "u".into(), "s".into())).copied().unwrap_or(0)
        };
        assert!(gen_after >= 1, "guard drop must bump the generation");
        // A clean store still works after the mutation window (ac192).
        let got = cached_meta(&cfg, "k", "u", "s").await.unwrap();
        assert!(got.is_none());
        let st = META_CACHE.lock().expect("lock meta cache");
        assert_eq!(st.cache.as_ref().unwrap().len(), 1, "post-guard read is cached again");
    }

    /// SEC-108 (ac192): a fresh, generation-matching entry is served from
    /// the cache (the 30 s read-once property survives the migration).
    #[tokio::test]
    async fn fresh_generation_is_served_without_refetch() {
        let _serial = test_lock();
        reset();
        let cfg = cfg();
        let first = cached_meta(&cfg, "k", "u", "s").await.unwrap();
        assert!(first.is_none());
        // Hand-craft a generation-matching Some(..) answer, as a VPS fetch
        // would have produced it.
        let key: MetaKey = ("k".into(), "u".into(), "s".into());
        {
            let mut st = META_CACHE.lock().expect("lock meta cache");
            let gen = meta_current_gen(&st, &key);
            st.cache.get_or_insert_with(Default::default).insert(
                key.clone(),
                (gen.key, gen.global, std::time::Instant::now(), Some(crate::providers::vps::VpsMeta { public: false, ..Default::default() })),
            );
        }
        let second = cached_meta(&cfg, "k", "u", "s").await.unwrap();
        assert!(second.is_some(), "generation-matching entry must be served from the cache");
    }
}
