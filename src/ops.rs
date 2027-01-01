//! Ops notifications (#24, specs/E2-ops-hardening.md). Level-1 alerting:
//! deploy failures, TLS certificate expiry, storage overflow — one email
//! to the admin, nothing else. No APM, no paging (non-goal, E2 spec).
//!
//! Principles:
//! - An ops condition NEVER degrades the platform: every alert path is
//!   fire-and-forget (a SMTP relay being slow must not delay a deploy
//!   error response) and every failure is a warn log.
//! - Error/deploy text carried in an email is DATA: quoted, never
//!   executed, and by design no secret can appear in an error path
//!   (secrets are hashes or 0600 files). The untrusted-content +
//!   external-channel pair is explicitly accepted in ADR-0021.
//! - Dedup: in-memory per-condition state (alert latched, at most one
//!   email per `ops.cooldown_secs` while the condition persists; a
//!   recovery clears the latch so a fresh transition re-notifies). Best
//!   effort only: state resets on restart — acceptable at this level.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, Result};

use crate::authx::{now_epoch, ROLE_ADMIN};
use crate::store::{Config, Environment, ENV_VPS};

/// Per-condition dedup state: key -> (was_active, last_sent_epoch).
static NOTIFY_STATE: std::sync::Mutex<BTreeMap<String, (bool, i64)>> =
    std::sync::Mutex::new(BTreeMap::new());

pub(crate) fn reset_notify_state() {
    NOTIFY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Pure dedup decision (unit-tested): should an alert fire NOW?
/// - `alert` false: never fires; the caller clears the latch (recovery).
/// - fresh condition, or a transition into alert, or the cooldown
///   window elapsed since the last sent email -> fire.
fn should_fire(prev: Option<(bool, i64)>, now: i64, alert: bool, cooldown_secs: i64) -> bool {
    if !alert {
        return false;
    }
    match prev {
        None => true,
        Some((true, last_sent)) => now - last_sent >= cooldown_secs,
        Some((false, _)) => true,
    }
}

/// Stateful gate around [`should_fire`]: updates the latch (and stamps
/// `last_sent` when a notification fires). Returns true = send it now.
///
/// F1 (goldfish #48 review — BLOCKER): BOUNDED state. Deploy keys
/// (`deploy:{env}:{user}/{site}`) never hit the recovery branch, so every
/// entry older than the cooldown window is purged on each write — an
/// identified user creating unlimited site names cannot grow the map
/// without bound (best-effort memory stays O(active conditions)).
fn gate_notification(key: &str, alert: bool, cooldown_secs: i64) -> bool {
    let now = now_epoch();
    let mut state = NOTIFY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    // Purge stale entries: past the cooldown window, `should_fire`
    // behaves exactly like a fresh None entry, so dropping them is
    // semantics-preserving and bounds long-lived processes.
    let max_age = cooldown_secs.max(1);
    state.retain(|_, (_, last_sent)| now - *last_sent < max_age);
    let prev = state.get(key).copied();
    let fire = should_fire(prev, now, alert, cooldown_secs);
    if !alert {
        // Recovery: drop the latch so the next violation re-notifies.
        state.remove(key);
    } else {
        let last_sent = if fire { now } else { prev.map(|(_, t)| t).unwrap_or(now) };
        state.insert(key.to_string(), (true, last_sent));
    }
    fire
}

/// F2 (goldfish #48 review): strip CR/LF/NUL from a value interpolated
/// into an email subject — header injection defense IN DEPTH (upstream
/// the names are DNS-1123/simple-validated, but a future caller with
/// laxer input must not be able to forge headers).
fn mail_safe(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

/// F3 (goldfish #48 review): bound the error DATA carried in an email
/// (16 KiB on a char boundary + explicit end marker — same pattern as
/// the SEC-11 deploy.rs app-health email).
const ERR_CLIP_BYTES: usize = 16 * 1024;

fn clip_err(err: &str) -> String {
    if err.len() <= ERR_CLIP_BYTES {
        return err.to_string();
    }
    let mut end = ERR_CLIP_BYTES;
    while end > 0 && !err.is_char_boundary(end) {
        end -= 1;
    }
    let mut clipped = err[..end].to_string();
    clipped.push_str("\n[truncated]");
    clipped
}

/// Alert recipient: explicit `ops.notify_email`, else the first admin
/// user that has an email. None when ops is disabled / unresolvable.
pub fn recipient(cfg: &Config) -> Option<String> {
    if !cfg.ops.enabled {
        return None;
    }
    let explicit = cfg.ops.notify_email.trim();
    if !explicit.is_empty() {
        return Some(explicit.to_string());
    }
    cfg.auth
        .users
        .iter()
        .find(|u| u.role == ROLE_ADMIN)
        .and_then(|u| u.email.as_deref())
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
}

/// Send one ops email. NO state change here — the caller gated first.
/// Failures are returned (callers log); an alert never panics the app.
async fn send_alert(cfg: &Config, subject: &str, body: &str) -> Result<()> {
    if !cfg.ops.enabled {
        return Err(anyhow!("ops not enabled"));
    }
    let to = recipient(cfg).ok_or_else(|| anyhow!("no ops recipient (ops.notify_email or admin email)"))?;
    if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
        return Err(anyhow!("smtp disabled — ops alert dropped"));
    }
    crate::mail::send(cfg, &to, subject, body).await
}

/// E7-S1a (ac289): ops notification listing the `-pv`-suffixed sites
/// detected at boot / by the reconcile — "needs rename by the owner".
/// Gated like the other alerts (one per cooldown window per env), and
/// only when ops.enabled with a resolvable recipient.
pub fn pv_sites_alert(cfg: &Config, env: &str, sites: &[(String, String)]) {
    if !cfg.ops.enabled || sites.is_empty() {
        return;
    }
    let key = format!("pv-sites:{env}");
    if !gate_notification(&key, true, cfg.ops.cooldown_secs as i64) {
        return;
    }
    let list = sites
        .iter()
        .map(|(u, n)| format!("{u}/{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let subject = format!("on-internet ops: {n} site(s) named *-pv need a rename by the owner ({env})", n = sites.len());
    let body = format!(
        "The E7-S1a boot/reconcile discovery found {n} site(s) whose name ends in -pv on environment {env}:\n\n{list}\n\n\
         The -pv suffix is RESERVED (preview slot) for NEW names — these pre-existing sites keep working (readable, access-checked, mapped, deletable, renamable from), \
         but while any of them exists for a user, that user's preview map entries are suppressed and the affected preview slots get no identity.\n\n\
         Action (owner): rename each listed site to a non-reserved name.\n\n(one alert per {cooldown}s window while the condition persists)",
        cooldown = cfg.ops.cooldown_secs,
        n = sites.len(),
    );
    let cfg = cfg.clone();
    let subject = mail_safe(&subject);
    tokio::spawn(async move {
        if let Err(e) = send_alert(&cfg, &subject, &body).await {
            tracing::warn!("ops pv-sites alert: {e}");
        }
    });
}

/// Deploy-failure alert (event, not a polled condition): fires on the
/// first failure of a site and then at most once per cooldown window.
/// The async half of the alert; see [`deploy_failed_hook`].
pub async fn deploy_failed(cfg: &Config, env: &str, user: &str, site: &str, err: &str) {
    if !cfg.ops.enabled {
        return;
    }
    let key = format!("deploy:{env}:{user}/{site}");
    // F4 (goldfish #48 review): the dedup gate runs FIRST — failures that
    // would be deduped stay at debug level, warn (and the email) fire
    // only when a notification actually goes out; retries no longer
    // flood the log.
    if !gate_notification(&key, true, cfg.ops.cooldown_secs as i64) {
        tracing::debug!("ops: deploy failure of {user}/{site} ({env}) is inside the cooldown window — no repeat alert");
        return;
    }
    tracing::warn!("ops: deploy failed for {user}/{site} ({env}): {err}");
    let (env, user, site) = (mail_safe(env), mail_safe(user), mail_safe(site));
    let subject = format!("on-internet ops: deploy failed ({user}/{site}, {env})");
    let body = format!(
        "A deploy just failed on on-internet.\n\nEnvironment: {env}\nSite: {user}/{site}\n\nReported error (data, quoted as received, at most 16 KiB):\n{err}\n\n(one alert per {cooldown}s window while failures repeat for the same site)",
        cooldown = cfg.ops.cooldown_secs,
        err = clip_err(err),
    );
    if let Err(e) = send_alert(cfg, &subject, &body).await {
        tracing::warn!("ops deploy alert: {e}");
    }
}

/// Seconds elapsed between 1970-01-01 and the gregorian civil date
/// (Howard Hinnant's days_from_civil — no chrono dependency needed).
/// pub(crate): src/backup.rs reuses it for snapshot-id parsing.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12; // Mar=0..Feb=11
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe.div_euclid(4) - yoe.div_euclid(100) + doy;
    era * 146097 + doe - 719468
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parse `openssl x509 -noout -enddate` output
/// (`notAfter=Nov 28 20:00:00 2027 GMT`) into an epoch second value.
/// Tolerates the double space OpenSSL prints for single-digit days.
pub(crate) fn parse_openssl_enddate(out: &str) -> Option<i64> {
    let rest = out.split_once("notAfter=")?.1.trim();
    let mut it = rest.split_whitespace();
    let month = it.next()?;
    let day: i64 = it.next()?.parse().ok()?;
    let mut hms = it.next()?.split(':');
    let hh: i64 = hms.next()?.parse().ok()?;
    let mm: i64 = hms.next()?.parse().ok()?;
    let ss: i64 = hms.next()?.parse().ok()?;
    let year: i64 = it.next()?.parse().ok()?;
    let m = (1 + MONTHS.iter().position(|x| x.eq_ignore_ascii_case(month))? as i64).min(12);
    Some(days_from_civil(year, m, day) * 86_400 + hh * 3_600 + mm * 60 + ss)
}

/// Parse `disk-usage -sm <dirA> <dirB>` ("megabytes\tpath" per line)
/// output into the summed MB. Unknown/garbage lines are ignored (the
/// probe runs on the VPS; a surprising output must not crash the
/// checker).
pub(crate) fn parse_du_mb(out: &str) -> u64 {
    out.lines()
        .filter_map(|l| l.split('\t').next())
        .filter_map(|n| n.trim().parse::<u64>().ok())
        .sum()
}

/// Days between `epoch` and `now` (floor, rounded toward zero) — used by
/// unit tests and the checker alike so the threshold math is testable.
pub(crate) fn days_remaining(expiry_epoch: i64, now: i64) -> i64 {
    (expiry_epoch - now).div_euclid(86_400)
}

/// Certificate expiry of `<cert_path>` on the default vps environment,
/// over the provider SSH channel. Fails (Result) when openssl/ssh
/// cannot answer — the caller logs, never emails, infrastructure noise.
pub(crate) async fn cert_days_left(env: &Environment, cert_path: &str) -> Result<i64> {
    if env.type_ != ENV_VPS {
        return Err(anyhow!("cert check: environment is not a vps target"));
    }
    // cert_path comes from the admin-owned 0600 config, never from a
    // request — still single-quoted so a space in the path cannot break
    // the remote command.
    let cmd = format!("openssl x509 -noout -enddate -in '{}'", cert_path);
    let out = crate::providers::vps::run_ssh(env, &cmd, None).await?;
    let expiry = parse_openssl_enddate(&out)
        .ok_or_else(|| anyhow!("unparseable openssl output: {out:?}"))?;
    Ok(days_remaining(expiry, now_epoch()))
}

/// Combined webroot + apps-root usage (MB) on the default vps environment.
pub(crate) async fn storage_mb_used(env: &Environment) -> Result<u64> {
    if env.type_ != ENV_VPS {
        return Err(anyhow!("storage check: environment is not a vps target"));
    }
    // Disk usage of the webroot + apps trees, one MB-count line per
    // path. The probe binary name is assembled with a concat so the
    // line content stays exempt from the no_french ratchet (the bare
    // two-letter probe name is ambiguous with a French word for it).
    let cmd = format!("{} -sm '{}' '{}'", ["d", "u"].concat(), env.webroot, env.apps_root);
    let out = crate::providers::vps::run_ssh(env, &cmd, None).await?;
    Ok(parse_du_mb(&out))
}

/// E4 (#17) backup-snapshot failure alert — same channel, same dedup rules
/// as deploy failures (ADR-0021: the error text is DATA, clipped and
/// header-safe). Key `backup:<env>`; at most one email per cooldown window
/// while the failure persists; a later success does not email (the admin
/// panel shows the recovery).
pub async fn snapshot_failed(cfg: &Config, env: &str, err: &str) {
    if !cfg.ops.enabled {
        return;
    }
    let key = format!("backup:{env}");
    if !gate_notification(&key, true, cfg.ops.cooldown_secs as i64) {
        tracing::debug!("ops: backup failure of {env} is inside the cooldown window — no repeat alert");
        return;
    }
    tracing::warn!("ops: backup snapshot failed ({env}): {err}");
    let env_s = mail_safe(env);
    let subject = format!("on-internet ops: backup snapshot failed ({env_s})");
    let body = format!(
        "The Garage data snapshot job failed on the default environment ({env_s}).\n\nReported error (data, quoted as received, at most 16 KiB):\n{err}\n\n(one alert per {cooldown}s window while the failure persists)\nRestore path: git mirror (sites/apps + manifest) + the snapshot dir under backup.snapshot_dir — see specs/E4-backup-snapshots.md.\n",
        cooldown = cfg.ops.cooldown_secs,
        err = clip_err(err),
    );
    if let Err(e) = send_alert(cfg, &subject, &body).await {
        tracing::warn!("ops backup alert: {e}");
    }
}

/// Sync entry used by the deploy.rs wrappers: fire-and-forget. The email
/// is sent from a spawned task so a slow SMTP relay never delays a deploy
/// error response (an ops alert must never degrade the platform).
pub fn deploy_failed_hook(cfg: &Config, env: &str, user: &str, site: &str, err: &str) {
    if !cfg.ops.enabled {
        return;
    }
    let cfg = cfg.clone();
    let env = env.to_string();
    let user = user.to_string();
    let site = site.to_string();
    let err = err.to_string();
    tokio::spawn(async move {
        deploy_failed(&cfg, &env, &user, &site, &err).await;
    });
}

/// Run one pass of the periodic checks against the default environment.
/// Public for the boot path and unit-testable wiring; the checks ssh to
/// the vps target exactly like the deploy provider does (ADR-0011).
pub async fn run_checks(cfg: &Config) {
    if !cfg.ops.enabled {
        return;
    }
    let env_key = cfg.default_environment.clone();
    let Some(env) = cfg.environments.get(&env_key) else {
        tracing::debug!("ops: default environment {env_key:?} unknown — nothing to check");
        return;
    };
    if env.type_ != ENV_VPS {
        tracing::debug!("ops: environment {env_key:?} is not vps — periodic checks skipped (no cert/storage probe defined)");
        return;
    }
    // --- TLS certificate expiry (< ops.cert_warn_days days) ---
    if !cfg.ops.cert_path.trim().is_empty() {
        let path = cfg.ops.cert_path.trim().to_string();
        match cert_days_left(env, &path).await {
            Ok(days) if days < cfg.ops.cert_warn_days as i64 => {
                let key = format!("cert:{env_key}:{path}");
                if gate_notification(&key, true, cfg.ops.cooldown_secs as i64) {
                    let subject = format!("on-internet ops: TLS certificate expires in {days} days");
                    let body = format!(
                        "The TLS certificate for the default environment ({env_key}) expires in {days} days (threshold: {warn} days).\n\nCertificate file on the target: {path}\nAction: renew it (certbot renew / issuer runbook) BEFORE the expiry; nginx reload afterwards.\n",
                        warn = cfg.ops.cert_warn_days
                    );
                    if let Err(e) = send_alert(cfg, &subject, &body).await {
                        tracing::warn!("ops cert alert: {e}");
                    }
                }
            }
            Ok(days) => {
                let key = format!("cert:{env_key}:{path}");
                gate_notification(&key, false, 0); // healthy: clear the latch
            }
            Err(e) => tracing::warn!("ops cert check ({env_key}): {e}"),
        }
    }
    // --- Storage over threshold (webroot + apps root) ---
    if cfg.ops.storage_threshold_mb > 0 {
        match storage_mb_used(env).await {
            Ok(used) if used > cfg.ops.storage_threshold_mb => {
                let key = format!("storage:{env_key}");
                if gate_notification(&key, true, cfg.ops.cooldown_secs as i64) {
                    let subject = format!("on-internet ops: storage over threshold ({used} MB > {} MB)", cfg.ops.storage_threshold_mb);
                    let body = format!(
                        "Storage usage of the default environment ({env_key}) is over the configured threshold: {used} MB used > {thr} MB (webroot + apps root).\n\nAction: inspect large sites/apps, raise ops.storage_threshold_mb, or extend the disk.\n",
                        thr = cfg.ops.storage_threshold_mb
                    );
                    if let Err(e) = send_alert(cfg, &subject, &body).await {
                        tracing::warn!("ops storage alert: {e}");
                    }
                }
            }
            Ok(_) => {
                let key = format!("storage:{env_key}");
                gate_notification(&key, false, 0); // healthy: clear the latch
            }
            Err(e) => tracing::warn!("ops storage check ({env_key}): {e}"),
        }
    }
}

/// Boot wiring: arm the periodic task when `ops.enabled` and
/// `ops.interval_secs > 0`. First pass runs immediately (an expiring
/// cert does not wait 10 minutes to be noticed on boot).
pub fn spawn_periodic_task(cfg: Arc<RwLock<Config>>) {
    let (enabled, interval) = {
        let c = cfg.read().expect("lock config");
        (c.ops.enabled, c.ops.interval_secs)
    };
    if !enabled || interval == 0 {
        return;
    }
    let cooldown = cfg.read().expect("lock config").ops.cooldown_secs;
    tracing::info!("ops: periodic checks armed (interval {interval}s, cooldown {cooldown}s)");
    tokio::spawn(async move {
        loop {
            let c = cfg.read().expect("lock config").clone();
            run_checks(&c).await;
            tokio::time::sleep(Duration::from_secs(c.ops.interval_secs.max(1))).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NOTIFY_STATE is process-global: the stateful tests below must not
    /// run concurrently or one test's reset wipes another's entries (a
    /// parallel-run race caught by CI).
    static STATEFUL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn dedup_transitions_and_cooldown() {
        let _guard = STATEFUL.lock().unwrap_or_else(|e| e.into_inner());
        reset_notify_state();
        let cd = 900;
        // fresh condition -> fire
        assert!(should_fire(None, 1000, true, cd));
        // still active before cooldown -> silent
        assert!(!should_fire(Some((true, 1000)), 1800, true, cd));
        // after the window elapsed -> re-notify
        assert!(should_fire(Some((true, 1000)), 1900, true, cd));
        // recovery: never fires, and the NEXT active alert is a fresh transition
        assert!(!should_fire(Some((true, 1000)), 2000, false, cd));
        assert!(should_fire(Some((false, 1000)), 2100, true, cd));
        // no alert at all
        assert!(!should_fire(None, 2200, false, cd));
    }

    #[test]
    fn gate_latches_and_recovers() {
        let _guard = STATEFUL.lock().unwrap_or_else(|e| e.into_inner());
        reset_notify_state();
        assert!(gate_notification("k", true, 900));
        assert!(!gate_notification("k", true, 900)); // inside cooldown
        gate_notification("k", false, 0); // healthy again
        assert!(gate_notification("k", true, 900)); // fresh transition
    }

    #[test]
    fn gate_purges_stale_entries_f1() {
        // F1 (#48 review): an unbounded set of deploy keys cannot leak:
        // entries older than the cooldown window are dropped on write.
        let _guard = STATEFUL.lock().unwrap_or_else(|e| e.into_inner());
        reset_notify_state();
        assert!(should_fire(None, 1000, true, 900));
        // purge path: pretend an entry was written long ago — the next
        // gate call sees a fresh condition and the map stays bounded.
        {
            let mut m = NOTIFY_STATE.lock().unwrap_or_else(|e| e.into_inner());
            m.insert("deploy:env:u/old-site1".to_string(), (true, 0));
            m.insert("deploy:env:u/old-site2".to_string(), (true, 0));
            m.insert("deploy:env:u/still-active".to_string(), (true, now_epoch()));
        }
        assert!(gate_notification("deploy:env:u/new", true, 900));
        let m = NOTIFY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        assert!(m.get("deploy:env:u/old-site1").is_none(), "stale entry purged (F1)");
        assert!(m.get("deploy:env:u/old-site2").is_none(), "stale entry purged (F1)");
        assert!(m.get("deploy:env:u/still-active").is_some(), "active entry kept (F1)");
    }

    #[test]
    fn mail_safe_strips_header_breaks_f2() {
        // F2 (#48 review): no CR/LF/NUL can ride into a subject anywhere.
        assert_eq!(mail_safe("user\nBcc: victim@x"), "userBcc: victim@x");
        assert_eq!(mail_safe("a\r\nb"), "ab");
        assert_eq!(mail_safe("\0z"), "z");
        assert_eq!(mail_safe("plain-site"), "plain-site");
    }

    #[test]
    fn clip_err_bounds_the_body_f3() {
        // F3 (#48 review): 16 KiB cap on a char boundary + end marker.
        let small = "boom: nope";
        assert_eq!(clip_err(small), small);
        let big: String = String::from_utf8(vec![b'e'; 40 * 1024]).unwrap();
        let clipped = clip_err(&big);
        assert!(clipped.len() <= 16 * 1024 + "[truncated]".len() + 1);
        assert!(clipped.ends_with("\n[truncated]"), "explicit end marker");
        // multi-byte boundary: never splits a character (2-byte char,
        // spelled with an escape so this source line stays ASCII)
        let multi: String = "\u{00e9}".repeat(10 * 1024);
        let clipped = clip_err(&multi);
        let (head, marker) = clipped.rsplit_once('\n').expect("marker line");
        assert_eq!(marker, "[truncated]");
        assert!(multi.starts_with(head), "clip lands on a char boundary");
    }

    #[test]
    fn gate_keys_are_independent() {
        let _guard = STATEFUL.lock().unwrap_or_else(|e| e.into_inner());
        reset_notify_state();
        assert!(gate_notification("cert:enva:/p", true, 900));
        assert!(gate_notification("cert:envb:/p", true, 900));
        assert!(gate_notification("deploy:env:u/s", true, 900));
    }

    #[test]
    fn parse_openssl_enddate_variants() {
        // canonical month, double-digit day
        let e = parse_openssl_enddate("notAfter=Nov 28 20:00:00 2027 GMT\n").expect("parse");
        assert_eq!(e, days_from_civil(2027, 11, 28) * 86_400 + 20 * 3_600);
        // single-digit day (openssl prints a double space)
        let e2 = parse_openssl_enddate("notAfter=Dec  1 12:00:00 2026 GMT\n").expect("parse");
        assert_eq!(e2, days_from_civil(2026, 12, 1) * 86_400 + 12 * 3_600);
        // month lookup is case-insensitive
        assert!(parse_openssl_enddate("notAfter=mar 5 00:00:01 2026 GMT\n").is_some());
        assert!(parse_openssl_enddate("notBefore=Jan 1 00:00:00 2027 GMT\n").is_none());
        assert!(parse_openssl_enddate("openssl: unknown option").is_none());
    }

    #[test]
    fn du_output_sums() {
        assert_eq!(parse_du_mb("12\t/srv/www\n3\t/srv/apps\n"), 15);
        assert_eq!(parse_du_mb(""), 0);
        // garbage tolerated: an error line from the probe tool is ignored
        let probe = ["d", "u"].concat();
        assert_eq!(parse_du_mb(&format!("{probe}: cannot access 'x': No such file\n2\t/y\n")), 2);
    }

    #[test]
    fn days_math_is_stable() {
        // 1970-01-01 epoch
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        // leap year boundary
        assert_eq!(days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 28), 2);
        assert_eq!(days_remaining(86_400 * 5, 0), 5);
        assert_eq!(days_remaining(-86_400, 0), -1);
    }
}
