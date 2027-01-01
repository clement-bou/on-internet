//! E3-S4 (#68): in-process ring buffer of parsed audit events.
//!
//! The service log line (`[audit] ...`, tracing) stays the DURABLE record —
//! pinned byte-for-byte by ac57/ac58. This ring is the QUERYABLE view served
//! by `GET /admin/audit` (admin only) and read by the MCP `list_audit` tool.
//! Capped at AUDIT_RING_CAP entries so a spammed event type (e.g.
//! role_change_denied, see the P2 note in specs/E3-admin-parity.md) cannot
//! grow memory without bound.

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock, RwLock};

use serde::Serialize;

/// E7-S1a (ac282): a global handle so provider-layer code (no AppState in
/// reach, e.g. vps::remove_network) can still surface a condition into the
/// queryable audit ring. Set once at boot; absent = no-op.
static GLOBAL_AUDIT: OnceLock<Arc<AuditLog>> = OnceLock::new();
pub fn set_global_audit(log: Arc<AuditLog>) {
    let _ = GLOBAL_AUDIT.set(log);
}
pub fn record_global(ev: AuditEvent) {
    if let Some(l) = GLOBAL_AUDIT.get() {
        l.push(ev);
    }
}

/// Ring capacity — bounds memory; oldest events are evicted first.

pub const AUDIT_RING_CAP: usize = 1000;

/// One parsed audit event — the queryable shape of `GET /admin/audit`.
/// Fields are already charset-defanged by the emission sites (audit_field).
#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub at: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// The ring itself. Cheap to clone behind an Arc (AppState field).
#[derive(Default)]
pub struct AuditLog {
    ring: RwLock<VecDeque<AuditEvent>>,
}

impl AuditLog {
    pub fn push(&self, ev: AuditEvent) {
        let mut ring = self.ring.write().expect("lock audit ring");
        while ring.len() >= AUDIT_RING_CAP {
            ring.pop_front();
        }
        ring.push_back(ev);
    }

    /// Newest first, exact-match type filter, 1-based page.
    pub fn list(&self, ty: Option<&str>, page: usize, page_size: usize) -> (Vec<AuditEvent>, usize) {
        let ring = self.ring.read().expect("lock audit ring");
        let filtered: Vec<&AuditEvent> = ring
            .iter()
            .rev()
            .filter(|e| ty.map_or(true, |t| e.action == t))
            .collect();
        let total = filtered.len();
        let start = page.saturating_sub(1).saturating_mul(page_size);
        let events = filtered
            .into_iter()
            .skip(start)
            .take(page_size)
            .cloned()
            .collect();
        (events, total)
    }
}

/// Build one event (fields are pre-defanged by the emission sites).
#[allow(clippy::too_many_arguments)]
pub fn event(
    at: i64,
    action: &str,
    actor: &str,
    target: &str,
    reason: Option<&str>,
    old: Option<&str>,
    new: Option<&str>,
    source: Option<&str>,
) -> AuditEvent {
    AuditEvent {
        at,
        actor: actor.to_string(),
        action: action.to_string(),
        target: target.to_string(),
        reason: reason.map(str::to_string),
        old: old.map(str::to_string),
        new: new.map(str::to_string),
        source: source.map(str::to_string),
    }
}

/// Record one parsed audit event into the ring (the tracing log line is
/// emitted by the caller, its format is pinned by ac57/ac58).
pub fn record(state: &crate::store::AppState, ev: AuditEvent) {
    state.audit.push(ev);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(at: i64, action: &str) -> AuditEvent {
        AuditEvent {
            at,
            actor: "admin".into(),
            action: action.into(),
            target: "mia".into(),
            reason: None,
            old: None,
            new: None,
            source: None,
        }
    }

    #[test]
    fn ring_caps_and_orders_newest_first() {
        let log = AuditLog::default();
        for i in 0..(AUDIT_RING_CAP + 10) as i64 {
            log.push(ev(i, "role_change"));
        }
        let (all, total) = log.list(None, 1, 100);
        assert_eq!(total, AUDIT_RING_CAP);
        assert_eq!(all.len(), 100);
        assert_eq!(all[0].at, (AUDIT_RING_CAP + 9) as i64, "newest first");
        assert_eq!(all[99].at, (AUDIT_RING_CAP + 9 - 99) as i64);
    }

    #[test]
    fn filter_is_exact_match_and_paginates() {
        let log = AuditLog::default();
        for i in 0..5i64 {
            log.push(ev(i, "role_change"));
            log.push(ev(100 + i, "role_change_denied"));
        }
        let (denied, total) = log.list(Some("role_change_denied"), 1, 2);
        assert_eq!(total, 5);
        assert_eq!(denied.len(), 2);
        assert!(denied.iter().all(|e| e.action == "role_change_denied"));
        assert_eq!(denied[0].at, 104, "newest denied first");
        let (_, total_all) = log.list(Some("role_change"), 1, 100);
        assert_eq!(total_all, 5);
        // page_size clamped by the caller; here list() takes it raw
        let (p2, _) = log.list(Some("role_change_denied"), 2, 2);
        assert_eq!(p2.len(), 2);
        assert_eq!(p2[0].at, 102);
    }
}
