//! Hosting adapters: each environment type has its module here.
//! Common contract (in spirit, not yet a trait — the signatures
//! converge as providers are added):
//!
//! - create / update / read / delete / list / status: lifecycle of a site
//! - host_metrics / site_activity: host capacity and activity
//!
//! The orchestrator (`crate::deploy`) picks the provider based on the config and
//! applies the cross-cutting rules (admission, quotas, access); the API and
//! MCP never know a provider directly. A new target type
//! (S3, managed platform, another hypervisor) = a new module here + a
//! branch in the dispatch, without touching the rest.

pub mod k8s;
pub mod vps;
