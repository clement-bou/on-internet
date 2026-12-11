//! SEC-100 (issue #100) — namespace (user subdomain) origin boundary.
//!
//! A user subdomain `<ns>.<base>` serves that user's hosted pages AND the
//! platform panel/API on ONE origin, and `on-internet_session` is a
//! `Domain=<base>` cookie, so a script inside a hosted page would otherwise
//! act with the visiting user's ambient session. This module owns the two
//! pure decisions the rest of the server relies on:
//!
//! 1. `namespace_of_host` — is this request addressed to a NAMESPACE host
//!    (`<label>.<configured base>`, a real user label) or to a PLATFORM host
//!    (apex, `admin`/`api`/`www`, an IP, `localhost`, anything unknown)?
//!    An unknown Host never makes the gate fail open on a real host, and
//!    never locks a platform host.
//! 2. `is_credential_surface` / `is_exempt_path` — which paths keep working
//!    on a namespace host (page-visibility auth subrequests) and which are
//!    refused there (login/2FA/password/consent surfaces).
//!
//! The cookie identity gate itself lives in `authx` (it needs the resolved
//! user); the credential-surface refusal is a middleware in `main`.

use crate::domain::RESERVED_NAMESPACES;

/// DNS-1123 host label, the shape `domain::validate_name` accepts for a
/// username (same bounds: lowercase letters, digits, hyphens, no hyphen at
/// either edge, 1..=40 chars).
fn is_namespace_label(label: &str) -> bool {
    let len_ok = (1..=40).contains(&label.len());
    let chars_ok = label
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let edges_ok = !label.starts_with('-') && !label.ends_with('-');
    len_ok && chars_ok && edges_ok && !RESERVED_NAMESPACES.contains(&label)
}

/// Host header value without port, lowercased, without a trailing dot.
/// `X-Forwarded-Host` is deliberately NOT consulted: nginx sets `Host`, and a
/// client-supplied forwarding header must not be able to steer the gate.
pub fn normalize_host(host: &str) -> String {
    host.trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        // A configured base may be written ".example.com" (nginx form) and a
        // browser may send a trailing root dot: both normalise the same.
        .trim_matches('.')
        .to_string()
}

/// The namespace label when `host` is exactly `<label>.<base>` for one of
/// the configured subdomain bases; None for every platform shape.
pub fn namespace_of_host(host: &str, bases: &[String]) -> Option<String> {
    let host = normalize_host(host);
    if host.is_empty() {
        return None;
    }
    for base in bases {
        let base = normalize_host(base);
        // The base itself (apex) and every non-matching host: platform.
        if base.is_empty() || host == base {
            continue;
        }
        let Some(prefix) = host.strip_suffix(&format!(".{base}")) else {
            continue;
        };
        // Exactly one label: `a.b.<base>` is not a namespace host.
        if prefix.contains('.') || !is_namespace_label(prefix) {
            continue;
        }
        return Some(prefix.to_string());
    }
    None
}

/// Paths that KEEP resolving a visitor's cookie identity on a namespace host.
/// They are the page-visibility machinery SEC-98 left unchanged: a shared
/// private page must stay viewable by its invitee, who is not the namespace
/// owner. Each one answers with a status or read-only metadata and mutates
/// nothing as that visitor.
pub fn is_exempt_path(path: &str) -> bool {
    matches!(
        path,
        "/auth/site-access"
            | "/auth/site-access-bearer"
            | "/auth/ns-access"
            | "/auth/private-landing"
            | "/auth/share-info"
    )
}

/// Credential, consent and CSRF-bearing-shell surfaces: refused (404,
/// opaque) on a namespace host — they exist on the platform hosts only
/// (apex and `admin.<base>`).
pub fn is_credential_surface(method: &str, path: &str) -> bool {
    let method = method.to_ascii_uppercase();
    let method_is = |m: &str| method == m;
    match path {
        "/auth/login" => method_is("POST"),
        "/auth/forgot-password" => method_is("POST"),
        "/auth/accept" | "/auth/accept-info" => method_is("GET") || method_is("POST"),
        "/auth/share-accept" => method_is("POST"),
        "/auth/set-password" => method_is("POST"),
        "/auth/change-password" => method_is("GET"),
        "/auth/mcp-login" => method_is("GET"),
        // The SPA shell: served on the platform hosts, and it embeds the
        // per-session CSRF token — never from a namespace origin.
        "/auth/share" => method_is("GET"),
        "/share/access" => method_is("GET"),
        "/share/access/rollout" => method_is("POST"),
        // The consent/login pages are NOT here: #114 (`1466c23`) already
        // refuses them on a user subdomain, with its own 403
        // (`oauth_wrong_origin`), pinned by ac202 on main. Duplicating the
        // refusal here would shadow that status for no gain.
        "/oauth/register" | "/oauth/deny" => method_is("POST"),
        p if p.starts_with("/auth/totp/") => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bases() -> Vec<String> {
        vec![".on-internet.cloud".to_string(), "e2e.local".to_string()]
    }

    #[test]
    fn namespace_hosts_are_single_real_labels_under_a_configured_base() {
        for (host, want) in [
            ("bob.on-internet.cloud", Some("bob")),
            ("BOB.On-Internet.Cloud", Some("bob")),
            ("bob.on-internet.cloud:8443", Some("bob")),
            ("bob.on-internet.cloud.", Some("bob")),
            ("bob.e2e.local", Some("bob")),
            ("  bob.e2e.local  ", Some("bob")),
            ("a-b-c.e2e.local", Some("a-b-c")),
        ] {
            assert_eq!(
                namespace_of_host(host, &bases()).as_deref(),
                want,
                "host {host:?}"
            );
        }
    }

    #[test]
    fn platform_hosts_never_get_a_namespace() {
        for host in [
            "on-internet.cloud",        // apex
            "www.on-internet.cloud",    // reserved namespace label
            "admin.on-internet.cloud",  // panel host
            "api.on-internet.cloud",    // decommissioned API host
            "a.b.e2e.local",            // two-label prefix
            "bob.example.com",          // base not configured
            "127.0.0.1:8080",           // IP literal
            "localhost",
            "",
            "-bob.e2e.local",           // invalid label edges
            "bob-.e2e.local",
            "bob_1.e2e.local",          // invalid label characters
            "e2e.local",                // base only
        ] {
            assert_eq!(namespace_of_host(host, &bases()), None, "host {host:?}");
        }
        // 41-char label is out of the username contract.
        let long = format!("{}.e2e.local", "a".repeat(41));
        assert_eq!(namespace_of_host(&long, &bases()), None);
        let max = format!("{}.e2e.local", "a".repeat(40));
        assert_eq!(namespace_of_host(&max, &bases()).as_deref(), Some("a".repeat(40).as_str()));
        // No configured base at all: nothing is a namespace host.
        assert_eq!(namespace_of_host("bob.e2e.local", &[]), None);
    }

    #[test]
    fn visibility_paths_are_exempt_and_credential_paths_are_not() {
        for p in [
            "/auth/site-access",
            "/auth/site-access-bearer",
            "/auth/ns-access",
            "/auth/private-landing",
            "/auth/share-info",
        ] {
            assert!(is_exempt_path(p), "{p} stays open");
        }
        for p in [
            "/auth/login",
            "/auth/sessions",
            "/panel",
            "/home",
            "/auth/logout",
            "/auth/whoami",
            "/auth/loginx",
            "/auth/site-accessx",
            "/panel/secrets",
        ] {
            assert!(!is_exempt_path(p), "{p} is not an exemption");
        }
        // Never both at once: an exempt path cannot be a credential surface.
        for p in ["/auth/site-access", "/auth/ns-access", "/auth/private-landing", "/auth/share-info"] {
            assert!(!is_credential_surface("GET", p), "{p} stays served");
            assert!(!is_credential_surface("POST", p), "{p} stays served");
        }
    }

    #[test]
    fn credential_surfaces_match_exact_paths_and_methods() {
        for (m, p) in [
            ("POST", "/auth/login"),
            ("POST", "/auth/forgot-password"),
            ("GET", "/auth/accept"),
            ("POST", "/auth/accept"),
            ("GET", "/auth/accept-info"),
            ("POST", "/auth/share-accept"),
            ("POST", "/auth/set-password"),
            ("GET", "/auth/change-password"),
            ("POST", "/auth/totp/setup"),
            ("POST", "/auth/totp/enable"),
            ("POST", "/auth/totp/disable"),
            ("GET", "/auth/mcp-login"),
            ("GET", "/auth/share"),
            ("GET", "/share/access"),
            ("POST", "/share/access/rollout"),
            ("POST", "/oauth/register"),
            ("POST", "/oauth/deny"),
        ] {
            assert!(is_credential_surface(m, p), "{m} {p} must be refused");
        }
        // Near misses and surfaces that must stay: the owner's panel, the
        // session API, logout, and the OAuth discovery/token endpoints.
        for (m, p) in [
            ("GET", "/panel"),
            ("GET", "/panel/secrets"),
            ("GET", "/auth/sessions"),
            ("POST", "/auth/logout"),
            ("POST", "/auth/sessions/logout-all"),
            ("GET", "/auth/whoami"),
            ("GET", "/oauth/token"),
            ("POST", "/oauth/token"),
            // #114 owns the consent/login pages on a user subdomain (403).
            ("GET", "/oauth/authorize"),
            ("POST", "/oauth/login"),
            ("POST", "/oauth/approve"),
            ("GET", "/.well-known/oauth-authorization-server"),
            ("POST", "/auth/loginx"),
            ("GET", "/auth/totp"),
            ("POST", "/auth/register"),
        ] {
            assert!(!is_credential_surface(m, p), "{m} {p} must keep working");
        }
        // Method-sensitive: a wrong method on a credential path is not the
        // credential surface (the route answers 405 on its own).
        assert!(!is_credential_surface("GET", "/auth/login"));
        assert!(!is_credential_surface("POST", "/auth/change-password"));
    }
}
