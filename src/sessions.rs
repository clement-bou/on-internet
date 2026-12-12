//! Sessions serveur révocables : le cookie contient un identifiant opaque,
//! l'état vit ici (fichier JSON à côté de la config). C'est le prérequis
//! de la 2FA (TOTP, chantier B1) : révocation immédiate, « me déconnecter
//! partout », expiration côté serveur.
//!
//! Les anciens cookies HMAC (stateless, pré-B1a) restent acceptés jusqu'à
//! leur expiration naturelle pour ne pas déconnecter les sessions ouvertes ;
//! les nouvelles sessions sont toutes côté serveur.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

use crate::authx::{generate_token, now_epoch, SESSION_TTL_SECS};
use crate::store::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSession {
    /// Identifiant opaque — la valeur du cookie. Jamais dérivé de quoi que
    /// ce soit, purement aléatoire.
    pub id: String,
    pub user: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionFile {
    #[serde(default)]
    sessions: Vec<UserSession>,
}

/// Chemin du fichier de sessions, voisin de la config.
fn path_for(state: &AppState) -> String {
    format!("{}.sessions.json", state.config_path)
}

fn store(state: &AppState) -> &Arc<RwLock<SessionFile>> {
    &state.sessions
}

fn persist(state: &AppState, file: &SessionFile) {
    let path = path_for(state);
    let write = || -> anyhow::Result<()> {
        let raw = serde_json::to_string_pretty(file)?;
        // Identifiants de session au repos : fichier créé en 0600 dès le
        // premier octet (pas de fenêtre 0644), resserré si préexistant.
        crate::store::write_private(&path, &raw)?;
        Ok(())
    };
    if let Err(e) = write() {
        tracing::warn!("sessions: {e}");
    }
}

/// Charge le store au boot (fichier absent ou illisible = vide).
pub fn load(path: &str) -> SessionFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// #37 — Timeout d'inactivité : une session est vivante si le plafond
/// absolu (expires_at, 7 j) n'est pas atteint ET si elle a été vue dans
/// la fenêtre d'inactivité (auth.session_idle_ttl_secs, défaut 5 h).
fn session_alive(s: &UserSession, now: i64, idle_ttl: i64) -> bool {
    s.expires_at > now && now - s.last_seen_at <= idle_ttl
}

fn idle_ttl_of(state: &AppState) -> i64 {
    state
        .cfg
        .read()
        .map(|c| c.auth.session_idle_ttl_secs)
        .unwrap_or(crate::authx::SESSION_IDLE_TTL_SECS)
}

/// Ouvre une session pour un user, la persiste, la retourne.
///
/// SEC-batch-2 (#115, ac206): refuse to mint for a name that no longer
/// exists — a login whose TOTP was validated just before a delete_user
/// resumes AFTER revoke_all; without this check it minted a zombie
/// session that opened the account recreated under that name. The config
/// is read BEFORE the sessions lock and released: delete_user holds cfg
/// (write) THEN sessions — the reverse nesting would deadlock.
pub fn create(state: &AppState, user: &str, user_agent: Option<String>) -> Option<UserSession> {
    {
        let exists = state
            .cfg
            .read()
            .expect("lock config")
            .auth
            .users
            .iter()
            .any(|u| u.name == user);
        if !exists {
            tracing::warn!("sessions: mint refused for a name that no longer exists ({user})");
            return None;
        }
    }
    let now = now_epoch();
    let session = UserSession {
        id: generate_token(),
        user: user.to_string(),
        created_at: now,
        last_seen_at: now,
        expires_at: now + SESSION_TTL_SECS,
        user_agent,
    };
    let mut file = store(state).write().expect("lock sessions");
    file.sessions.push(session.clone());
    let idle = idle_ttl_of(state);
    file.sessions.retain(|s| session_alive(s, now, idle)); // purge expirées (idle + absolu)
    persist(state, &file);
    drop(file);
    Some(session)
}

/// Résout un cookie en session valide (None si inconnue, expirée en idle
/// ou au plafond absolu). Rafraîchit last_seen en mémoire (persisté à la
/// prochaine écriture).
pub fn lookup(state: &AppState, id: &str) -> Option<UserSession> {
    let now = now_epoch();
    let idle = idle_ttl_of(state);
    let mut file = store(state).write().expect("lock sessions");
    let pos = file.sessions.iter().position(|s| s.id == id)?;
    if !session_alive(&file.sessions[pos], now, idle) {
        // #37 : expirée (inactivité ou plafond) -> purge immédiate + refus.
        file.sessions.remove(pos);
        persist(state, &file);
        return None;
    }
    let s = &mut file.sessions[pos];
    s.last_seen_at = now;
    Some(s.clone())
}

/// Révoque une session par id (le cookie est la preuve de possession :
/// pas besoin de vérifier le user ici, l'appelant porte son propre cookie).
pub fn revoke_by_id(state: &AppState, id: &str) -> bool {
    let mut file = store(state).write().expect("lock sessions");
    let before = file.sessions.len();
    file.sessions.retain(|s| s.id != id);
    let removed = file.sessions.len() < before;
    if removed {
        persist(state, &file);
    }
    removed
}

/// Révoque la session d'un user par id (check d'appartenance explicite,
/// utilisé par la liste de sessions où l'on révoque par id tiers).
pub fn revoke(state: &AppState, user: &str, id: &str) -> bool {
    let mut file = store(state).write().expect("lock sessions");
    let before = file.sessions.len();
    file.sessions
        .retain(|s| !(s.id == id && s.user == user));
    let removed = file.sessions.len() < before;
    if removed {
        persist(state, &file);
    }
    removed
}

/// #21 (G4, E2 ops hardening): forced-change revocation — every session
/// of the account EXCEPT the ones the current request carries (the
/// performing session must survive the change so the user stays logged
/// in). `keep` carries the cookie session ids of the changing request.
pub fn revoke_all_except(state: &AppState, user: &str, keep: &[String]) -> usize {
    let mut file = store(state).write().expect("lock sessions");
    let before = file.sessions.len();
    let keep: Vec<&str> = keep.iter().map(|s| s.as_str()).collect();
    file.sessions
        .retain(|s| !(s.user == user && !keep.contains(&s.id.as_str())));
    let removed = before - file.sessions.len();
    if removed > 0 {
        persist(state, &file);
    }
    removed
}

/// Révoque toutes les sessions d'un user (« me déconnecter partout »).
/// Retourne le nombre révoqué.
pub fn revoke_all(state: &AppState, user: &str) -> usize {
    let mut file = store(state).write().expect("lock sessions");
    let before = file.sessions.len();
    file.sessions.retain(|s| s.user != user);
    let removed = before - file.sessions.len();
    if removed > 0 {
        persist(state, &file);
    }
    removed
}

/// Renomme le titulaire des sessions actives (username éditable, ADR-0009) :
/// l'utilisateur garde ses sessions ouvertes, pas de re-login imposé.
pub fn rename_user(state: &AppState, old: &str, new: &str) {
    let mut file = store(state).write().expect("lock sessions");
    let mut changed = false;
    for sess in file.sessions.iter_mut() {
        if sess.user == old {
            sess.user = new.to_string();
            changed = true;
        }
    }
    if changed {
        persist(state, &file);
    }
}

/// Sessions d'un user, pour affichage.
pub fn list_for(state: &AppState, user: &str) -> Vec<UserSession> {
    let now = now_epoch();
    let file = store(state).read().expect("lock sessions");
    let mut out: Vec<UserSession> = file
        .sessions
        .iter()
        .filter(|s| s.user == user && session_alive(s, now, idle_ttl_of(state)))
        .cloned()
        .collect();
    out.sort_by_key(|s| s.last_seen_at);
    out
}

/// SEC-100 (issue #100): the session identifier the API may serialise. It is
/// a one-way handle (see `authx::session_handle`), never the cookie value.
/// None when no session secret is configured: fail CLOSED (the listing then
/// carries no usable id at all and no session can be revoked by id).
pub fn handle_for(state: &AppState, id: &str) -> Option<String> {
    let secret = {
        let cfg = state.cfg.read().expect("lock config");
        crate::authx::session_secret(&cfg)?
    };
    Some(crate::authx::session_handle(&secret, id))
}

/// SEC-100: resolve a handle against THAT user's sessions only (constant-time
/// comparison). A raw session id — the cookie value — is not a handle and
/// resolves to None, so it can never be used as a credential here.
pub fn resolve_handle(state: &AppState, user: &str, handle: &str) -> Option<String> {
    if handle.is_empty() {
        return None;
    }
    let secret = {
        let cfg = state.cfg.read().expect("lock config");
        crate::authx::session_secret(&cfg)?
    };
    let file = store(state).read().expect("lock sessions");
    file.sessions
        .iter()
        .filter(|s| s.user == user)
        .find(|s| {
            crate::authx::ct_eq(&crate::authx::session_handle(&secret, &s.id), handle)
        })
        .map(|s| s.id.clone())
}

/// SEC-100: revoke one session of `user` by its opaque handle.
pub fn revoke_handle(state: &AppState, user: &str, handle: &str) -> bool {
    match resolve_handle(state, user, handle) {
        Some(id) => revoke(state, user, &id),
        None => false,
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;

    fn sess(created: i64, last_seen: i64, expires: i64) -> UserSession {
        UserSession {
            id: "x".into(),
            user: "u".into(),
            created_at: created,
            last_seen_at: last_seen,
            expires_at: expires,
            user_agent: None,
        }
    }

    #[test]
    fn session_alive_idle_matrix() {
        let now = 1_000_000;
        let idle = 5 * 3600;
        // active récente -> vivante
        assert!(session_alive(&sess(now - 60, now - 60, now + 7 * 24 * 3600), now, idle));
        // idle dépassée -> morte (#37)
        assert!(!session_alive(&sess(now - 7 * 24 * 3600, now - 6 * 3600, now + 3600), now, idle));
        // plafond absolu dépassé -> morte même si active
        assert!(!session_alive(&sess(now - 60, now - 60, now - 1), now, idle));
        // pile à la limite idle -> vivante
        assert!(session_alive(&sess(now - idle, now - idle, now + 3600), now, idle));
    }
}

#[cfg(test)]
mod sec115_tests {
    use super::*;

    /// Minimal AppState: a config with the given users and a scratch
    /// sessions file under target/ (never /tmp), like the boot builder.
    fn state_with(users: &[&str]) -> AppState {
        let yaml_users: String = users
            .iter()
            .map(|u| format!("  - name: {u}\n"))
            .collect();
        let cfg: crate::store::Config = serde_yaml::from_str(&format!(
            "server:\n  listen: 127.0.0.1:0\n  public_url: http://x\nauth:\n  users:\n{yaml_users}kubernetes:\n  namespace: x\n  site_image: x\n  node_ip: 127.0.0.1\n  max_html_bytes: 900000\n"
        ))
        .unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/sec115-tests")
            .join(generate_token());
        std::fs::create_dir_all(&dir).unwrap();
        AppState {
            cfg: Arc::new(RwLock::new(cfg)),
            config_path: dir.join("config.yaml").display().to_string(),
            sessions: Arc::new(RwLock::new(SessionFile::default())),
            audit: Arc::new(crate::audit::AuditLog::default()),
        }
    }

    /// SEC-115 (#115, ac206): the mint refuses a name with no account.
    #[test]
    fn create_refuses_a_name_without_an_account() {
        let st = state_with(&["mia"]);
        assert!(create(&st, "mia", None).is_some(), "a live account mints");
        assert!(create(&st, "ghost", None).is_none(), "a name with no account never mints");
    }

    /// SEC-115 (#115, ac206): the redteam interleave, deterministic — a
    /// login validated before the deletion resumes AFTER revoke_all; the
    /// mint is refused and a recreated account stays closed to the zombie
    /// cookie (ac198).
    #[test]
    fn no_zombie_session_after_revoke_all_and_delete() {
        let st = state_with(&["mia"]);
        let s = create(&st, "mia", None).expect("the account exists, the mint works");
        // delete_user's order: the account leaves the config FIRST...
        {
            let mut cfg = st.cfg.write().expect("lock config");
            cfg.auth.users.retain(|u| u.name != "mia");
        }
        // ...then every session of the name is swept.
        revoke_all(&st, "mia");
        // The in-flight login resumes AFTER the sweep: no zombie mint.
        assert!(create(&st, "mia", None).is_none(), "ac206: no session for a deleted name");
        // The account is recreated under the same name: the old cookie
        // opens nothing.
        {
            let mut cfg = st.cfg.write().expect("lock config");
            let mia: crate::authx::AuthUser =
                serde_yaml::from_str("name: mia\nrole: user\n").unwrap();
            cfg.auth.users.push(mia);
        }
        assert!(lookup(&st, &s.id).is_none(), "the swept cookie stays dead on the recreated account");
    }
}
