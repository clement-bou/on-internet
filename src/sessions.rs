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

/// Ouvre une session pour un user, la persiste, la retourne.
pub fn create(state: &AppState, user: &str, user_agent: Option<String>) -> UserSession {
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
    file.sessions.retain(|s| s.expires_at > now); // purge des expirées
    persist(state, &file);
    drop(file);
    session
}

/// Résout un cookie en session valide (None si inconnue ou expirée).
/// Rafraîchit last_seen en mémoire (persisté à la prochaine écriture).
pub fn lookup(state: &AppState, id: &str) -> Option<UserSession> {
    let now = now_epoch();
    let mut file = store(state).write().expect("lock sessions");
    let s = file
        .sessions
        .iter_mut()
        .find(|s| s.id == id && s.expires_at > now)?;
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
        .filter(|s| s.user == user && s.expires_at > now)
        .cloned()
        .collect();
    out.sort_by_key(|s| s.last_seen_at);
    out
}
