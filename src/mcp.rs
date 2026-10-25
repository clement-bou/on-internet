//! Serveur MCP (Model Context Protocol) — transport Streamable HTTP, stateless.
//! Spec : 2025-03-26 / 2025-06-18. Un seul endpoint POST /mcp, JSON-RPC 2.0.
//! L'auth réutilise les tokens Bearer du panel (header Authorization).

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::store::AppState;
use crate::authx::Identity;

const SUPPORTED_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];

fn rpc_response(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn tool_result(text: String) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ] })
}

fn tool_error(text: String) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ], "isError": true })
}

fn tools_definition() -> Value {
    json!([
        {
            "name": "create_site",
            "description": "Déploie une page HTML statique et retourne son URL publique. Cible par défaut : le cluster Kubernetes local ; passer environment pour déployer ailleurs (ex: vps-ovh).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Nom du site (minuscules, chiffres, tirets)" },
                    "html": { "type": "string", "description": "Contenu HTML complet de la page (index.html)" },
                    "environment": { "type": "string", "description": "Environnement cible (ex: k3s-local, vps-ovh). Par défaut : environnement par défaut de la config." }
                },
                "required": ["name", "html"]
            }
        },
        {
            "name": "list_sites",
            "description": "Liste tous les sites déployés avec leurs URL.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "get_site_status",
            "description": "Retourne le statut d'un site (répliques prêtes, URL).",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "update_site",
            "description": "Met à jour le HTML d'un site existant sans le recréer. Sans environment, cible l'environnement où le site vit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "html": { "type": "string", "description": "Contenu HTML complet de la page" },
                    "environment": { "type": "string", "description": "Environnement cible (optionnel)" }
                },
                "required": ["name", "html"]
            }
        },
        {
            "name": "rename_site",
            "description": "Renomme un site — le nouveau nom devient la nouvelle URL. Sans environment, cible l'environnement où le site vit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Nom actuel du site" },
                    "new_name": { "type": "string", "description": "Nouveau nom (minuscules, chiffres, tirets)" },
                    "environment": { "type": "string", "description": "Environnement cible (optionnel)" }
                },
                "required": ["name", "new_name"]
            }
        },
        {
            "name": "delete_site",
            "description": "Supprime définitivement un site déployé (pods, service, contenu). Sans environment, supprime uniquement l'environnement où il vit — jamais cross-environnement.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "environment": { "type": "string", "description": "Environnement cible (optionnel)" }
                },
                "required": ["name"]
            }
        },
        {
            "name": "invite_user",
            "description": "Admin only: invite a new user by email. Creates the pending account and sends them a one-time magic link (24h) by email. The user sets their own password and connects their own agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Username (lowercase, digits, hyphens)" },
                    "email": { "type": "string", "description": "Recipient of the invitation email" },
                    "role": { "type": "string", "enum": ["user", "admin"], "description": "Optional, default: user" }
                },
                "required": ["name", "email"]
            }
        },
        {
            "name": "delete_user",
            "description": "Admin only: permanently revoke a user (account and access).",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "set_user_quota",
            "description": "Admin only: set a user's maximum number of sites. null = unlimited.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "max_sites": { "type": ["integer", "null"], "description": "Maximum sites, or null for unlimited" }
                },
                "required": ["name", "max_sites"]
            }
        },
        {
            "name": "list_users",
            "description": "Admin only: list users with role, email, quota and site count.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "reset_user_password",
            "description": "Admin only: email a user a one-time password reset link (valid 1 h). The user must have an email.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        },
        {
            "name": "rotate_user_token",
            "description": "Admin only: rotate one of a user's agent tokens — the old value stops working immediately and a new one is returned (shown once).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "User name" },
                    "token_name": { "type": "string", "description": "Name of the token to rotate" }
                },
                "required": ["name", "token_name"]
            }
        },
        {
            "name": "revoke_user_token",
            "description": "Admin only: permanently revoke one of a user's agent tokens.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "User name" },
                    "token_name": { "type": "string", "description": "Name of the token to revoke" }
                },
                "required": ["name", "token_name"]
            }
        },
        {
            "name": "account_info",
            "description": "Returns the caller's account: sites count, quota (max sites) and remaining slots. Use this to answer 'how many sites do I have' or 'how much quota is left'.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_archive",
            "description": "Liste les sites supprimés et archivés (restaurables) visibles par l'appelant.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "restore_site",
            "description": "Restaure un site archivé : le re-déploie depuis l'archive Git (quota et capacité vérifiés). Sans environment, cherche dans tous les environnements.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "environment": { "type": "string", "description": "Environnement cible (optionnel)" }
                },
                "required": ["name"]
            }
        },
        {
            "name": "set_site_visibility",
            "description": "Définit si un site est servi à tout le monde (public: true) ou réservé à son propriétaire et aux admins (public: false).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "public": { "type": "boolean" },
                    "environment": { "type": "string", "description": "Environnement cible (optionnel)" }
                },
                "required": ["name", "public"]
            }
        }
    ])
}

/// Traite un message JSON-RPC. Retourne None pour les notifications.
async fn handle_message(state: &AppState, msg: &Value, identity: &Identity) -> Option<Value> {
    let method = msg.get("method")?.as_str()?;
    let id = msg.get("id").cloned().unwrap_or(Value::Null);

    // Notifications : pas de réponse (le transport répondra 202)
    if id.is_null() {
        return None;
    }

    let result = match method {
        "initialize" => {
            let requested = msg
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18");
            let negotiated = SUPPORTED_VERSIONS
                .contains(&requested)
                .then_some(requested)
                .unwrap_or("2025-06-18");
            json!({
                "protocolVersion": negotiated,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "on-internet", "version": env!("CARGO_PKG_VERSION") }
            })
        }
        "tools/list" => json!({ "tools": tools_definition() }),
        "tools/call" => {
            let tool = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            call_tool(state, &tool, &args, identity).await
        }
        _ => return Some(rpc_error(&id, -32601, &format!("méthode inconnue: {method}"))),
    };
    Some(rpc_response(&id, result))
}

async fn call_tool(state: &AppState, tool: &str, args: &Value, identity: &Identity) -> Value {
    let cfg = state.cfg.read().expect("lock config").clone();

    let arg_str = |k: &str| -> Result<String, String> {
        args.get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or(format!("argument manquant: {k}"))
    };

    let env_arg = || {
        args.get("environment")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    let outcome: Result<Value, String> = match tool {
        "create_site" => match (arg_str("name"), arg_str("html")) {
            (Ok(name), Ok(html)) => {
                if let Err(e) = crate::access::check_quota(&cfg, identity).await {
                    return tool_error(e.to_string());
                }
                let environment = env_arg();
                crate::deploy::create_site(&cfg, environment.as_deref(), &name, Some(&identity.name), &html)
                    .await
                    .map(|s| {
                        crate::git::schedule_sync(state);
                        serde_json::to_value(s).unwrap()
                    })
                    .map_err(|e| e.to_string())
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "list_sites" => crate::deploy::list_sites(&cfg)
            .await
            .map(|sites| serde_json::to_value(crate::access::visible_sites(identity, sites)).unwrap())
            .map_err(|e| e.to_string()),
        "get_site_status" => match arg_str("name") {
            Ok(name) => crate::access::require_site_access(&cfg, identity, &name)
                .await
                .map(|s| serde_json::to_value(s).unwrap())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
        "update_site" => match (arg_str("name"), arg_str("html")) {
            (Ok(name), Ok(html)) => {
                let environment = env_arg();
                match crate::access::require_site_access(&cfg, identity, &name).await {
                    Ok(st) => {
                        if environment.map_or(false, |e| e != st.environment) {
                            Err(format!("environnement invalide : le site vit sur {}", st.environment))
                        } else {
                            crate::deploy::update_site(&cfg, Some(&st.environment), &name, &html)
                                .await
                                .map(|_| {
                                    crate::git::schedule_sync(state);
                                    serde_json::to_value(st).unwrap()
                                })
                                .map_err(|e| e.to_string())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "rename_site" => match (arg_str("name"), arg_str("new_name")) {
            (Ok(name), Ok(new_name)) => {
                let environment = env_arg();
                match crate::access::require_site_access(&cfg, identity, &name).await {
                    Ok(st) => {
                        if environment.map_or(false, |e| e != st.environment) {
                            Err(format!("environnement invalide : le site vit sur {}", st.environment))
                        } else {
                            crate::deploy::rename_site(&cfg, Some(&st.environment), &name, &new_name)
                                .await
                                .map(|s| {
                                    crate::git::schedule_sync(state);
                                    serde_json::to_value(s).unwrap()
                                })
                                .map_err(|e| e.to_string())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "delete_site" => match arg_str("name") {
            Ok(name) => {
                let environment = env_arg();
                match crate::access::require_site_access(&cfg, identity, &name).await {
                    Ok(st) => {
                        if environment.map_or(false, |e| e != st.environment) {
                            Err(format!("environnement invalide : le site vit sur {}", st.environment))
                        } else {
                            crate::deploy::delete_site(&cfg, Some(&st.environment), &name)
                                .await
                                .map(|_| {
                                    crate::git::schedule_sync(state);
                                    json!({ "deleted": name })
                                })
                                .map_err(|e| e.to_string())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e),
        },
        "set_site_visibility" => match arg_str("name") {
            Ok(name) => {
                let public = args
                    .get("public")
                    .and_then(|v| v.as_bool())
                    .ok_or_else(|| "argument manquant: public".to_string());
                match (public, crate::access::require_site_access(&cfg, identity, &name).await) {
                    (Ok(public), Ok(st)) => {
                        let environment = env_arg();
                        if environment.map_or(false, |e| e != st.environment) {
                            Err(format!("environnement invalide : le site vit sur {}", st.environment))
                        } else {
                            crate::deploy::set_site_visibility(&cfg, Some(&st.environment), &name, public)
                                .await
                                .map(|_| {
                                    crate::git::schedule_sync(state);
                                    json!({ "name": name, "public": public })
                                })
                                .map_err(|e| e.to_string())
                        }
                    }
                    (Err(e), _) => Err(e),
                    (_, Err(e)) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e),
        },
        "invite_user" => match (arg_str("name"), arg_str("email")) {
            (Ok(name), Ok(email)) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour inviter un utilisateur".to_string());
                }
                let mut cfg = state.cfg.read().expect("lock config").clone();
                if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
                    return tool_error("livraison email désactivée — configurez le SMTP dans le panel admin".to_string());
                }
                let email = email.trim().to_lowercase();
                if !email.contains('@') || email.len() > 254 {
                    return tool_error("email invalide".to_string());
                }
                if let Err(e) = crate::domain::validate_name(&name) {
                    return tool_error(e.to_string());
                }
                if cfg.auth.users.iter().any(|u| u.name == name) {
                    return tool_error("cet utilisateur existe déjà".to_string());
                }
                if cfg.auth.users.iter().any(|u| u.email.as_deref() == Some(email.as_str())) {
                    return tool_error("cet email est déjà utilisé".to_string());
                }
                let role = args
                    .get("role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user")
                    .to_string();
                if role != "user" && role != "admin" {
                    return tool_error(format!("rôle inconnu: {role}"));
                }
                cfg.auth.users.push(crate::authx::AuthUser {
                    name: name.clone(),
                    email: Some(email.clone()),
                    role: role.clone(),
                    password_hash: None,
                    tokens: vec![],
                    token_hash: None,
                    reset_token_hash: None,
                    max_sites: Some(cfg.auth.default_max_sites),
                    totp_secret: None,
                    totp_pending_secret: None,
                    totp_recovery: vec![],
                    required_totp: false,
                });
                let secret = cfg.auth.session_secret.clone().unwrap_or_default();
                let token = crate::authx::sign_token(&secret, "invite", &name, crate::authx::INVITE_TTL_SECS);
                if let Err(e) = crate::store::persist(state, cfg.clone()) {
                    return tool_error(e);
                }
                let invite_url = format!("https://api.on-internet.cloud/auth/accept?token={token}");
                let to = email.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::mail::send_invite(&cfg, &to, &invite_url).await {
                        tracing::warn!("invite email: {e}");
                    }
                });
                Ok(serde_json::json!({
                    "invited": name,
                    "role": role,
                    "emailed_to": email,
                    "note": "magic link sent by email (24h, single use)"
                }))
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        }
        "delete_user" => match arg_str("name") {
            Ok(name) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour supprimer un utilisateur".to_string());
                }
                if name == identity.name {
                    return tool_error("impossible de se supprimer soi-même".to_string());
                }
                let mut cfg = state.cfg.read().expect("lock config").clone();
                let before = cfg.auth.users.len();
                cfg.auth.users.retain(|u| u.name != name);
                if cfg.auth.users.len() == before {
                    return tool_error("utilisateur introuvable".to_string());
                }
                if let Err(e) = crate::store::persist(state, cfg) {
                    return tool_error(e);
                }
                Ok(serde_json::json!({ "deleted": name }))
            }
            Err(e) => Err(e),
        },
        "set_user_quota" => match (arg_str("name"), args.get("max_sites").cloned()) {
            (Ok(name), Some(v)) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour changer un quota".to_string());
                }
                let max = match v {
                    serde_json::Value::Null => None,
                    serde_json::Value::Number(n) => match n.as_u64() {
                        Some(x) => Some(x as usize),
                        None => return tool_error("max_sites doit être un entier positif".to_string()),
                    },
                    _ => return tool_error("max_sites doit être un entier ou null".to_string()),
                };
                let mut cfg = state.cfg.read().expect("lock config").clone();
                let user = match cfg
                    .auth
                    .users
                    .iter_mut()
                    .find(|u| u.name == name)
                {
                    Some(u) => u,
                    None => return tool_error("utilisateur introuvable".to_string()),
                };
                user.max_sites = max;
                if let Err(e) = crate::store::persist(state, cfg) {
                    return tool_error(e);
                }
                Ok(serde_json::json!({ "user": name, "max_sites": max }))
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("argument manquant: max_sites".to_string()),
        },
        "list_users" => {
            if !identity.is_admin() {
                return tool_error("admin requis pour lister les utilisateurs".to_string());
            }
            let cfg = state.cfg.read().expect("lock config").clone();
            let sites = crate::deploy::list_sites(&cfg).await.unwrap_or_default();
            Ok(serde_json::json!(cfg.auth.users.iter().map(|u| {
                serde_json::json!({
                    "name": u.name,
                    "role": u.role,
                    "email": u.email,
                    "max_sites": u.max_sites,
                    "sites": sites.iter().filter(|s| s.owner.as_deref() == Some(u.name.as_str())).count(),
                })
            }).collect::<Vec<_>>()))
        }
        "reset_user_password" => match arg_str("name") {
            Ok(name) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour envoyer un reset".to_string());
                }
                let mut cfg = state.cfg.read().expect("lock config").clone();
                if !cfg.smtp.enabled || cfg.smtp.host.is_empty() {
                    return tool_error("livraison email désactivée — configurez le SMTP dans le panel admin".to_string());
                }
                let user = match cfg.auth.users.iter_mut().find(|u| u.name == name) {
                    Some(u) => u,
                    None => return tool_error("utilisateur introuvable".to_string()),
                };
                let to = match user.email.clone() {
                    Some(e) => e,
                    None => return tool_error("cet utilisateur n'a pas d'email".to_string()),
                };
                let secret = cfg.auth.session_secret.clone().unwrap_or_default();
                let token = crate::authx::sign_token(&secret, "reset", &name, crate::authx::RESET_TTL_SECS);
                user.reset_token_hash = Some(crate::authx::hash_token(&token));
                if let Err(e) = crate::store::persist(state, cfg.clone()) {
                    return tool_error(e);
                }
                let reset_url = format!("https://api.on-internet.cloud/auth/accept?token={token}");
                let sent_to = to.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::mail::send_reset(&cfg, &to, &reset_url).await {
                        tracing::warn!("reset email: {e}");
                    }
                });
                Ok(serde_json::json!({ "reset_email_sent_to": sent_to, "valid_for_sec": crate::authx::RESET_TTL_SECS }))
            }
            Err(e) => Err(e),
        },
        "rotate_user_token" => match (arg_str("name"), arg_str("token_name")) {
            (Ok(name), Ok(token_name)) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour gérer les tokens d'un utilisateur".to_string());
                }
                let mut cfg = state.cfg.read().expect("lock config").clone();
                let user = match cfg.auth.users.iter_mut().find(|u| u.name == name) {
                    Some(u) => u,
                    None => return tool_error("utilisateur introuvable".to_string()),
                };
                let tok = match user.tokens.iter_mut().find(|t| t.name == token_name) {
                    Some(t) => t,
                    None => return tool_error("token introuvable".to_string()),
                };
                let new_token = crate::authx::generate_token();
                tok.token_hash = crate::authx::hash_token(&new_token);
                tok.created_at = Some(crate::authx::now_epoch());
                tok.last_used_at = None;
                if let Err(e) = crate::store::persist(state, cfg) {
                    return tool_error(e);
                }
                Ok(serde_json::json!({
                    "user": name,
                    "token_name": token_name,
                    "new_token": new_token,
                    "note": "old value revoked; shown once"
                }))
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "revoke_user_token" => match (arg_str("name"), arg_str("token_name")) {
            (Ok(name), Ok(token_name)) => {
                if !identity.is_admin() {
                    return tool_error("admin requis pour gérer les tokens d'un utilisateur".to_string());
                }
                let mut cfg = state.cfg.read().expect("lock config").clone();
                let user = match cfg.auth.users.iter_mut().find(|u| u.name == name) {
                    Some(u) => u,
                    None => return tool_error("utilisateur introuvable".to_string()),
                };
                let before = user.tokens.len();
                user.tokens.retain(|t| t.name != token_name);
                if user.tokens.len() == before {
                    return tool_error("token introuvable".to_string());
                }
                if let Err(e) = crate::store::persist(state, cfg) {
                    return tool_error(e);
                }
                Ok(serde_json::json!({ "revoked": token_name, "user": name }))
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "account_info" => {
            let cfg = state.cfg.read().expect("lock config").clone();
            let max = cfg
                .auth
                .users
                .iter()
                .find(|u| u.name == identity.name)
                .and_then(|u| u.max_sites);
            let sites = crate::deploy::list_sites(&cfg).await.unwrap_or_default();
            let owned = sites
                .iter()
                .filter(|s| s.owner.as_deref() == Some(identity.name.as_str()))
                .count();
            Ok(serde_json::json!({
                "user": identity.name,
                "role": identity.role,
                "sites": owned,
                "max_sites": max,
                "remaining": max.map(|m| m.saturating_sub(owned)),
            }))
        }
        "list_archive" => {
            let cfg = state.cfg.read().expect("lock config").clone();
            let mut out = crate::git::list_archive(&cfg);
            if !identity.is_admin() {
                out.retain(|a| a.owner.as_deref() == Some(identity.name.as_str()));
            }
            serde_json::to_value(out).map_err(|e| e.to_string())
        }
        "restore_site" => match arg_str("name") {
            Ok(name) => {
                let env = env_arg();
                let env = match env {
                    Some(e) => e,
                    None => {
                        let cfg = state.cfg.read().expect("lock config").clone();
                        match crate::git::find_archived(&cfg, &name) {
                            Some(a) => a.environment,
                            None => return tool_error(format!("site {name} introuvable dans l'archive")),
                        }
                    }
                };
                crate::git::restore_archived(state, identity, &env, &name)
                    .await
                    .map(|s| serde_json::to_value(s).unwrap())
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        },
        unknown => Err(format!("outil inconnu: {unknown}")),
    };

    match outcome {
        Ok(v) => tool_result(serde_json::to_string_pretty(&v).unwrap()),
        Err(e) => tool_error(e),
    }
}

/// POST /mcp — point d'entrée Streamable HTTP (stateless).
pub async fn post_mcp(
    State(state): State<AppState>,
    identity: Identity,
    body: String,
) -> Response {
    let parsed: Result<Value, _> = serde_json::from_str(&body);
    let msg = match parsed {
        Ok(m) => m,
        Err(e) => {
            return json_response(rpc_error(&Value::Null, -32700, &format!("JSON invalide: {e}")))
        }
    };

    // Batch : traiter chaque message, ne répondre que pour les requêtes.
    let messages: Vec<Value> = match msg.is_array() {
        true => msg.as_array().cloned().unwrap_or_default(),
        false => vec![msg],
    };

    let mut responses = Vec::new();
    for message in &messages {
        if let Some(r) = handle_message(&state, message, &identity).await {
            responses.push(r);
        }
    }

    if responses.is_empty() {
        return StatusCode::ACCEPTED.into_response();
    }
    if responses.len() == 1 && messages.len() == 1 {
        return json_response(responses.remove(0));
    }
    json_response(Value::Array(responses))
}
