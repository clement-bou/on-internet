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
