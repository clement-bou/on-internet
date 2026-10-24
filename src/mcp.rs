//! Serveur MCP (Model Context Protocol) — transport Streamable HTTP, stateless.
//! Spec : 2025-03-26 / 2025-06-18. Un seul endpoint POST /mcp, JSON-RPC 2.0.
//! L'auth réutilise les tokens Bearer du panel (header Authorization).

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::api::AppState;
use crate::auth::Identity;
use crate::k8s;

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
            "description": "Déploie une page HTML statique sur le cluster Kubernetes et retourne son URL publique. Le site est servi en ligne en quelques secondes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Nom du site (minuscules, chiffres, tirets)" },
                    "html": { "type": "string", "description": "Contenu HTML complet de la page (index.html)" }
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
            "name": "delete_site",
            "description": "Supprime définitivement un site déployé (pods, service, contenu).",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            }
        }
    ])
}

/// Traite un message JSON-RPC. Retourne None pour les notifications.
async fn handle_message(state: &AppState, msg: &Value) -> Option<Value> {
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
                "serverInfo": { "name": "deployman", "version": env!("CARGO_PKG_VERSION") }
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
            call_tool(state, &tool, &args).await
        }
        _ => return Some(rpc_error(&id, -32601, &format!("méthode inconnue: {method}"))),
    };
    Some(rpc_response(&id, result))
}

async fn call_tool(state: &AppState, tool: &str, args: &Value) -> Value {
    let cfg = state.cfg.read().expect("lock config").clone();
    let kcfg = &cfg.kubernetes;

    let arg_str = |k: &str| -> Result<String, String> {
        args.get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or(format!("argument manquant: {k}"))
    };

    let outcome: Result<Value, String> = match tool {
        "create_site" => match (arg_str("name"), arg_str("html")) {
            (Ok(name), Ok(html)) => k8s::create_site(&state.kube, kcfg, &name, &html)
                .await
                .map(|s| serde_json::to_value(s).unwrap())
                .map_err(|e| e.to_string()),
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "list_sites" => k8s::list_sites(&state.kube, kcfg)
            .await
            .map(|s| serde_json::to_value(s).unwrap())
            .map_err(|e| e.to_string()),
        "get_site_status" => match arg_str("name") {
            Ok(name) => k8s::site_status(&state.kube, kcfg, &name)
                .await
                .map(|s| serde_json::to_value(s).unwrap())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
        "delete_site" => match arg_str("name") {
            Ok(name) => k8s::delete_site(&state.kube, kcfg, &name)
                .await
                .map(|_| json!({ "deleted": name }))
                .map_err(|e| e.to_string()),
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
    _identity: Identity,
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
        if let Some(r) = handle_message(&state, message).await {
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
