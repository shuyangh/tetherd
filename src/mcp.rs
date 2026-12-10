use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as AxumPath, RawQuery, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::auth::AuthState;
use crate::kernel::{ExtensionRegistry, KernelContext, PluginHttpRequest};

pub struct AppState {
    pub auth: Arc<AuthState>,
    pub kernel: Arc<KernelContext>,
    pub registry: Arc<ExtensionRegistry>,
}

fn rpc_ok_obj(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err_obj(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

pub async fn mcp_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub async fn mcp_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(unauth) = state.auth.verify_bearer(&headers) {
        return unauth;
    }

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::OK,
                Json(rpc_err_obj(Value::Null, -32700, "Parse error")),
            )
                .into_response();
        }
    };

    if let Some(batch) = payload.as_array() {
        if batch.is_empty() {
            return (
                StatusCode::OK,
                Json(rpc_err_obj(Value::Null, -32600, "Invalid Request: empty batch")),
            )
                .into_response();
        }
        let mut responses = Vec::new();
        for item in batch {
            if let Some(resp) = handle_single_rpc(&state, item).await {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return (StatusCode::OK, Json(Value::Array(responses))).into_response();
    }

    match handle_single_rpc(&state, &payload).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_single_rpc(state: &AppState, msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(rpc_err_obj(Value::Null, -32600, "Invalid Request"));
    };
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Some(rpc_err_obj(id, -32600, "Invalid Request: jsonrpc must be '2.0'"));
    }

    let id = match obj.get("id") {
        None => None,
        Some(v) if v.is_string() || v.is_number() => Some(v.clone()),
        Some(_) => {
            return Some(rpc_err_obj(
                Value::Null,
                -32600,
                "Invalid Request: id must be string or number",
            ));
        }
    };

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Some(rpc_err_obj(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing method",
        ));
    };

    let id = id?;
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let instructions = state.registry.instructions(&state.kernel);
            Some(rpc_ok_obj(
                id,
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "tetherd", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": instructions,
                }),
            ))
        }
        "ping" => Some(rpc_ok_obj(id, json!({}))),
        "tools/list" => {
            let tools = state.registry.list_tools(&state.kernel).await;
            Some(rpc_ok_obj(id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return Some(rpc_err_obj(id, -32602, "Missing tool name"));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Some(rpc_err_obj(id, -32602, "Tool arguments must be an object"));
            }
            let res = state
                .registry
                .dispatch_tool(&state.kernel, name, args, 0)
                .await;
            Some(rpc_ok_obj(id, res))
        }
        other => Some(rpc_err_obj(id, -32601, &format!("Method not found: {other}"))),
    }
}

/// Authenticated HTTP sub-route handler for native plugins mounted at `/ext/{plugin}` and `/ext/{plugin}/{*subpath}`.
pub async fn ext_http_root(
    State(state): State<Arc<AppState>>,
    AxumPath(plugin): AxumPath<String>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    dispatch_ext_http(state, plugin, String::new(), method, query, headers, body).await
}

pub async fn ext_http_subpath(
    State(state): State<Arc<AppState>>,
    AxumPath((plugin, subpath)): AxumPath<(String, String)>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    dispatch_ext_http(state, plugin, subpath, method, query, headers, body).await
}

async fn dispatch_ext_http(
    state: Arc<AppState>,
    plugin: String,
    subpath: String,
    method: Method,
    query: Option<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(unauth) = state.auth.verify_bearer(&headers) {
        return unauth;
    }

    let mut hdr_map = BTreeMap::new();
    for (k, v) in &headers {
        if k == axum::http::header::AUTHORIZATION {
            continue;
        }
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }

    let req = PluginHttpRequest {
        method: method.as_str().to_string(),
        subpath,
        query: query.unwrap_or_default(),
        headers: hdr_map,
        body: body.to_vec(),
    };

    let Some(resp) = state.registry.handle_plugin_http(&plugin, req).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("No HTTP handler registered for plugin '{plugin}'") })),
        )
            .into_response();
    };

    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out_headers = HeaderMap::new();
    for (k, v) in resp.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            out_headers.insert(name, val);
        }
    }
    (status, out_headers, Body::from(resp.body)).into_response()
}
