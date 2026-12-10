use std::collections::HashMap;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::Config;

const ACCESS_TTL_SECS: u64 = 3600;
const REFRESH_TTL_SECS: u64 = 30 * 24 * 3600;
const CODE_TTL_SECS: u64 = 300;
const TX_TTL_SECS: u64 = 600;
const MAX_REGISTERED_CLIENTS: usize = 64;
const MAX_PENDING_TRANSACTIONS: usize = 256;
const MAX_PENDING_AUTH_CODES: usize = 256;
const MAX_REDIRECT_URIS_PER_CLIENT: usize = 10;
const MAX_CLIENT_NAME_LEN: usize = 256;
const MAX_REDIRECT_URI_LEN: usize = 2048;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_token(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn no_store_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h
}

#[derive(Clone, Serialize, Deserialize)]
struct RegisteredClient {
    client_id: String,
    client_secret: Option<String>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    client_name: Option<String>,
    #[serde(default)]
    created_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct AccessTokenRecord {
    client_id: String,
    email: String,
    #[serde(default)]
    family_id: String,
    expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct RefreshTokenRecord {
    client_id: String,
    email: String,
    #[serde(default)]
    family_id: String,
    expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct ConsumedRefreshRecord {
    family_id: String,
    expires_at: u64,
}

#[derive(Clone)]
struct PendingTx {
    client_id: String,
    redirect_uri: String,
    client_state: Option<String>,
    code_challenge: String,
    expires_at: u64,
}

#[derive(Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    email: String,
    expires_at: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedState {
    clients: HashMap<String, RegisteredClient>,
    access_tokens: HashMap<String, AccessTokenRecord>,
    refresh_tokens: HashMap<String, RefreshTokenRecord>,
    #[serde(default)]
    consumed_refresh_tokens: HashMap<String, ConsumedRefreshRecord>,
}

struct EphemeralState {
    transactions: HashMap<String, PendingTx>,
    auth_codes: HashMap<String, AuthCodeRecord>,
}

pub struct AuthState {
    pub config: Config,
    state_file: PathBuf,
    persisted: Mutex<PersistedState>,
    /// Serializes disk writes outside `persisted` mutex so `fsync` never blocks `verify_bearer`.
    disk_lock: Arc<Mutex<()>>,
    ephemeral: Mutex<EphemeralState>,
    http: reqwest::Client,
}

impl AuthState {
    pub fn new(config: Config) -> Result<Self, String> {
        fs::create_dir_all(&config.state_dir)
            .map_err(|e| format!("Cannot create state_dir: {e}"))?;
        fs::set_permissions(&config.state_dir, Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot set permissions on state_dir: {e}"))?;
        let state_file = config.state_dir.join("oauth-state.json");
        let persisted = if state_file.exists() {
            let raw = fs::read_to_string(&state_file)
                .map_err(|e| format!("Cannot read {}: {e}", state_file.display()))?;
            serde_json::from_str::<PersistedState>(&raw)
                .map_err(|e| format!("Corrupted OAuth state file {}: {e}", state_file.display()))?
        } else {
            PersistedState::default()
        };

        let http = reqwest::Client::builder()
            .user_agent("tetherd/0.3")
            .https_only(true)
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP client init failed: {e}"))?;

        Ok(Self {
            config,
            state_file,
            persisted: Mutex::new(persisted),
            disk_lock: Arc::new(Mutex::new(())),
            ephemeral: Mutex::new(EphemeralState {
                transactions: HashMap::new(),
                auth_codes: HashMap::new(),
            }),
            http,
        })
    }

    fn snapshot_for_save(&self, st: &mut PersistedState) -> Result<String, String> {
        let now = now_secs();
        st.access_tokens.retain(|_, v| v.expires_at > now);
        st.refresh_tokens.retain(|_, v| v.expires_at > now);
        st.consumed_refresh_tokens.retain(|_, v| v.expires_at > now);
        serde_json::to_string_pretty(st).map_err(|e| format!("Cannot serialize OAuth state: {e}"))
    }

    /// Persist serialized OAuth JSON to disk on a blocking thread without holding `self.persisted`.
    async fn write_snapshot_async(&self, json_str: String) -> Result<(), String> {
        let state_file = self.state_file.clone();
        let disk_lock = Arc::clone(&self.disk_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = disk_lock.lock().unwrap();
            let tmp = state_file.with_extension("json.tmp");
            let mut f = File::create(&tmp).map_err(|e| format!("Cannot create state tmp: {e}"))?;
            f.set_permissions(Permissions::from_mode(0o600))
                .map_err(|e| format!("Cannot chmod state tmp: {e}"))?;
            f.write_all(json_str.as_bytes())
                .map_err(|e| format!("Cannot write state tmp: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("Cannot fsync state tmp: {e}"))?;
            drop(f);
            fs::rename(&tmp, &state_file)
                .map_err(|e| format!("Cannot atomically replace OAuth state: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("OAuth persistence worker failed: {e}"))?
    }

    pub fn verify_bearer(&self, headers: &HeaderMap) -> Result<String, Response> {
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Some(token) = auth_header.strip_prefix("Bearer ") else {
            return Err(self.unauthorized("Authentication required"));
        };
        let now = now_secs();
        let st = self.persisted.lock().unwrap();
        let Some(rec) = st.access_tokens.get(token) else {
            return Err(self.unauthorized("Invalid or expired access token"));
        };
        if rec.expires_at <= now {
            return Err(self.unauthorized("Access token expired"));
        }
        if rec.email != self.config.owner_email {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "This Linux service is restricted to its owner" })),
            )
                .into_response());
        }
        Ok(rec.email.clone())
    }

    pub fn unauthorized(&self, msg: &str) -> Response {
        let mut h = HeaderMap::new();
        let meta = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            self.config.base_url
        );
        if let Ok(v) = HeaderValue::from_str(&meta) {
            h.insert(header::WWW_AUTHENTICATE, v);
        }
        (
            StatusCode::UNAUTHORIZED,
            h,
            Json(json!({ "error": "invalid_token", "error_description": msg })),
        )
            .into_response()
    }
}

pub async fn protected_resource_metadata(State(auth): State<Arc<AuthState>>) -> Json<Value> {
    Json(json!({
        "resource": format!("{}/mcp", auth.config.base_url),
        "authorization_servers": [auth.config.base_url],
        "scopes_supported": ["openid", "https://www.googleapis.com/auth/userinfo.email"],
        "bearer_methods_supported": ["header"],
    }))
}

pub async fn authorization_server_metadata(State(auth): State<Arc<AuthState>>) -> Json<Value> {
    let base = &auth.config.base_url;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "https://www.googleapis.com/auth/userinfo.email"],
    }))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
}

pub async fn register_client(
    State(auth): State<Arc<AuthState>>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_REDIRECT_URIS_PER_CLIENT {
        return (
            StatusCode::BAD_REQUEST,
            no_store_headers(),
            Json(json!({
                "error": "invalid_client_metadata",
                "error_description": "Supply 1..10 redirect_uris"
            })),
        )
            .into_response();
    }
    if let Some(ref name) = req.client_name {
        if name.len() > MAX_CLIENT_NAME_LEN {
            return (
                StatusCode::BAD_REQUEST,
                no_store_headers(),
                Json(json!({
                    "error": "invalid_client_metadata",
                    "error_description": "client_name exceeds 256 bytes"
                })),
            )
                .into_response();
        }
    }
    for uri in &req.redirect_uris {
        if uri.len() > MAX_REDIRECT_URI_LEN || !auth.config.redirect_uri_allowed(uri) {
            return (
                StatusCode::BAD_REQUEST,
                no_store_headers(),
                Json(json!({
                    "error": "invalid_redirect_uri",
                    "error_description": format!("redirect_uri not allowed: {uri}")
                })),
            )
                .into_response();
        }
    }

    let method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_basic".into());
    if !matches!(
        method.as_str(),
        "none" | "client_secret_basic" | "client_secret_post"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            no_store_headers(),
            Json(json!({
                "error": "invalid_client_metadata",
                "error_description": "Unsupported token_endpoint_auth_method"
            })),
        )
            .into_response();
    }

    let client_id = uuid::Uuid::new_v4().to_string();
    let client_secret = if method == "none" {
        None
    } else {
        Some(random_token(32))
    };
    let now = now_secs();

    let client = RegisteredClient {
        client_id: client_id.clone(),
        client_secret: client_secret.clone(),
        redirect_uris: req.redirect_uris.clone(),
        token_endpoint_auth_method: method.clone(),
        client_name: req.client_name.clone(),
        created_at: now,
    };

    let snapshot = {
        let mut st = auth.persisted.lock().unwrap();
        if st.clients.len() >= MAX_REGISTERED_CLIENTS {
            let active_clients: std::collections::HashSet<&str> = st
                .refresh_tokens
                .values()
                .map(|r| r.client_id.as_str())
                .chain(st.access_tokens.values().map(|a| a.client_id.as_str()))
                .collect();
            let evict_id = st
                .clients
                .values()
                .filter(|c| !active_clients.contains(c.client_id.as_str()))
                .min_by_key(|c| c.created_at)
                .map(|c| c.client_id.clone());
            if let Some(id) = evict_id {
                st.clients.remove(&id);
            } else {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    no_store_headers(),
                    Json(json!({
                        "error": "invalid_client_metadata",
                        "error_description": "Maximum registered clients reached"
                    })),
                )
                    .into_response();
            }
        }
        st.clients.insert(client_id.clone(), client);
        match auth.snapshot_for_save(&mut st) {
            Ok(s) => s,
            Err(err) => {
                st.clients.remove(&client_id);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    no_store_headers(),
                    Json(json!({ "error": "server_error", "error_description": err })),
                )
                    .into_response();
            }
        }
    };

    if let Err(err) = auth.write_snapshot_async(snapshot).await {
        let mut st = auth.persisted.lock().unwrap();
        st.clients.remove(&client_id);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            no_store_headers(),
            Json(json!({ "error": "server_error", "error_description": err })),
        )
            .into_response();
    }

    let mut resp = json!({
        "client_id": client_id,
        "redirect_uris": req.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
        "client_id_issued_at": now,
    });
    if let Some(name) = req.client_name {
        resp.as_object_mut()
            .unwrap()
            .insert("client_name".into(), json!(name));
    }
    if let Some(secret) = client_secret {
        let obj = resp.as_object_mut().unwrap();
        obj.insert("client_secret".into(), json!(secret));
        obj.insert("client_secret_expires_at".into(), json!(0));
    }

    (StatusCode::CREATED, no_store_headers(), Json(resp)).into_response()
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

pub async fn authorize(
    State(auth): State<Arc<AuthState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.response_type != "code" {
        return (StatusCode::BAD_REQUEST, "Unsupported response_type").into_response();
    }
    let client_ok = {
        let st = auth.persisted.lock().unwrap();
        st.clients
            .get(&q.client_id)
            .map(|c| c.redirect_uris.iter().any(|u| u == &q.redirect_uri))
            .unwrap_or(false)
    };
    if !client_ok || !auth.config.redirect_uri_allowed(&q.redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Unknown client_id or disallowed redirect_uri")
            .into_response();
    }
    let Some(challenge) = q.code_challenge.filter(|s| !s.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "PKCE code_challenge is required").into_response();
    };
    if q.code_challenge_method.as_deref() != Some("S256") {
        return (StatusCode::BAD_REQUEST, "PKCE code_challenge_method must be S256").into_response();
    }

    let tx_id = random_token(24);
    {
        let mut eph = auth.ephemeral.lock().unwrap();
        let now = now_secs();
        eph.transactions.retain(|_, v| v.expires_at > now);
        if eph.transactions.len() >= MAX_PENDING_TRANSACTIONS {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending OAuth authorization transactions; retry later",
            )
                .into_response();
        }
        eph.transactions.insert(
            tx_id.clone(),
            PendingTx {
                client_id: q.client_id,
                redirect_uri: q.redirect_uri,
                client_state: q.state,
                code_challenge: challenge,
                expires_at: now + TX_TTL_SECS,
            },
        );
    }

    let mut google_url = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    google_url
        .query_pairs_mut()
        .append_pair("client_id", &auth.config.google_client_id)
        .append_pair(
            "redirect_uri",
            &format!("{}/auth/callback", auth.config.base_url),
        )
        .append_pair("response_type", "code")
        .append_pair("scope", "openid https://www.googleapis.com/auth/userinfo.email")
        .append_pair("state", &tx_id)
        .append_pair("prompt", "select_account");

    Redirect::temporary(google_url.as_str()).into_response()
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn auth_callback(
    State(auth): State<Arc<AuthState>>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(tx_id) = q.state else {
        return (StatusCode::BAD_REQUEST, "Missing OAuth state").into_response();
    };
    let tx = {
        let mut eph = auth.ephemeral.lock().unwrap();
        eph.transactions.remove(&tx_id)
    };
    let Some(tx) = tx else {
        return (StatusCode::BAD_REQUEST, "Unknown or expired OAuth transaction").into_response();
    };
    if tx.expires_at <= now_secs() {
        return (StatusCode::BAD_REQUEST, "OAuth transaction expired").into_response();
    }
    if let Some(err) = q.error {
        return redirect_with_error(&tx.redirect_uri, tx.client_state.as_deref(), &err);
    }
    let Some(google_code) = q.code else {
        return redirect_with_error(&tx.redirect_uri, tx.client_state.as_deref(), "access_denied");
    };

    let token_resp = auth
        .http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", google_code.as_str()),
            ("client_id", auth.config.google_client_id.as_str()),
            ("client_secret", auth.config.google_client_secret.as_str()),
            (
                "redirect_uri",
                &format!("{}/auth/callback", auth.config.base_url),
            ),
        ])
        .send()
        .await;

    let Ok(resp) = token_resp else {
        return (StatusCode::BAD_GATEWAY, "Failed to contact Google token endpoint")
            .into_response();
    };
    let Ok(token_json) = resp.json::<Value>().await else {
        return (StatusCode::BAD_GATEWAY, "Invalid Google token response").into_response();
    };
    let Some(google_access) = token_json.get("access_token").and_then(|v| v.as_str()) else {
        return (StatusCode::UNAUTHORIZED, "Google OAuth exchange failed").into_response();
    };

    let info_resp = auth
        .http
        .get("https://openidconnect.googleapis.com/v1/userinfo")
        .bearer_auth(google_access)
        .send()
        .await;
    let Ok(info_http) = info_resp else {
        return (StatusCode::BAD_GATEWAY, "Failed to verify Google userinfo").into_response();
    };
    let Ok(info_json) = info_http.json::<Value>().await else {
        return (StatusCode::BAD_GATEWAY, "Invalid Google userinfo response").into_response();
    };

    let email = info_json
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let verified = info_json
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if email != auth.config.owner_email || !verified {
        return (
            StatusCode::FORBIDDEN,
            "This Linux service is restricted to its verified owner account",
        )
            .into_response();
    }

    let code = random_token(32);
    {
        let mut eph = auth.ephemeral.lock().unwrap();
        let now = now_secs();
        eph.auth_codes.retain(|_, v| v.expires_at > now);
        if eph.auth_codes.len() >= MAX_PENDING_AUTH_CODES {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending authorization codes; retry later",
            )
                .into_response();
        }
        eph.auth_codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: tx.client_id,
                redirect_uri: tx.redirect_uri.clone(),
                code_challenge: tx.code_challenge,
                email,
                expires_at: now + CODE_TTL_SECS,
            },
        );
    }

    let mut back = Url::parse(&tx.redirect_uri).unwrap();
    {
        let mut qp = back.query_pairs_mut();
        qp.append_pair("code", &code);
        if let Some(s) = tx.client_state {
            qp.append_pair("state", &s);
        }
    }
    Redirect::temporary(back.as_str()).into_response()
}

fn redirect_with_error(redirect_uri: &str, state: Option<&str>, error: &str) -> Response {
    if let Ok(mut u) = Url::parse(redirect_uri) {
        {
            let mut qp = u.query_pairs_mut();
            qp.append_pair("error", error);
            if let Some(s) = state {
                qp.append_pair("state", s);
            }
        }
        Redirect::temporary(u.as_str()).into_response()
    } else {
        (StatusCode::BAD_REQUEST, error.to_string()).into_response()
    }
}

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

fn extract_basic_creds(headers: &HeaderMap) -> Option<(String, String)> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(basic).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

pub async fn token_endpoint(
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let basic = extract_basic_creds(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| form.client_id.clone());
    let Some(client_id) = client_id else {
        return (
            StatusCode::BAD_REQUEST,
            no_store_headers(),
            Json(json!({ "error": "invalid_request", "error_description": "Missing client_id" })),
        )
            .into_response();
    };

    match form.grant_type.as_str() {
        "authorization_code" => {
            if let Err(resp) = verify_client_auth(&auth, &client_id, &basic, &form) {
                return resp;
            }
            let (Some(code), Some(verifier), Some(redirect_uri)) =
                (form.code, form.code_verifier, form.redirect_uri)
            else {
                return (
                    StatusCode::BAD_REQUEST,
                    no_store_headers(),
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            };
            let rec = {
                let mut eph = auth.ephemeral.lock().unwrap();
                eph.auth_codes.remove(&code)
            };
            let Some(rec) = rec else {
                return (
                    StatusCode::BAD_REQUEST,
                    no_store_headers(),
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            };
            if rec.expires_at <= now_secs()
                || rec.client_id != client_id
                || rec.redirect_uri != redirect_uri
            {
                return (
                    StatusCode::BAD_REQUEST,
                    no_store_headers(),
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            }

            let digest = Sha256::digest(verifier.as_bytes());
            let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
            if computed != rec.code_challenge {
                return (
                    StatusCode::BAD_REQUEST,
                    no_store_headers(),
                    Json(json!({ "error": "invalid_grant", "error_description": "PKCE verification failed" })),
                )
                    .into_response();
            }

            let family_id = uuid::Uuid::new_v4().to_string();
            issue_tokens(&auth, &client_id, &rec.email, family_id, None).await
        }
        "refresh_token" => {
            let Some(rt) = form.refresh_token.clone() else {
                return (
                    StatusCode::BAD_REQUEST,
                    no_store_headers(),
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            };

            enum RefreshDecision {
                ErrResp(Response),
                RevokeSnapshot(String, HashMap<String, AccessTokenRecord>, HashMap<String, RefreshTokenRecord>),
                ExpiredSnapshot(Option<String>),
                Rotate(String, String, RefreshTokenRecord),
            }

            let decision = {
                let mut st = auth.persisted.lock().unwrap();
                if let Err(resp) = verify_client_auth_locked(&st, &client_id, &basic, &form) {
                    RefreshDecision::ErrResp(resp)
                } else if let Some(consumed) = st.consumed_refresh_tokens.get(&rt).cloned() {
                    let fam = consumed.family_id;
                    let prev_access = st.access_tokens.clone();
                    let prev_refresh = st.refresh_tokens.clone();
                    st.access_tokens.retain(|_, v| v.family_id != fam);
                    st.refresh_tokens.retain(|_, v| v.family_id != fam);
                    match auth.snapshot_for_save(&mut st) {
                        Ok(snap) => RefreshDecision::RevokeSnapshot(snap, prev_access, prev_refresh),
                        Err(err) => {
                            st.access_tokens = prev_access;
                            st.refresh_tokens = prev_refresh;
                            RefreshDecision::ErrResp(
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    no_store_headers(),
                                    Json(json!({ "error": "server_error", "error_description": err })),
                                )
                                    .into_response(),
                            )
                        }
                    }
                } else if let Some(rec) = st.refresh_tokens.get(&rt).cloned() {
                    if rec.expires_at <= now_secs() || rec.client_id != client_id {
                        st.refresh_tokens.remove(&rt);
                        RefreshDecision::ExpiredSnapshot(auth.snapshot_for_save(&mut st).ok())
                    } else {
                        let fam = if rec.family_id.is_empty() {
                            uuid::Uuid::new_v4().to_string()
                        } else {
                            rec.family_id.clone()
                        };
                        let email = rec.email.clone();
                        RefreshDecision::Rotate(email, fam, rec)
                    }
                } else {
                    RefreshDecision::ErrResp(
                        (
                            StatusCode::BAD_REQUEST,
                            no_store_headers(),
                            Json(json!({ "error": "invalid_grant" })),
                        )
                            .into_response(),
                    )
                }
            };

            match decision {
                RefreshDecision::ErrResp(r) => r,
                RefreshDecision::RevokeSnapshot(snap, prev_access, prev_refresh) => {
                    if let Err(err) = auth.write_snapshot_async(snap).await {
                        let mut st = auth.persisted.lock().unwrap();
                        st.access_tokens = prev_access;
                        st.refresh_tokens = prev_refresh;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            no_store_headers(),
                            Json(json!({ "error": "server_error", "error_description": err })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::BAD_REQUEST,
                        no_store_headers(),
                        Json(json!({
                            "error": "invalid_grant",
                            "error_description": "Refresh token reuse detected; session revoked"
                        })),
                    )
                        .into_response()
                }
                RefreshDecision::ExpiredSnapshot(maybe_snap) => {
                    if let Some(snap) = maybe_snap {
                        let _ = auth.write_snapshot_async(snap).await;
                    }
                    (
                        StatusCode::BAD_REQUEST,
                        no_store_headers(),
                        Json(json!({ "error": "invalid_grant" })),
                    )
                        .into_response()
                }
                RefreshDecision::Rotate(email, fam, rec) => {
                    issue_tokens(&auth, &client_id, &email, fam, Some((rt, rec))).await
                }
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            no_store_headers(),
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response(),
    }
}

fn verify_client_auth(
    auth: &AuthState,
    client_id: &str,
    basic: &Option<(String, String)>,
    form: &TokenForm,
) -> Result<(), Response> {
    let st = auth.persisted.lock().unwrap();
    verify_client_auth_locked(&st, client_id, basic, form)
}

fn verify_client_auth_locked(
    st: &PersistedState,
    client_id: &str,
    basic: &Option<(String, String)>,
    form: &TokenForm,
) -> Result<(), Response> {
    let Some(client) = st.clients.get(client_id) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            no_store_headers(),
            Json(json!({ "error": "invalid_client" })),
        )
            .into_response());
    };
    let auth_ok = match client.token_endpoint_auth_method.as_str() {
        "none" => true,
        "client_secret_basic" => match (basic, &client.client_secret) {
            (Some((id, sec)), Some(expected)) => id == client_id && sec == expected,
            _ => false,
        },
        "client_secret_post" => match (&form.client_secret, &client.client_secret) {
            (Some(sec), Some(expected)) => sec == expected,
            _ => false,
        },
        _ => false,
    };
    if !auth_ok {
        return Err((
            StatusCode::UNAUTHORIZED,
            no_store_headers(),
            Json(json!({ "error": "invalid_client" })),
        )
            .into_response());
    }
    Ok(())
}

async fn issue_tokens(
    auth: &AuthState,
    client_id: &str,
    email: &str,
    family_id: String,
    rotated_from: Option<(String, RefreshTokenRecord)>,
) -> Response {
    let now = now_secs();
    let access = random_token(32);
    let refresh = random_token(32);

    let snapshot = {
        let mut st = auth.persisted.lock().unwrap();
        if let Some((ref old_rt, _)) = rotated_from {
            st.refresh_tokens.remove(old_rt);
            st.consumed_refresh_tokens.insert(
                old_rt.clone(),
                ConsumedRefreshRecord {
                    family_id: family_id.clone(),
                    expires_at: now + REFRESH_TTL_SECS,
                },
            );
        }
        st.access_tokens.insert(
            access.clone(),
            AccessTokenRecord {
                client_id: client_id.to_string(),
                email: email.to_string(),
                family_id: family_id.clone(),
                expires_at: now + ACCESS_TTL_SECS,
            },
        );
        st.refresh_tokens.insert(
            refresh.clone(),
            RefreshTokenRecord {
                client_id: client_id.to_string(),
                email: email.to_string(),
                family_id: family_id.clone(),
                expires_at: now + REFRESH_TTL_SECS,
            },
        );
        match auth.snapshot_for_save(&mut st) {
            Ok(s) => s,
            Err(err) => {
                st.access_tokens.remove(&access);
                st.refresh_tokens.remove(&refresh);
                if let Some((old_rt, old_rec)) = rotated_from {
                    st.consumed_refresh_tokens.remove(&old_rt);
                    st.refresh_tokens.insert(old_rt, old_rec);
                }
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    no_store_headers(),
                    Json(json!({ "error": "server_error", "error_description": err })),
                )
                    .into_response();
            }
        }
    };

    if let Err(err) = auth.write_snapshot_async(snapshot).await {
        let mut st = auth.persisted.lock().unwrap();
        st.access_tokens.remove(&access);
        st.refresh_tokens.remove(&refresh);
        if let Some((old_rt, old_rec)) = rotated_from {
            st.consumed_refresh_tokens.remove(&old_rt);
            st.refresh_tokens.insert(old_rt, old_rec);
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            no_store_headers(),
            Json(json!({ "error": "server_error", "error_description": err })),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        no_store_headers(),
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECS,
            "refresh_token": refresh,
            "scope": "openid https://www.googleapis.com/auth/userinfo.email",
        })),
    )
        .into_response()
}
