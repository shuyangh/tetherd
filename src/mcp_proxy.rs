use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;
use url::Url;

use crate::config::Config;
use crate::paths::working_directory;
use crate::permissions::PermissionPolicy;
use crate::transfers::{TransferMode, Transfers};

const MAX_MCP_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_STDIO_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_MCP_BYTES: usize = 16 * 1024 * 1024;
const MAX_BRIDGED_IMAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOOL_LIST_PAGES: usize = 20;
const SUPPORTED_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone, Debug, Deserialize)]
struct McpJsonFile {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, RawServerConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct RawServerConfig {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cwd: Option<String>,
    url: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    expose: String,
    #[serde(default)]
    direct_tools: Vec<String>,
    #[serde(default)]
    allow_tools: Vec<String>,
    #[serde(default)]
    deny_tools: Vec<String>,
}

#[derive(Clone, Debug)]
enum TransportConfig {
    Stdio {
        command: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: Option<PathBuf>,
    },
    Http {
        url: String,
        headers: BTreeMap<String, String>,
    },
}

#[derive(Clone, Debug)]
struct ServerSpec {
    name: String,
    source: String,
    source_path: String,
    trusted: bool,
    config_hash: String,
    transport: TransportConfig,
    expose: String,
    direct_tools: Vec<String>,
    allow_tools: Vec<String>,
    deny_tools: Vec<String>,
}

impl ServerSpec {
    fn conn_key(&self) -> String {
        format!("{}|{}|{}", self.source_path, self.name, self.config_hash)
    }

    fn tool_allowed(&self, tool: &str) -> bool {
        if self.deny_tools.iter().any(|d| d.eq_ignore_ascii_case(tool)) {
            return false;
        }
        if !self.allow_tools.is_empty() {
            return self.allow_tools.iter().any(|a| a.eq_ignore_ascii_case(tool));
        }
        true
    }

    fn has_direct_exposure(&self) -> bool {
        self.expose.eq_ignore_ascii_case("direct") || !self.direct_tools.is_empty()
    }

    fn is_direct_tool(&self, tool: &str) -> bool {
        if !self.tool_allowed(tool) {
            return false;
        }
        if self.expose.eq_ignore_ascii_case("direct") {
            return true;
        }
        self.direct_tools
            .iter()
            .any(|d| d.eq_ignore_ascii_case(tool))
    }
}

struct DiscoveryResult {
    specs: BTreeMap<String, ServerSpec>,
    untrusted_project: Vec<ServerSpec>,
    warnings: Vec<String>,
}

struct StdioConn {
    child: Child,
    pgid: Option<libc::pid_t>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    cached_tools: Option<Vec<Value>>,
    last_used: Instant,
}

impl Drop for StdioConn {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid {
            // SAFETY: kills the downstream MCP's own session/process group even on cancellation.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

impl StdioConn {
    async fn spawn(
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        cwd: Option<&Path>,
        policy: &PermissionPolicy,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .env_clear();

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in std::env::vars() {
            if !k.starts_with("TETHERD_") && !k.starts_with("LINUX_MCP_") {
                cmd.env(k, v);
            }
        }
        for (k, v) in env {
            cmd.env(k, v);
        }

        let landlock = policy.prepare_landlock(&[])?;
        // SAFETY: setsid and LandlockPlan::apply_in_pre_exec are async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                libc::setsid();
                if let Some(ref plan) = landlock {
                    plan.apply_in_pre_exec()?;
                }
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start stdio MCP '{command}': {e}"))?;
        let pgid = child.id().map(|p| p as libc::pid_t);
        let stdin = child.stdin.take().ok_or("Missing child stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("Missing child stdout")?);

        let mut conn = Self {
            child,
            pgid,
            stdin,
            stdout,
            next_id: 1,
            cached_tools: None,
            last_used: Instant::now(),
        };

        let init = conn
            .request(
                "initialize",
                json!({
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "tetherd", "version": env!("CARGO_PKG_VERSION") },
                }),
                Duration::from_secs(20),
            )
            .await?;
        if init.get("protocolVersion").and_then(|v| v.as_str()).is_none() {
            return Err("Downstream stdio MCP initialize response missing protocolVersion".into());
        }
        conn.notify("notifications/initialized", json!({}), Duration::from_secs(5))
            .await?;
        Ok(conn)
    }

    async fn notify(&mut self, method: &str, params: Value, timeout: Duration) -> Result<(), String> {
        let line = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        })
        .to_string()
            + "\n";
        tokio::time::timeout(timeout, async {
            self.stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("MCP stdin write error: {e}"))?;
            self.stdin
                .flush()
                .await
                .map_err(|e| format!("MCP stdin flush error: {e}"))
        })
        .await
        .map_err(|_| format!("Downstream MCP notify '{method}' timed out"))?
    }

    async fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let line = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string()
            + "\n";

        let io_fut = async {
            self.stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("MCP stdin write error: {e}"))?;
            self.stdin
                .flush()
                .await
                .map_err(|e| format!("MCP stdin flush error: {e}"))?;

            let mut buf = Vec::new();
            loop {
                buf.clear();
                let n = read_bounded_line(&mut self.stdout, &mut buf, MAX_STDIO_LINE_BYTES).await?;
                if n == 0 {
                    return Err("Downstream MCP server closed stdout unexpectedly".to_string());
                }
                let trimmed = String::from_utf8_lossy(&buf);
                let trimmed = trimmed.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if val.get("id").and_then(|v| v.as_u64()) == Some(id) {
                    return unwrap_jsonrpc_response(&val, id);
                }
            }
        };

        let res = tokio::time::timeout(timeout, io_fut)
            .await
            .map_err(|_| format!("Downstream MCP request '{method}' timed out"))??;
        self.last_used = Instant::now();
        Ok(res)
    }

    async fn kill_and_reap(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("MCP stdout read error: {e}"))?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err("Downstream MCP response line exceeded 16 MiB limit".into());
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err("Downstream MCP response line exceeded 16 MiB limit".into());
        }
        buf.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
}

fn unwrap_jsonrpc_response(val: &Value, expected_id: u64) -> Result<Value, String> {
    if val.get("id").and_then(|v| v.as_u64()) != Some(expected_id) {
        return Err("Downstream MCP response id mismatch".into());
    }
    if let Some(err) = val.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("Downstream MCP error");
        return Err(msg.to_string());
    }
    if let Some(result) = val.get("result") {
        return Ok(result.clone());
    }
    Err("Downstream MCP response missing both result and error".into())
}

fn validate_http_mcp_url(raw: &str) -> Result<(), String> {
    let parsed = Url::parse(raw).map_err(|_| "Invalid HTTP MCP URL".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "HTTP MCP URL missing host".to_string())?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback => Ok(()),
        "http" => Err("Plain HTTP MCP servers are only permitted on loopback (localhost/127.0.0.1); use HTTPS for remote servers".into()),
        _ => Err("HTTP MCP URL must use https:// (or http:// on loopback)".into()),
    }
}

struct HttpConn {
    url: String,
    headers: BTreeMap<String, String>,
    session_id: Option<String>,
    protocol_version: Option<String>,
    next_id: u64,
    cached_tools: Option<Vec<Value>>,
    last_used: Instant,
}

impl HttpConn {
    async fn connect(
        client: &reqwest::Client,
        url: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        validate_http_mcp_url(url)?;
        let mut conn = Self {
            url: url.to_string(),
            headers: headers.clone(),
            session_id: None,
            protocol_version: None,
            next_id: 1,
            cached_tools: None,
            last_used: Instant::now(),
        };
        let init = conn
            .request(
                client,
                "initialize",
                json!({
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "tetherd", "version": env!("CARGO_PKG_VERSION") },
                }),
                Duration::from_secs(20),
            )
            .await?;
        let negotiated = init
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .ok_or("Downstream HTTP MCP initialize response missing protocolVersion")?;
        conn.protocol_version = Some(negotiated.to_string());
        conn.notify(client, "notifications/initialized", json!({}))
            .await?;
        Ok(conn)
    }

    fn apply_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.header("Accept", "application/json, text/event-stream");
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        if let Some(ref sid) = self.session_id {
            req = req.header("Mcp-Session-Id", sid);
        }
        if let Some(ref ver) = self.protocol_version {
            req = req.header("MCP-Protocol-Version", ver);
        }
        req
    }

    async fn notify(
        &self,
        client: &reqwest::Client,
        method: &str,
        params: Value,
    ) -> Result<(), String> {
        let req = self
            .apply_headers(client.post(&self.url).timeout(Duration::from_secs(15)))
            .json(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
        let resp = req
            .send()
            .await
            .map_err(|e| format!("HTTP MCP notify '{method}' failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "HTTP MCP notify '{method}' returned status {}",
                resp.status().as_u16()
            ));
        }
        Ok(())
    }

    async fn request(
        &mut self,
        client: &reqwest::Client,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let req = self
            .apply_headers(client.post(&self.url).timeout(timeout))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }));

        let resp = req
            .send()
            .await
            .map_err(|e| format!("HTTP MCP request failed: {e}"))?;
        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.session_id = Some(sid.to_string());
        }
        if !resp.status().is_success() {
            return Err(format!(
                "HTTP MCP returned status {}",
                resp.status().as_u16()
            ));
        }
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();

        let result = if ctype.contains("text/event-stream") {
            tokio::time::timeout(timeout, read_sse_matching_response(resp, id))
                .await
                .map_err(|_| format!("HTTP MCP SSE stream timed out for '{method}'"))??
        } else {
            let body = read_bounded_http_body(resp, MAX_HTTP_MCP_BYTES).await?;
            let parsed: Value = serde_json::from_slice(&body)
                .map_err(|e| format!("Invalid JSON from HTTP MCP: {e}"))?;
            unwrap_jsonrpc_response(&parsed, id)?
        };
        self.last_used = Instant::now();
        Ok(result)
    }
}

async fn read_bounded_http_body(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let data = chunk.map_err(|e| format!("Failed reading HTTP MCP response: {e}"))?;
        if out.len() + data.len() > cap {
            return Err("Downstream HTTP MCP response exceeded 16 MiB limit".into());
        }
        out.extend_from_slice(&data);
    }
    Ok(out)
}

/// Incrementally stream SSE events and return immediately when the matching JSON-RPC response arrives.
async fn read_sse_matching_response(
    resp: reqwest::Response,
    expected_id: u64,
) -> Result<Value, String> {
    let mut stream = resp.bytes_stream();
    let mut total_bytes = 0usize;
    let mut byte_buf: Vec<u8> = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();

    let flush_event = |lines: &mut Vec<String>| -> Option<Result<Value, String>> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        lines.clear();
        let Ok(val) = serde_json::from_str::<Value>(joined.trim()) else {
            return None;
        };
        if val.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
            return Some(unwrap_jsonrpc_response(&val, expected_id));
        }
        None
    };

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| format!("SSE stream read error: {e}"))?;
        total_bytes += bytes.len();
        if total_bytes > MAX_HTTP_MCP_BYTES {
            return Err("Downstream HTTP MCP SSE stream exceeded 16 MiB limit".into());
        }
        byte_buf.extend_from_slice(&bytes);
        while let Some(nl) = byte_buf.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = byte_buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&raw_line[..raw_line.len() - 1])
                .trim_end_matches('\r')
                .to_string();
            if line.is_empty() {
                if let Some(res) = flush_event(&mut data_lines) {
                    return res;
                }
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
            }
        }
    }
    if !byte_buf.is_empty() {
        let line = String::from_utf8_lossy(&byte_buf);
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
    }
    if let Some(res) = flush_event(&mut data_lines) {
        return res;
    }
    Err("No matching JSON-RPC response received in SSE stream".into())
}

enum ActiveConn {
    Stdio(StdioConn),
    Http(HttpConn),
}

impl ActiveConn {
    fn last_used(&self) -> Instant {
        match self {
            ActiveConn::Stdio(c) => c.last_used,
            ActiveConn::Http(c) => c.last_used,
        }
    }

    fn cached_tools(&self) -> Option<&Vec<Value>> {
        match self {
            ActiveConn::Stdio(c) => c.cached_tools.as_ref(),
            ActiveConn::Http(c) => c.cached_tools.as_ref(),
        }
    }

    fn set_cached_tools(&mut self, tools: Vec<Value>) {
        match self {
            ActiveConn::Stdio(c) => c.cached_tools = Some(tools),
            ActiveConn::Http(c) => c.cached_tools = Some(tools),
        }
    }

    async fn request(
        &mut self,
        http: &reqwest::Client,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        match self {
            ActiveConn::Stdio(c) => c.request(method, params, timeout).await,
            ActiveConn::Http(c) => c.request(http, method, params, timeout).await,
        }
    }

    async fn shutdown(&mut self) {
        if let ActiveConn::Stdio(c) = self {
            c.kill_and_reap().await;
        }
    }
}

type ConnSlot = Arc<AsyncMutex<Option<ActiveConn>>>;

fn image_ext_for_mime(mime: &str) -> &'static str {
    match mime.to_ascii_lowercase().split(';').next().unwrap_or("").trim() {
        "image/png" => ".png",
        "image/jpeg" | "image/jpg" => ".jpg",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "image/bmp" => ".bmp",
        "image/svg+xml" => ".svg",
        _ => ".bin",
    }
}

pub struct McpProxy {
    config: Config,
    transfers: Arc<Transfers>,
    http: reqwest::Client,
    /// Keyed by `(source_path | server_name | config_hash)` to prevent cross-project/stale reuse.
    conns: AsyncMutex<HashMap<String, ConnSlot>>,
}

impl McpProxy {
    pub fn new(config: Config, transfers: Arc<Transfers>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .user_agent("tetherd/0.3")
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("MCP proxy HTTP client init failed: {e}"))?;
        Ok(Self {
            config,
            transfers,
            http,
            conns: AsyncMutex::new(HashMap::new()),
        })
    }

    fn load_file(path: &Path, source: &str, trusted: bool, out: &mut DiscoveryResult) {
        if !path.exists() {
            return;
        }
        let Ok(meta) = fs::metadata(path) else {
            out.warnings
                .push(format!("Cannot stat MCP config {}", path.display()));
            return;
        };
        if !meta.is_file() {
            return;
        }
        if meta.len() > MAX_MCP_CONFIG_BYTES {
            out.warnings.push(format!(
                "Skipped MCP config {} (exceeds 1 MiB)",
                path.display()
            ));
            return;
        }
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                out.warnings
                    .push(format!("Cannot read MCP config {}: {e}", path.display()));
                return;
            }
        };
        let parsed: McpJsonFile = match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(e) => {
                out.warnings
                    .push(format!("Invalid JSON in MCP config {}: {e}", path.display()));
                return;
            }
        };
        let source_path = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();

        for (name, cfg) in parsed.mcp_servers {
            if cfg.disabled {
                continue;
            }
            let hash = {
                let bytes = serde_json::to_vec(&cfg).unwrap_or_default();
                let digest = Sha256::digest(bytes);
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..12])
            };
            let has_cmd = cfg
                .command
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_url = cfg
                .url
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if has_cmd && has_url {
                out.warnings.push(format!(
                    "Server '{name}' in {} specifies both command and url; skipped",
                    path.display()
                ));
                continue;
            }
            let transport = if let Some(cmd) = cfg.command.filter(|s| !s.trim().is_empty()) {
                TransportConfig::Stdio {
                    command: cmd,
                    args: cfg.args,
                    env: cfg.env,
                    cwd: cfg.cwd.map(PathBuf::from),
                }
            } else if let Some(url) = cfg.url.filter(|s| !s.trim().is_empty()) {
                TransportConfig::Http {
                    url,
                    headers: cfg.headers,
                }
            } else {
                out.warnings.push(format!(
                    "Server '{name}' in {} missing command or url",
                    path.display()
                ));
                continue;
            };
            let spec = ServerSpec {
                name: name.clone(),
                source: source.to_string(),
                source_path: source_path.clone(),
                trusted,
                config_hash: hash,
                transport,
                expose: cfg.expose,
                direct_tools: cfg.direct_tools,
                allow_tools: cfg.allow_tools,
                deny_tools: cfg.deny_tools,
            };
            if trusted {
                out.specs.entry(name).or_insert(spec);
            } else {
                // Untrusted project servers must never shadow trusted global servers of the same name.
                out.untrusted_project.push(spec);
            }
        }
    }

    fn discover_specs(&self, cwd: &str) -> Result<DiscoveryResult, String> {
        let mut res = DiscoveryResult {
            specs: BTreeMap::new(),
            untrusted_project: Vec::new(),
            warnings: Vec::new(),
        };

        // 1. Project-local .mcp.json (untrusted unless trust_project_mcp = true).
        if !cwd.is_empty() {
            let dir = working_directory(&self.config.root, cwd, self.config.sandbox_root)?;
            let proj = dir.join(".mcp.json");
            if let Ok(canon_proj) = fs::canonicalize(&proj) {
                let sandbox_ok =
                    !self.config.sandbox_root || canon_proj.starts_with(&self.config.root);
                if sandbox_ok && self.config.permissions.check_read(&canon_proj).is_ok() {
                    Self::load_file(&canon_proj, "project", self.config.trust_project_mcp, &mut res);
                } else {
                    res.warnings.push(format!(
                        "Skipped project MCP config {} due to path/permission policy",
                        proj.display()
                    ));
                }
            }
        }

        // 2. Inline [mcp_servers.*] defined directly in config.toml.
        let cfg_path_str = self.config.config_file.to_string_lossy().into_owned();
        for (name, cfg) in &self.config.inline_mcp_servers {
            if cfg.disabled {
                continue;
            }
            let has_cmd = cfg
                .command
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_url = cfg
                .url
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if has_cmd && has_url {
                res.warnings.push(format!(
                    "Inline server '{name}' in {} specifies both command and url; skipped",
                    self.config.config_file.display()
                ));
                continue;
            }
            let hash = {
                let bytes = serde_json::to_vec(cfg).unwrap_or_default();
                let digest = Sha256::digest(bytes);
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..12])
            };
            let transport = if let Some(cmd) = cfg.command.as_ref().filter(|s| !s.trim().is_empty())
            {
                TransportConfig::Stdio {
                    command: cmd.clone(),
                    args: cfg.args.clone(),
                    env: cfg.env.clone(),
                    cwd: cfg.cwd.as_ref().map(PathBuf::from),
                }
            } else if let Some(url) = cfg.url.as_ref().filter(|s| !s.trim().is_empty()) {
                TransportConfig::Http {
                    url: url.clone(),
                    headers: cfg.headers.clone(),
                }
            } else {
                res.warnings.push(format!(
                    "Inline server '{name}' in {} missing command or url",
                    self.config.config_file.display()
                ));
                continue;
            };
            res.specs.entry(name.clone()).or_insert(ServerSpec {
                name: name.clone(),
                source: "config.toml".into(),
                source_path: cfg_path_str.clone(),
                trusted: true,
                config_hash: hash,
                transport,
                expose: cfg.expose.clone(),
                direct_tools: cfg.direct_tools.clone(),
                allow_tools: cfg.allow_tools.clone(),
                deny_tools: cfg.deny_tools.clone(),
            });
        }

        // 3. External standard mcp.json files.
        for (idx, path) in self.config.mcp_config_paths.iter().enumerate() {
            let label = if idx == 0 { "tetherd" } else { "global" };
            Self::load_file(path, label, true, &mut res);
        }
        Ok(res)
    }

    async fn get_slot(&self, key: &str) -> ConnSlot {
        let mut map = self.conns.lock().await;
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(None)))
            .clone()
    }

    async fn ensure_connected<'a>(
        &self,
        spec: &ServerSpec,
        guard: &'a mut Option<ActiveConn>,
    ) -> Result<&'a mut ActiveConn, String> {
        if guard.is_none() {
            let conn = match &spec.transport {
                TransportConfig::Stdio {
                    command,
                    args,
                    env,
                    cwd,
                } => {
                    if self.config.disable_shell {
                        return Err(
                            "Stdio MCP servers are disabled when TETHERD_DISABLE_SHELL=true".into(),
                        );
                    }
                    let resolved_cwd = match cwd {
                        Some(p) => {
                            let expanded = crate::config::expand_tilde(&p.to_string_lossy());
                            let abs = if expanded.is_absolute() {
                                expanded
                            } else {
                                self.config.root.join(expanded)
                            };
                            let canon = fs::canonicalize(&abs).map_err(|_| {
                                format!("Stdio MCP cwd '{}' does not exist", abs.display())
                            })?;
                            if !canon.is_dir() {
                                return Err("Stdio MCP cwd must be a directory".into());
                            }
                            if self.config.sandbox_root && !canon.starts_with(&self.config.root) {
                                return Err("Stdio MCP cwd is outside configured root".into());
                            }
                            canon
                        }
                        None => self.config.root.clone(),
                    };
                    self.config.permissions.check_exec(&resolved_cwd)?;
                    ActiveConn::Stdio(
                        StdioConn::spawn(
                            command,
                            args,
                            env,
                            Some(resolved_cwd.as_path()),
                            &self.config.permissions,
                        )
                        .await?,
                    )
                }
                TransportConfig::Http { url, headers } => {
                    ActiveConn::Http(HttpConn::connect(&self.http, url, headers).await?)
                }
            };
            *guard = Some(conn);
        }
        Ok(guard.as_mut().unwrap())
    }

    async fn drop_slot(&self, key: &str) -> bool {
        let removed = {
            let mut map = self.conns.lock().await;
            map.remove(key)
        };
        if let Some(slot) = removed {
            let mut guard = slot.lock().await;
            if let Some(mut conn) = guard.take() {
                conn.shutdown().await;
                return true;
            }
        }
        false
    }

    async fn fetch_server_tools(&self, spec: &ServerSpec) -> Result<Vec<Value>, String> {
        let key = spec.conn_key();
        let slot = self.get_slot(&key).await;
        let mut guard = slot.lock().await;
        let conn = self.ensure_connected(spec, &mut guard).await?;

        if let Some(cached) = conn.cached_tools() {
            return Ok(cached.clone());
        }
        let mut all_tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_TOOL_LIST_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            match conn
                .request(&self.http, "tools/list", params, Duration::from_secs(30))
                .await
            {
                Ok(val) => {
                    if let Some(list) = val.get("tools").and_then(|v| v.as_array()) {
                        all_tools.extend(list.iter().cloned());
                    }
                    cursor = val
                        .get("nextCursor")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    if cursor.is_none() {
                        break;
                    }
                }
                Err(e) => {
                    if let Some(mut c) = guard.take() {
                        c.shutdown().await;
                    }
                    drop(guard);
                    self.drop_slot(&key).await;
                    return Err(e);
                }
            }
        }
        conn.set_cached_tools(all_tools.clone());
        Ok(all_tools)
    }

    /// Stage downstream base64 image blocks into temporary transfer grants so remote cloud viewers
    /// can inspect screenshots/images returned by any standard MCP extension.
    async fn bridge_image_blocks(&self, result: &mut Value) {
        let Some(items) = result.get("content").and_then(|c| c.as_array()) else {
            return;
        };
        let mut image_jobs: Vec<(String, String)> = Vec::new();
        for item in items {
            if item.get("type").and_then(|t| t.as_str()) != Some("image") {
                continue;
            }
            let Some(data) = item.get("data").and_then(|d| d.as_str()) else {
                continue;
            };
            if data.is_empty() || data.len() > (MAX_BRIDGED_IMAGE_BYTES * 4 / 3) + 64 {
                continue;
            }
            let mime = item
                .get("mimeType")
                .or_else(|| item.get("mime_type"))
                .and_then(|m| m.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("image/png")
                .to_string();
            image_jobs.push((data.to_string(), mime));
        }
        if image_jobs.is_empty() {
            return;
        }

        let mut bridged = Vec::new();
        for (b64, mime) in image_jobs {
            let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(cleaned) else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > MAX_BRIDGED_IMAGE_BYTES {
                continue;
            }
            let ext = image_ext_for_mime(&mime);
            let staged = match self.transfers.stage_pinned(ext) {
                Ok(p) => p,
                Err(e) => {
                    warn!("Failed staging bridged MCP image: {e}");
                    continue;
                }
            };
            if let Err(e) = tokio::fs::write(&staged, &bytes).await {
                warn!("Failed writing bridged MCP image: {e}");
                self.transfers.unstage_now(&staged);
                continue;
            }
            match self.transfers.prepare(
                staged.clone(),
                TransferMode::Download,
                1800,
                0,
                false,
                &mime,
                "",
            ) {
                Ok(grant) => {
                    self.transfers.set_staged_expiry(&staged, 1800);
                    bridged.push(json!({
                        "url": grant.get("url").cloned().unwrap_or(Value::Null),
                        "cloud_filename": grant.get("cloud_filename").cloned().unwrap_or(Value::Null),
                        "mime_type": grant.get("mime_type").cloned().unwrap_or(json!(mime)),
                        "size_bytes": bytes.len(),
                        "cloud_python": grant.get("cloud_python").cloned().unwrap_or(Value::Null),
                    }));
                }
                Err(e) => {
                    warn!("Failed preparing transfer grant for bridged MCP image: {e}");
                    self.transfers.unstage_now(&staged);
                }
            }
        }

        if !bridged.is_empty() {
            if let Some(arr) = result.get_mut("content").and_then(|c| c.as_array_mut()) {
                arr.push(json!({
                    "type": "text",
                    "text": json!({
                        "bridged_images": bridged,
                        "note": "If inline images are not visible, execute cloud_python and view the downloaded image with your native viewer.",
                    }).to_string(),
                }));
            }
        }
    }

    pub async fn list_servers(&self, cwd: &str) -> Result<Value, String> {
        let discovered = self.discover_specs(cwd)?;
        let active = self.conns.lock().await;
        let items: Vec<Value> = discovered
            .specs
            .values()
            .map(|s| {
                let transport = match s.transport {
                    TransportConfig::Stdio { .. } => "stdio",
                    TransportConfig::Http { .. } => "http",
                };
                let status = if active.contains_key(&s.conn_key()) {
                    "running"
                } else {
                    "stopped"
                };
                let expose = if s.expose.eq_ignore_ascii_case("direct") {
                    "direct"
                } else if !s.direct_tools.is_empty() {
                    "mixed"
                } else {
                    "proxy"
                };
                json!({
                    "name": s.name,
                    "transport": transport,
                    "source": s.source,
                    "expose": expose,
                    "trusted": s.trusted,
                    "status": status,
                })
            })
            .collect();
        let untrusted: Vec<Value> = discovered
            .untrusted_project
            .iter()
            .map(|s| {
                json!({
                    "name": s.name,
                    "source": s.source,
                    "trusted": false,
                    "note": "Set TETHERD_TRUST_PROJECT_MCP=true to enable project .mcp.json servers",
                })
            })
            .collect();

        let mut out = json!({
            "count": items.len(),
            "servers": items,
        });
        let obj = out.as_object_mut().unwrap();
        if !untrusted.is_empty() {
            obj.insert("untrusted_project_servers".into(), json!(untrusted));
        }
        if !discovered.warnings.is_empty() {
            obj.insert("warnings".into(), json!(discovered.warnings));
        }
        Ok(out)
    }

    fn resolve_spec(
        &self,
        discovered: &DiscoveryResult,
        server_name: &str,
    ) -> Result<ServerSpec, String> {
        if let Some(spec) = discovered.specs.get(server_name) {
            return Ok(spec.clone());
        }
        if discovered
            .untrusted_project
            .iter()
            .any(|s| s.name == server_name)
        {
            return Err(format!(
                "Project MCP server '{server_name}' is untrusted; set TETHERD_TRUST_PROJECT_MCP=true to allow project .mcp.json servers"
            ));
        }
        Err(format!(
            "MCP server '{server_name}' not found; call mcp(action='list')"
        ))
    }

    pub async fn describe_server(
        &self,
        server_name: &str,
        tool_name: &str,
        cwd: &str,
    ) -> Result<Value, String> {
        let discovered = self.discover_specs(cwd)?;
        let spec = self.resolve_spec(&discovered, server_name)?;
        let tools: Vec<Value> = self
            .fetch_server_tools(&spec)
            .await?
            .into_iter()
            .filter(|t| {
                t.get("name")
                    .and_then(|n| n.as_str())
                    .map(|n| spec.tool_allowed(n))
                    .unwrap_or(false)
            })
            .collect();

        if !tool_name.is_empty() {
            let found = tools
                .into_iter()
                .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(tool_name))
                .ok_or_else(|| {
                    format!("Tool '{tool_name}' not found or not allowed on server '{server_name}'")
                })?;
            return Ok(json!({ "server": server_name, "tool": found }));
        }

        let summary: Vec<Value> = tools
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.get("name").cloned().unwrap_or(Value::Null),
                    "description": t.get("description").cloned().unwrap_or(json!("")),
                })
            })
            .collect();
        Ok(json!({
            "server": server_name,
            "tool_count": summary.len(),
            "tools": summary,
        }))
    }

    pub async fn list_direct_tools(&self) -> Vec<Value> {
        let Ok(discovered) = self.discover_specs("") else {
            return Vec::new();
        };
        let mut promoted = Vec::new();
        let default_ann =
            json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true });

        for spec in discovered.specs.values() {
            if !spec.trusted || !spec.has_direct_exposure() {
                continue;
            }
            if spec.name.contains("__") {
                warn!(
                    "Skipping direct tool promotion for server '{}' (name contains '__')",
                    spec.name
                );
                continue;
            }
            let tools = match tokio::time::timeout(
                Duration::from_secs(10),
                self.fetch_server_tools(spec),
            )
            .await
            {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    warn!("Skipping direct tools from '{}': {e}", spec.name);
                    continue;
                }
                Err(_) => {
                    warn!("Skipping direct tools from '{}' (timed out after 10s)", spec.name);
                    continue;
                }
            };
            for tool in tools {
                let Some(raw_name) = tool.get("name").and_then(|n| n.as_str()) else {
                    continue;
                };
                if !spec.is_direct_tool(raw_name) {
                    continue;
                }
                let desc = tool
                    .get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("");
                let full_desc = if desc.is_empty() {
                    format!("[{}] {raw_name}", spec.name)
                } else {
                    format!("[{}] {desc}", spec.name)
                };
                let schema = tool
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                let annotations = tool
                    .get("annotations")
                    .cloned()
                    .unwrap_or_else(|| default_ann.clone());

                promoted.push(json!({
                    "name": format!("{}__{raw_name}", spec.name),
                    "description": full_desc,
                    "inputSchema": schema,
                    "annotations": annotations,
                }));
            }
        }
        promoted
    }

    /// Fast local check (zero network/subprocess I/O) for whether `server__tool` could belong
    /// to a configured trusted direct MCP server.
    pub fn has_direct_tool_candidate(&self, server_name: &str, tool_name: &str) -> bool {
        let Ok(discovered) = self.discover_specs("") else {
            return false;
        };
        discovered
            .specs
            .get(server_name)
            .map(|spec| spec.trusted && spec.has_direct_exposure() && spec.is_direct_tool(tool_name))
            .unwrap_or(false)
    }

    pub async fn call_direct_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<Value, String> {
        let discovered = self.discover_specs("")?;
        let Some(spec) = discovered.specs.get(server_name) else {
            return Err(format!("Unknown tool: {server_name}__{tool_name}"));
        };
        if !spec.trusted || !spec.is_direct_tool(tool_name) {
            return Err(format!("Unknown tool: {server_name}__{tool_name}"));
        }
        self.call_tool(server_name, tool_name, arguments, "").await
    }

    pub async fn call_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: Value,
        cwd: &str,
    ) -> Result<Value, String> {
        if tool_name.is_empty() {
            return Err("Missing required parameter 'tool' for action='call'".into());
        }
        let discovered = self.discover_specs(cwd)?;
        let spec = self.resolve_spec(&discovered, server_name)?;
        if !spec.tool_allowed(tool_name) {
            return Err(format!(
                "Tool '{tool_name}' on server '{server_name}' is blocked by allow_tools/deny_tools policy"
            ));
        }
        let key = spec.conn_key();
        let slot = self.get_slot(&key).await;
        let mut guard = slot.lock().await;
        let conn = self.ensure_connected(&spec, &mut guard).await?;
        let res = conn
            .request(
                &self.http,
                "tools/call",
                json!({ "name": tool_name, "arguments": arguments }),
                Duration::from_secs(60),
            )
            .await;
        match res {
            Ok(mut val) => {
                drop(guard);
                self.bridge_image_blocks(&mut val).await;
                Ok(val)
            }
            Err(e) => {
                if let Some(mut c) = guard.take() {
                    c.shutdown().await;
                }
                drop(guard);
                self.drop_slot(&key).await;
                Err(e)
            }
        }
    }

    pub async fn disconnect(&self, server_name: &str, cwd: &str) -> Result<bool, String> {
        let discovered = self.discover_specs(cwd)?;
        if let Some(spec) = discovered.specs.get(server_name) {
            return Ok(self.drop_slot(&spec.conn_key()).await);
        }
        // Fallback: disconnect any running slot matching `|<server_name>|` if config was edited/removed.
        let needle = format!("|{server_name}|");
        let matching_keys: Vec<String> = {
            let map = self.conns.lock().await;
            map.keys()
                .filter(|k| k.contains(&needle))
                .cloned()
                .collect()
        };
        let mut any = false;
        for key in matching_keys {
            if self.drop_slot(&key).await {
                any = true;
            }
        }
        Ok(any)
    }

    pub async fn sweep_idle(&self) {
        let max_idle = Duration::from_secs(self.config.mcp_idle_timeout_secs);
        let entries: Vec<(String, ConnSlot)> = {
            let map = self.conns.lock().await;
            map.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect()
        };
        for (key, slot) in entries {
            if let Ok(guard) = slot.try_lock() {
                let expired = guard
                    .as_ref()
                    .map(|c| c.last_used().elapsed() >= max_idle)
                    .unwrap_or(true);
                drop(guard);
                if expired {
                    self.drop_slot(&key).await;
                }
            }
        }
    }

    pub async fn shutdown_all(&self) {
        let slots: Vec<ConnSlot> = {
            let mut map = self.conns.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for slot in slots {
            if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(3), slot.lock()).await {
                if let Some(mut conn) = guard.take() {
                    conn.shutdown().await;
                }
            }
        }
    }
}
