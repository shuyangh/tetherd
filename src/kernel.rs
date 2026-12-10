use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use serde_json::{json, Value};
use tracing::warn;

use crate::config::Config;
use crate::file_inputs::FileInputs;
use crate::mcp_proxy::McpProxy;
use crate::transfers::Transfers;

pub const MAX_TOOL_RECURSION_DEPTH: u8 = 4;
const TOOL_RESOLVE_TIMEOUT_SECS: u64 = 30;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug)]
pub struct ToolEntry {
    pub name: String,
    pub definition: Value,
    pub read_only_safe: bool,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug)]
pub struct DoctorItem {
    pub status: String,
    pub label: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct PluginHttpRequest {
    pub method: String,
    pub subpath: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PluginHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Shared microkernel services accessible to both built-in extensions and dynamic `.so` plugins.
pub struct KernelContext {
    pub config: Config,
    pub transfers: Arc<Transfers>,
    pub inputs: Arc<FileInputs>,
    pub mcp_proxy: Arc<McpProxy>,
    registry: OnceLock<Weak<ExtensionRegistry>>,
}

impl KernelContext {
    pub fn new(
        config: Config,
        transfers: Arc<Transfers>,
        inputs: Arc<FileInputs>,
        mcp_proxy: Arc<McpProxy>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            transfers,
            inputs,
            mcp_proxy,
            registry: OnceLock::new(),
        })
    }

    pub fn bind_registry(&self, registry: &Arc<ExtensionRegistry>) {
        let _ = self.registry.set(Arc::downgrade(registry));
    }

    pub fn registry(&self) -> Option<Arc<ExtensionRegistry>> {
        self.registry.get().and_then(|w| w.upgrade())
    }
}

/// Unified microkernel extension trait implemented by built-in subsystems and dynamic `.so` plugins.
pub trait Extension: Send + Sync {
    fn name(&self) -> &str;
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
    #[allow(dead_code)]
    fn description(&self) -> &str {
        ""
    }
    fn is_dynamic(&self) -> bool {
        false
    }
    fn instructions(&self, _ctx: &KernelContext) -> Option<String> {
        None
    }
    fn tools<'a>(&'a self, ctx: &'a KernelContext) -> BoxFuture<'a, Vec<ToolEntry>>;

    /// Fast single-tool lookup used by `dispatch_tool` to avoid triggering expensive
    /// downstream discovery (e.g. enumerating unrelated MCP servers) during dispatch.
    fn resolve_tool<'a>(
        &'a self,
        ctx: &'a KernelContext,
        name: &'a str,
    ) -> BoxFuture<'a, Option<ToolEntry>> {
        Box::pin(async move {
            self.tools(ctx)
                .await
                .into_iter()
                .find(|entry| entry.name == name)
        })
    }

    fn call<'a>(
        &'a self,
        ctx: &'a KernelContext,
        tool: &'a str,
        args: Value,
        cancelled: Arc<AtomicBool>,
        depth: u8,
    ) -> BoxFuture<'a, Result<Value, String>>;

    fn has_http_handler(&self) -> bool {
        false
    }
    fn handle_http<'a>(&'a self, _req: PluginHttpRequest) -> BoxFuture<'a, PluginHttpResponse> {
        Box::pin(async {
            let mut headers = BTreeMap::new();
            headers.insert("content-type".into(), "application/json".into());
            PluginHttpResponse {
                status: 404,
                headers,
                body: br#"{"error":"Not found"}"#.to_vec(),
            }
        })
    }

    fn doctor(&self, _ctx: &KernelContext) -> Vec<DoctorItem> {
        Vec::new()
    }

    fn on_tick<'a>(&'a self, _ctx: &'a KernelContext) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

pub fn tool_ok_json(val: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": val.to_string() }],
        "isError": false,
    })
}

pub fn tool_err(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true,
    })
}

/// Central microkernel registry holding all built-in and dynamically loaded extensions.
pub struct ExtensionRegistry {
    extensions: Vec<Arc<dyn Extension>>,
    pub warnings: Vec<String>,
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self {
            extensions: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn register(&mut self, ext: Arc<dyn Extension>) {
        let name_lower = ext.name().to_lowercase();
        if self
            .extensions
            .iter()
            .any(|e| e.name().eq_ignore_ascii_case(&name_lower))
        {
            let msg = format!(
                "Duplicate extension name '{}' skipped (already registered)",
                ext.name()
            );
            warn!("{msg}");
            self.warnings.push(msg);
            return;
        }
        self.extensions.push(ext);
    }

    pub fn add_warnings(&mut self, mut warnings: Vec<String>) {
        self.warnings.append(&mut warnings);
    }

    pub fn dynamic_plugins(&self) -> Vec<&Arc<dyn Extension>> {
        self.extensions.iter().filter(|e| e.is_dynamic()).collect()
    }

    pub fn instructions(&self, ctx: &KernelContext) -> String {
        let mut out = format!(
            "Tools operate on the user's Linux computer. Default cwd: {}. \
             Use absolute/~ paths or pass cwd for relative paths. cwd applies to one call; \
             relative cwd starts at the default directory. Linux account permissions apply. \
             run_command runs local Bash without a sandbox. \
             For file content, use prepare_file_read or prepare_files_read. Execute returned \
             cloud_python in your cloud environment and open the downloaded paths with your \
             native viewer. Return cloud files with prepare_file_upload.",
            ctx.config.root.display()
        );
        for ext in &self.extensions {
            if let Some(extra) = ext.instructions(ctx) {
                let trimmed = extra.trim();
                if !trimmed.is_empty() {
                    out.push(' ');
                    out.push_str(trimmed);
                }
            }
        }
        out
    }

    /// Aggregate top-level tools across all extensions with collision protection.
    /// Built-in extensions are registered first, so dynamic plugins can never shadow core tools.
    pub async fn list_tools(&self, ctx: &KernelContext) -> Vec<Value> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut defs = Vec::new();
        for ext in &self.extensions {
            let entries = ext.tools(ctx).await;
            for entry in entries {
                if ctx.config.read_only && !entry.read_only_safe {
                    continue;
                }
                if !seen.insert(entry.name.clone()) {
                    warn!(
                        "Extension '{}' attempted to register duplicate tool '{}'; skipped",
                        ext.name(),
                        entry.name
                    );
                    continue;
                }
                defs.push(entry.definition);
            }
        }
        defs
    }

    pub async fn dispatch_tool(
        &self,
        ctx: &KernelContext,
        name: &str,
        args: Value,
        depth: u8,
    ) -> Value {
        if depth > MAX_TOOL_RECURSION_DEPTH {
            return tool_err("Exceeded maximum nested tool invocation depth");
        }

        // Bound tool resolution itself so a slow extension cannot stall dispatch indefinitely.
        let resolve_fut = async {
            for ext in &self.extensions {
                if let Some(entry) = ext.resolve_tool(ctx, name).await {
                    return Some((Arc::clone(ext), entry));
                }
            }
            None
        };

        let target = match tokio::time::timeout(
            Duration::from_secs(TOOL_RESOLVE_TIMEOUT_SECS),
            resolve_fut,
        )
        .await
        {
            Ok(t) => t,
            Err(_) => {
                return tool_err(&format!(
                    "Tool '{name}' resolution timed out after {TOOL_RESOLVE_TIMEOUT_SECS} seconds"
                ));
            }
        };

        let Some((ext, entry)) = target else {
            if ctx.config.read_only {
                return tool_err(&format!(
                    "Tool '{name}' is unavailable or blocked in read-only mode"
                ));
            }
            return tool_err(&format!("Unknown tool: {name}"));
        };

        if ctx.config.read_only && !entry.read_only_safe {
            return tool_err("This tetherd instance is running in read-only mode");
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let timeout_secs = entry.timeout_secs.clamp(1, 3600);
        let fut = ext.call(ctx, name, args, Arc::clone(&cancelled), depth);

        let call_res = match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
            Ok(res) => res,
            Err(_) => {
                cancelled.store(true, Ordering::SeqCst);
                Err(format!(
                    "Tool '{name}' timed out after {timeout_secs} seconds"
                ))
            }
        };

        match call_res {
            Ok(val) => {
                if val.get("content").and_then(|c| c.as_array()).is_some() {
                    val
                } else {
                    tool_ok_json(val)
                }
            }
            Err(e) => tool_err(&e),
        }
    }

    pub async fn handle_plugin_http(
        &self,
        plugin_name: &str,
        req: PluginHttpRequest,
    ) -> Option<PluginHttpResponse> {
        let ext = self
            .extensions
            .iter()
            .find(|e| e.name().eq_ignore_ascii_case(plugin_name) && e.has_http_handler())?;
        Some(ext.handle_http(req).await)
    }

    pub fn doctor_report(&self, ctx: &KernelContext) -> Vec<(String, Vec<DoctorItem>)> {
        let mut out = Vec::new();
        for ext in &self.extensions {
            let items = ext.doctor(ctx);
            if !items.is_empty() {
                out.push((ext.name().to_string(), items));
            }
        }
        out
    }

    pub async fn tick_all(&self, ctx: &KernelContext) {
        for ext in &self.extensions {
            ext.on_tick(ctx).await;
        }
    }

    pub async fn shutdown_all(&self) {
        for ext in self.extensions.iter().rev() {
            ext.shutdown().await;
        }
    }
}
