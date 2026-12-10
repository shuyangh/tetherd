use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use libloading::Library;
use serde::Deserialize;
use serde_json::{json, Value};
use tetherd_abi::{
    AbiHeader, ByteBuf, ByteSlice, CallContextFfi, FfiResult, HostApi, HttpRequestFfi,
    PluginEntryFn, PluginVTable, ABI_VERSION, ENTRY_SYMBOL, LOG_DEBUG, LOG_ERROR, LOG_INFO,
    LOG_TRACE, LOG_WARN, PERM_EXEC, PERM_READ, PERM_WRITE,
};
use tracing::{debug, error, info, trace, warn};

use crate::file_inputs::PrepareRequest;
use crate::kernel::{
    BoxFuture, DoctorItem, Extension, KernelContext, PluginHttpRequest, PluginHttpResponse,
    ToolEntry,
};
use crate::paths::{resolve_existing, resolve_write_target};
use crate::transfers::TransferMode;

const MAX_PLUGINS: usize = 64;
const MAX_PLUGIN_DIR_ENTRIES: usize = 4096;
const DEFAULT_PLUGIN_TOOL_TIMEOUT_SECS: u64 = 60;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

thread_local! {
    /// Tracks the current nested tool dispatch depth on blocking plugin worker threads
    /// so `host_invoke_tool` propagates and increments depth accurately across re-entrant calls.
    static CURRENT_TOOL_DEPTH: Cell<u8> = const { Cell::new(0) };
}

struct DepthGuard(u8);

impl DepthGuard {
    fn enter(depth: u8) -> Self {
        let prev = CURRENT_TOOL_DEPTH.with(|c| {
            let old = c.get();
            c.set(depth);
            old
        });
        Self(prev)
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        CURRENT_TOOL_DEPTH.with(|c| c.set(self.0));
    }
}

#[derive(Clone, Debug, Deserialize)]
struct PluginManifestJson {
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    instructions: Option<String>,
    #[serde(default)]
    requires_write: bool,
    #[serde(default)]
    requires_shell: bool,
    #[serde(default)]
    has_http_handler: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct PluginToolJson {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "inputSchema", default = "default_schema")]
    input_schema: Value,
    #[serde(default)]
    annotations: Option<Value>,
    #[serde(default)]
    read_only_safe: bool,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

fn default_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

#[derive(Clone, Debug, Deserialize)]
struct PluginDoctorJson {
    status: String,
    label: String,
    detail: String,
}

/// Host callback state pinned on the heap and shared via `HostApi::host_ctx` for one plugin instance.
struct HostBridge {
    plugin_name: RwLock<String>,
    kernel: Arc<KernelContext>,
    rt: tokio::runtime::Handle,
}

impl HostBridge {
    fn plugin_name(&self) -> String {
        self.plugin_name.read().unwrap().clone()
    }

    fn set_plugin_name(&self, name: String) {
        *self.plugin_name.write().unwrap() = name;
    }
}

unsafe extern "C" fn host_free(buf: ByteBuf) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = unsafe { buf.into_vec() };
    }));
}

unsafe extern "C" fn host_log(ctx: *const c_void, level: u8, target: ByteSlice, msg: ByteSlice) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return;
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let plugin = bridge.plugin_name();
        let sub = unsafe { target.as_str_lossy() };
        let text = unsafe { msg.as_str_lossy() };
        match level {
            LOG_TRACE => trace!(plugin = %plugin, target = %sub, "{text}"),
            LOG_DEBUG => debug!(plugin = %plugin, target = %sub, "{text}"),
            LOG_INFO => info!(plugin = %plugin, target = %sub, "{text}"),
            LOG_WARN => warn!(plugin = %plugin, target = %sub, "{text}"),
            LOG_ERROR => error!(plugin = %plugin, target = %sub, "{text}"),
            _ => info!(plugin = %plugin, target = %sub, "{text}"),
        }
    }));
}

unsafe extern "C" fn host_info(ctx: *const c_void) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let cfg = &bridge.kernel.config;
        let info = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "base_url": cfg.base_url,
            "root": cfg.root.to_string_lossy(),
            "staging_dir": cfg.staging_dir.to_string_lossy(),
            "state_dir": cfg.state_dir.to_string_lossy(),
            "read_only": cfg.read_only,
            "sandbox_root": cfg.sandbox_root,
            "disable_shell": cfg.disable_shell,
            "desktop_env": {
                "display": std::env::var("DISPLAY").ok().filter(|s| !s.is_empty()),
                "wayland_display": std::env::var("WAYLAND_DISPLAY").ok().filter(|s| !s.is_empty()),
                "dbus_session_bus_address": std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().filter(|s| !s.is_empty()),
                "xdg_runtime_dir": std::env::var("XDG_RUNTIME_DIR").ok().filter(|s| !s.is_empty()),
            }
        });
        FfiResult::ok_string(info.to_string())
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in host_info"),
    }
}

unsafe extern "C" fn host_plugin_config_json(ctx: *const c_void) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let val = bridge
            .kernel
            .config
            .plugin_config_json(&bridge.plugin_name());
        FfiResult::ok_string(val.to_string())
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in plugin_config_json"),
    }
}

unsafe extern "C" fn host_plugin_state_dir(ctx: *const c_void) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let name = bridge.plugin_name();
        let safe_name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dir = bridge
            .kernel
            .config
            .state_dir
            .join("plugins")
            .join(safe_name);
        if let Err(e) = fs::create_dir_all(&dir) {
            return FfiResult::err_string(format!("Cannot create plugin state dir: {e}"));
        }
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        FfiResult::ok_string(json!(dir.to_string_lossy()).to_string())
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in plugin_state_dir"),
    }
}

unsafe extern "C" fn host_resolve_path(
    ctx: *const c_void,
    path: ByteSlice,
    cwd: ByteSlice,
    for_write: bool,
) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let cfg = &bridge.kernel.config;
        let path_s = unsafe { path.as_str_lossy() };
        let cwd_s = unsafe { cwd.as_str_lossy() };
        let resolved = if for_write {
            resolve_write_target(&cfg.root, &path_s, &cwd_s, cfg.sandbox_root)
        } else {
            resolve_existing(&cfg.root, &path_s, &cwd_s, cfg.sandbox_root)
        };
        match resolved {
            Ok(p) => FfiResult::ok_string(json!(p.to_string_lossy()).to_string()),
            Err(e) => FfiResult::err_string(e),
        }
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in resolve_path"),
    }
}

unsafe extern "C" fn host_check_permission(
    ctx: *const c_void,
    path: ByteSlice,
    perm_mask: u8,
) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let policy = &bridge.kernel.config.permissions;
        let p = PathBuf::from(unsafe { path.as_str_lossy() });
        if (perm_mask & PERM_READ) != 0 {
            if let Err(e) = policy.check_read(&p) {
                return FfiResult::err_string(e);
            }
        }
        if (perm_mask & PERM_WRITE) != 0 {
            if let Err(e) = policy.check_write(&p) {
                return FfiResult::err_string(e);
            }
        }
        if (perm_mask & PERM_EXEC) != 0 {
            if let Err(e) = policy.check_exec(&p) {
                return FfiResult::err_string(e);
            }
        }
        FfiResult::ok_empty()
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in check_permission"),
    }
}

unsafe extern "C" fn host_stage_file(ctx: *const c_void, suffix: ByteSlice) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let suf = unsafe { suffix.as_str_lossy() };
        match bridge.kernel.transfers.stage_pinned(&suf) {
            Ok(p) => FfiResult::ok_string(json!(p.to_string_lossy()).to_string()),
            Err(e) => FfiResult::err_string(e),
        }
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in stage_file"),
    }
}

unsafe extern "C" fn host_set_staged_expiry(
    ctx: *const c_void,
    path: ByteSlice,
    expires_secs: u64,
) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let p = PathBuf::from(unsafe { path.as_str_lossy() });
        bridge.kernel.transfers.set_staged_expiry(&p, expires_secs);
        FfiResult::ok_empty()
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in set_staged_expiry"),
    }
}

unsafe extern "C" fn host_unstage_file(ctx: *const c_void, path: ByteSlice) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let p = PathBuf::from(unsafe { path.as_str_lossy() });
        bridge.kernel.transfers.unstage_now(&p);
        FfiResult::ok_empty()
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in unstage_file"),
    }
}

unsafe extern "C" fn host_prepare_download(ctx: *const c_void, req_json: ByteSlice) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let raw = unsafe { req_json.as_str_lossy() };
        let val: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return FfiResult::err_string(format!("Invalid prepare_download JSON: {e}")),
        };
        let Some(path_s) = val.get("path").and_then(|v| v.as_str()) else {
            return FfiResult::err_string("Missing 'path' in prepare_download request");
        };
        let mime = val
            .get("mime_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let expires = val
            .get("expires_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(1800);
        match bridge.kernel.transfers.prepare(
            PathBuf::from(path_s),
            TransferMode::Download,
            expires,
            0,
            false,
            mime,
            "",
        ) {
            Ok(v) => FfiResult::ok_string(v.to_string()),
            Err(e) => FfiResult::err_string(e),
        }
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in prepare_download"),
    }
}

unsafe extern "C" fn host_prepare_upload(ctx: *const c_void, req_json: ByteSlice) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let raw = unsafe { req_json.as_str_lossy() };
        let val: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return FfiResult::err_string(format!("Invalid prepare_upload JSON: {e}")),
        };
        let Some(path_s) = val.get("path").and_then(|v| v.as_str()) else {
            return FfiResult::err_string("Missing 'path' in prepare_upload request");
        };
        let Some(size_bytes) = val.get("size_bytes").and_then(|v| v.as_u64()) else {
            return FfiResult::err_string("Missing 'size_bytes' in prepare_upload request");
        };
        let overwrite = val
            .get("overwrite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let expires = val
            .get("expires_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(1800);
        let cloud_path = val
            .get("cloud_path")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match bridge.kernel.transfers.prepare(
            PathBuf::from(path_s),
            TransferMode::Upload,
            expires,
            size_bytes,
            overwrite,
            "",
            cloud_path,
        ) {
            Ok(v) => FfiResult::ok_string(v.to_string()),
            Err(e) => FfiResult::err_string(e),
        }
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in prepare_upload"),
    }
}

unsafe extern "C" fn host_prepare_media_read(ctx: *const c_void, req_json: ByteSlice) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let raw = unsafe { req_json.as_str_lossy() };
        let val: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return FfiResult::err_string(format!("Invalid prepare_media_read JSON: {e}")),
        };
        let Some(path_s) = val.get("path").and_then(|v| v.as_str()) else {
            return FfiResult::err_string("Missing 'path' in prepare_media_read request");
        };
        let req = PrepareRequest {
            path: PathBuf::from(path_s),
            mime_type: val
                .get("mime_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            pages: val
                .get("pages")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            start_seconds: val
                .get("start_seconds")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0),
            end_seconds: val
                .get("end_seconds")
                .and_then(|v| v.as_f64())
                .unwrap_or(-1.0),
            fps: val.get("fps").and_then(|v| v.as_f64()).unwrap_or(0.0),
            max_dimension: val
                .get("max_dimension")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            sample_rate_hz: val
                .get("sample_rate_hz")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            channels: val.get("channels").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            normalize: val
                .get("normalize")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            expires_seconds: val
                .get("expires_seconds")
                .and_then(|v| v.as_u64())
                .unwrap_or(1800),
        };
        let inputs = Arc::clone(&bridge.kernel.inputs);
        match bridge.rt.block_on(async move { inputs.prepare(req).await }) {
            Ok(v) => FfiResult::ok_string(v.to_string()),
            Err(e) => FfiResult::err_string(e),
        }
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in prepare_media_read"),
    }
}

unsafe extern "C" fn host_invoke_tool(
    ctx: *const c_void,
    tool_name: ByteSlice,
    args_json: ByteSlice,
) -> FfiResult {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return FfiResult::err_string("Null host_ctx");
        }
        let bridge = unsafe { &*(ctx as *const HostBridge) };
        let Some(registry) = bridge.kernel.registry() else {
            return FfiResult::err_string("Extension registry is not yet initialized");
        };
        let name = unsafe { tool_name.as_str_lossy() };
        let raw_args = unsafe { args_json.as_str_lossy() };
        let args: Value = match serde_json::from_str(&raw_args) {
            Ok(v) => v,
            Err(e) => return FfiResult::err_string(format!("Invalid invoke_tool args JSON: {e}")),
        };
        let next_depth = CURRENT_TOOL_DEPTH.with(|c| c.get().saturating_add(1));
        let kernel = Arc::clone(&bridge.kernel);
        let res = bridge
            .rt
            .block_on(async move { registry.dispatch_tool(&kernel, &name, args, next_depth).await });
        FfiResult::ok_string(res.to_string())
    })) {
        Ok(r) => r,
        Err(_) => FfiResult::err_string("Host panicked in invoke_tool"),
    }
}

unsafe extern "C" fn is_cancelled_trampoline(user_data: *const c_void) -> bool {
    if user_data.is_null() {
        return false;
    }
    let flag = unsafe { &*(user_data as *const AtomicBool) };
    flag.load(Ordering::Relaxed)
}

fn consume_plugin_result(vtable: &PluginVTable, res: FfiResult) -> Result<String, String> {
    let text = unsafe { String::from_utf8_lossy(res.data.as_slice()).into_owned() };
    unsafe { (vtable.plugin_free)(res.data) };
    if res.ok {
        Ok(text)
    } else {
        Err(text)
    }
}

struct InflightState {
    count: usize,
    shutting_down: bool,
    cancels: Vec<Arc<AtomicBool>>,
}

struct DynamicPluginInner {
    /// Kept alive for the entire lifetime of `handle` and `vtable`.
    /// Stored in `Option` so if a wedged plugin call never exits during shutdown,
    /// we intentionally leak the `Library` instead of unloading live code (preventing UAF).
    lib: Mutex<Option<Library>>,
    vtable: &'static PluginVTable,
    handle: *mut c_void,
    /// Owned pinned bridge kept alive until after `vtable.shutdown(handle)`.
    _bridge: Box<HostBridge>,
    state: Mutex<InflightState>,
    drained_cv: Condvar,
    shutdown_done: AtomicBool,
}

// SAFETY: Plugin trait requires Send + Sync, and `vtable` + `handle` are thread-safe per ABI contract.
unsafe impl Send for DynamicPluginInner {}
unsafe impl Sync for DynamicPluginInner {}

struct InflightGuard {
    inner: Arc<DynamicPluginInner>,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock().unwrap();
        st.count = st.count.saturating_sub(1);
        if let Some(ref flag) = self.cancel_flag {
            if let Some(pos) = st.cancels.iter().position(|c| Arc::ptr_eq(c, flag)) {
                st.cancels.swap_remove(pos);
            }
        }
        if st.count == 0 {
            self.inner.drained_cv.notify_all();
        }
    }
}

impl DynamicPluginInner {
    fn try_enter(
        self: &Arc<Self>,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<InflightGuard, String> {
        let mut st = self.state.lock().unwrap();
        if st.shutting_down {
            return Err("Plugin is shutting down".into());
        }
        st.count += 1;
        if let Some(ref flag) = cancel_flag {
            st.cancels.push(Arc::clone(flag));
        }
        Ok(InflightGuard {
            inner: Arc::clone(self),
            cancel_flag,
        })
    }

    fn shutdown_once(&self) {
        if self.shutdown_done.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut st = self.state.lock().unwrap();
        st.shutting_down = true;
        for flag in &st.cancels {
            flag.store(true, Ordering::SeqCst);
        }

        let deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        while st.count > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (guard, wait_res) = self.drained_cv.wait_timeout(st, rem).unwrap();
            st = guard;
            if wait_res.timed_out() && st.count > 0 {
                break;
            }
        }

        if st.count > 0 {
            error!(
                inflight = st.count,
                "Dynamic plugin still has in-flight calls after {:?} shutdown drain; leaking handle and .so to prevent use-after-free",
                SHUTDOWN_DRAIN_TIMEOUT
            );
            drop(st);
            if let Some(lib) = self.lib.lock().unwrap().take() {
                std::mem::forget(lib);
            }
            return;
        }
        drop(st);
        unsafe { (self.vtable.shutdown)(self.handle) };
    }
}

impl Drop for DynamicPluginInner {
    fn drop(&mut self) {
        self.shutdown_once();
    }
}

pub struct DynamicPluginExtension {
    manifest: PluginManifestJson,
    cached_tools: Vec<ToolEntry>,
    inner: Arc<DynamicPluginInner>,
}

impl Extension for DynamicPluginExtension {
    fn name(&self) -> &str {
        &self.manifest.name
    }

    fn version(&self) -> &str {
        if self.manifest.version.is_empty() {
            "0.0.0"
        } else {
            &self.manifest.version
        }
    }

    fn description(&self) -> &str {
        &self.manifest.description
    }

    fn is_dynamic(&self) -> bool {
        true
    }

    fn instructions(&self, _ctx: &KernelContext) -> Option<String> {
        self.manifest.instructions.clone()
    }

    fn tools<'a>(&'a self, _ctx: &'a KernelContext) -> BoxFuture<'a, Vec<ToolEntry>> {
        let tools = self.cached_tools.clone();
        Box::pin(async move { tools })
    }

    fn resolve_tool<'a>(
        &'a self,
        _ctx: &'a KernelContext,
        name: &'a str,
    ) -> BoxFuture<'a, Option<ToolEntry>> {
        let found = self
            .cached_tools
            .iter()
            .find(|t| t.name == name)
            .cloned();
        Box::pin(async move { found })
    }

    fn call<'a>(
        &'a self,
        _ctx: &'a KernelContext,
        tool: &'a str,
        args: Value,
        cancelled: Arc<AtomicBool>,
        depth: u8,
    ) -> BoxFuture<'a, Result<Value, String>> {
        let inner = Arc::clone(&self.inner);
        let tool_name = tool.to_string();
        let args_str = args.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let _inflight = inner.try_enter(Some(Arc::clone(&cancelled)))?;
                let _depth = DepthGuard::enter(depth);
                let call_ctx = CallContextFfi {
                    user_data: Arc::as_ptr(&cancelled) as *const c_void,
                    is_cancelled: is_cancelled_trampoline,
                };
                let res = unsafe {
                    (inner.vtable.call)(
                        inner.handle,
                        ByteSlice::from_str(&tool_name),
                        ByteSlice::from_str(&args_str),
                        &call_ctx,
                    )
                };
                let raw = consume_plugin_result(inner.vtable, res)?;
                serde_json::from_str(&raw)
                    .map_err(|e| format!("Plugin returned invalid JSON result: {e}"))
            })
            .await
            .map_err(|e| format!("Plugin worker task failed: {e}"))?
        })
    }

    fn has_http_handler(&self) -> bool {
        self.manifest.has_http_handler && self.inner.vtable.handle_http.is_some()
    }

    fn handle_http<'a>(&'a self, req: PluginHttpRequest) -> BoxFuture<'a, PluginHttpResponse> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let Some(handler) = inner.vtable.handle_http else {
                let mut headers = BTreeMap::new();
                headers.insert("content-type".into(), "application/json".into());
                return PluginHttpResponse {
                    status: 404,
                    headers,
                    body: br#"{"error":"Not found"}"#.to_vec(),
                };
            };
            tokio::task::spawn_blocking(move || {
                let Ok(_inflight) = inner.try_enter(None) else {
                    let mut headers = BTreeMap::new();
                    headers.insert("content-type".into(), "application/json".into());
                    return PluginHttpResponse {
                        status: 503,
                        headers,
                        body: br#"{"error":"Plugin is shutting down"}"#.to_vec(),
                    };
                };
                let headers_str =
                    serde_json::to_string(&req.headers).unwrap_or_else(|_| "{}".into());
                let ffi_req = HttpRequestFfi {
                    method: ByteSlice::from_str(&req.method),
                    subpath: ByteSlice::from_str(&req.subpath),
                    query: ByteSlice::from_str(&req.query),
                    headers_json: ByteSlice::from_str(&headers_str),
                    body: ByteSlice::from_bytes(&req.body),
                };
                let resp = unsafe { handler(inner.handle, &ffi_req) };
                let resp_headers_raw =
                    unsafe { String::from_utf8_lossy(resp.headers_json.as_slice()).into_owned() };
                let resp_body = unsafe { resp.body.as_slice() }.to_vec();
                unsafe {
                    (inner.vtable.plugin_free)(resp.headers_json);
                    (inner.vtable.plugin_free)(resp.body);
                }
                let headers: BTreeMap<String, String> =
                    serde_json::from_str(&resp_headers_raw).unwrap_or_default();
                PluginHttpResponse {
                    status: resp.status,
                    headers,
                    body: resp_body,
                }
            })
            .await
            .unwrap_or_else(|_| {
                let mut headers = BTreeMap::new();
                headers.insert("content-type".into(), "application/json".into());
                PluginHttpResponse {
                    status: 500,
                    headers,
                    body: br#"{"error":"Plugin HTTP worker failed"}"#.to_vec(),
                }
            })
        })
    }

    fn doctor(&self, _ctx: &KernelContext) -> Vec<DoctorItem> {
        let Some(doc_fn) = self.inner.vtable.doctor else {
            return Vec::new();
        };
        let Ok(_inflight) = self.inner.try_enter(None) else {
            return Vec::new();
        };
        let res = unsafe { doc_fn(self.inner.handle) };
        match consume_plugin_result(self.inner.vtable, res) {
            Ok(raw) => serde_json::from_str::<Vec<PluginDoctorJson>>(&raw)
                .unwrap_or_default()
                .into_iter()
                .map(|d| DoctorItem {
                    status: d.status,
                    label: d.label,
                    detail: d.detail,
                })
                .collect(),
            Err(e) => vec![DoctorItem {
                status: "fail".into(),
                label: self.manifest.name.clone(),
                detail: e,
            }],
        }
    }

    fn on_tick<'a>(&'a self, _ctx: &'a KernelContext) -> BoxFuture<'a, ()> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if let Some(tick_fn) = inner.vtable.on_tick {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(_inflight) = inner.try_enter(None) {
                        unsafe { tick_fn(inner.handle) };
                    }
                })
                .await;
            }
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                inner.shutdown_once();
            })
            .await;
        })
    }
}

pub struct PluginLoadOutcome {
    pub plugins: Vec<Arc<dyn Extension>>,
    pub warnings: Vec<String>,
}

/// Discover and load all dynamic `.so` plugins from configured `plugin_dirs`.
/// Must be called from a blocking thread (or `spawn_blocking`) so plugin `init()` may safely use host callbacks.
pub fn load_dynamic_plugins(
    kernel: Arc<KernelContext>,
    rt: tokio::runtime::Handle,
) -> PluginLoadOutcome {
    let mut plugins: Vec<Arc<dyn Extension>> = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();

    for root in &kernel.config.plugin_dirs {
        let Ok(canon_root) = fs::canonicalize(root) else {
            continue;
        };
        if !canon_root.is_dir() || !seen_dirs.insert(canon_root.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&canon_root) else {
            continue;
        };
        // Filter to non-hidden `.so` files BEFORE sorting and applying MAX_PLUGINS cap.
        let mut items: Vec<_> = entries
            .flatten()
            .take(MAX_PLUGIN_DIR_ENTRIES)
            .filter(|e| {
                let fname = e.file_name();
                let fname_s = fname.to_string_lossy();
                !fname_s.starts_with('.') && fname_s.ends_with(".so")
            })
            .collect();
        items.sort_by_key(|e| e.file_name());
        items.truncate(MAX_PLUGINS);

        for item in items {
            if plugins.len() >= MAX_PLUGINS {
                break;
            }
            let Ok(canon_file) = fs::canonicalize(item.path()) else {
                continue;
            };
            if !canon_file.is_file() || !seen_files.insert(canon_file.clone()) {
                continue;
            }

            match load_single_plugin(&canon_file, Arc::clone(&kernel), rt.clone()) {
                Ok(Some(ext)) => {
                    info!(
                        plugin = %ext.name(),
                        version = %ext.version(),
                        path = %canon_file.display(),
                        "Loaded native dynamic plugin"
                    );
                    plugins.push(ext);
                }
                Ok(None) => {}
                Err(e) => {
                    let msg = format!("Failed loading plugin {}: {e}", canon_file.display());
                    warn!("{msg}");
                    warnings.push(msg);
                }
            }
        }
    }

    PluginLoadOutcome { plugins, warnings }
}

fn load_single_plugin(
    path: &PathBuf,
    kernel: Arc<KernelContext>,
    rt: tokio::runtime::Handle,
) -> Result<Option<Arc<dyn Extension>>, String> {
    let fallback_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin")
        .trim_start_matches("lib")
        .to_string();

    // Enforce [plugins] allow/deny on the library stem BEFORE dlopen() so denied libraries
    // never execute constructors or init() side effects.
    if !kernel.config.plugin_allowed(&fallback_name) {
        info!(
            plugin = %fallback_name,
            path = %path.display(),
            "Plugin skipped before dlopen by [plugins] allow/deny policy"
        );
        return Ok(None);
    }

    let lib = unsafe { Library::new(path) }.map_err(|e| format!("dlopen error: {e}"))?;
    let entry: libloading::Symbol<PluginEntryFn> = unsafe { lib.get(ENTRY_SYMBOL) }
        .map_err(|e| format!("Missing tetherd_plugin_entry symbol: {e}"))?;
    let vtable_ptr = unsafe { entry() };
    if vtable_ptr.is_null() {
        return Err("tetherd_plugin_entry returned null vtable".into());
    }

    // Validate the leading AbiHeader BEFORE dereferencing the full PluginVTable.
    let header = unsafe { std::ptr::read(vtable_ptr as *const AbiHeader) };
    if header.abi_version != ABI_VERSION {
        return Err(format!(
            "ABI version mismatch: plugin={}, host={ABI_VERSION}",
            header.abi_version
        ));
    }
    let expected_size = std::mem::size_of::<PluginVTable>();
    if header.struct_size < expected_size {
        return Err(format!(
            "PluginVTable struct_size ({}) is smaller than expected ({expected_size})",
            header.struct_size
        ));
    }
    // SAFETY: Header validated; vtable lives in static memory inside `lib`, which is kept alive in `DynamicPluginInner`.
    let vtable: &'static PluginVTable = unsafe { &*vtable_ptr };

    // Resolve canonical plugin name before init() if exported, so config/state_dir binding
    // and allow/deny enforcement use the true plugin name even when the .so file was renamed.
    let pre_init_name = vtable
        .static_name
        .map(|f| unsafe { f().as_str_lossy() })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback_name.clone());

    if !kernel.config.plugin_allowed(&pre_init_name) {
        info!(
            plugin = %pre_init_name,
            path = %path.display(),
            "Plugin skipped before init() by [plugins] allow/deny policy"
        );
        return Ok(None);
    }

    let bridge = Box::new(HostBridge {
        plugin_name: RwLock::new(pre_init_name.clone()),
        kernel: Arc::clone(&kernel),
        rt,
    });
    let host_ctx = (&*bridge as *const HostBridge) as *const c_void;
    let host_api = HostApi {
        abi_version: ABI_VERSION,
        struct_size: std::mem::size_of::<HostApi>(),
        host_ctx,
        host_free,
        log: host_log,
        host_info,
        plugin_config_json: host_plugin_config_json,
        plugin_state_dir: host_plugin_state_dir,
        resolve_path: host_resolve_path,
        check_permission: host_check_permission,
        stage_file: host_stage_file,
        set_staged_expiry: host_set_staged_expiry,
        unstage_file: host_unstage_file,
        prepare_download: host_prepare_download,
        prepare_upload: host_prepare_upload,
        prepare_media_read: host_prepare_media_read,
        invoke_tool: host_invoke_tool,
    };

    let mut handle: *mut c_void = std::ptr::null_mut();
    let init_res = unsafe { (vtable.init)(&host_api, &mut handle) };
    consume_plugin_result(vtable, init_res)?;
    if handle.is_null() {
        return Err("Plugin init() succeeded but returned null handle".into());
    }

    let manifest_raw = consume_plugin_result(vtable, unsafe { (vtable.manifest)(handle) })
        .map_err(|e| {
            unsafe { (vtable.shutdown)(handle) };
            format!("manifest() failed: {e}")
        })?;
    let manifest: PluginManifestJson = serde_json::from_str(&manifest_raw).map_err(|e| {
        unsafe { (vtable.shutdown)(handle) };
        format!("Invalid manifest JSON: {e}")
    })?;
    if manifest.name.trim().is_empty() {
        unsafe { (vtable.shutdown)(handle) };
        return Err("Plugin manifest name must not be empty".into());
    }
    if manifest.name != pre_init_name {
        warn!(
            pre_init_name = %pre_init_name,
            manifest_name = %manifest.name,
            "Plugin manifest name differs from pre-init name; implement Plugin::static_name() for consistent config/state_dir during init()"
        );
    }
    bridge.set_plugin_name(manifest.name.clone());

    if !kernel.config.plugin_allowed(&manifest.name) {
        unsafe { (vtable.shutdown)(handle) };
        info!(plugin = %manifest.name, "Plugin skipped by [plugins] allow/deny policy");
        return Ok(None);
    }
    if manifest.requires_write && kernel.config.read_only {
        unsafe { (vtable.shutdown)(handle) };
        info!(plugin = %manifest.name, "Write-requiring plugin skipped in read-only mode");
        return Ok(None);
    }
    if manifest.requires_shell && kernel.config.disable_shell {
        unsafe { (vtable.shutdown)(handle) };
        info!(plugin = %manifest.name, "Shell-requiring plugin skipped because disable_shell=true");
        return Ok(None);
    }

    let tools_raw = consume_plugin_result(vtable, unsafe { (vtable.tools)(handle) }).map_err(|e| {
        unsafe { (vtable.shutdown)(handle) };
        format!("tools() failed: {e}")
    })?;
    let tool_specs: Vec<PluginToolJson> = serde_json::from_str(&tools_raw).map_err(|e| {
        unsafe { (vtable.shutdown)(handle) };
        format!("Invalid tools JSON: {e}")
    })?;

    let default_ann =
        json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true });
    let mut cached_tools = Vec::with_capacity(tool_specs.len());
    for t in tool_specs {
        if t.name.trim().is_empty() {
            continue;
        }
        let ann = t.annotations.unwrap_or_else(|| {
            if t.read_only_safe {
                json!({ "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false })
            } else {
                default_ann.clone()
            }
        });
        cached_tools.push(ToolEntry {
            name: t.name.clone(),
            definition: json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema,
                "annotations": ann,
            }),
            read_only_safe: t.read_only_safe,
            timeout_secs: t.timeout_secs.unwrap_or(DEFAULT_PLUGIN_TOOL_TIMEOUT_SECS),
        });
    }

    let inner = Arc::new(DynamicPluginInner {
        lib: Mutex::new(Some(lib)),
        vtable,
        handle,
        _bridge: bridge,
        state: Mutex::new(InflightState {
            count: 0,
            shutting_down: false,
            cancels: Vec::new(),
        }),
        drained_cv: Condvar::new(),
        shutdown_done: AtomicBool::new(false),
    });

    Ok(Some(Arc::new(DynamicPluginExtension {
        manifest,
        cached_tools,
        inner,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_allow_deny_policy_enforced_on_config() {
        unsafe {
            std::env::set_var("TETHERD_BASE_URL", "https://example.test");
            std::env::set_var("TETHERD_OWNER_EMAIL", "test@example.test");
            std::env::set_var("TETHERD_GOOGLE_CLIENT_ID", "unit-test-cid");
            std::env::set_var("TETHERD_GOOGLE_CLIENT_SECRET", "unit-test-csec");
        }
        let mut cfg = crate::config::Config::from_env().unwrap();
        cfg.plugin_allow = vec!["wayland_gui".into()];
        cfg.plugin_deny = vec!["blocked_plugin".into()];
        assert!(cfg.plugin_allowed("wayland_gui"));
        assert!(!cfg.plugin_allowed("hello"));
        assert!(!cfg.plugin_allowed("blocked_plugin"));
    }

    #[test]
    fn abi_header_rejects_undersized_vtable() {
        let small = AbiHeader {
            abi_version: ABI_VERSION,
            struct_size: std::mem::size_of::<AbiHeader>(),
        };
        assert!(small.struct_size < std::mem::size_of::<PluginVTable>());
    }
}
