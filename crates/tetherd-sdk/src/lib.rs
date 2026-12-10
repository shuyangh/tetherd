//! Safe Rust SDK for building native dynamic (`.so`) plugins for `tetherd`.
//!
//! Implement [`Plugin`] and export it with [`export_plugin!`]. All FFI marshaling,
//! `catch_unwind` panic guards, and cross-allocator buffer cleanup are handled automatically.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub use tetherd_abi;
pub use tetherd_abi::{
    AbiHeader, ByteBuf, ByteSlice, CallContextFfi, FfiResult, HostApi, HttpRequestFfi,
    HttpResponseFfi, PluginVTable, ABI_VERSION, LOG_DEBUG, LOG_ERROR, LOG_INFO, LOG_TRACE,
    LOG_WARN, PERM_EXEC, PERM_READ, PERM_WRITE,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DesktopEnv {
    pub display: Option<String>,
    pub wayland_display: Option<String>,
    pub dbus_session_bus_address: Option<String>,
    pub xdg_runtime_dir: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostInfo {
    pub version: String,
    pub base_url: String,
    pub root: String,
    pub staging_dir: String,
    pub state_dir: String,
    pub read_only: bool,
    pub sandbox_root: bool,
    pub disable_shell: bool,
    pub desktop_env: DesktopEnv,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub requires_write: bool,
    #[serde(default)]
    pub requires_shell: bool,
    #[serde(default)]
    pub has_http_handler: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(default)]
    pub annotations: Option<Value>,
    /// If true, this tool remains available even when `tetherd` runs in `read_only = true` mode.
    #[serde(default)]
    pub read_only_safe: bool,
    /// Optional per-tool timeout in seconds (defaults to 60s when omitted; supports long-running tools like recording or GUI prompts).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DoctorCheck {
    /// "ok", "warn", or "fail"
    pub status: String,
    pub label: String,
    pub detail: String,
}

impl DoctorCheck {
    pub fn ok(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: "ok".into(),
            label: label.into(),
            detail: detail.into(),
        }
    }
    pub fn warn(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: "warn".into(),
            label: label.into(),
            detail: detail.into(),
        }
    }
    pub fn fail(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: "fail".into(),
            label: label.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub subpath: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, value: &Value) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        Self {
            status,
            headers,
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), content_type.into());
        Self {
            status,
            headers,
            body,
        }
    }

    pub fn not_found() -> Self {
        Self::json(404, &json!({ "error": "Not found" }))
    }
}

/// Safe cancellation context passed to [`Plugin::call`].
pub struct CallContext {
    raw: CallContextFfi,
}

impl CallContext {
    pub fn is_cancelled(&self) -> bool {
        unsafe { (self.raw.is_cancelled)(self.raw.user_data) }
    }
}

/// Safe handle to the `tetherd` microkernel host capabilities.
#[derive(Clone)]
pub struct Host {
    api: HostApi,
}

impl Host {
    /// # Safety
    /// `api` must point to a valid [`AbiHeader`] (and full [`HostApi`] when `struct_size` passes)
    /// provided by the `tetherd` host.
    pub unsafe fn from_raw(api: *const HostApi) -> Result<Self, String> {
        if api.is_null() {
            return Err("Null HostApi pointer".into());
        }
        // Validate the leading AbiHeader BEFORE reading the full HostApi struct.
        let header = unsafe { std::ptr::read(api as *const AbiHeader) };
        if header.abi_version != ABI_VERSION {
            return Err(format!(
                "Host ABI version mismatch: host={}, plugin={ABI_VERSION}",
                header.abi_version
            ));
        }
        let expected_size = std::mem::size_of::<HostApi>();
        if header.struct_size < expected_size {
            return Err(format!(
                "HostApi struct_size ({}) is smaller than expected ({expected_size})",
                header.struct_size
            ));
        }
        let copied = unsafe { std::ptr::read(api) };
        Ok(Self { api: copied })
    }

    fn consume_host_result(&self, res: FfiResult) -> Result<String, String> {
        let text = unsafe { String::from_utf8_lossy(res.data.as_slice()).into_owned() };
        unsafe { (self.api.host_free)(res.data) };
        if res.ok {
            Ok(text)
        } else {
            Err(text)
        }
    }

    pub fn log(&self, level: u8, target: &str, msg: &str) {
        unsafe {
            (self.api.log)(
                self.api.host_ctx,
                level,
                ByteSlice::from_str(target),
                ByteSlice::from_str(msg),
            );
        }
    }

    pub fn info(&self, msg: &str) {
        self.log(LOG_INFO, "plugin", msg);
    }

    pub fn warn(&self, msg: &str) {
        self.log(LOG_WARN, "plugin", msg);
    }

    pub fn error(&self, msg: &str) {
        self.log(LOG_ERROR, "plugin", msg);
    }

    pub fn host_info(&self) -> Result<HostInfo, String> {
        let raw = self.consume_host_result(unsafe { (self.api.host_info)(self.api.host_ctx) })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid host_info JSON: {e}"))
    }

    pub fn config_value(&self) -> Result<Value, String> {
        let raw =
            self.consume_host_result(unsafe { (self.api.plugin_config_json)(self.api.host_ctx) })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid plugin config JSON: {e}"))
    }

    pub fn config<T: for<'de> Deserialize<'de>>(&self) -> Result<T, String> {
        let val = self.config_value()?;
        serde_json::from_value(val).map_err(|e| format!("Failed deserializing plugin config: {e}"))
    }

    pub fn state_dir(&self) -> Result<PathBuf, String> {
        let raw =
            self.consume_host_result(unsafe { (self.api.plugin_state_dir)(self.api.host_ctx) })?;
        let s: String =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid state_dir JSON: {e}"))?;
        Ok(PathBuf::from(s))
    }

    pub fn resolve_path(&self, path: &str, cwd: &str, for_write: bool) -> Result<PathBuf, String> {
        let raw = self.consume_host_result(unsafe {
            (self.api.resolve_path)(
                self.api.host_ctx,
                ByteSlice::from_str(path),
                ByteSlice::from_str(cwd),
                for_write,
            )
        })?;
        let s: String =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid resolve_path JSON: {e}"))?;
        Ok(PathBuf::from(s))
    }

    pub fn check_permission(&self, path: &str, perm_mask: u8) -> Result<(), String> {
        self.consume_host_result(unsafe {
            (self.api.check_permission)(self.api.host_ctx, ByteSlice::from_str(path), perm_mask)
        })?;
        Ok(())
    }

    pub fn stage_file(&self, suffix: &str) -> Result<PathBuf, String> {
        let raw = self.consume_host_result(unsafe {
            (self.api.stage_file)(self.api.host_ctx, ByteSlice::from_str(suffix))
        })?;
        let s: String =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid stage_file JSON: {e}"))?;
        Ok(PathBuf::from(s))
    }

    pub fn set_staged_expiry(&self, path: &str, expires_secs: u64) -> Result<(), String> {
        self.consume_host_result(unsafe {
            (self.api.set_staged_expiry)(self.api.host_ctx, ByteSlice::from_str(path), expires_secs)
        })?;
        Ok(())
    }

    pub fn unstage_file(&self, path: &str) -> Result<(), String> {
        self.consume_host_result(unsafe {
            (self.api.unstage_file)(self.api.host_ctx, ByteSlice::from_str(path))
        })?;
        Ok(())
    }

    pub fn prepare_download(
        &self,
        path: &str,
        mime_type: &str,
        expires_seconds: u64,
    ) -> Result<Value, String> {
        let req = json!({
            "path": path,
            "mime_type": mime_type,
            "expires_seconds": expires_seconds,
        })
        .to_string();
        let raw = self.consume_host_result(unsafe {
            (self.api.prepare_download)(self.api.host_ctx, ByteSlice::from_str(&req))
        })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid prepare_download JSON: {e}"))
    }

    pub fn prepare_upload(
        &self,
        path: &str,
        size_bytes: u64,
        overwrite: bool,
        expires_seconds: u64,
        cloud_path: &str,
    ) -> Result<Value, String> {
        let req = json!({
            "path": path,
            "size_bytes": size_bytes,
            "overwrite": overwrite,
            "expires_seconds": expires_seconds,
            "cloud_path": cloud_path,
        })
        .to_string();
        let raw = self.consume_host_result(unsafe {
            (self.api.prepare_upload)(self.api.host_ctx, ByteSlice::from_str(&req))
        })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid prepare_upload JSON: {e}"))
    }

    /// Run the host's full multimodal pipeline (`prepare_file_read`: PDF pages, video clip/fps/scale, audio resample, image normalize).
    pub fn prepare_media_read(&self, request: &Value) -> Result<Value, String> {
        let req = request.to_string();
        let raw = self.consume_host_result(unsafe {
            (self.api.prepare_media_read)(self.api.host_ctx, ByteSlice::from_str(&req))
        })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid prepare_media_read JSON: {e}"))
    }

    /// Invoke any registered built-in or plugin tool by name.
    pub fn invoke_tool(&self, tool_name: &str, arguments: &Value) -> Result<Value, String> {
        let args = arguments.to_string();
        let raw = self.consume_host_result(unsafe {
            (self.api.invoke_tool)(
                self.api.host_ctx,
                ByteSlice::from_str(tool_name),
                ByteSlice::from_str(&args),
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| format!("Invalid invoke_tool JSON: {e}"))
    }
}

/// Core trait implemented by native `tetherd` plugins.
pub trait Plugin: Send + Sync + 'static {
    /// Optional canonical plugin name available before `init()` runs, so the host can enforce
    /// allow/deny rules and bind `[plugins.config.<name>]` + state directories consistently
    /// even if the `.so` file was renamed.
    fn static_name() -> &'static str {
        ""
    }

    fn init(host: Host) -> Result<Self, String>
    where
        Self: Sized;

    fn manifest(&self) -> PluginManifest;

    fn tools(&self) -> Vec<ToolSpec>;

    fn call(&self, tool: &str, args: Value, ctx: &CallContext) -> Result<Value, String>;

    fn handle_http(&self, _req: HttpRequest) -> HttpResponse {
        HttpResponse::not_found()
    }

    fn doctor(&self) -> Vec<DoctorCheck> {
        Vec::new()
    }

    fn on_tick(&self) {}

    fn shutdown(&self) {}
}

#[doc(hidden)]
pub mod __private {
    use super::*;

    pub unsafe extern "C" fn static_name_trampoline<P: Plugin>() -> ByteSlice {
        match panic::catch_unwind(AssertUnwindSafe(P::static_name)) {
            Ok(name) => ByteSlice::from_str(name),
            Err(_) => ByteSlice::empty(),
        }
    }

    pub unsafe extern "C" fn plugin_free(buf: ByteBuf) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = unsafe { buf.into_vec() };
        }));
    }

    pub unsafe extern "C" fn init_trampoline<P: Plugin>(
        host_api: *const HostApi,
        out_handle: *mut *mut c_void,
    ) -> FfiResult {
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if out_handle.is_null() {
                return FfiResult::err_string("Null out_handle");
            }
            let host = match unsafe { Host::from_raw(host_api) } {
                Ok(h) => h,
                Err(e) => return FfiResult::err_string(e),
            };
            match P::init(host) {
                Ok(instance) => {
                    let boxed = Box::new(instance);
                    unsafe {
                        *out_handle = Box::into_raw(boxed) as *mut c_void;
                    }
                    FfiResult::ok_empty()
                }
                Err(e) => FfiResult::err_string(e),
            }
        })) {
            Ok(r) => r,
            Err(_) => FfiResult::err_string("Plugin panicked inside init()"),
        }
    }

    pub unsafe extern "C" fn manifest_trampoline<P: Plugin>(handle: *mut c_void) -> FfiResult {
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if handle.is_null() {
                return FfiResult::err_string("Null plugin handle");
            }
            let plugin = unsafe { &*(handle as *const P) };
            match serde_json::to_string(&plugin.manifest()) {
                Ok(s) => FfiResult::ok_string(s),
                Err(e) => FfiResult::err_string(format!("Failed serializing manifest: {e}")),
            }
        })) {
            Ok(r) => r,
            Err(_) => FfiResult::err_string("Plugin panicked inside manifest()"),
        }
    }

    pub unsafe extern "C" fn tools_trampoline<P: Plugin>(handle: *mut c_void) -> FfiResult {
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if handle.is_null() {
                return FfiResult::err_string("Null plugin handle");
            }
            let plugin = unsafe { &*(handle as *const P) };
            match serde_json::to_string(&plugin.tools()) {
                Ok(s) => FfiResult::ok_string(s),
                Err(e) => FfiResult::err_string(format!("Failed serializing tools: {e}")),
            }
        })) {
            Ok(r) => r,
            Err(_) => FfiResult::err_string("Plugin panicked inside tools()"),
        }
    }

    pub unsafe extern "C" fn call_trampoline<P: Plugin>(
        handle: *mut c_void,
        tool_name: ByteSlice,
        args_json: ByteSlice,
        call_ctx: *const CallContextFfi,
    ) -> FfiResult {
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if handle.is_null() || call_ctx.is_null() {
                return FfiResult::err_string("Null plugin handle or call_ctx");
            }
            let plugin = unsafe { &*(handle as *const P) };
            let name = unsafe { tool_name.as_str_lossy() };
            let args_raw = unsafe { args_json.as_str_lossy() };
            let args: Value = match serde_json::from_str(&args_raw) {
                Ok(v) => v,
                Err(e) => return FfiResult::err_string(format!("Invalid tool arguments JSON: {e}")),
            };
            let ctx = CallContext {
                raw: unsafe { *call_ctx },
            };
            match plugin.call(&name, args, &ctx) {
                Ok(val) => FfiResult::ok_string(val.to_string()),
                Err(e) => FfiResult::err_string(e),
            }
        })) {
            Ok(r) => r,
            Err(_) => FfiResult::err_string("Plugin panicked inside call()"),
        }
    }

    pub unsafe extern "C" fn handle_http_trampoline<P: Plugin>(
        handle: *mut c_void,
        req: *const HttpRequestFfi,
    ) -> HttpResponseFfi {
        let fallback = |status: u16, msg: &str| HttpResponseFfi {
            status,
            headers_json: ByteBuf::from_string(r#"{"content-type":"application/json"}"#.into()),
            body: ByteBuf::from_string(json!({ "error": msg }).to_string()),
        };
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if handle.is_null() || req.is_null() {
                return fallback(500, "Null plugin handle or HTTP request");
            }
            let plugin = unsafe { &*(handle as *const P) };
            let r = unsafe { &*req };
            let headers_raw = unsafe { r.headers_json.as_str_lossy() };
            let headers: BTreeMap<String, String> =
                serde_json::from_str(&headers_raw).unwrap_or_default();
            let parsed = HttpRequest {
                method: unsafe { r.method.as_str_lossy() },
                subpath: unsafe { r.subpath.as_str_lossy() },
                query: unsafe { r.query.as_str_lossy() },
                headers,
                body: unsafe { r.body.as_slice() }.to_vec(),
            };
            let resp = plugin.handle_http(parsed);
            HttpResponseFfi {
                status: resp.status,
                headers_json: ByteBuf::from_string(
                    serde_json::to_string(&resp.headers).unwrap_or_else(|_| "{}".into()),
                ),
                body: ByteBuf::from_vec(resp.body),
            }
        })) {
            Ok(r) => r,
            Err(_) => fallback(500, "Plugin panicked inside handle_http()"),
        }
    }

    pub unsafe extern "C" fn doctor_trampoline<P: Plugin>(handle: *mut c_void) -> FfiResult {
        match panic::catch_unwind(AssertUnwindSafe(|| {
            if handle.is_null() {
                return FfiResult::err_string("Null plugin handle");
            }
            let plugin = unsafe { &*(handle as *const P) };
            match serde_json::to_string(&plugin.doctor()) {
                Ok(s) => FfiResult::ok_string(s),
                Err(e) => FfiResult::err_string(format!("Failed serializing doctor checks: {e}")),
            }
        })) {
            Ok(r) => r,
            Err(_) => FfiResult::err_string("Plugin panicked inside doctor()"),
        }
    }

    pub unsafe extern "C" fn on_tick_trampoline<P: Plugin>(handle: *mut c_void) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !handle.is_null() {
                let plugin = unsafe { &*(handle as *const P) };
                plugin.on_tick();
            }
        }));
    }

    pub unsafe extern "C" fn shutdown_trampoline<P: Plugin>(handle: *mut c_void) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !handle.is_null() {
                let plugin = unsafe { Box::from_raw(handle as *mut P) };
                plugin.shutdown();
                drop(plugin);
            }
        }));
    }
}

/// Export a [`Plugin`] implementation as a dynamically loadable `tetherd` `.so` plugin.
#[macro_export]
macro_rules! export_plugin {
    ($plugin_ty:ty) => {
        static __TETHERD_PLUGIN_VTABLE: $crate::PluginVTable = $crate::PluginVTable {
            abi_version: $crate::ABI_VERSION,
            struct_size: ::std::mem::size_of::<$crate::PluginVTable>(),
            plugin_free: $crate::__private::plugin_free,
            init: $crate::__private::init_trampoline::<$plugin_ty>,
            manifest: $crate::__private::manifest_trampoline::<$plugin_ty>,
            tools: $crate::__private::tools_trampoline::<$plugin_ty>,
            call: $crate::__private::call_trampoline::<$plugin_ty>,
            handle_http: Some($crate::__private::handle_http_trampoline::<$plugin_ty>),
            doctor: Some($crate::__private::doctor_trampoline::<$plugin_ty>),
            on_tick: Some($crate::__private::on_tick_trampoline::<$plugin_ty>),
            shutdown: $crate::__private::shutdown_trampoline::<$plugin_ty>,
            static_name: Some($crate::__private::static_name_trampoline::<$plugin_ty>),
        };

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn tetherd_plugin_entry() -> *const $crate::PluginVTable {
            &__TETHERD_PLUGIN_VTABLE
        }
    };
}
