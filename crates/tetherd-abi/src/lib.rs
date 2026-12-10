//! Zero-dependency stable C ABI contract between the `tetherd` microkernel and dynamic `.so` plugins.
//!
//! Ownership invariant:
//! - Any `ByteBuf` returned by a `HostApi` function MUST be freed using `HostApi::host_free`.
//! - Any `ByteBuf` returned by a `PluginVTable` function MUST be freed using `PluginVTable::plugin_free`.
//! - `ByteSlice` arguments are borrowed for the duration of the call only.

use std::ffi::c_void;

/// Current C ABI major version. Host rejects plugins with a different version.
pub const ABI_VERSION: u32 = 1;

/// Symbol name exported by every dynamic `tetherd` plugin `.so`.
pub const ENTRY_SYMBOL: &[u8] = b"tetherd_plugin_entry\0";

/// Permission bitmask flags for `HostApi::check_permission`.
pub const PERM_READ: u8 = 0b001;
pub const PERM_WRITE: u8 = 0b010;
pub const PERM_EXEC: u8 = 0b100;

/// Log levels for `HostApi::log`.
pub const LOG_TRACE: u8 = 0;
pub const LOG_DEBUG: u8 = 1;
pub const LOG_INFO: u8 = 2;
pub const LOG_WARN: u8 = 3;
pub const LOG_ERROR: u8 = 4;

/// Fixed-layout leading header shared by both [`HostApi`] and [`PluginVTable`].
/// Callers MUST read and validate this header before dereferencing the full table.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct AbiHeader {
    pub abi_version: u32,
    pub struct_size: usize,
}

/// Owned heap buffer transferred across the FFI boundary.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct ByteBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl ByteBuf {
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub fn from_vec(mut v: Vec<u8>) -> Self {
        let ptr = v.as_mut_ptr();
        let len = v.len();
        let cap = v.capacity();
        std::mem::forget(v);
        Self { ptr, len, cap }
    }

    pub fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }

    /// Reclaim a `ByteBuf` on the SAME side (allocator) that created it.
    ///
    /// # Safety
    /// `self` must have been allocated by `ByteBuf::from_vec` / `from_string` in the same allocator
    /// and must not be freed more than once.
    pub unsafe fn into_vec(self) -> Vec<u8> {
        if self.ptr.is_null() || self.cap == 0 {
            Vec::new()
        } else {
            unsafe { Vec::from_raw_parts(self.ptr, self.len, self.cap) }
        }
    }

    /// Borrow bytes without taking ownership.
    ///
    /// # Safety
    /// `self.ptr` must be valid for `self.len` bytes if `self.len > 0`.
    pub unsafe fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

/// Borrowed byte slice passed into an FFI call.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct ByteSlice {
    pub ptr: *const u8,
    pub len: usize,
}

impl ByteSlice {
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null(),
            len: 0,
        }
    }

    pub const fn from_bytes(b: &[u8]) -> Self {
        Self {
            ptr: b.as_ptr(),
            len: b.len(),
        }
    }

    pub const fn from_str(s: &str) -> Self {
        Self::from_bytes(s.as_bytes())
    }

    /// # Safety
    /// `self.ptr` must be valid for `self.len` bytes if `self.len > 0`.
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    /// # Safety
    /// `self.ptr` must be valid for `self.len` bytes if `self.len > 0`.
    pub unsafe fn as_str_lossy(&self) -> String {
        String::from_utf8_lossy(unsafe { self.as_slice() }).into_owned()
    }
}

/// Standard FFI result envelope.
/// When `ok == true`, `data` holds the UTF-8 JSON (or raw) payload.
/// When `ok == false`, `data` holds a UTF-8 error message.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct FfiResult {
    pub ok: bool,
    pub data: ByteBuf,
}

impl FfiResult {
    pub fn ok_string(s: String) -> Self {
        Self {
            ok: true,
            data: ByteBuf::from_string(s),
        }
    }

    pub fn ok_empty() -> Self {
        Self {
            ok: true,
            data: ByteBuf::empty(),
        }
    }

    pub fn err_string(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: ByteBuf::from_string(msg.into()),
        }
    }
}

/// Per-call context passed into `PluginVTable::call`, supporting cooperative cancellation.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CallContextFfi {
    pub user_data: *const c_void,
    pub is_cancelled: unsafe extern "C" fn(*const c_void) -> bool,
}

/// Authenticated HTTP request forwarded to `/ext/<plugin>/*subpath`.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct HttpRequestFfi {
    pub method: ByteSlice,
    pub subpath: ByteSlice,
    pub query: ByteSlice,
    pub headers_json: ByteSlice,
    pub body: ByteSlice,
}

/// HTTP response returned from `PluginVTable::handle_http`.
/// Both `headers_json` (JSON object `{name: value}`) and `body` are freed via `plugin_free`.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct HttpResponseFfi {
    pub status: u16,
    pub headers_json: ByteBuf,
    pub body: ByteBuf,
}

/// Function table injected by the `tetherd` microkernel into each loaded plugin.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct HostApi {
    pub abi_version: u32,
    pub struct_size: usize,
    pub host_ctx: *const c_void,

    /// Free any `ByteBuf` allocated by the host.
    pub host_free: unsafe extern "C" fn(ByteBuf),

    /// Emit a structured log entry into the host's `tracing` pipeline.
    pub log: unsafe extern "C" fn(ctx: *const c_void, level: u8, target: ByteSlice, msg: ByteSlice),

    /// Return host runtime metadata JSON (version, base_url, root, staging_dir, state_dir, guards, desktop_env).
    pub host_info: unsafe extern "C" fn(ctx: *const c_void) -> FfiResult,

    /// Return the plugin's `[plugins.config.<name>]` table from `config.toml` as JSON (or `{}`).
    pub plugin_config_json: unsafe extern "C" fn(ctx: *const c_void) -> FfiResult,

    /// Return (and create `0700`) the plugin's persistent state directory (`~/.local/state/tetherd/plugins/<name>`).
    pub plugin_state_dir: unsafe extern "C" fn(ctx: *const c_void) -> FfiResult,

    /// Resolve a user path against host `root` / `cwd` / `sandbox_root`, returning canonical path JSON string.
    pub resolve_path: unsafe extern "C" fn(
        ctx: *const c_void,
        path: ByteSlice,
        cwd: ByteSlice,
        for_write: bool,
    ) -> FfiResult,

    /// Check host `[permissions]` policy for `path` with bitmask `PERM_READ | PERM_WRITE | PERM_EXEC`.
    pub check_permission:
        unsafe extern "C" fn(ctx: *const c_void, path: ByteSlice, perm_mask: u8) -> FfiResult,

    /// Create a pinned `0600` file in the host's secure staging directory with extension `suffix` (e.g. `".png"`, `".mp4"`).
    pub stage_file: unsafe extern "C" fn(ctx: *const c_void, suffix: ByteSlice) -> FfiResult,

    /// Set expiration (seconds) on a previously staged file.
    pub set_staged_expiry:
        unsafe extern "C" fn(ctx: *const c_void, path: ByteSlice, expires_secs: u64) -> FfiResult,

    /// Immediately remove a staged file.
    pub unstage_file: unsafe extern "C" fn(ctx: *const c_void, path: ByteSlice) -> FfiResult,

    /// Issue a temporary `/transfers/<token>` download grant (JSON req: `{path, mime_type?, expires_seconds?}`).
    pub prepare_download:
        unsafe extern "C" fn(ctx: *const c_void, req_json: ByteSlice) -> FfiResult,

    /// Issue a resumable `/transfers/<token>` upload slot (JSON req: `{path, size_bytes, overwrite?, expires_seconds?, cloud_path?}`).
    pub prepare_upload: unsafe extern "C" fn(ctx: *const c_void, req_json: ByteSlice) -> FfiResult,

    /// Run the host's full multimodal preparation pipeline (`FileInputs::prepare`: PDF pages, video clip/fps/scale, audio resample, image normalize).
    pub prepare_media_read:
        unsafe extern "C" fn(ctx: *const c_void, req_json: ByteSlice) -> FfiResult,

    /// Re-entrantly invoke any registered built-in or plugin tool by name (with recursion depth cap).
    pub invoke_tool: unsafe extern "C" fn(
        ctx: *const c_void,
        tool_name: ByteSlice,
        args_json: ByteSlice,
    ) -> FfiResult,
}

// SAFETY: HostApi contains only function pointers and an Arc-backed thread-safe host context pointer.
unsafe impl Send for HostApi {}
unsafe impl Sync for HostApi {}

/// Function table exported by a dynamic `.so` plugin via `tetherd_plugin_entry`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct PluginVTable {
    pub abi_version: u32,
    pub struct_size: usize,

    /// Free any `ByteBuf` allocated by the plugin.
    pub plugin_free: unsafe extern "C" fn(ByteBuf),

    /// Initialize plugin instance with `host`. On success writes opaque handle to `*out_handle`.
    pub init: unsafe extern "C" fn(host: *const HostApi, out_handle: *mut *mut c_void) -> FfiResult,

    /// Return plugin manifest JSON (`name`, `version`, `description`, `instructions`, `requires_write`, `requires_shell`, `has_http_handler`).
    pub manifest: unsafe extern "C" fn(handle: *mut c_void) -> FfiResult,

    /// Return JSON array of tool definitions (`name`, `description`, `inputSchema`, `annotations`, `read_only_safe`, `timeout_secs`).
    pub tools: unsafe extern "C" fn(handle: *mut c_void) -> FfiResult,

    /// Execute a tool call synchronously (host runs this on `spawn_blocking`).
    pub call: unsafe extern "C" fn(
        handle: *mut c_void,
        tool_name: ByteSlice,
        args_json: ByteSlice,
        call_ctx: *const CallContextFfi,
    ) -> FfiResult,

    /// Optional authenticated HTTP sub-route handler mounted at `/ext/<plugin>/*`.
    pub handle_http:
        Option<unsafe extern "C" fn(handle: *mut c_void, req: *const HttpRequestFfi) -> HttpResponseFfi>,

    /// Optional `tetherd doctor` diagnostic checks returning JSON array of `{status, label, detail}`.
    pub doctor: Option<unsafe extern "C" fn(handle: *mut c_void) -> FfiResult>,

    /// Optional periodic 30-second background tick hook for cleanup / watchdogs.
    pub on_tick: Option<unsafe extern "C" fn(handle: *mut c_void)>,

    /// Shut down and drop the plugin instance handle.
    pub shutdown: unsafe extern "C" fn(handle: *mut c_void),

    /// Optional pre-init canonical plugin name (allows host allow/deny + config/state binding before `init()`).
    pub static_name: Option<unsafe extern "C" fn() -> ByteSlice>,
}

// SAFETY: PluginVTable is static read-only metadata + function pointers.
unsafe impl Send for PluginVTable {}
unsafe impl Sync for PluginVTable {}

/// Signature of the exported symbol `tetherd_plugin_entry`.
pub type PluginEntryFn = unsafe extern "C" fn() -> *const PluginVTable;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn abi_header_matches_vtable_and_host_api_prefix() {
        assert_eq!(offset_of!(AbiHeader, abi_version), 0);
        assert_eq!(offset_of!(PluginVTable, abi_version), offset_of!(AbiHeader, abi_version));
        assert_eq!(offset_of!(PluginVTable, struct_size), offset_of!(AbiHeader, struct_size));
        assert_eq!(offset_of!(HostApi, abi_version), offset_of!(AbiHeader, abi_version));
        assert_eq!(offset_of!(HostApi, struct_size), offset_of!(AbiHeader, struct_size));
        assert!(std::mem::size_of::<PluginVTable>() >= std::mem::size_of::<AbiHeader>());
        assert!(std::mem::size_of::<HostApi>() >= std::mem::size_of::<AbiHeader>());
    }
}
