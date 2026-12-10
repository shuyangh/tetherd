use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::io::SeekFrom;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use rand::RngCore;
use serde_json::{json, Value};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::io::ReaderStream;

use crate::config::current_uid;
use crate::paths::{display_path, open_existing_regular_nofollow};

pub const CHUNK_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransferMode {
    Download,
    Upload,
}

struct Grant {
    target: PathBuf,
    /// Stable (dev, ino) identity pinned at download authorization time to prevent path-swap TOCTOU.
    expected_identity: Option<(u64, u64)>,
    expires: f64,
    mode: TransferMode,
    size: u64,
    overwrite: bool,
    mime_type: String,
    state: Arc<AsyncMutex<UploadState>>,
}

#[derive(Default)]
struct UploadState {
    partial: Option<PathBuf>,
    received: u64,
    complete: bool,
}

pub struct Transfers {
    root: PathBuf,
    base_url: String,
    staging_dir: PathBuf,
    grants: Mutex<HashMap<String, Arc<Grant>>>,
    /// Staged files and their expiration timestamp (`f64::INFINITY` while conversion is in flight).
    staged: Mutex<HashMap<PathBuf, f64>>,
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn security_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, security_headers(), Json(json!({ "error": msg }))).into_response()
}

fn py_repr(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

/// Ensure staging directory exists, is not a symlink, is owned by current UID, and has mode 0700.
fn ensure_secure_staging_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("Cannot create staging directory: {e}"))?;
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Cannot inspect staging directory: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Staging directory must be a real directory, not a symlink".into());
    }
    let expected_uid = current_uid();
    if meta.uid() != expected_uid {
        return Err(format!(
            "Staging directory {} is owned by uid {}, expected uid {expected_uid}",
            dir.display(),
            meta.uid()
        ));
    }
    if (meta.mode() & 0o777) != 0o700 {
        fs::set_permissions(dir, Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot set staging directory mode 0700: {e}"))?;
        let recheck = fs::symlink_metadata(dir)
            .map_err(|e| format!("Cannot re-verify staging directory: {e}"))?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != expected_uid
            || (recheck.mode() & 0o777) != 0o700
        {
            return Err("Staging directory failed security verification".into());
        }
    }
    fs::canonicalize(dir).map_err(|e| format!("Cannot canonicalize staging directory: {e}"))
}

impl Transfers {
    pub fn new(root: PathBuf, base_url: String, staging_dir: PathBuf) -> Self {
        Self {
            root,
            base_url: base_url.trim_end_matches('/').to_string(),
            staging_dir,
            grants: Mutex::new(HashMap::new()),
            staged: Mutex::new(HashMap::new()),
        }
    }

    pub fn sweep(&self, all: bool) {
        let now = now_secs();
        {
            let mut map = self.grants.lock().unwrap();
            map.retain(|_, grant| {
                let expired = all || grant.expires <= now;
                if !expired {
                    return true;
                }
                if let Ok(mut st) = grant.state.try_lock() {
                    if let Some(partial) = st.partial.take() {
                        let _ = fs::remove_file(partial);
                    }
                    false
                } else {
                    true
                }
            });
        }
        {
            let mut staged = self.staged.lock().unwrap();
            staged.retain(|path, expires| {
                if all || *expires <= now {
                    let _ = fs::remove_file(path);
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Create a staged file pinned against expiry until conversion finishes and `set_staged_expiry` is called.
    pub fn stage_pinned(&self, suffix: &str) -> Result<PathBuf, String> {
        let dir = ensure_secure_staging_dir(&self.staging_dir)?;
        let name = format!("prepared-{}{}", uuid::Uuid::new_v4().simple(), suffix);
        let path = dir.join(name);
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("Cannot create staging file: {e}"))?;
        let _ = file.set_permissions(Permissions::from_mode(0o600));
        let mut staged = self.staged.lock().unwrap();
        staged.insert(path.clone(), f64::INFINITY);
        Ok(path)
    }

    pub fn set_staged_expiry(&self, path: &Path, expires_seconds: u64) {
        let mut staged = self.staged.lock().unwrap();
        if let Some(slot) = staged.get_mut(path) {
            *slot = now_secs() + expires_seconds as f64 + 60.0;
        }
    }

    pub fn unstage_now(&self, path: &Path) {
        {
            let mut staged = self.staged.lock().unwrap();
            staged.remove(path);
        }
        let _ = fs::remove_file(path);
    }

    pub fn prepare(
        &self,
        target: PathBuf,
        mode: TransferMode,
        expires_seconds: u64,
        mut size: u64,
        overwrite: bool,
        mime_type: &str,
        cloud_path: &str,
    ) -> Result<Value, String> {
        if self.base_url.is_empty() {
            return Err("File transfer requires a configured public HTTPS origin".into());
        }
        if !(60..=3600).contains(&expires_seconds) {
            return Err("expires_seconds must be 60..3600".into());
        }
        self.sweep(false);

        let mut expected_identity = None;
        match mode {
            TransferMode::Download => {
                let file = open_existing_regular_nofollow(&target).map_err(|_| {
                    "Choose an existing regular file; archive directories first".to_string()
                })?;
                let meta = file
                    .metadata()
                    .map_err(|e| format!("Cannot stat file: {e}"))?;
                size = meta.len();
                expected_identity = Some((meta.dev(), meta.ino()));
            }
            TransferMode::Upload => {
                if size > MAX_UPLOAD_BYTES {
                    return Err("size_bytes must be 0..10737418240 (10 GiB)".into());
                }
                let parent_ok = target.parent().map(|p| p.is_dir()).unwrap_or(false);
                if !parent_ok || target.is_dir() {
                    return Err("Choose a file path in an existing directory".into());
                }
                if target.exists() && !overwrite {
                    return Err("File exists; use overwrite=true to replace it".into());
                }
            }
        }

        let resolved_mime = if !mime_type.is_empty() {
            mime_type.to_string()
        } else {
            mime_guess::from_path(&target)
                .first_raw()
                .unwrap_or("application/octet-stream")
                .to_string()
        };
        if resolved_mime.contains('\r') || resolved_mime.contains('\n') {
            return Err("Invalid MIME type".into());
        }

        let expires = now_secs() + expires_seconds as f64;
        let key = {
            let mut grants = self.grants.lock().unwrap();
            if grants.len() >= 128 {
                return Err(
                    "Too many active transfer links; wait for existing links to expire".into(),
                );
            }
            let key = random_token();
            grants.insert(
                key.clone(),
                Arc::new(Grant {
                    target: target.clone(),
                    expected_identity,
                    expires,
                    mode,
                    size,
                    overwrite,
                    mime_type: resolved_mime.clone(),
                    state: Arc::new(AsyncMutex::new(UploadState::default())),
                }),
            );
            key
        };

        let url = format!("{}/transfers/{key}", self.base_url);
        let expires_at = DateTime::<Utc>::from_timestamp(expires as i64, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");

        let mut obj = json!({
            "path": display_path(&target, &self.root),
            "size_bytes": size,
            "url": url,
            "expires_at": expires_at,
        });

        match mode {
            TransferMode::Download => {
                let cloud_filename = format!("{}-{file_name}", &key[..10]);
                let cloud_python = format!(
                    "from pathlib import Path\nfrom urllib.request import urlopen\nimport shutil\n\
                     destination = Path({})\n\
                     with urlopen({}, timeout=120) as response, destination.open('wb') as output:\n\
                     \x20   shutil.copyfileobj(response, output, 1024 * 1024)\n\
                     print(str(destination.resolve()), destination.stat().st_size)",
                    py_repr(&cloud_filename),
                    py_repr(&url)
                );
                let map = obj.as_object_mut().unwrap();
                map.insert("mime_type".into(), json!(resolved_mime));
                map.insert("cloud_filename".into(), json!(cloud_filename));
                map.insert("cloud_python".into(), json!(cloud_python));
            }
            TransferMode::Upload => {
                let src = if cloud_path.is_empty() {
                    file_name
                } else {
                    cloud_path
                };
                let cloud_python = format!(
                    "from pathlib import Path\nfrom urllib.request import Request, urlopen\nimport json\n\
                     source = Path({})\nurl = {}\n\
                     assert source.stat().st_size == {size}, 'Source size differs from upload slot'\n\
                     with urlopen(url, timeout=60) as response:\n    status = json.load(response)\n\
                     offset = status['bytes_received']\n\
                     with source.open('rb') as stream:\n    stream.seek(offset)\n\
                     \x20   while not status['complete']:\n        chunk = stream.read({CHUNK_BYTES})\n\
                     \x20       headers = {{'Content-Type': 'application/octet-stream'}}\n\
                     \x20       if {size} and chunk:\n            headers['Content-Range'] = f'bytes {{offset}}-{{offset + len(chunk) - 1}}/{size}'\n\
                     \x20       with urlopen(Request(url, data=chunk, headers=headers, method='PUT'), timeout=120) as response:\n\
                     \x20           status = json.load(response)\n        offset = status['bytes_received']\n\
                     print(status)",
                    py_repr(src),
                    py_repr(&url)
                );
                obj.as_object_mut()
                    .unwrap()
                    .insert("cloud_python".into(), json!(cloud_python));
            }
        }
        Ok(obj)
    }

    pub async fn handle(
        State(transfers): State<Arc<Transfers>>,
        AxumPath(token): AxumPath<String>,
        method: Method,
        headers: HeaderMap,
        body: Body,
    ) -> Response {
        transfers.sweep(false);
        let grant = {
            let grants = transfers.grants.lock().unwrap();
            grants.get(&token).cloned()
        };
        let Some(grant) = grant else {
            return json_error(
                StatusCode::NOT_FOUND,
                "Unknown or expired transfer link; request a new link",
            );
        };
        if grant.expires <= now_secs() {
            return json_error(
                StatusCode::NOT_FOUND,
                "Unknown or expired transfer link; request a new link",
            );
        }

        if let Ok(meta) = fs::symlink_metadata(&grant.target) {
            if meta.file_type().is_symlink() {
                return json_error(
                    StatusCode::CONFLICT,
                    "Destination path changed; request a new link",
                );
            }
        }

        match grant.mode {
            TransferMode::Download => {
                if method != Method::GET && method != Method::HEAD {
                    return json_error(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "This link only permits downloading",
                    );
                }
                serve_download(&grant, method == Method::HEAD, &headers).await
            }
            TransferMode::Upload => {
                if method == Method::GET || method == Method::HEAD {
                    let st = grant.state.lock().await;
                    let payload = json!({
                        "path": display_path(&grant.target, &transfers.root),
                        "size_bytes": grant.size,
                        "bytes_received": st.received,
                        "complete": st.complete,
                    });
                    return (StatusCode::OK, security_headers(), Json(payload)).into_response();
                }
                if method != Method::PUT {
                    return json_error(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "Use PUT to upload, or GET to check progress",
                    );
                }
                handle_upload(&transfers, &grant, &headers, body).await
            }
        }
    }
}

async fn serve_download(grant: &Grant, head_only: bool, req_headers: &HeaderMap) -> Response {
    // Open via parent dirfd + O_NOFOLLOW and verify pinned (dev, ino) identity to prevent TOCTOU swaps.
    let target = grant.target.clone();
    let std_file = match tokio::task::spawn_blocking(move || open_existing_regular_nofollow(&target)).await {
        Ok(Ok(f)) => f,
        _ => return json_error(StatusCode::NOT_FOUND, "Source file no longer exists"),
    };
    let mut file = tokio::fs::File::from_std(std_file);
    let Ok(meta) = file.metadata().await else {
        return json_error(StatusCode::NOT_FOUND, "Cannot stat source file");
    };
    if !meta.is_file() {
        return json_error(StatusCode::NOT_FOUND, "Source file no longer exists");
    }
    if let Some((exp_dev, exp_ino)) = grant.expected_identity {
        if meta.dev() != exp_dev || meta.ino() != exp_ino {
            return json_error(
                StatusCode::CONFLICT,
                "Source file changed since transfer link was issued; request a new link",
            );
        }
    }
    let total = meta.len();
    let etag = format!("\"{:x}-{:x}-{:x}\"", meta.ino(), total, meta.mtime());

    let mut resp_headers = security_headers();
    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(ev) = HeaderValue::from_str(&etag) {
        resp_headers.insert(header::ETAG, ev);
    }
    if let Ok(ct) = HeaderValue::from_str(&grant.mime_type) {
        resp_headers.insert(header::CONTENT_TYPE, ct);
    }
    let filename = grant
        .target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .replace('"', "");
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp_headers.insert(header::CONTENT_DISPOSITION, cd);
    }

    // Honor RFC 9110 If-Range: only serve 206 if If-Range is absent or matches ETag.
    let if_range_ok = match req_headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        None => true,
        Some(val) => val.trim() == etag,
    };

    let (status, start, len) = if if_range_ok {
        if let Some(range_val) = req_headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
        {
            match parse_byte_range(range_val, total) {
                Some((s, e)) => {
                    let len = e - s + 1;
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes {s}-{e}/{total}")) {
                        resp_headers.insert(header::CONTENT_RANGE, cr);
                    }
                    (StatusCode::PARTIAL_CONTENT, s, len)
                }
                None => {
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total}")) {
                        resp_headers.insert(header::CONTENT_RANGE, cr);
                    }
                    return (StatusCode::RANGE_NOT_SATISFIABLE, resp_headers).into_response();
                }
            }
        } else {
            (StatusCode::OK, 0, total)
        }
    } else {
        (StatusCode::OK, 0, total)
    };

    resp_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    if head_only {
        return (status, resp_headers, Body::empty()).into_response();
    }

    if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Cannot seek source file");
    }
    let stream = ReaderStream::with_capacity(file.take(len), 256 * 1024);
    (status, resp_headers, Body::from_stream(stream)).into_response()
}

fn parse_byte_range(header: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header.strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    if start <= end && start < total {
        Some((start, end))
    } else {
        None
    }
}

fn try_publish_upload(grant: &Grant, st: &mut UploadState) -> Result<(), (StatusCode, &'static str)> {
    let Some(partial_path) = st.partial.clone() else {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "Missing partial upload file"));
    };
    if let Ok(meta) = fs::symlink_metadata(&grant.target) {
        if meta.file_type().is_symlink() {
            return Err((StatusCode::CONFLICT, "Destination path changed"));
        }
    }
    if grant.overwrite {
        fs::rename(&partial_path, &grant.target).map_err(|_| {
            (
                StatusCode::INSUFFICIENT_STORAGE,
                "Cannot save upload; check free disk space and destination permissions",
            )
        })?;
    } else {
        fs::hard_link(&partial_path, &grant.target).map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                (
                    StatusCode::CONFLICT,
                    "Destination now exists; request a new slot with overwrite=true",
                )
            } else {
                (
                    StatusCode::INSUFFICIENT_STORAGE,
                    "Cannot save upload; check free disk space and destination permissions",
                )
            }
        })?;
        // Hard-link succeeded; target is published even if unlinking the temp path fails.
        let _ = fs::remove_file(&partial_path);
    }
    st.partial = None;
    st.complete = true;
    Ok(())
}

async fn handle_upload(
    transfers: &Transfers,
    grant: &Grant,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let Ok(mut st) = grant.state.try_lock() else {
        return json_error(
            StatusCode::CONFLICT,
            "Another chunk is being received; retry after checking progress",
        );
    };
    if st.complete {
        return json_error(
            StatusCode::CONFLICT,
            "Upload already completed; request a new slot to upload again",
        );
    }

    // If all bytes were already received but publish previously failed, allow empty PUT to retry publish.
    if st.received == grant.size && grant.size > 0 {
        if let Err((status, msg)) = try_publish_upload(grant, &mut st) {
            return json_error(status, msg);
        }
        let payload = json!({
            "path": display_path(&grant.target, &transfers.root),
            "size_bytes": grant.size,
            "bytes_received": st.received,
            "complete": st.complete,
        });
        return (StatusCode::OK, security_headers(), Json(payload)).into_response();
    }

    let start = st.received;
    let expected = if let Some(cr) = headers
        .get(header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        let Some((given_start, end, total)) = parse_content_range(cr) else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Use Content-Range: bytes START-END/TOTAL",
            );
        };
        if given_start != start || total != grant.size || !(start <= end && end < total) {
            return json_error(
                StatusCode::CONFLICT,
                "Range/total mismatch; GET this URL to check bytes_received",
            );
        }
        end - start + 1
    } else {
        if start > 0 {
            return json_error(
                StatusCode::CONFLICT,
                "Use Content-Range to resume a partial upload",
            );
        }
        grant.size
    };

    if expected > CHUNK_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("Split the upload into requests of at most {CHUNK_BYTES} bytes"),
        );
    }
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        if cl != expected.to_string() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Content-Length does not match the requested range/size",
            );
        }
    }

    if st.partial.is_none() {
        let Some(parent) = grant.target.parent() else {
            return json_error(StatusCode::BAD_REQUEST, "Invalid destination parent");
        };
        let partial_path = parent.join(format!(
            ".tetherd-upload-{}.part",
            uuid::Uuid::new_v4().simple()
        ));
        if fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial_path)
            .is_err()
        {
            return json_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "Cannot save upload; check free disk space and destination permissions",
            );
        }
        st.partial = Some(partial_path);
    }

    let partial_path = st.partial.clone().unwrap();
    let mut file = match OpenOptions::new().write(true).open(&partial_path).await {
        Ok(f) => f,
        Err(_) => {
            return json_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "Cannot open partial upload file",
            )
        }
    };
    if file.seek(SeekFrom::Start(start)).await.is_err() {
        return json_error(StatusCode::INSUFFICIENT_STORAGE, "Cannot seek partial file");
    }

    let mut stream = body.into_data_stream();
    let mut count: u64 = 0;
    let write_res = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(chunk) = stream.next().await {
            let data = chunk.map_err(|_| "Stream interrupted".to_string())?;
            count += data.len() as u64;
            if count > expected {
                return Err("Body exceeds the declared chunk size".to_string());
            }
            file.write_all(&data)
                .await
                .map_err(|_| "Cannot write upload chunk".to_string())?;
        }
        if count != expected {
            return Err("Incomplete chunk; resend this range".to_string());
        }
        file.flush()
            .await
            .map_err(|_| "Cannot flush chunk".to_string())?;
        Ok(())
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => {
            let _ = file.set_len(start).await;
            return json_error(StatusCode::BAD_REQUEST, &msg);
        }
        Err(_) => {
            let _ = file.set_len(start).await;
            return json_error(
                StatusCode::BAD_REQUEST,
                "Upload timed out; GET progress and retry",
            );
        }
    }
    drop(file);

    st.received += count;
    if st.received == grant.size {
        if let Err((status, msg)) = try_publish_upload(grant, &mut st) {
            return json_error(status, msg);
        }
    }

    let payload = json!({
        "path": display_path(&grant.target, &transfers.root),
        "size_bytes": grant.size,
        "bytes_received": st.received,
        "complete": st.complete,
    });
    (StatusCode::OK, security_headers(), Json(payload)).into_response()
}

fn parse_content_range(val: &str) -> Option<(u64, u64, u64)> {
    let rest = val.strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    Some((
        start_s.parse().ok()?,
        end_s.parse().ok()?,
        total_part.parse().ok()?,
    ))
}
