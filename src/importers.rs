use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::file_inputs::{canonical_mime, identify};

const MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const MAX_INLINE_BYTES: usize = 1024 * 1024;

/// RAII cleanup guard for temporary partial import files so async cancellation or early returns
/// never leave orphaned `.tetherd-import-*` files behind.
struct PartialFileGuard {
    path: Option<PathBuf>,
}

impl PartialFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().unwrap()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PartialFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn publish_file(partial: &Path, target: &Path, overwrite: bool) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err("Destination changed; choose a file path without symlinks".into());
        }
    }
    if overwrite {
        fs::rename(partial, target).map_err(|e| format!("Cannot publish file: {e}"))
    } else {
        fs::hard_link(partial, target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "File exists; use overwrite=true".into()
            } else {
                format!("Cannot publish file: {e}")
            }
        })?;
        let _ = fs::remove_file(partial);
        Ok(())
    }
}

pub async fn import_url(raw_url: &str, target: &Path, overwrite: bool) -> Result<Value, String> {
    let parsed = Url::parse(raw_url).map_err(|_| {
        "Use a public/signed HTTPS URL, or gs://bucket/object for a public GCS object".to_string()
    })?;

    let final_url = if parsed.scheme() == "gs" {
        let bucket = parsed.host_str().unwrap_or("");
        let path = parsed.path().trim_start_matches('/');
        if bucket.is_empty()
            || path.is_empty()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(
                "Use gs://bucket/object for a public GCS object, or an HTTPS signed URL for a private object"
                    .into(),
            );
        }
        format!("https://storage.googleapis.com/{bucket}/{path}")
    } else if parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
    {
        raw_url.to_string()
    } else {
        return Err(
            "Use a public/signed HTTPS URL, or gs://bucket/object for a public GCS object".into(),
        );
    };

    if target.exists() && !overwrite {
        return Err("File exists; use overwrite=true to replace it".into());
    }
    let Some(parent) = target.parent() else {
        return Err("Parent directory must exist".into());
    };
    if !parent.is_dir() {
        return Err("Parent directory must exist".into());
    }

    // Enforce HTTPS on every request and every redirect hop before sending.
    let client = reqwest::Client::builder()
        .user_agent("tetherd/0.3")
        .https_only(true)
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client.get(&final_url).send().await.map_err(|e| {
        if e.is_redirect() || e.to_string().contains("https") {
            "The source redirected outside HTTPS or failed TLS".to_string()
        } else {
            "Cannot reach source URL; check connectivity and link expiry".to_string()
        }
    })?;

    if !resp.status().is_success() {
        return Err(format!(
            "Source returned HTTP {}; use a valid public or signed URL",
            resp.status().as_u16()
        ));
    }

    let expected = resp.content_length();
    if let Some(exp) = expected {
        if exp > MAX_BYTES {
            return Err("URL import is limited to 10 GiB per file".into());
        }
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_lowercase())
        .unwrap_or_else(|| "application/octet-stream".into());

    let mut partial_guard = PartialFileGuard::new(
        parent.join(format!(".tetherd-import-{}", uuid::Uuid::new_v4().simple())),
    );
    let mut out = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(partial_guard.path())
        .await
        .map_err(|e| format!("Cannot create temporary file: {e}"))?;
    let mut stream = resp.bytes_stream();
    let mut count: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let data =
            chunk.map_err(|_| "Download interrupted; destination was not changed".to_string())?;
        count += data.len() as u64;
        if count > MAX_BYTES {
            return Err("URL import is limited to 10 GiB per file".into());
        }
        out.write_all(&data)
            .await
            .map_err(|e| format!("Write error: {e}"))?;
    }
    out.flush()
        .await
        .map_err(|e| format!("Flush error: {e}"))?;
    drop(out);
    if let Some(exp) = expected {
        if count != exp {
            return Err("Download was incomplete; destination was not changed".into());
        }
    }

    publish_file(partial_guard.path(), target, overwrite)?;
    partial_guard.disarm();

    Ok(json!({
        "size_bytes": count,
        "mime_type": content_type,
        "saved": true,
    }))
}

pub async fn import_base64(data: &str, target: &Path, overwrite: bool) -> Result<Value, String> {
    if data.len() > 1_400_000 {
        return Err(
            "Inline data is limited to 1 MiB decoded; use prepare_file_upload for larger files"
                .into(),
        );
    }
    let (mime, parameters, payload_b64) = if let Some(rest) = data.strip_prefix("data:") {
        let Some((header, b64)) = rest.split_once(',') else {
            return Err("Use a base64 string or data:MIME;base64,...".into());
        };
        let Some(raw_mime) = header.strip_suffix(";base64") else {
            return Err("Use a base64 string or data:MIME;base64,...".into());
        };
        let (m, p) = canonical_mime(raw_mime)?;
        (m, p, b64)
    } else {
        (String::new(), serde_json::Map::new(), data)
    };

    let cleaned: String = payload_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .map_err(|_| "Invalid base64 data".to_string())?;
    if decoded.len() > MAX_INLINE_BYTES {
        return Err(
            "Inline data is limited to 1 MiB decoded; use prepare_file_upload for larger files"
                .into(),
        );
    }

    let Some(parent) = target.parent() else {
        return Err("Parent directory must exist".into());
    };
    if !parent.is_dir() {
        return Err("Parent directory must exist".into());
    }
    let mut partial_guard = PartialFileGuard::new(
        parent.join(format!(".tetherd-import-{}", uuid::Uuid::new_v4().simple())),
    );
    fs::write(partial_guard.path(), &decoded)
        .map_err(|e| format!("Cannot write temporary file: {e}"))?;
    publish_file(partial_guard.path(), target, overwrite)?;
    partial_guard.disarm();

    let final_mime = if !mime.is_empty() {
        mime
    } else {
        identify(target, "", None).await?.mime_type
    };
    Ok(json!({
        "size_bytes": decoded.len(),
        "mime_type": final_mime,
        "mime_parameters": parameters,
        "saved": true,
    }))
}
