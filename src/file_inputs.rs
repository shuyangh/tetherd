use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lopdf::{Document, Object, ObjectId};
use serde_json::{json, Map, Value};
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::media::{media_info, run_bounded_cmd, save_normalized_png};
use crate::paths::display_path;
use crate::permissions::{PermMode, PermissionPolicy};
use crate::transfers::{TransferMode, Transfers};

const MAX_PDF_PARSE_BYTES: u64 = 100 * 1024 * 1024;
const INHERITABLE_PAGE_KEYS: &[&[u8]] = &[b"Resources", b"MediaBox", b"CropBox", b"Rotate"];

/// Shared RAII handle for a single staged file. Cloning this handle into `spawn_blocking`
/// guarantees the file is not deleted while a blocking worker is still writing to it,
/// and is immediately removed as soon as the worker finishes if the outer future was cancelled.
struct StagedFileHandle {
    transfers: Arc<Transfers>,
    path: PathBuf,
    disarmed: AtomicBool,
}

impl Drop for StagedFileHandle {
    fn drop(&mut self) {
        if !self.disarmed.load(Ordering::Acquire) {
            self.transfers.unstage_now(&self.path);
        }
    }
}

/// RAII drop guard so pinned staged files are always cleaned up even if the async request is cancelled.
struct StagedGuard {
    transfers: Arc<Transfers>,
    handles: Vec<Arc<StagedFileHandle>>,
}

impl StagedGuard {
    fn new(transfers: Arc<Transfers>) -> Self {
        Self {
            transfers,
            handles: Vec::new(),
        }
    }

    fn push(&mut self, path: PathBuf) -> Arc<StagedFileHandle> {
        let handle = Arc::new(StagedFileHandle {
            transfers: Arc::clone(&self.transfers),
            path,
            disarmed: AtomicBool::new(false),
        });
        self.handles.push(Arc::clone(&handle));
        handle
    }

    fn disarm_and_expire(&mut self, expires_seconds: u64) {
        for h in &self.handles {
            h.disarmed.store(true, Ordering::Release);
            self.transfers.set_staged_expiry(&h.path, expires_seconds);
        }
    }
}

pub struct FileInfo {
    pub mime_type: String,
    pub mime_parameters: Map<String, Value>,
    pub kind: String,
    pub size_bytes: u64,
}

fn alias_mime(m: &str) -> &str {
    match m {
        "audio/x-wav" => "audio/wav",
        "audio/x-aiff" => "audio/aiff",
        "audio/x-m4a" => "audio/m4a",
        "video/x-msvideo" => "video/avi",
        "video/x-ms-wmv" => "video/wmv",
        "application/rtf" => "text/rtf",
        "application/xml" => "text/xml",
        "application/javascript" => "text/javascript",
        "audio/x-hx-aac-adts" => "audio/aac",
        "audio/x-flac" => "audio/flac",
        "image/x-ms-bmp" => "image/bmp",
        other => other,
    }
}

fn ext_mime(ext: &str) -> Option<&'static str> {
    match ext {
        "m4a" => Some("audio/m4a"),
        "opus" => Some("audio/opus"),
        "l16" => Some("audio/l16"),
        "alaw" => Some("audio/alaw"),
        "mulaw" => Some("audio/mulaw"),
        "aif" | "aiff" => Some("audio/aiff"),
        "wmv" => Some("video/wmv"),
        "flv" => Some("video/x-flv"),
        "3gp" => Some("video/3gpp"),
        "rtf" => Some("text/rtf"),
        "md" => Some("text/plain"),
        "ogg" => Some("audio/ogg"),
        "mpg" => Some("video/mpg"),
        "mpeg" => Some("video/mpeg"),
        "mov" => Some("video/quicktime"),
        "avi" => Some("video/avi"),
        _ => None,
    }
}

fn raw_audio_format(mime: &str) -> Option<&'static str> {
    match mime {
        "audio/l16" => Some("s16be"),
        "audio/alaw" => Some("alaw"),
        "audio/mulaw" => Some("mulaw"),
        _ => None,
    }
}

pub fn canonical_mime(value: &str) -> Result<(String, Map<String, Value>), String> {
    if value.is_empty() {
        return Ok((String::new(), Map::new()));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err("MIME type must not contain line breaks".into());
    }
    let mut parts = value.split(';');
    let main = parts.next().unwrap_or("").trim().to_lowercase();
    let valid_token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    let Some((t, sub)) = main.split_once('/') else {
        return Err(
            "Supply a MIME type such as audio/flac or audio/l16;rate=16000;channels=1".into(),
        );
    };
    if !valid_token(t) || !valid_token(sub) {
        return Err(
            "Supply a MIME type such as audio/flac or audio/l16;rate=16000;channels=1".into(),
        );
    }
    let mut params = Map::new();
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            params.insert(k.trim().to_lowercase(), json!(v.trim().trim_matches('"')));
        }
    }
    Ok((alias_mime(&main).to_string(), params))
}

pub async fn identify(path: &Path, override_mime: &str, policy: Option<&PermissionPolicy>) -> Result<FileInfo, String> {
    if !path.is_file() {
        return Err("Choose an existing regular file".into());
    }
    let (mut mime, params) = canonical_mime(override_mime)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    if mime.is_empty() {
        if let Some(m) = ext_mime(&ext) {
            mime = m.to_string();
        } else {
            let detected = Command::new("file")
                .args(["--brief", "--mime-type", "--"])
                .arg(path)
                .stdin(Stdio::null())
                .output()
                .await
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_lowercase())
                .unwrap_or_else(|| "application/octet-stream".into());
            let guessed = mime_guess::from_path(path).first_raw();
            let chosen = if matches!(detected.as_str(), "text/plain" | "application/octet-stream") {
                guessed.unwrap_or(&detected)
            } else {
                &detected
            };
            mime = alias_mime(chosen).to_string();
        }
        if mime == "video/webm" {
            if let Ok(probe) = media_info(
                path,
                path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                policy,
            )
            .await
            {
                if let Some(streams) = probe.get("streams").and_then(|s| s.as_array()) {
                    if !streams.is_empty()
                        && streams
                            .iter()
                            .all(|s| s.get("codec_type").and_then(|c| c.as_str()) != Some("video"))
                    {
                        mime = "audio/webm".into();
                    }
                }
            }
        }
    }

    let top = mime.split('/').next().unwrap_or("");
    let kind = if mime == "application/pdf" {
        "pdf"
    } else if mime == "application/json" || top == "text" {
        "text"
    } else if mime.starts_with("application/vnd.")
        || matches!(
            ext.as_str(),
            "doc" | "docx" | "ppt" | "pptx" | "xls" | "xlsx" | "odt" | "odp" | "ods"
        )
    {
        "document"
    } else if matches!(top, "image" | "audio" | "video") {
        top
    } else {
        "file"
    }
    .to_string();

    let size_bytes = fs::metadata(path)
        .map_err(|e| format!("Cannot stat file: {e}"))?
        .len();
    Ok(FileInfo {
        mime_type: mime,
        mime_parameters: params,
        kind,
        size_bytes,
    })
}

fn parse_pages(selection: &str, total: usize) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in selection.split(',') {
        let trimmed = item.trim();
        let (first, last) = if let Some((a, b)) = trimmed.split_once('-') {
            let f: usize = a
                .trim()
                .parse()
                .map_err(|_| "pages uses 1-based inclusive ranges, for example '1-3,7'")?;
            let l: usize = b
                .trim()
                .parse()
                .map_err(|_| "pages uses 1-based inclusive ranges, for example '1-3,7'")?;
            (f, l)
        } else {
            let f: usize = trimmed
                .parse()
                .map_err(|_| "pages uses 1-based inclusive ranges, for example '1-3,7'")?;
            (f, f)
        };
        if !(1 <= first && first <= last && last <= total) {
            return Err(format!("Page range must be within 1..{total}"));
        }
        if out.len() + (last - first + 1) > 1000 {
            return Err("Select at most 1000 PDF pages per prepared file".into());
        }
        for p in first..=last {
            let p32 = p as u32;
            if !seen.insert(p32) {
                return Err(format!("Duplicate page number {p32} in pages selection"));
            }
            out.push(p32);
        }
    }
    Ok(out)
}

fn check_no_parent_cycles(doc: &Document, page_ids: &[ObjectId]) -> Result<(), String> {
    for &start in page_ids {
        let mut cur = start;
        let mut visited = HashSet::new();
        while visited.insert(cur) {
            let Ok(Object::Dictionary(dict)) = doc.get_object(cur) else {
                break;
            };
            match dict.get(b"Parent") {
                Ok(Object::Reference(parent_id)) => cur = *parent_id,
                _ => break,
            }
            if visited.len() > 256 {
                return Err("PDF page tree is too deep or cyclic".into());
            }
        }
        if let Ok(Object::Dictionary(dict)) = doc.get_object(cur) {
            if let Ok(Object::Reference(parent_id)) = dict.get(b"Parent") {
                if visited.contains(parent_id) {
                    return Err("PDF page tree contains a cycle".into());
                }
            }
        }
    }
    Ok(())
}

fn resolve_inherited_page_attrs(doc: &Document, page_id: ObjectId) -> Vec<(&'static [u8], Object)> {
    let mut found = Vec::new();
    for &key in INHERITABLE_PAGE_KEYS {
        let mut cur = page_id;
        let mut depth = 0;
        while depth < 256 {
            depth += 1;
            let Ok(Object::Dictionary(dict)) = doc.get_object(cur) else {
                break;
            };
            if let Ok(val) = dict.get(key) {
                if cur != page_id {
                    found.push((key, val.clone()));
                }
                break;
            }
            match dict.get(b"Parent") {
                Ok(Object::Reference(parent_id)) => cur = *parent_id,
                _ => break,
            }
        }
    }
    found
}

fn count_pdf_pages(source: &Path) -> Result<usize, String> {
    if fs::metadata(source).map(|m| m.len()).unwrap_or(0) > MAX_PDF_PARSE_BYTES {
        return Err("PDF exceeds 100 MB parsing limit".into());
    }
    let doc = Document::load(source)
        .map_err(|_| "Cannot decode this PDF; check that it is complete and valid".to_string())?;
    if doc.is_encrypted() {
        return Err("PDF requires a password; provide a decrypted copy".into());
    }
    Ok(doc.get_pages().len())
}

fn select_pdf_pages(
    source: &Path,
    pages_spec: &str,
    output: &Path,
) -> Result<(usize, Vec<u32>), String> {
    if fs::metadata(source).map(|m| m.len()).unwrap_or(0) > MAX_PDF_PARSE_BYTES {
        return Err("PDF exceeds 100 MB parsing limit".into());
    }
    let mut doc = Document::load(source)
        .map_err(|_| "Cannot decode this PDF; check that it is complete and valid".to_string())?;
    if doc.is_encrypted() {
        return Err("PDF requires a password; provide a decrypted copy".into());
    }
    let page_map = doc.get_pages();
    let total = page_map.len();
    let chosen = parse_pages(pages_spec, total)?;

    let all_ids: Vec<ObjectId> = page_map.values().copied().collect();
    check_no_parent_cycles(&doc, &all_ids)?;

    let root_pages_id = match doc.catalog().and_then(|c| c.get(b"Pages")) {
        Ok(Object::Reference(id)) => *id,
        _ => return Err("PDF has no valid /Pages root".into()),
    };

    let mut kept_ids = Vec::with_capacity(chosen.len());
    for p in &chosen {
        let pid = *page_map
            .get(p)
            .ok_or_else(|| format!("Page {p} missing from page map"))?;
        let inherited = resolve_inherited_page_attrs(&doc, pid);
        if let Ok(Object::Dictionary(page_dict)) = doc.get_object_mut(pid) {
            for (k, v) in inherited {
                page_dict.set(k, v);
            }
            page_dict.set("Parent", Object::Reference(root_pages_id));
        }
        kept_ids.push(pid);
    }

    let ordered_refs: Vec<Object> = kept_ids.into_iter().map(Object::Reference).collect();
    if let Ok(Object::Dictionary(root_dict)) = doc.get_object_mut(root_pages_id) {
        root_dict.set("Count", Object::Integer(ordered_refs.len() as i64));
        root_dict.set("Kids", Object::Array(ordered_refs));
    }
    doc.prune_objects();
    doc.save(output)
        .map_err(|e| format!("Cannot save selected PDF pages: {e}"))?;
    Ok((total, chosen))
}

pub struct PrepareRequest {
    pub path: PathBuf,
    pub mime_type: String,
    pub pages: String,
    pub start_seconds: f64,
    pub end_seconds: f64,
    pub fps: f64,
    pub max_dimension: u32,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub normalize: bool,
    pub expires_seconds: u64,
}

pub struct FileInputs {
    root: PathBuf,
    transfers: Arc<Transfers>,
    conversion_sem: Arc<Semaphore>,
    permissions: PermissionPolicy,
}

impl FileInputs {
    pub fn new(
        root: PathBuf,
        transfers: Arc<Transfers>,
        max_conversions: usize,
        permissions: PermissionPolicy,
    ) -> Self {
        Self {
            root,
            transfers,
            conversion_sem: Arc::new(Semaphore::new(max_conversions.max(1))),
            permissions,
        }
    }

    pub async fn prepare(&self, req: PrepareRequest) -> Result<Value, String> {
        if !(60..=3600).contains(&req.expires_seconds) {
            return Err("expires_seconds must be 60..3600".into());
        }
        let info = identify(&req.path, &req.mime_type, Some(&self.permissions)).await?;
        let mime = info.mime_type.as_str();
        let kind = info.kind.as_str();
        let normalize = req.normalize || mime == "audio/aiff";

        if !req.start_seconds.is_finite() || !req.end_seconds.is_finite() || !req.fps.is_finite() {
            return Err("Time and fps values must be finite".into());
        }
        if req.start_seconds < 0.0
            || (req.end_seconds != -1.0 && req.end_seconds <= req.start_seconds)
        {
            return Err(
                "start_seconds >= 0; end_seconds is -1 (end of file) or greater than start_seconds"
                    .into(),
            );
        }
        if !(0.0..=60.0).contains(&req.fps)
            || (req.max_dimension != 0 && !(64..=4096).contains(&req.max_dimension))
        {
            return Err("fps must be 0..60; max_dimension is 0 (unchanged) or 64..4096".into());
        }
        if !req.pages.is_empty() && kind != "pdf" {
            return Err("pages is available for PDF files".into());
        }
        if (req.start_seconds > 0.0 || req.end_seconds != -1.0)
            && !matches!(kind, "audio" | "video")
        {
            return Err("Time ranges are available for audio/video files".into());
        }
        if req.fps > 0.0 && kind != "video" {
            return Err("fps is available for video files".into());
        }
        if req.max_dimension != 0 && !matches!(kind, "image" | "video") {
            return Err("max_dimension is available for images/video".into());
        }
        if (req.sample_rate_hz != 0 || req.channels != 0) && raw_audio_format(mime).is_none() {
            return Err(
                "sample_rate_hz/channels describe raw audio only; use MIME audio/l16, audio/alaw or audio/mulaw"
                    .into(),
            );
        }

        let mut prepared = req.path.clone();
        let mut transforms: Vec<Value> = Vec::new();
        let mut guard = StagedGuard::new(Arc::clone(&self.transfers));
        let mut pdf_total_pages: Option<usize> = None;
        let mut pdf_selected_count: Option<usize> = None;
        let mut media_duration: Option<f64> = None;

        match kind {
            "pdf" => {
                let permit = self
                    .conversion_sem
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| "Conversion semaphore closed".to_string())?;
                if req.pages.is_empty() {
                    let src = req.path.clone();
                    let total = tokio::task::spawn_blocking(move || {
                        let _p = permit;
                        count_pdf_pages(&src)
                    })
                    .await
                    .map_err(|e| format!("PDF task failed: {e}"))??;
                    pdf_total_pages = Some(total);
                } else {
                    let staged = self.transfers.stage_pinned(".pdf")?;
                    let staged_hold = guard.push(staged.clone());
                    let src = req.path.clone();
                    let pages_spec = req.pages.clone();
                    let dst = staged.clone();
                    let (total, chosen) = tokio::task::spawn_blocking(move || {
                        let _p = permit;
                        let _hold = staged_hold;
                        select_pdf_pages(&src, &pages_spec, &dst)
                    })
                    .await
                    .map_err(|e| format!("PDF task failed: {e}"))??;
                    pdf_total_pages = Some(total);
                    pdf_selected_count = Some(chosen.len());
                    prepared = staged;
                    transforms.push(json!({
                        "operation": "select_pdf_pages",
                        "source_pages": chosen,
                    }));
                }
            }
            "image" if normalize || req.max_dimension > 0 => {
                let permit = self
                    .conversion_sem
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| "Conversion semaphore closed".to_string())?;
                let staged = self.transfers.stage_pinned(".png")?;
                let staged_hold = guard.push(staged.clone());
                let src = req.path.clone();
                let dst = staged.clone();
                let max_dim = req.max_dimension;
                tokio::task::spawn_blocking(move || {
                    let _p = permit;
                    let _hold = staged_hold;
                    save_normalized_png(&src, &dst, max_dim)
                })
                .await
                .map_err(|e| format!("Image task failed: {e}"))??;
                prepared = staged;
                let mut t = json!({ "operation": "image_to_png" });
                if max_dim > 0 {
                    t.as_object_mut()
                        .unwrap()
                        .insert("max_dimension".into(), json!(max_dim));
                }
                transforms.push(t);
            }
            "audio" | "video" => {
                let raw_fmt = raw_audio_format(mime);
                let mut raw_args: Vec<String> = Vec::new();
                let mut rate = 0u32;
                let mut ch = 0u32;
                let duration = if let Some(fmt) = raw_fmt {
                    rate = if req.sample_rate_hz > 0 {
                        req.sample_rate_hz
                    } else {
                        info.mime_parameters
                            .get("rate")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0)
                    };
                    ch = if req.channels > 0 {
                        req.channels
                    } else {
                        info.mime_parameters
                            .get("channels")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0)
                    };
                    if !(8000..=192000).contains(&rate) || !(1..=8).contains(&ch) {
                        return Err(
                            "Raw audio requires sample_rate_hz=8000..192000 and channels=1..8; never guess them"
                                .into(),
                        );
                    }
                    let block = (if mime == "audio/l16" { 2u64 } else { 1u64 }) * ch as u64;
                    if info.size_bytes % block != 0 {
                        return Err(
                            "Raw audio byte count does not align with the sample/channel frame size"
                                .into(),
                        );
                    }
                    raw_args = vec![
                        "-f".into(),
                        fmt.into(),
                        "-ar".into(),
                        rate.to_string(),
                        "-ac".into(),
                        ch.to_string(),
                    ];
                    info.size_bytes as f64 / (block as f64 * rate as f64)
                } else {
                    let probe =
                        media_info(&req.path, &display_path(&req.path, &self.root), Some(&self.permissions)).await?;
                    probe
                        .get("format")
                        .and_then(|f| f.get("duration"))
                        .and_then(|d| d.as_str())
                        .and_then(|s| s.parse::<f64>().ok())
                        .unwrap_or(0.0)
                };
                media_duration = if duration > 0.0 { Some(duration) } else { None };
                if duration > 0.0 && req.start_seconds >= duration {
                    return Err(format!(
                        "start_seconds must be before the media ends ({duration}s)"
                    ));
                }

                let needs_conv = raw_fmt.is_some()
                    || normalize
                    || req.start_seconds > 0.0
                    || req.end_seconds != -1.0
                    || req.fps > 0.0
                    || req.max_dimension > 0;
                if needs_conv {
                    let _permit = self
                        .conversion_sem
                        .acquire()
                        .await
                        .map_err(|_| "Conversion semaphore closed".to_string())?;
                    let suffix = if kind == "video" { ".mp4" } else { ".wav" };
                    let staged = self.transfers.stage_pinned(suffix)?;
                    let _staged_hold = guard.push(staged.clone());

                    let mut args = raw_args;
                    args.push("-i".into());
                    args.push(req.path.to_string_lossy().into_owned());
                    if req.start_seconds > 0.0 {
                        args.push("-ss".into());
                        args.push(req.start_seconds.to_string());
                    }
                    if req.end_seconds != -1.0 {
                        args.push("-t".into());
                        args.push((req.end_seconds - req.start_seconds).to_string());
                    }
                    if kind == "video" {
                        args.extend(
                            [
                                "-map", "0:v:0", "-map", "0:a?", "-c:v", "libx264", "-preset",
                                "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", "-c:a", "aac",
                                "-movflags", "+faststart",
                            ]
                            .into_iter()
                            .map(String::from),
                        );
                        let mut filters = Vec::new();
                        if req.fps > 0.0 {
                            filters.push(format!("fps={}", req.fps));
                        }
                        if req.max_dimension > 0 {
                            filters.push(format!(
                                "scale={}:{}:force_original_aspect_ratio=decrease:force_divisible_by=2",
                                req.max_dimension, req.max_dimension
                            ));
                        } else {
                            filters.push("scale=trunc(iw/2)*2:trunc(ih/2)*2".into());
                        }
                        args.push("-vf".into());
                        args.push(filters.join(","));
                    } else {
                        args.extend(
                            ["-map", "0:a:0", "-c:a", "pcm_s16le"]
                                .into_iter()
                                .map(String::from),
                        );
                    }
                    run_ffmpeg(&args, &req.path, &staged, &self.permissions).await?;
                    prepared = staged;

                    let mut t = json!({
                        "operation": if kind == "video" { "prepare_video" } else { "prepare_audio" }
                    });
                    let m = t.as_object_mut().unwrap();
                    if req.start_seconds > 0.0 || req.end_seconds != -1.0 {
                        m.insert("source_start_seconds".into(), json!(req.start_seconds));
                        let end_val = if duration > 0.0 {
                            json!(if req.end_seconds == -1.0 {
                                duration
                            } else {
                                duration.min(req.end_seconds)
                            })
                        } else if req.end_seconds == -1.0 {
                            Value::Null
                        } else {
                            json!(req.end_seconds)
                        };
                        m.insert("source_end_seconds".into(), end_val);
                    }
                    if req.fps > 0.0 {
                        m.insert("fps".into(), json!(req.fps));
                    }
                    if req.max_dimension > 0 {
                        m.insert("max_dimension".into(), json!(req.max_dimension));
                    }
                    if raw_fmt.is_some() {
                        m.insert("raw_audio_wrapped".into(), json!(true));
                        m.insert("sample_rate_hz".into(), json!(rate));
                        m.insert("channels".into(), json!(ch));
                    }
                    if kind == "video" {
                        m.insert("audio_preserved".into(), json!(true));
                    }
                    transforms.push(t);
                }
            }
            _ if normalize => {
                return Err(
                    "Normalization is available for image/audio/video; other files are passed through as originals"
                        .into(),
                );
            }
            _ => {}
        }

        let final_mime = if transforms.is_empty() {
            mime
        } else {
            match kind {
                "pdf" => "application/pdf",
                "image" => "image/png",
                "video" => "video/mp4",
                _ => "audio/wav",
            }
        };

        let mut result = self.transfers.prepare(
            prepared.clone(),
            TransferMode::Download,
            req.expires_seconds,
            0,
            false,
            final_mime,
            "",
        )?;

        guard.disarm_and_expire(req.expires_seconds);

        let map = result.as_object_mut().unwrap();
        map.insert("path".into(), json!(display_path(&req.path, &self.root)));
        map.insert("transformations".into(), json!(transforms));

        if !transforms.is_empty() {
            map.insert("source_size_bytes".into(), json!(info.size_bytes));
            if mime != final_mime {
                map.insert("source_mime_type".into(), json!(mime));
            }
        }
        if let Some(total) = pdf_total_pages {
            map.insert(
                "page_count".into(),
                json!(pdf_selected_count.unwrap_or(total)),
            );
            if pdf_selected_count.is_some() {
                map.insert("source_page_count".into(), json!(total));
            }
        }
        if let Some(dur) = media_duration {
            let stop = if req.end_seconds == -1.0 {
                dur
            } else {
                dur.min(req.end_seconds)
            };
            map.insert("duration_seconds".into(), json!(stop - req.start_seconds));
            if req.start_seconds > 0.0 || req.end_seconds != -1.0 {
                map.insert("source_duration_seconds".into(), json!(dur));
            }
        }
        if kind != "text" {
            if let Ok(meta) = fs::metadata(&prepared) {
                if meta.len() >= 100_000_000 {
                    map.insert(
                        "needs_split".into(),
                        json!({
                            "max_bytes": 100_000_000,
                            "use": if kind == "pdf" { "pages" } else { "time range or resize" },
                        }),
                    );
                }
            }
        }
        if kind == "text" {
            if let Ok(file) = fs::File::open(&req.path) {
                let mut sample = Vec::new();
                if file.take(80_004).read_to_end(&mut sample).is_ok() {
                    let text = String::from_utf8(sample.clone()).ok();
                    let truncated = sample.len() > 80_000
                        || text
                            .as_ref()
                            .map(|t| t.chars().count() > 20_000)
                            .unwrap_or(false);
                    let preview = text.map(|t| t.chars().take(20_000).collect::<String>());
                    map.insert(
                        "text_preview".into(),
                        json!({
                            "encoding": "utf-8",
                            "text": preview,
                            "truncated": truncated,
                        }),
                    );
                }
            }
        }

        Ok(result)
    }
}

async fn run_ffmpeg(
    args: &[String],
    input: &Path,
    output: &Path,
    policy: &PermissionPolicy,
) -> Result<(), String> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-nostdin",
        "-v",
        "error",
        "-y",
        "-protocol_whitelist",
        "file,pipe",
    ])
    .args(args)
    .arg(output);

    // Grant access only to the validated input file and the single pre-created output file.
    let extra = vec![
        (
            input.to_path_buf(),
            PermMode { read: true, write: false, exec: false },
        ),
        (
            output.to_path_buf(),
            PermMode { read: true, write: true, exec: false },
        ),
    ];
    let ll = policy.prepare_landlock(&extra)?;
    let (ok, _, stderr) = run_bounded_cmd(&mut cmd, Duration::from_secs(120), 1024, 32 * 1024, ll)
        .await
        .map_err(|e| match e.as_str() {
            "NOT_FOUND" => "Install ffmpeg to prepare this media".to_string(),
            "TIMEOUT" => {
                "Media preparation exceeded 120 seconds; choose a shorter time range".to_string()
            }
            other => other.to_string(),
        })?;

    if !ok {
        let stderr_str = String::from_utf8_lossy(&stderr);
        let tail: String = stderr_str
            .chars()
            .rev()
            .take(600)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(format!("Cannot prepare media: {tail}"));
    }
    if fs::metadata(output).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err("Prepared media is empty; check time range and source file".into());
    }
    Ok(())
}
