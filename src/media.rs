use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use base64::Engine;
use image::codecs::gif::GifDecoder;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::imageops::FilterType;
use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageReader, Limits, Rgb, RgbImage};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::permissions::{LandlockPlan, PermMode, PermissionPolicy};

const MAX_IMAGE_DIM: u32 = 16_384;
const MAX_DECODE_ALLOC: u64 = 256 * 1024 * 1024;
const MAX_GIF_FRAMES: usize = 1024;

pub struct EncodedImage {
    pub jpeg_base64: String,
    pub original_size: (u32, u32),
    pub returned_size: (u32, u32),
    pub frame_index: usize,
    pub frame_count: usize,
}

fn strict_limits() -> Limits {
    let mut lim = Limits::default();
    lim.max_image_width = Some(MAX_IMAGE_DIM);
    lim.max_image_height = Some(MAX_IMAGE_DIM);
    lim.max_alloc = Some(MAX_DECODE_ALLOC);
    lim
}

pub fn is_animated_image(path: &Path) -> bool {
    if let Ok(file) = File::open(path) {
        if let Ok(mut dec) = GifDecoder::new(BufReader::new(file)) {
            let _ = dec.set_limits(strict_limits());
            return dec.into_frames().take(2).count() > 1;
        }
    }
    if let Ok(file) = File::open(path) {
        if let Ok(dec) = PngDecoder::new(BufReader::new(file)) {
            if dec.is_apng().unwrap_or(false) {
                return true;
            }
        }
    }
    if let Ok(file) = File::open(path) {
        if let Ok(dec) = WebPDecoder::new(BufReader::new(file)) {
            if dec.has_animation() {
                return true;
            }
        }
    }
    false
}

pub fn decode_and_encode_jpeg(
    path: &Path,
    max_dimension: u32,
    frame_index: usize,
) -> Result<EncodedImage, String> {
    if !(256..=4096).contains(&max_dimension) {
        return Err("max_dimension must be 256..4096".into());
    }
    if frame_index >= MAX_GIF_FRAMES {
        return Err(format!("frame_index must be < {MAX_GIF_FRAMES}"));
    }

    let (mut img, original_size, frame_count) = decode_frame(path, frame_index)?;
    let (w, h) = (img.width(), img.height());
    if w > max_dimension || h > max_dimension {
        img = img.resize(max_dimension, max_dimension, FilterType::Lanczos3);
    }

    // Composite alpha onto white background before JPEG encoding.
    let rgba = img.to_rgba8();
    let (rw, rh) = rgba.dimensions();
    let mut rgb = RgbImage::new(rw, rh);
    for (x, y, px) in rgba.enumerate_pixels() {
        let a = px[3] as u32;
        let inv = 255 - a;
        let r = ((px[0] as u32 * a + 255 * inv) / 255) as u8;
        let g = ((px[1] as u32 * a + 255 * inv) / 255) as u8;
        let b = ((px[2] as u32 * a + 255 * inv) / 255) as u8;
        rgb.put_pixel(x, y, Rgb([r, g, b]));
    }

    let mut out = Vec::new();
    let mut encoder = JpegEncoder::new_with_quality(&mut out, 90);
    encoder
        .encode_image(&rgb)
        .map_err(|e| format!("Cannot encode JPEG: {e}"))?;

    Ok(EncodedImage {
        jpeg_base64: base64::engine::general_purpose::STANDARD.encode(out),
        original_size,
        returned_size: (rw, rh),
        frame_index,
        frame_count,
    })
}

fn decode_frame(path: &Path, frame_index: usize) -> Result<(DynamicImage, (u32, u32), usize), String> {
    // Stream GIF frames one-by-one without buffering the whole animation in RAM,
    // while counting the exact total frame count up to MAX_GIF_FRAMES.
    if let Ok(file) = File::open(path) {
        if let Ok(mut decoder) = GifDecoder::new(BufReader::new(file)) {
            decoder
                .set_limits(strict_limits())
                .map_err(|e| format!("Image exceeds limits: {e}"))?;
            let orig = decoder.dimensions();
            let mut frames = decoder.into_frames();
            let mut selected = None;
            let mut total = 0usize;
            for (idx, frame_res) in frames.by_ref().take(MAX_GIF_FRAMES).enumerate() {
                let frame = frame_res.map_err(|e| format!("Cannot decode GIF frame: {e}"))?;
                total = idx + 1;
                if idx == frame_index {
                    selected = Some(frame.into_buffer());
                }
            }
            if let Some(buf) = selected {
                return Ok((DynamicImage::ImageRgba8(buf), orig, total));
            }
            if total > 0 {
                return Err(format!(
                    "frame_index {frame_index} out of range (frame_count={total})"
                ));
            }
        }
    }

    if frame_index > 0 {
        return Err("frame_index must be 0 for non-GIF images".into());
    }

    let mut reader = ImageReader::open(path)
        .map_err(|e| format!("Cannot open image: {e}"))?
        .with_guessed_format()
        .map_err(|e| format!("Cannot detect image format: {e}"))?;
    reader.limits(strict_limits());
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| format!("Cannot decode image: {e}"))?;
    let orig = decoder.dimensions();
    let orientation = decoder.orientation().ok();
    let mut img = DynamicImage::from_decoder(decoder)
        .map_err(|e| format!("Cannot decode image pixels: {e}"))?;
    if let Some(orient) = orientation {
        img.apply_orientation(orient);
    }
    Ok((img, orig, 1))
}

pub fn save_normalized_png(path: &Path, output: &Path, max_dimension: u32) -> Result<(), String> {
    if is_animated_image(path) {
        return Err(
            "Animated images must be read as originals or converted to video explicitly; no silent first-frame conversion"
                .into(),
        );
    }
    let (mut img, _, _) = decode_frame(path, 0)?;
    if max_dimension > 0 && (img.width() > max_dimension || img.height() > max_dimension) {
        img = img.resize(max_dimension, max_dimension, FilterType::Lanczos3);
    }
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, image::ImageFormat::Png)
        .map_err(|e| format!("Cannot encode PNG: {e}"))?;
    std::fs::write(output, buf.into_inner()).map_err(|e| format!("Cannot write PNG: {e}"))
}

/// Run a child process with a strict timeout, explicitly killing & reaping it on timeout,
/// and capping captured stdout/stderr so memory cannot grow unbounded.
pub async fn run_bounded_cmd(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: u64,
    max_stderr: u64,
    landlock: Option<LandlockPlan>,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if let Some(plan) = landlock {
        // SAFETY: LandlockPlan::apply_in_pre_exec uses only async-signal-safe syscalls.
        unsafe {
            cmd.pre_exec(move || plan.apply_in_pre_exec());
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "NOT_FOUND".to_string()
        } else {
            format!("Cannot spawn process: {e}")
        }
    })?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = out_pipe {
            let _ = s.take(max_stdout).read_to_end(&mut buf).await;
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = err_pipe {
            let _ = s.take(max_stderr).read_to_end(&mut buf).await;
        }
        buf
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            let stdout = out_task.await.unwrap_or_default();
            let stderr = err_task.await.unwrap_or_default();
            Ok((status.success(), stdout, stderr))
        }
        Ok(Err(e)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            Err(format!("Process wait error: {e}"))
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            Err("TIMEOUT".into())
        }
    }
}

pub async fn media_info(path: &Path, label: &str, policy: Option<&PermissionPolicy>) -> Result<Value, String> {
    let mut cmd = Command::new("ffprobe");
    cmd.args([
        "-v",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-show_entries",
        "format=format_name,duration,size,bit_rate:stream=index,codec_type,codec_name,width,height,avg_frame_rate,duration,sample_rate,channels:stream_tags=language",
        "-of",
        "json",
    ])
    .arg(path);

    let ll = match policy {
        Some(pol) => pol.prepare_landlock(&[(path.to_path_buf(), PermMode { read: true, write: false, exec: false })])?,
        None => None,
    };
    let (ok, stdout, _) = run_bounded_cmd(&mut cmd, Duration::from_secs(15), 1024 * 1024, 16 * 1024, ll)
        .await
        .map_err(|e| match e.as_str() {
            "NOT_FOUND" => "Install ffmpeg (including ffprobe) on this Linux computer".to_string(),
            "TIMEOUT" => "Cannot inspect media: inspection timed out".to_string(),
            other => other.to_string(),
        })?;

    if !ok {
        return Err("Cannot inspect media: unsupported or damaged file".into());
    }

    let mut parsed: Value = serde_json::from_slice(&stdout)
        .map_err(|_| "Cannot inspect media: invalid ffprobe JSON".to_string())?;
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("path".into(), json!(label));
    }
    Ok(parsed)
}

pub async fn extract_video_frames(
    path: &Path,
    timestamps: &[f64],
    max_dimension: u32,
    policy: Option<&PermissionPolicy>,
) -> Result<Vec<(f64, String)>, String> {
    if !(1..=8).contains(&timestamps.len()) {
        return Err("Supply 1..8 timestamps in seconds; inspect_media gives the duration".into());
    }
    if timestamps.iter().any(|t| !t.is_finite() || *t < 0.0) {
        return Err("Timestamps must be finite, nonnegative seconds".into());
    }
    if !(256..=2048).contains(&max_dimension) {
        return Err("max_dimension must be 256..2048".into());
    }

    let deadline = Instant::now() + Duration::from_secs(45);
    let mut frames = Vec::with_capacity(timestamps.len());
    for &ts in timestamps {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("Cannot decode video at {ts}s: timed out"));
        }
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-nostdin",
            "-v",
            "error",
            "-protocol_whitelist",
            "file,pipe",
            "-ss",
            &ts.to_string(),
            "-i",
        ])
        .arg(path)
        .args([
            "-map",
            "0:v:0",
            "-frames:v",
            "1",
            "-vf",
            &format!("scale={max_dimension}:{max_dimension}:force_original_aspect_ratio=decrease"),
            "-threads",
            "1",
            "-f",
            "image2pipe",
            "-c:v",
            "mjpeg",
            "-q:v",
            "3",
            "pipe:1",
        ]);

        let ll = match policy {
            Some(pol) => pol.prepare_landlock(&[(path.to_path_buf(), PermMode { read: true, write: false, exec: false })])?,
            None => None,
        };
        let (ok, stdout, _) = run_bounded_cmd(&mut cmd, remaining, 16 * 1024 * 1024, 16 * 1024, ll)
            .await
            .map_err(|e| match e.as_str() {
                "NOT_FOUND" => "Install ffmpeg on this Linux computer".to_string(),
                "TIMEOUT" => format!("Cannot decode video at {ts}s; try fewer frames"),
                other => other.to_string(),
            })?;

        if !ok {
            return Err(format!(
                "Cannot decode video at {ts}s; try fewer frames or check the file"
            ));
        }
        if stdout.is_empty() {
            return Err(format!(
                "No frame at {ts}s; choose a timestamp before the video ends"
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&stdout);
        frames.push((ts, b64));
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gif_exact_frame_count_reports_all_frames() {
        let mut gif_bytes = Vec::new();
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut gif_bytes);
            for i in 0..4u8 {
                let px = image::Rgba([i.wrapping_mul(60), 100, 200, 255]);
                let img = image::RgbaImage::from_pixel(2, 2, px);
                enc.encode_frame(image::Frame::new(img)).unwrap();
            }
        }
        let path = std::env::temp_dir().join(format!("tetherd-gif-test-{}.gif", std::process::id()));
        std::fs::write(&path, &gif_bytes).unwrap();
        let (_img, dims, frame_count) = decode_frame(&path, 0).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(dims, (2, 2));
        assert_eq!(frame_count, 4);
    }
}
