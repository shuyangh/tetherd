//! Native PipeWire desktop video + system audio recorder & continuous sliding-window watcher
//! for `wayland_gui`.
//!
//! - Video: reuses the plugin's existing persistent Portal ScreenCast + PipeWire stream
//!   (zero extra permission popups, zero external screen-capture CLIs) with optional
//!   real OS cursor compositing (`native` / `reticle` / `none`) and region cropping.
//! - Audio: captures system desktop audio natively via `libpipewire-0.3`
//!   (`stream.capture.sink = true`, stereo 48 kHz S16LE) with automatic wall-clock
//!   silence padding so A/V stays synchronized even when desktop audio starts/stops.
//! - Modes:
//!   1. `clip` / `start` / `stop`: direct real-time H.264 + AAC MP4 recording.
//!   2. `watch_start` / `watch_pull` / `watch_stop`: continuous background ring-buffer
//!      (compact JPEG video ring + continuous silence-padded PCM audio ring on a single
//!      monotonic clock) with sub-second sliding-window overlap (`overlap_secs`) so
//!      chunk boundaries never cut off words or animations and always start on an IDR keyframe.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use image::codecs::jpeg::JpegEncoder;
use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use pw::spa::param::audio::AudioFormat;
use pw::spa::pod::Pod;
use serde_json::{json, Value};

use crate::desktop::{DisplayGeometry, LogicalRegion};
use crate::screencast::{RawFrame, ScreenCastManager};

const AUDIO_SAMPLE_RATE: u32 = 48_000;
const AUDIO_CHANNELS: u32 = 2;
const AUDIO_BYTES_PER_SEC: u64 = (AUDIO_SAMPLE_RATE as u64) * (AUDIO_CHANNELS as u64) * 2; // S16LE
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII private temporary file inside a `0700` directory, created with `O_CREAT|O_EXCL` (`0600`)
/// and unlinked automatically on drop.
pub(crate) struct PrivateTempFile {
    path: PathBuf,
}

impl PrivateTempFile {
    pub(crate) fn create(dir: &Path, prefix: &str, ext: &str) -> Result<(Self, File), String> {
        ensure_private_dir(dir)?;
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = dir.join(format!("{prefix}-{pid}-{nanos:x}-{seq}.{ext}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((Self { path }, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Cannot create private temp file: {e}")),
            }
        }
        Err("Failed allocating unique private temp file".into())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed creating private temp dir {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Failed setting 0700 on {}: {e}", dir.display()))?;
    Ok(())
}

/// Resample timestamped watch ring frames onto a strict wall-clock CFR grid over `[win_start, win_end]`
/// at `fps` so `image2pipe -r <fps>` stays locked to the wall-clock PCM audio slice without drift.
pub(crate) fn pace_watch_frames<'a>(
    frames: &'a [(f64, Vec<u8>)],
    win_start: f64,
    win_end: f64,
    fps: u32,
) -> Vec<&'a [u8]> {
    if frames.is_empty() || fps == 0 {
        return Vec::new();
    }
    let dur = (win_end - win_start).max(1.0 / (fps as f64));
    let total_slots = ((dur * (fps as f64)).round() as usize).clamp(1, (fps as usize) * 30);
    let mut out = Vec::with_capacity(total_slots);
    let mut idx = 0usize;
    for slot in 0..total_slots {
        let t = win_start + (slot as f64) / (fps as f64);
        while idx + 1 < frames.len() && frames[idx + 1].0 <= t + 0.0005 {
            idx += 1;
        }
        out.push(frames[idx].1.as_slice());
    }
    out
}

#[derive(Clone, Debug)]
pub struct RecordConfig {
    pub fps: u32,
    pub max_dimension: u32,
    pub include_audio: bool,
    pub cursor_style: String,
    pub region: Option<LogicalRegion>,
    pub max_duration_secs: f64,
}

impl Default for RecordConfig {
    fn default() -> Self {
        Self {
            fps: 15,
            max_dimension: 1280,
            include_audio: true,
            cursor_style: "native".into(),
            region: None,
            max_duration_secs: 30.0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WatchConfig {
    pub fps: u32,
    pub max_dimension: u32,
    pub include_audio: bool,
    pub cursor_style: String,
    pub region: Option<LogicalRegion>,
    pub ring_secs: f64,
    pub max_watch_secs: f64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            fps: 12,
            max_dimension: 1280,
            include_audio: true,
            cursor_style: "native".into(),
            region: None,
            ring_secs: 30.0,
            max_watch_secs: 300.0,
        }
    }
}

pub struct RecordResult {
    pub mp4_bytes: Vec<u8>,
    pub duration_secs: f64,
    pub fps: u32,
    pub width: u32,
    pub height: u32,
    pub frames_encoded: u64,
    pub audio_included: bool,
    pub audio_bytes: u64,
    pub window_secs: Option<[f64; 2]>,
    pub new_from_secs: Option<f64>,
    pub overlap_secs: Option<f64>,
}

/// Fast alpha-blend of the real OS cursor sprite onto a raw RGBA frame buffer,
/// then crop & downsample directly to an even-dimension RGB24 buffer for H.264/JPEG.
fn frame_to_rgb24(
    frame: &RawFrame,
    geom: DisplayGeometry,
    region: Option<LogicalRegion>,
    cursor_style: &str,
    out_w: u32,
    out_h: u32,
) -> Vec<u8> {
    let raw_w = frame.width;
    let raw_h = frame.height;
    let scale_x = (raw_w as f64) / (geom.logical_w.max(1) as f64);
    let scale_y = (raw_h as f64) / (geom.logical_h.max(1) as f64);

    let (src_x, src_y, src_w, src_h) = if let Some(r) = region {
        let px = ((r.x as f64) * scale_x)
            .round()
            .clamp(0.0, raw_w.saturating_sub(1) as f64) as u32;
        let py = ((r.y as f64) * scale_y)
            .round()
            .clamp(0.0, raw_h.saturating_sub(1) as f64) as u32;
        let pw = ((r.w as f64) * scale_x).round().max(1.0) as u32;
        let ph = ((r.h as f64) * scale_y).round().max(1.0) as u32;
        (
            px,
            py,
            pw.min(raw_w.saturating_sub(px)).max(1),
            ph.min(raw_h.saturating_sub(py)).max(1),
        )
    } else {
        (0, 0, raw_w, raw_h)
    };

    let mut rgb = vec![0u8; (out_w as usize) * (out_h as usize) * 3];
    let exact_2x = src_w == out_w * 2 && src_h == out_h * 2;
    let raw_stride = (raw_w as usize) * 4;

    if exact_2x {
        for dy in 0..out_h as usize {
            let sy0 = (src_y as usize) + dy * 2;
            let sy1 = (sy0 + 1).min(raw_h as usize - 1);
            let row0 = sy0 * raw_stride;
            let row1 = sy1 * raw_stride;
            let dst_row = dy * (out_w as usize) * 3;
            for dx in 0..out_w as usize {
                let sx0 = (src_x as usize) + dx * 2;
                let sx1 = (sx0 + 1).min(raw_w as usize - 1);
                let i00 = row0 + sx0 * 4;
                let i01 = row0 + sx1 * 4;
                let i10 = row1 + sx0 * 4;
                let i11 = row1 + sx1 * 4;
                let di = dst_row + dx * 3;
                rgb[di] = ((frame.rgba[i00] as u16
                    + frame.rgba[i01] as u16
                    + frame.rgba[i10] as u16
                    + frame.rgba[i11] as u16)
                    >> 2) as u8;
                rgb[di + 1] = ((frame.rgba[i00 + 1] as u16
                    + frame.rgba[i01 + 1] as u16
                    + frame.rgba[i10 + 1] as u16
                    + frame.rgba[i11 + 1] as u16)
                    >> 2) as u8;
                rgb[di + 2] = ((frame.rgba[i00 + 2] as u16
                    + frame.rgba[i01 + 2] as u16
                    + frame.rgba[i10 + 2] as u16
                    + frame.rgba[i11 + 2] as u16)
                    >> 2) as u8;
            }
        }
    } else {
        for dy in 0..out_h as usize {
            let sy = (src_y as usize)
                + (((dy as u64) * (src_h as u64)) / (out_h.max(1) as u64))
                    .min(src_h.saturating_sub(1) as u64) as usize;
            let srow = sy * raw_stride;
            let drow = dy * (out_w as usize) * 3;
            for dx in 0..out_w as usize {
                let sx = (src_x as usize)
                    + (((dx as u64) * (src_w as u64)) / (out_w.max(1) as u64))
                        .min(src_w.saturating_sub(1) as u64) as usize;
                let si = srow + sx * 4;
                let di = drow + dx * 3;
                rgb[di] = frame.rgba[si];
                rgb[di + 1] = frame.rgba[si + 1];
                rgb[di + 2] = frame.rgba[si + 2];
            }
        }
    }

    if let Some(ref cm) = frame.cursor_meta {
        if cm.visible && !cursor_style.eq_ignore_ascii_case("none") {
            let out_scale_x = (out_w as f64) / (src_w.max(1) as f64);
            let out_scale_y = (out_h as f64) / (src_h.max(1) as f64);
            let rel_cx = ((cm.phys_pos.0 - src_x as i32) as f64) * out_scale_x;
            let rel_cy = ((cm.phys_pos.1 - src_y as i32) as f64) * out_scale_y;

            if cursor_style.eq_ignore_ascii_case("native") {
                if let Some(ref sp) = cm.sprite {
                    let sw = sp.width as usize;
                    let sh = sp.height as usize;
                    if sp.rgba.len() >= sw * sh * 4 {
                        let dw = ((sp.width as f64) * out_scale_x).round().max(1.0) as i32;
                        let dh = ((sp.height as f64) * out_scale_y).round().max(1.0) as i32;
                        let ox = (rel_cx - (sp.hotspot_x as f64) * out_scale_x).round() as i32;
                        let oy = (rel_cy - (sp.hotspot_y as f64) * out_scale_y).round() as i32;
                        for py in 0..dh {
                            let y = oy + py;
                            if y < 0 || y >= out_h as i32 {
                                continue;
                            }
                            let sy = ((py as usize) * sh / (dh as usize)).min(sh - 1);
                            for px in 0..dw {
                                let x = ox + px;
                                if x < 0 || x >= out_w as i32 {
                                    continue;
                                }
                                let sx = ((px as usize) * sw / (dw as usize)).min(sw - 1);
                                let si = (sy * sw + sx) * 4;
                                let a = sp.rgba[si + 3];
                                if a == 0 {
                                    continue;
                                }
                                let di = ((y as usize) * (out_w as usize) + (x as usize)) * 3;
                                let af = a as f32 / 255.0;
                                let inv = 1.0 - af;
                                rgb[di] = (sp.rgba[si] as f32 * af + rgb[di] as f32 * inv).round() as u8;
                                rgb[di + 1] =
                                    (sp.rgba[si + 1] as f32 * af + rgb[di + 1] as f32 * inv).round() as u8;
                                rgb[di + 2] =
                                    (sp.rgba[si + 2] as f32 * af + rgb[di + 2] as f32 * inv).round() as u8;
                            }
                        }
                    }
                }
            } else if cursor_style.eq_ignore_ascii_case("reticle") {
                let cx = rel_cx.round() as i32;
                let cy = rel_cy.round() as i32;
                for dy in -12..=12i32 {
                    for dx in -12..=12i32 {
                        let d2 = dx * dx + dy * dy;
                        let color = if (100..=144).contains(&d2) {
                            Some([255u8, 45, 55])
                        } else if (64..100).contains(&d2) {
                            Some([255u8, 255, 255])
                        } else {
                            None
                        };
                        if let Some(c) = color {
                            let x = cx + dx;
                            let y = cy + dy;
                            if x >= 0 && y >= 0 && x < out_w as i32 && y < out_h as i32 {
                                let di = ((y as usize) * (out_w as usize) + (x as usize)) * 3;
                                rgb[di] = c[0];
                                rgb[di + 1] = c[1];
                                rgb[di + 2] = c[2];
                            }
                        }
                    }
                }
            }
        }
    }

    rgb
}

fn encode_rgb24_jpeg(rgb: &[u8], w: u32, h: u32, quality: u8) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64 * 1024);
    let mut enc = JpegEncoder::new_with_quality(Cursor::new(&mut out), quality);
    enc.encode(rgb, w, h, image::ExtendedColorType::Rgb8)
        .map_err(|e| format!("JPEG ring encode failed: {e}"))?;
    Ok(out)
}

fn compute_even_dimensions(
    geom: DisplayGeometry,
    region: Option<LogicalRegion>,
    max_dim: u32,
) -> (u32, u32) {
    let (base_w, base_h) = if let Some(r) = region {
        (r.w.max(16), r.h.max(16))
    } else {
        (geom.logical_w.max(16), geom.logical_h.max(16))
    };
    let cap = max_dim.clamp(320, 1920);
    let (w, h) = if base_w > cap || base_h > cap {
        let s = (cap as f64 / base_w as f64).min(cap as f64 / base_h as f64);
        (
            ((base_w as f64) * s).round() as u32,
            ((base_h as f64) * s).round() as u32,
        )
    } else {
        (base_w, base_h)
    };
    let ew = (w & !1).max(16);
    let eh = (h & !1).max(16);
    (ew, eh)
}

/// Sink for PipeWire audio capture: either writes directly to a file or appends into an in-memory ring.
enum AudioSink {
    File(File),
    Ring(Arc<Mutex<PcmRingBuffer>>),
}

struct PcmRingBuffer {
    /// Absolute byte offset (from `started_at`, 192,000 bytes/sec) of `data[0]`.
    base_offset: u64,
    /// Total bytes written since `started_at`.
    total_written: u64,
    max_bytes: usize,
    data: VecDeque<u8>,
}

impl PcmRingBuffer {
    fn new(ring_secs: f64) -> Self {
        let max_bytes = ((ring_secs.clamp(5.0, 65.0) * AUDIO_BYTES_PER_SEC as f64) as usize) & !3;
        Self {
            base_offset: 0,
            total_written: 0,
            max_bytes: max_bytes.max(AUDIO_BYTES_PER_SEC as usize * 5),
            data: VecDeque::with_capacity(max_bytes.min(8 * 1024 * 1024)),
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.data.push_back(b);
        }
        self.total_written += bytes.len() as u64;
        if self.data.len() > self.max_bytes {
            let excess = (self.data.len() - self.max_bytes) & !3;
            if excess > 0 {
                self.data.drain(..excess);
                self.base_offset += excess as u64;
            }
        }
    }

    /// Extract exact S16LE PCM slice for `[t0, t1]` seconds relative to `started_at`.
    /// Pads silence if the requested window slightly exceeds available buffered bytes.
    fn slice_window(&self, t0: f64, t1: f64) -> Vec<u8> {
        let start_abs = ((t0.max(0.0) * AUDIO_BYTES_PER_SEC as f64) as u64) & !3;
        let end_abs = ((t1.max(t0) * AUDIO_BYTES_PER_SEC as f64) as u64) & !3;
        if end_abs <= start_abs {
            return Vec::new();
        }
        let target_len = (end_abs - start_abs) as usize;
        let mut out = vec![0u8; target_len];

        let avail_start = self.base_offset;
        let avail_end = self.base_offset + (self.data.len() as u64);
        let copy_start = start_abs.max(avail_start);
        let copy_end = end_abs.min(avail_end);
        if copy_end > copy_start {
            let dst_off = (copy_start - start_abs) as usize;
            let src_off = (copy_start - avail_start) as usize;
            let len = (copy_end - copy_start) as usize;
            let (s1, s2) = self.data.as_slices();
            if src_off < s1.len() {
                let n1 = len.min(s1.len() - src_off);
                out[dst_off..dst_off + n1].copy_from_slice(&s1[src_off..src_off + n1]);
                if n1 < len {
                    let n2 = len - n1;
                    out[dst_off + n1..dst_off + len].copy_from_slice(&s2[..n2]);
                }
            } else {
                let s2_off = src_off - s1.len();
                out[dst_off..dst_off + len].copy_from_slice(&s2[s2_off..s2_off + len]);
            }
        }
        out
    }
}

/// Native PipeWire system audio capture (sink monitor) -> S16LE 48kHz stereo.
struct AudioCaptureHandle {
    quit_tx: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
    bytes_written: Arc<AtomicU64>,
}

impl AudioCaptureHandle {
    fn start_file(file: File, started_at: Instant) -> Result<Self, String> {
        Self::start_with_sink(AudioSink::File(file), started_at)
    }

    fn start_ring(ring: Arc<Mutex<PcmRingBuffer>>, started_at: Instant) -> Result<Self, String> {
        Self::start_with_sink(AudioSink::Ring(ring), started_at)
    }

    fn start_with_sink(mut sink: AudioSink, started_at: Instant) -> Result<Self, String> {
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_bg = Arc::clone(&bytes_written);

        let handle = thread::Builder::new()
            .name("tetherd-pw-audio-rec".into())
            .spawn(move || {
                pw::init();
                let mainloop = match pw::main_loop::MainLoopRc::new(None) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire audio MainLoop failed: {e}")));
                        return;
                    }
                };
                let context = match pw::context::ContextBox::new(mainloop.loop_(), None) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire audio Context failed: {e}")));
                        return;
                    }
                };
                let core = match context.connect(None) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire audio connect failed: {e}")));
                        return;
                    }
                };

                let _quit_attached = quit_rx.attach(mainloop.loop_(), {
                    let ml = mainloop.downgrade();
                    move |_| {
                        if let Some(m) = ml.upgrade() {
                            m.quit();
                        }
                    }
                });

                let props = properties! {
                    *pw::keys::MEDIA_TYPE => "Audio",
                    *pw::keys::MEDIA_CATEGORY => "Capture",
                    *pw::keys::MEDIA_ROLE => "Screen",
                    "stream.capture.sink" => "true",
                };
                let stream = match pw::stream::StreamBox::new(&core, "tetherd-desktop-audio", props)
                {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire audio stream failed: {e}")));
                        return;
                    }
                };

                let mut written_local: u64 = 0;
                let _listener = match stream
                    .add_local_listener::<()>()
                    .process(move |stream, _| {
                        let Some(mut buf) = stream.dequeue_buffer() else {
                            return;
                        };
                        let datas = buf.datas_mut();
                        if datas.is_empty() {
                            return;
                        }
                        let d = &mut datas[0];
                        let offset = d.chunk().offset() as usize;
                        let size = d.chunk().size() as usize;
                        if size == 0 {
                            return;
                        }
                        if let Some(slice) = d.data() {
                            if offset + size <= slice.len() {
                                let elapsed_secs = started_at.elapsed().as_secs_f64();
                                let expected =
                                    ((elapsed_secs * AUDIO_BYTES_PER_SEC as f64) as u64) & !3;
                                let pad_len = if expected > written_local + 4800 {
                                    (expected - written_local).min(AUDIO_BYTES_PER_SEC * 5) as usize
                                } else {
                                    0
                                };
                                let pcm = &slice[offset..offset + size];
                                match &mut sink {
                                    AudioSink::File(f) => {
                                        if pad_len > 0 {
                                            let zeros = vec![0u8; pad_len];
                                            if f.write_all(&zeros).is_ok() {
                                                written_local += pad_len as u64;
                                            }
                                        }
                                        if f.write_all(pcm).is_ok() {
                                            written_local += pcm.len() as u64;
                                            bytes_bg.store(written_local, Ordering::Relaxed);
                                        }
                                    }
                                    AudioSink::Ring(ring) => {
                                        if let Ok(mut guard) = ring.lock() {
                                            if pad_len > 0 {
                                                let zeros = vec![0u8; pad_len];
                                                guard.push_bytes(&zeros);
                                                written_local += pad_len as u64;
                                            }
                                            guard.push_bytes(pcm);
                                            written_local += pcm.len() as u64;
                                            bytes_bg.store(written_local, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }
                    })
                    .register()
                {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire audio listener failed: {e}")));
                        return;
                    }
                };

                let mut audio_info = spa::param::audio::AudioInfoRaw::new();
                audio_info.set_format(AudioFormat::S16LE);
                audio_info.set_rate(AUDIO_SAMPLE_RATE);
                audio_info.set_channels(AUDIO_CHANNELS);
                let obj = spa::pod::Object {
                    type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
                    id: spa::param::ParamType::EnumFormat.as_raw(),
                    properties: audio_info.into(),
                };
                let pod_bytes = match spa::pod::serialize::PodSerializer::serialize(
                    std::io::Cursor::new(Vec::new()),
                    &spa::pod::Value::Object(obj),
                ) {
                    Ok((c, _)) => c.into_inner(),
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("Audio SPA Pod serialize failed: {e:?}")));
                        return;
                    }
                };
                let Some(pod) = Pod::from_bytes(&pod_bytes) else {
                    let _ = ready_tx.send(Err("Invalid audio SPA Pod bytes".into()));
                    return;
                };
                let mut params = [pod];
                if let Err(e) = stream.connect(
                    spa::utils::Direction::Input,
                    None,
                    pw::stream::StreamFlags::AUTOCONNECT
                        | pw::stream::StreamFlags::MAP_BUFFERS
                        | pw::stream::StreamFlags::RT_PROCESS,
                    &mut params,
                ) {
                    let _ = ready_tx.send(Err(format!("PipeWire audio connect failed: {e}")));
                    return;
                }

                let _ = ready_tx.send(Ok(()));
                mainloop.run();
            })
            .map_err(|e| format!("Failed spawning audio thread: {e}"))?;

        match ready_rx.recv_timeout(Duration::from_secs(4)) {
            Ok(Ok(())) => Ok(Self {
                quit_tx,
                thread: Some(handle),
                bytes_written,
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Timed out starting PipeWire audio capture".into()),
        }
    }

    fn stop(mut self) -> u64 {
        let _ = self.quit_tx.send(());
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        self.bytes_written.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Mode 1: Direct RecordingSession (`clip`, `start`, `stop`)
// ---------------------------------------------------------------------------

struct RecordingSession {
    stop_flag: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    frames_encoded: Arc<AtomicU64>,
    audio_bytes: Arc<AtomicU64>,
    started_at: Instant,
    cfg: RecordConfig,
    width: u32,
    height: u32,
    has_audio: bool,
    video_mp4: PrivateTempFile,
    audio_pcm: PrivateTempFile,
    final_mp4: PrivateTempFile,
    audio: Arc<Mutex<Option<AudioCaptureHandle>>>,
    video_thread: Option<JoinHandle<Result<(), String>>>,
}

impl RecordingSession {
    fn start(
        screencast: Arc<ScreenCastManager>,
        geom: DisplayGeometry,
        cfg: RecordConfig,
        tmp_dir: &Path,
    ) -> Result<Self, String> {
        let first_frame = screencast.capture_frame()?;
        let geom = first_frame.effective_geometry(geom);

        let (width, height) = compute_even_dimensions(geom, cfg.region, cfg.max_dimension);
        let fps = cfg.fps.clamp(5, 30);
        let max_dur = cfg.max_duration_secs.clamp(1.0, 60.0);

        let (video_mp4, _vid_f) = PrivateTempFile::create(tmp_dir, "rec-vid", "mp4")?;
        drop(_vid_f);
        let (audio_pcm, aud_f) = PrivateTempFile::create(tmp_dir, "rec-aud", "pcm")?;
        let (final_mp4, _out_f) = PrivateTempFile::create(tmp_dir, "rec-out", "mp4")?;
        drop(_out_f);

        let mut child: Child = Command::new("ffmpeg")
            .args([
                "-y",
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgb24",
                "-s",
                &format!("{width}x{height}"),
                "-r",
                &fps.to_string(),
                "-i",
                "pipe:0",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-crf",
                "26",
                "-pix_fmt",
                "yuv420p",
                "-g",
                &fps.to_string(),
                "-keyint_min",
                &fps.to_string(),
                "-sc_threshold",
                "0",
                "-movflags",
                "+faststart",
            ])
            .arg(video_mp4.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed spawning ffmpeg video encoder: {e}"))?;

        let mut stdin: ChildStdin = child
            .stdin
            .take()
            .ok_or("Failed taking ffmpeg stdin pipe")?;

        let started_at = Instant::now();
        let audio_handle = if cfg.include_audio {
            AudioCaptureHandle::start_file(aud_f, started_at).ok()
        } else {
            drop(aud_f);
            None
        };
        let has_audio = audio_handle.is_some();
        let audio = Arc::new(Mutex::new(audio_handle));
        let audio_bg = Arc::clone(&audio);
        let audio_bytes = Arc::new(AtomicU64::new(0));
        let audio_bytes_bg = Arc::clone(&audio_bytes);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let frames_encoded = Arc::new(AtomicU64::new(0));
        let frames_bg = Arc::clone(&frames_encoded);
        let region = cfg.region;
        let cursor_style = cfg.cursor_style.clone();

        let video_thread = thread::Builder::new()
            .name("tetherd-rec-video".into())
            .spawn(move || -> Result<(), String> {
                let frame_interval = Duration::from_secs_f64(1.0 / (fps as f64));
                let max_deadline = started_at + Duration::from_secs_f64(max_dur);
                let mut next_tick = started_at;
                let mut write_err: Option<String> = None;
                let mut frames_written: u64 = 0;
                let mut last_rgb: Option<Vec<u8>> = None;

                while !stop_bg.load(Ordering::Relaxed) && Instant::now() < max_deadline {
                    let current_rgb = match screencast.capture_frame() {
                        Ok(frame) => {
                            let rgb = frame_to_rgb24(
                                &frame,
                                geom,
                                region,
                                &cursor_style,
                                width,
                                height,
                            );
                            last_rgb = Some(rgb.clone());
                            Some(rgb)
                        }
                        Err(_) => last_rgb.clone(),
                    };

                    if let Some(rgb) = current_rgb {
                        // Lock CFR output strictly to wall-clock elapsed time by duplicating
                        // the current frame across any missed slots (eliminates A/V drift).
                        let elapsed = started_at.elapsed().as_secs_f64();
                        let expected_total = ((elapsed * (fps as f64)).floor() as u64)
                            .saturating_add(1)
                            .min(frames_written + (fps as u64) * 2);
                        let repeats = expected_total.saturating_sub(frames_written).max(1);
                        for _ in 0..repeats {
                            if let Err(e) = stdin.write_all(&rgb) {
                                write_err = Some(format!("ffmpeg video pipe write error: {e}"));
                                break;
                            }
                            frames_written += 1;
                            frames_bg.store(frames_written, Ordering::Relaxed);
                        }
                        if write_err.is_some() {
                            break;
                        }
                    }
                    next_tick += frame_interval;
                    let now = Instant::now();
                    if next_tick > now {
                        let rem = next_tick - now;
                        thread::sleep(rem.min(Duration::from_millis(25)));
                        while !stop_bg.load(Ordering::Relaxed) && Instant::now() < next_tick {
                            thread::sleep(Duration::from_millis(8));
                        }
                    } else if now.duration_since(next_tick) > frame_interval * 3 {
                        next_tick = now;
                    }
                }

                // Auto-stop: immediately stop PipeWire audio capture when video loop exits
                // (e.g. max_duration_secs reached) so audio never leaks or outlives video.
                finished_bg.store(true, Ordering::SeqCst);
                if let Some(a) = audio_bg.lock().unwrap().take() {
                    let bytes = a.stop();
                    audio_bytes_bg.store(bytes, Ordering::SeqCst);
                }

                drop(stdin);
                let output = child
                    .wait_with_output()
                    .map_err(|e| format!("Failed waiting for ffmpeg: {e}"))?;
                if let Some(err) = write_err {
                    return Err(err);
                }
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!("ffmpeg video encoding failed: {stderr}"));
                }
                Ok(())
            })
            .map_err(|e| format!("Failed spawning video recorder thread: {e}"))?;

        Ok(Self {
            stop_flag,
            finished,
            frames_encoded,
            audio_bytes,
            started_at,
            cfg: RecordConfig {
                fps,
                max_duration_secs: max_dur,
                ..cfg
            },
            width,
            height,
            has_audio,
            video_mp4,
            audio_pcm,
            final_mp4,
            audio,
            video_thread: Some(video_thread),
        })
    }

    fn finish(mut self) -> Result<RecordResult, String> {
        self.stop_flag.store(true, Ordering::SeqCst);
        let duration_secs = self.started_at.elapsed().as_secs_f64();

        let video_res = match self.video_thread.take() {
            Some(h) => h
                .join()
                .map_err(|_| "Video recorder thread panicked".to_string())?,
            None => Ok(()),
        };
        if let Some(a) = self.audio.lock().unwrap().take() {
            let bytes = a.stop();
            self.audio_bytes.store(bytes, Ordering::SeqCst);
        }
        let audio_bytes = self.audio_bytes.load(Ordering::Acquire);

        if let Err(e) = video_res {
            return Err(e);
        }

        let frames = self.frames_encoded.load(Ordering::Relaxed);
        if frames == 0 {
            return Err("No video frames were captured during recording".into());
        }

        let mut audio_included = false;
        let out_path = if audio_bytes >= 3840 && self.audio_pcm.path().exists() {
            let status = Command::new("ffmpeg")
                .args(["-y", "-hide_banner", "-loglevel", "error", "-i"])
                .arg(self.video_mp4.path())
                .args([
                    "-f",
                    "s16le",
                    "-ar",
                    &AUDIO_SAMPLE_RATE.to_string(),
                    "-ac",
                    &AUDIO_CHANNELS.to_string(),
                    "-i",
                ])
                .arg(self.audio_pcm.path())
                .args([
                    "-c:v",
                    "copy",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "128k",
                    "-shortest",
                    "-movflags",
                    "+faststart",
                ])
                .arg(self.final_mp4.path())
                .status();

            if matches!(status, Ok(s) if s.success()) && self.final_mp4.path().exists() {
                audio_included = true;
                self.final_mp4.path().to_path_buf()
            } else {
                self.video_mp4.path().to_path_buf()
            }
        } else {
            self.video_mp4.path().to_path_buf()
        };

        let mp4_bytes =
            fs::read(&out_path).map_err(|e| format!("Failed reading recorded MP4: {e}"))?;

        let actual_dur = (frames as f64 / self.cfg.fps.max(1) as f64).min(duration_secs);
        Ok(RecordResult {
            mp4_bytes,
            duration_secs: (actual_dur * 100.0).round() / 100.0,
            fps: self.cfg.fps,
            width: self.width,
            height: self.height,
            frames_encoded: frames,
            audio_included,
            audio_bytes,
            window_secs: None,
            new_from_secs: None,
            overlap_secs: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Mode 2: Continuous Ring-Buffer WatchSession (`watch_start`, `watch_pull`, `watch_stop`)
// ---------------------------------------------------------------------------

struct TimedJpegFrame {
    t_secs: f64,
    jpeg: Vec<u8>,
}

struct WatchSession {
    stop_flag: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    audio_bytes: Arc<AtomicU64>,
    started_at: Instant,
    cfg: WatchConfig,
    width: u32,
    height: u32,
    has_audio: bool,
    tmp_dir: PathBuf,
    video_ring: Arc<Mutex<VecDeque<TimedJpegFrame>>>,
    audio_ring: Option<Arc<Mutex<PcmRingBuffer>>>,
    audio: Arc<Mutex<Option<AudioCaptureHandle>>>,
    video_thread: Option<JoinHandle<()>>,
    /// Timestamp (seconds since `started_at`) up to which previous `watch_pull` consumed.
    cursor_secs: f64,
}

impl WatchSession {
    fn start(
        screencast: Arc<ScreenCastManager>,
        geom: DisplayGeometry,
        cfg: WatchConfig,
        tmp_dir: PathBuf,
    ) -> Result<Self, String> {
        let first_frame = screencast.capture_frame()?;
        let geom = first_frame.effective_geometry(geom);

        let (width, height) = compute_even_dimensions(geom, cfg.region, cfg.max_dimension);
        let fps = cfg.fps.clamp(5, 30);
        let ring_secs = cfg.ring_secs.clamp(8.0, 60.0);
        let max_watch_secs = cfg.max_watch_secs.clamp(10.0, 600.0);
        let max_frames = ((ring_secs * fps as f64).ceil() as usize).max(30);

        let started_at = Instant::now();
        let video_ring = Arc::new(Mutex::new(VecDeque::with_capacity(max_frames + 4)));
        let video_ring_bg = Arc::clone(&video_ring);

        let (audio_ring, audio_handle) = if cfg.include_audio {
            let ring = Arc::new(Mutex::new(PcmRingBuffer::new(ring_secs + 2.0)));
            match AudioCaptureHandle::start_ring(Arc::clone(&ring), started_at) {
                Ok(h) => (Some(ring), Some(h)),
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };
        let has_audio = audio_handle.is_some();
        let audio = Arc::new(Mutex::new(audio_handle));
        let audio_bg = Arc::clone(&audio);
        let audio_bytes = Arc::new(AtomicU64::new(0));
        let audio_bytes_bg = Arc::clone(&audio_bytes);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let region = cfg.region;
        let cursor_style = cfg.cursor_style.clone();

        let video_thread = thread::Builder::new()
            .name("tetherd-watch-ring".into())
            .spawn(move || {
                let frame_interval = Duration::from_secs_f64(1.0 / (fps as f64));
                let max_deadline = started_at + Duration::from_secs_f64(max_watch_secs);
                let mut next_tick = started_at;

                while !stop_bg.load(Ordering::Relaxed) && Instant::now() < max_deadline {
                    if let Ok(frame) = screencast.capture_frame() {
                        let t_secs = started_at.elapsed().as_secs_f64();
                        let rgb = frame_to_rgb24(
                            &frame,
                            geom,
                            region,
                            &cursor_style,
                            width,
                            height,
                        );
                        if let Ok(jpeg) = encode_rgb24_jpeg(&rgb, width, height, 78) {
                            if let Ok(mut ring) = video_ring_bg.lock() {
                                while ring.len() >= max_frames {
                                    ring.pop_front();
                                }
                                ring.push_back(TimedJpegFrame { t_secs, jpeg });
                            }
                        }
                    }
                    next_tick += frame_interval;
                    let now = Instant::now();
                    if next_tick > now {
                        let rem = next_tick - now;
                        thread::sleep(rem.min(Duration::from_millis(25)));
                        while !stop_bg.load(Ordering::Relaxed) && Instant::now() < next_tick {
                            thread::sleep(Duration::from_millis(8));
                        }
                    } else if now.duration_since(next_tick) > frame_interval * 3 {
                        next_tick = now;
                    }
                }

                // Auto-stop: immediately stop PipeWire audio capture when watch loop exits.
                finished_bg.store(true, Ordering::SeqCst);
                if let Some(a) = audio_bg.lock().unwrap().take() {
                    let bytes = a.stop();
                    audio_bytes_bg.store(bytes, Ordering::SeqCst);
                }
            })
            .map_err(|e| format!("Failed spawning watch ring thread: {e}"))?;

        Ok(Self {
            stop_flag,
            finished,
            audio_bytes,
            started_at,
            cfg: WatchConfig {
                fps,
                ring_secs,
                max_watch_secs,
                ..cfg
            },
            width,
            height,
            has_audio,
            tmp_dir,
            video_ring,
            audio_ring,
            audio,
            video_thread: Some(video_thread),
            cursor_secs: 0.0,
        })
    }

    /// Pull a sliding-window MP4 slice `[t0, t1]` with `overlap_secs` context before `cursor_secs`,
    /// advancing `cursor_secs` to `t1`. Always starts on a fresh H.264 IDR keyframe.
    fn pull_chunk(
        &mut self,
        chunk_secs: f64,
        overlap_secs: f64,
        wait_if_short: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<RecordResult, String> {
        let chunk = chunk_secs.clamp(1.0, 20.0);
        let overlap = overlap_secs.clamp(0.0, (chunk * 0.5).min(3.0));

        // Wait briefly if caller pulled before `chunk` seconds of new content accumulated
        if wait_if_short {
            let target_t = self.cursor_secs + chunk;
            let wait_deadline = Instant::now() + Duration::from_secs_f64(chunk + 0.5);
            while !is_cancelled()
                && self.started_at.elapsed().as_secs_f64() < target_t
                && Instant::now() < wait_deadline
            {
                thread::sleep(Duration::from_millis(40));
            }
        }

        let (frames, win_start, win_end, new_from) = {
            let ring = self.video_ring.lock().unwrap();
            if ring.is_empty() {
                return Err("Watch ring buffer has no frames yet".into());
            }
            let earliest = ring.front().unwrap().t_secs;
            let latest = ring.back().unwrap().t_secs;

            let effective_cursor = self.cursor_secs.max(earliest);
            let desired_start = (effective_cursor - overlap).max(earliest);
            let desired_end = latest.min(effective_cursor + chunk + 0.5);
            // If we fell behind by more than chunk_secs, pull the most recent chunk + overlap
            let (t0, t1, nf) = if latest - effective_cursor > chunk * 1.5 {
                let end = latest;
                let start = (end - chunk - overlap).max(earliest);
                (start, end, (end - chunk).max(earliest))
            } else {
                (desired_start, desired_end.max(desired_start + 0.2), effective_cursor)
            };

            let picked: Vec<(f64, Vec<u8>)> = ring
                .iter()
                .filter(|f| f.t_secs >= t0 - 0.001 && f.t_secs <= t1 + 0.001)
                .map(|f| (f.t_secs, f.jpeg.clone()))
                .collect();
            (picked, t0, t1, nf)
        };

        if frames.is_empty() {
            return Err("No new video frames in requested watch window".into());
        }

        let fps = self.cfg.fps;
        let paced = pace_watch_frames(&frames, win_start, win_end, fps);

        let pcm_bytes: Vec<u8> = if let Some(ref ar) = self.audio_ring {
            let guard = ar.lock().unwrap();
            if guard.total_written >= 3840 {
                guard.slice_window(win_start, win_end)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let (audio_tmp, mut audio_file) =
            PrivateTempFile::create(&self.tmp_dir, "watch-aud", "pcm")?;
        let (mp4_tmp, _mp4_file) = PrivateTempFile::create(&self.tmp_dir, "watch-out", "mp4")?;
        drop(_mp4_file);

        let has_audio = pcm_bytes.len() >= 3840;
        if has_audio {
            audio_file
                .write_all(&pcm_bytes)
                .map_err(|e| format!("Failed writing watch PCM slice: {e}"))?;
        }
        drop(audio_file);

        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "-r",
            &fps.to_string(),
            "-i",
            "pipe:0",
        ]);
        if has_audio {
            cmd.args([
                "-f",
                "s16le",
                "-ar",
                &AUDIO_SAMPLE_RATE.to_string(),
                "-ac",
                &AUDIO_CHANNELS.to_string(),
                "-i",
            ])
            .arg(audio_tmp.path());
        }
        cmd.args([
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-crf",
            "26",
            "-pix_fmt",
            "yuv420p",
            "-g",
            &fps.to_string(),
            "-keyint_min",
            &fps.to_string(),
            "-sc_threshold",
            "0",
        ]);
        if has_audio {
            cmd.args(["-c:a", "aac", "-b:a", "128k", "-shortest"]);
        }
        cmd.args(["-movflags", "+faststart"]).arg(mp4_tmp.path());
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning ffmpeg for watch_pull: {e}"))?;
        {
            let mut stdin = child
                .stdin
                .take()
                .ok_or("Failed opening ffmpeg stdin for watch_pull")?;
            for jpg in &paced {
                if stdin.write_all(jpg).is_err() {
                    break;
                }
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for ffmpeg watch_pull: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("ffmpeg watch_pull failed: {stderr}"));
        }

        let mp4_bytes =
            fs::read(mp4_tmp.path()).map_err(|e| format!("Failed reading watch_pull MP4: {e}"))?;

        self.cursor_secs = win_end;
        let actual_overlap = (new_from - win_start).max(0.0);
        let dur = (win_end - win_start).max(0.0);

        Ok(RecordResult {
            mp4_bytes,
            duration_secs: (dur * 100.0).round() / 100.0,
            fps,
            width: self.width,
            height: self.height,
            frames_encoded: paced.len() as u64,
            audio_included: has_audio,
            audio_bytes: pcm_bytes.len() as u64,
            window_secs: Some([
                (win_start * 100.0).round() / 100.0,
                (win_end * 100.0).round() / 100.0,
            ]),
            new_from_secs: Some((new_from * 100.0).round() / 100.0),
            overlap_secs: Some((actual_overlap * 100.0).round() / 100.0),
        })
    }

    fn status(&self) -> Value {
        let (frames, oldest, newest) = {
            let ring = self.video_ring.lock().unwrap();
            (
                ring.len(),
                ring.front().map(|f| (f.t_secs * 100.0).round() / 100.0),
                ring.back().map(|f| (f.t_secs * 100.0).round() / 100.0),
            )
        };
        let audio_bytes = self
            .audio_ring
            .as_ref()
            .map(|r| r.lock().unwrap().total_written)
            .unwrap_or(0);
        let auto_stopped = self.finished.load(Ordering::Acquire);
        json!({
            "watching": !auto_stopped,
            "auto_stopped": auto_stopped,
            "elapsed_secs": (self.started_at.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            "cursor_secs": (self.cursor_secs * 100.0).round() / 100.0,
            "buffered_window_secs": [oldest, newest],
            "buffered_frames": frames,
            "fps": self.cfg.fps,
            "video_size": [self.width, self.height],
            "include_audio": self.has_audio,
            "audio_bytes": audio_bytes,
            "ring_secs": self.cfg.ring_secs,
        })
    }

    fn stop(mut self) -> Value {
        self.stop_flag.store(true, Ordering::SeqCst);
        let elapsed = (self.started_at.elapsed().as_secs_f64() * 100.0).round() / 100.0;
        if let Some(h) = self.video_thread.take() {
            let _ = h.join();
        }
        if let Some(a) = self.audio.lock().unwrap().take() {
            let bytes = a.stop();
            self.audio_bytes.store(bytes, Ordering::SeqCst);
        }
        let audio_bytes = self.audio_bytes.load(Ordering::Acquire);
        json!({
            "watching": false,
            "elapsed_secs": elapsed,
            "audio_bytes": audio_bytes,
        })
    }
}

// ---------------------------------------------------------------------------
// Unified ScreenRecorder Manager
// ---------------------------------------------------------------------------

pub struct ScreenRecorder {
    tmp_dir: PathBuf,
    active: Mutex<Option<RecordingSession>>,
    watcher: Mutex<Option<WatchSession>>,
}

impl ScreenRecorder {
    pub fn new(tmp_dir: PathBuf) -> Self {
        Self {
            tmp_dir,
            active: Mutex::new(None),
            watcher: Mutex::new(None),
        }
    }

    pub fn start(
        &self,
        screencast: Arc<ScreenCastManager>,
        geom: DisplayGeometry,
        cfg: RecordConfig,
    ) -> Result<Value, String> {
        let mut guard = self.active.lock().unwrap();
        if guard.is_some() {
            return Err("A desktop recording is already active; call action='stop' first".into());
        }
        let session = RecordingSession::start(screencast, geom, cfg, &self.tmp_dir)?;
        let info = json!({
            "recording": true,
            "fps": session.cfg.fps,
            "video_size": [session.width, session.height],
            "include_audio": session.has_audio,
            "max_duration_secs": session.cfg.max_duration_secs,
        });
        *guard = Some(session);
        Ok(info)
    }

    pub fn stop(&self) -> Result<RecordResult, String> {
        let session = self
            .active
            .lock()
            .unwrap()
            .take()
            .ok_or("No active desktop recording to stop")?;
        session.finish()
    }

    pub fn watch_start(
        &self,
        screencast: Arc<ScreenCastManager>,
        geom: DisplayGeometry,
        cfg: WatchConfig,
    ) -> Result<Value, String> {
        let mut guard = self.watcher.lock().unwrap();
        if let Some(old) = guard.take() {
            let _ = old.stop();
        }
        let session = WatchSession::start(screencast, geom, cfg, self.tmp_dir.clone())?;
        let info = session.status();
        *guard = Some(session);
        Ok(info)
    }

    pub fn watch_pull(
        &self,
        chunk_secs: f64,
        overlap_secs: f64,
        wait_if_short: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<RecordResult, String> {
        let mut guard = self.watcher.lock().unwrap();
        let session = guard
            .as_mut()
            .ok_or("No active watch ring-buffer session; call action='watch_start' first")?;
        session.pull_chunk(chunk_secs, overlap_secs, wait_if_short, is_cancelled)
    }

    pub fn watch_stop(&self) -> Result<Value, String> {
        let session = self
            .watcher
            .lock()
            .unwrap()
            .take()
            .ok_or("No active watch session to stop")?;
        Ok(session.stop())
    }

    pub fn status(&self) -> Value {
        let rec = {
            let guard = self.active.lock().unwrap();
            if let Some(ref s) = *guard {
                let auto_stopped = s.finished.load(Ordering::Acquire);
                json!({
                    "recording": !auto_stopped,
                    "auto_stopped": auto_stopped,
                    "elapsed_secs": (s.started_at.elapsed().as_secs_f64() * 100.0).round() / 100.0,
                    "frames_encoded": s.frames_encoded.load(Ordering::Relaxed),
                    "fps": s.cfg.fps,
                    "video_size": [s.width, s.height],
                    "include_audio": s.has_audio,
                    "max_duration_secs": s.cfg.max_duration_secs,
                })
            } else {
                json!({ "recording": false })
            }
        };
        let watch = {
            let guard = self.watcher.lock().unwrap();
            if let Some(ref w) = *guard {
                w.status()
            } else {
                json!({ "watching": false })
            }
        };
        json!({
            "recording": rec,
            "watching": watch,
        })
    }

    pub fn record_clip(
        &self,
        screencast: Arc<ScreenCastManager>,
        geom: DisplayGeometry,
        mut cfg: RecordConfig,
        duration_secs: f64,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<RecordResult, String> {
        let dur = duration_secs.clamp(1.0, 30.0);
        cfg.max_duration_secs = (dur + 1.0).min(60.0);
        let session = RecordingSession::start(screencast, geom, cfg, &self.tmp_dir)?;
        let deadline = Instant::now() + Duration::from_secs_f64(dur);
        while Instant::now() < deadline {
            if is_cancelled() {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            thread::sleep(rem.min(Duration::from_millis(50)));
        }
        session.finish()
    }

    pub fn shutdown(&self) {
        if let Some(s) = self.active.lock().unwrap().take() {
            let _ = s.finish();
        }
        if let Some(w) = self.watcher.lock().unwrap().take() {
            let _ = w.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_temp_file_enforces_0700_dir_0600_file_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("tetherd-rec-priv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path_copy;
        {
            let (tmp, _f) = PrivateTempFile::create(&dir, "unit", "tmp").unwrap();
            path_copy = tmp.path().to_path_buf();
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&path_copy).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        assert!(!path_copy.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pace_watch_frames_locks_cfr_to_wall_clock() {
        let frames = vec![
            (0.0, vec![1u8]),
            (0.5, vec![2u8]),
            (1.5, vec![3u8]),
        ];
        let paced = pace_watch_frames(&frames, 0.0, 2.0, 10);
        assert_eq!(paced.len(), 20);
        assert_eq!(paced[0], &[1u8]);
        assert_eq!(paced[4], &[1u8]);
        assert_eq!(paced[5], &[2u8]);
        assert_eq!(paced[14], &[2u8]);
        assert_eq!(paced[15], &[3u8]);
        assert_eq!(paced[19], &[3u8]);
    }
}
