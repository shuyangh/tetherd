//! Native xdg-desktop-portal ScreenCast + PipeWire video capture backend.
//!
//! Zero external screenshot binaries (`spectacle`, `grim`, etc.):
//! 1. Handshakes `org.freedesktop.portal.ScreenCast` via pure-Rust `zbus` (blocking API),
//!    probing `AvailableCursorModes` to prefer `METADATA` (clean cursor-free frames + real
//!    compositor cursor position & raw sprite via `SPA_META_Cursor`), falling back cleanly to
//!    `EMBEDDED` on minimal compositors.
//! 2. Persists `restore_token` in `<plugin_state_dir>/screencast_restore_token` (0600).
//! 3. Streams frames on a background PipeWire thread with a lightweight 640x400 ring buffer
//!    for sub-5 ms captures, pixel-diff `wait_stable`, and before/after diff-region comparison.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use pw::spa::param::video::{VideoFormat, VideoInfoRaw};
use pw::spa::pod::Pod;
use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value as ZValue};
use zbus::MatchRule;

use crate::desktop::DisplayGeometry;

#[derive(Clone)]
pub struct CursorSprite {
    pub width: u32,
    pub height: u32,
    pub hotspot_x: i32,
    pub hotspot_y: i32,
    pub rgba: Vec<u8>,
    pub shape_hash: String,
}

#[derive(Clone)]
pub struct CursorMeta {
    /// Cursor position in raw PipeWire frame pixel coordinates (0..frame.width, 0..frame.height).
    pub phys_pos: (i32, i32),
    pub visible: bool,
    pub sprite: Option<CursorSprite>,
}

#[derive(Clone)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub seq: u64,
    pub captured_at: Instant,
    pub cursor_meta: Option<CursorMeta>,
    /// Portal-reported logical origin (x, y) of the captured monitor/stream when available.
    pub stream_origin: Option<(i32, i32)>,
    /// Portal-reported logical dimensions (w, h) of the captured monitor/stream when available.
    pub stream_logical_size: Option<(u32, u32)>,
}

impl RawFrame {
    /// Return the effective logical geometry for this frame, preferring Portal-reported per-stream
    /// monitor bounds so single-monitor captures in multi-monitor setups map coordinates accurately.
    pub fn effective_geometry(&self, fallback: DisplayGeometry) -> DisplayGeometry {
        let (logical_w, logical_h) = self
            .stream_logical_size
            .filter(|&(w, h)| w > 0 && h > 0)
            .unwrap_or((fallback.logical_w, fallback.logical_h));
        let (origin_x, origin_y) = self
            .stream_origin
            .unwrap_or((fallback.origin_x, fallback.origin_y));
        let scale = if logical_w > 0 && self.width > 0 {
            ((self.width as f64 / logical_w as f64) * 100.0).round() / 100.0
        } else {
            fallback.scale
        };
        DisplayGeometry {
            origin_x,
            origin_y,
            logical_w,
            logical_h,
            physical_w: self.width.max(logical_w),
            physical_h: self.height.max(logical_h),
            scale,
        }
    }
}

/// Compact downscaled thumbnail stored in the PipeWire ring buffer for fast diff & before/after crop.
#[derive(Clone)]
pub struct ThumbFrame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
    #[allow(dead_code)]
    pub seq: u64,
    pub captured_at: Instant,
}

struct PortalSessionInfo {
    _portal_conn: Connection,
    pw_fd: OwnedFd,
    node_id: u32,
    restore_token: Option<String>,
    cursor_mode: u32,
    stream_origin: Option<(i32, i32)>,
    stream_logical_size: Option<(u32, u32)>,
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn rand_token(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}_{}_{}", std::process::id(), nanos)
}

fn sender_to_token(unique_name: &str) -> String {
    unique_name.trim_start_matches(':').replace('.', "_")
}

fn recv_portal_response(
    mut iter: MessageIterator,
    timeout: Duration,
    label: &str,
) -> Result<(u32, HashMap<String, OwnedValue>), String> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(u32, HashMap<String, OwnedValue>), String>>(1);
    let label_owned = label.to_string();
    thread::Builder::new()
        .name("tetherd-portal-wait".into())
        .spawn(move || {
            let res = match iter.next() {
                Some(Ok(msg)) => msg
                    .body()
                    .deserialize::<(u32, HashMap<String, OwnedValue>)>()
                    .map_err(|e| format!("Failed decoding portal Response ({label_owned}): {e}")),
                Some(Err(e)) => Err(format!("D-Bus signal read error ({label_owned}): {e}")),
                None => Err(format!("D-Bus portal signal stream closed ({label_owned})")),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| format!("Failed spawning portal response waiter: {e}"))?;

    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(format!("Timed out waiting for portal ScreenCast.{label}"))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("Portal ScreenCast.{label} response waiter disconnected"))
        }
    }
}

fn wait_portal_response(
    conn: &Connection,
    request_path: &str,
    timeout: Duration,
    label: &str,
) -> Result<(u32, HashMap<String, OwnedValue>), String> {
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.portal.Request")
        .map_err(|e| format!("MatchRule interface error: {e}"))?
        .member("Response")
        .map_err(|e| format!("MatchRule member error: {e}"))?
        .path(request_path)
        .map_err(|e| format!("MatchRule path error: {e}"))?
        .build();

    let iter = MessageIterator::for_match_rule(rule, conn, Some(16))
        .map_err(|e| format!("Failed subscribing to portal Response signal: {e}"))?;

    recv_portal_response(iter, timeout, label)
}

fn portal_call_and_wait(
    conn: &Connection,
    proxy: &Proxy<'_>,
    method: &str,
    req_token: &str,
    call_fn: impl FnOnce(&Proxy<'_>) -> zbus::Result<OwnedObjectPath>,
    timeout: Duration,
) -> Result<HashMap<String, OwnedValue>, String> {
    let unique = conn
        .unique_name()
        .ok_or("D-Bus connection has no unique name")?
        .as_str()
        .to_string();
    let expected_path = format!(
        "/org/freedesktop/portal/desktop/request/{}/{}",
        sender_to_token(&unique),
        req_token
    );

    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.portal.Request")
        .map_err(|e| format!("MatchRule error: {e}"))?
        .member("Response")
        .map_err(|e| format!("MatchRule error: {e}"))?
        .path(expected_path.as_str())
        .map_err(|e| format!("MatchRule error: {e}"))?
        .build();
    let iter = MessageIterator::for_match_rule(rule, conn, Some(16))
        .map_err(|e| format!("Failed subscribing to portal Response: {e}"))?;

    let actual_path = call_fn(proxy)
        .map_err(|e| format!("Portal ScreenCast.{method} failed: {e}"))?;

    let (code, results) = if actual_path.as_str() != expected_path {
        drop(iter);
        wait_portal_response(conn, actual_path.as_str(), timeout, method)?
    } else {
        recv_portal_response(iter, timeout, method)?
    };
    if code != 0 {
        return Err(format!(
            "Portal ScreenCast.{method} was cancelled or denied (response={code})"
        ));
    }
    Ok(results)
}

fn open_portal_screencast(saved_token: Option<&str>) -> Result<PortalSessionInfo, String> {
    let conn = Connection::session()
        .map_err(|e| format!("Cannot connect to D-Bus session bus: {e}"))?;
    let proxy = Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast",
    )
    .map_err(|e| format!("Cannot create ScreenCast portal proxy: {e}"))?;

    // Probe compositor cursor modes: prefer METADATA (4) for clean unobstructed frames + live sprite;
    // gracefully fall back to EMBEDDED (2) on compositors that don't expose METADATA.
    let avail_cursor_modes: u32 = proxy.get_property("AvailableCursorModes").unwrap_or(2);
    let cursor_mode: u32 = if (avail_cursor_modes & 4) != 0 {
        4 // METADATA
    } else if (avail_cursor_modes & 2) != 0 {
        2 // EMBEDDED
    } else {
        1 // HIDDEN
    };

    // 1. CreateSession
    let req1 = rand_token("tetherd_cs");
    let sess_tok = rand_token("tetherd_sess");
    let mut opts1: HashMap<&str, ZValue<'_>> = HashMap::new();
    opts1.insert("handle_token", ZValue::from(req1.as_str()));
    opts1.insert("session_handle_token", ZValue::from(sess_tok.as_str()));
    let res1 = portal_call_and_wait(
        &conn,
        &proxy,
        "CreateSession",
        &req1,
        |p| p.call("CreateSession", &(opts1,)),
        Duration::from_secs(10),
    )?;
    let session_handle_str: String = res1
        .get("session_handle")
        .and_then(|v| v.downcast_ref::<zbus::zvariant::Str<'_>>().ok())
        .map(|s| s.as_str().to_string())
        .ok_or("CreateSession response missing session_handle")?;
    let session_handle = OwnedObjectPath::try_from(session_handle_str)
        .map_err(|e| format!("Invalid session_handle path: {e}"))?;

    // 2. SelectSources (MONITOR=1, probed cursor_mode, persist_mode=2 [until revoked])
    let req2 = rand_token("tetherd_ss");
    let mut opts2: HashMap<&str, ZValue<'_>> = HashMap::new();
    opts2.insert("handle_token", ZValue::from(req2.as_str()));
    opts2.insert("types", ZValue::from(1u32)); // MONITOR
    opts2.insert("multiple", ZValue::from(false));
    opts2.insert("cursor_mode", ZValue::from(cursor_mode));
    opts2.insert("persist_mode", ZValue::from(2u32));
    if let Some(tok) = saved_token {
        if !tok.is_empty() {
            opts2.insert("restore_token", ZValue::from(tok));
        }
    }
    let _ = portal_call_and_wait(
        &conn,
        &proxy,
        "SelectSources",
        &req2,
        |p| p.call("SelectSources", &(&session_handle, opts2)),
        Duration::from_secs(10),
    )?;

    // 3. Start
    let req3 = rand_token("tetherd_st");
    let mut opts3: HashMap<&str, ZValue<'_>> = HashMap::new();
    opts3.insert("handle_token", ZValue::from(req3.as_str()));
    let res3 = portal_call_and_wait(
        &conn,
        &proxy,
        "Start",
        &req3,
        |p| p.call("Start", &(&session_handle, "", opts3)),
        Duration::from_secs(45),
    )?;

    let restore_token = res3
        .get("restore_token")
        .and_then(|v| v.downcast_ref::<zbus::zvariant::Str<'_>>().ok())
        .map(|s| s.as_str().to_string())
        .filter(|s| !s.is_empty());

    let streams_val = res3
        .get("streams")
        .ok_or("ScreenCast.Start response missing streams")?;
    let streams: Vec<(u32, HashMap<String, OwnedValue>)> = streams_val
        .clone()
        .try_into()
        .map_err(|e| format!("Failed parsing ScreenCast streams: {e}"))?;
    let (node_id, stream_props) = streams
        .first()
        .ok_or("ScreenCast.Start returned empty stream list")?;
    let node_id = *node_id;
    let stream_origin: Option<(i32, i32)> = stream_props
        .get("position")
        .and_then(|v| v.clone().try_into().ok());
    let stream_logical_size: Option<(u32, u32)> = stream_props
        .get("size")
        .and_then(|v| <(i32, i32)>::try_from(v.clone()).ok())
        .filter(|&(w, h)| w > 0 && h > 0)
        .map(|(w, h)| (w as u32, h as u32));

    // 4. OpenPipeWireRemote -> OwnedFd
    let empty_opts: HashMap<&str, ZValue<'_>> = HashMap::new();
    let fd: zbus::zvariant::OwnedFd = proxy
        .call("OpenPipeWireRemote", &(&session_handle, empty_opts))
        .map_err(|e| format!("OpenPipeWireRemote failed: {e}"))?;

    Ok(PortalSessionInfo {
        _portal_conn: conn,
        pw_fd: fd.into(),
        node_id,
        restore_token,
        cursor_mode,
        stream_origin,
        stream_logical_size,
    })
}

fn convert_frame_to_rgba(
    src: &[u8],
    width: u32,
    height: u32,
    stride: usize,
    fmt: VideoFormat,
) -> Option<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || stride < w * 4 || src.len() < stride * (h - 1) + w * 4 {
        return None;
    }
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        let row = &src[y * stride..y * stride + w * 4];
        let dst = &mut out[y * w * 4..(y + 1) * w * 4];
        match fmt {
            VideoFormat::BGRx => {
                for (s, d) in row.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
            VideoFormat::BGRA => {
                for (s, d) in row.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = s[3];
                }
            }
            VideoFormat::RGBx => {
                for (s, d) in row.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
                    d[0] = s[0];
                    d[1] = s[1];
                    d[2] = s[2];
                    d[3] = 255;
                }
            }
            VideoFormat::RGBA => {
                dst.copy_from_slice(row);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Extract `SPA_META_Cursor` (position + optional bitmap) directly from the raw PipeWire buffer.
unsafe fn parse_cursor_meta_from_buffer(
    raw_pw_buf: *mut pw::sys::pw_buffer,
    cached_pos: &mut Option<(i32, i32)>,
    cached_visible: &mut bool,
    cached_sprite: &mut Option<CursorSprite>,
) -> Option<CursorMeta> {
    if raw_pw_buf.is_null() {
        return None;
    }
    let spa_buf = unsafe { (*raw_pw_buf).buffer };
    if spa_buf.is_null() {
        return None;
    }
    let n_metas = unsafe { (*spa_buf).n_metas } as usize;
    let metas_ptr = unsafe { (*spa_buf).metas };
    if n_metas == 0 || metas_ptr.is_null() {
        return cached_pos.map(|phys_pos| CursorMeta {
            phys_pos,
            visible: *cached_visible,
            sprite: cached_sprite.clone(),
        });
    }

    let metas = unsafe { std::slice::from_raw_parts(metas_ptr, n_metas) };
    for m in metas {
        if m.type_ != spa::sys::SPA_META_Cursor
            || m.data.is_null()
            || (m.size as usize) < std::mem::size_of::<spa::sys::spa_meta_cursor>()
        {
            continue;
        }
        let c = unsafe { &*(m.data as *const spa::sys::spa_meta_cursor) };
        if c.id == 0 {
            continue;
        }
        *cached_pos = Some((c.position.x, c.position.y));
        let cursor_struct_size = std::mem::size_of::<spa::sys::spa_meta_cursor>();
        let bm_struct_size = std::mem::size_of::<spa::sys::spa_meta_bitmap>();
        if c.bitmap_offset as usize >= cursor_struct_size
            && (c.bitmap_offset as usize + bm_struct_size) <= (m.size as usize)
        {
            let bm_ptr = unsafe { (m.data as *const u8).add(c.bitmap_offset as usize) };
            let bm = unsafe { &*(bm_ptr as *const spa::sys::spa_meta_bitmap) };
            if bm.format != 0 {
                let bw = bm.size.width;
                let bh = bm.size.height;
                if bm.offset == 0 || bw == 0 || bh == 0 || bw > 256 || bh > 256 {
                    *cached_visible = false;
                    *cached_sprite = None;
                } else {
                    let stride = (bm.stride as usize).max((bw as usize) * 4);
                    let total_needed = c.bitmap_offset as usize
                        + bm.offset as usize
                        + stride * (bh as usize);
                    if total_needed <= (m.size as usize) {
                        let px_ptr = unsafe { bm_ptr.add(bm.offset as usize) };
                        let px_slice =
                            unsafe { std::slice::from_raw_parts(px_ptr, stride * (bh as usize)) };
                        let fmt = VideoFormat::from_raw(bm.format);
                        if let Some(rgba) = convert_frame_to_rgba(px_slice, bw, bh, stride, fmt) {
                            let shape_hash = fnv1a_64_hex(&rgba);
                            *cached_visible = true;
                            *cached_sprite = Some(CursorSprite {
                                width: bw,
                                height: bh,
                                hotspot_x: c.hotspot.x,
                                hotspot_y: c.hotspot.y,
                                rgba,
                                shape_hash,
                            });
                        }
                    }
                }
            }
        }
    }

    cached_pos.map(|phys_pos| CursorMeta {
        phys_pos,
        visible: *cached_visible,
        sprite: cached_sprite.clone(),
    })
}

/// Fast nearest-neighbor downsample of an RGBA frame to an RGB thumbnail (target max width 640).
pub fn make_thumb_rgb(rgba: &[u8], w: u32, h: u32, seq: u64, captured_at: Instant) -> ThumbFrame {
    let tw = w.min(640).max(1);
    let th = ((h as u64 * tw as u64) / w.max(1) as u64).max(1) as u32;
    let mut rgb = vec![0u8; (tw as usize) * (th as usize) * 3];
    for ty in 0..th {
        let sy = ((ty as u64 * h as u64) / th as u64).min(h as u64 - 1) as usize;
        let src_row = sy * (w as usize) * 4;
        let dst_row = (ty as usize) * (tw as usize) * 3;
        for tx in 0..tw {
            let sx = ((tx as u64 * w as u64) / tw as u64).min(w as u64 - 1) as usize;
            let si = src_row + sx * 4;
            let di = dst_row + (tx as usize) * 3;
            rgb[di] = rgba[si];
            rgb[di + 1] = rgba[si + 1];
            rgb[di + 2] = rgba[si + 2];
        }
    }
    ThumbFrame {
        width: tw,
        height: th,
        rgb,
        seq,
        captured_at,
    }
}

/// Fast mean L1 RGB pixel difference (0.0 .. 255.0) between two equal-sized thumbnails.
pub fn thumb_mean_diff(a: &ThumbFrame, b: &ThumbFrame) -> f64 {
    if a.width != b.width || a.height != b.height || a.rgb.len() != b.rgb.len() || a.rgb.is_empty()
    {
        return 255.0;
    }
    let stride = 12;
    let mut sum: u64 = 0;
    let mut count: u64 = 0;
    let mut i = 0;
    while i + 2 < a.rgb.len() {
        sum += a.rgb[i].abs_diff(b.rgb[i]) as u64;
        sum += a.rgb[i + 1].abs_diff(b.rgb[i + 1]) as u64;
        sum += a.rgb[i + 2].abs_diff(b.rgb[i + 2]) as u64;
        count += 3;
        i += stride;
    }
    if count == 0 {
        0.0
    } else {
        (sum as f64) / (count as f64)
    }
}

/// Compute normalized bounding box `[x0, y0, x1, y1]` (in 0.0..1.0) of changed pixels between two thumbnails.
pub fn thumb_diff_bbox(a: &ThumbFrame, b: &ThumbFrame) -> Option<[f64; 4]> {
    if a.width != b.width || a.height != b.height || a.rgb.len() != b.rgb.len() {
        return None;
    }
    let w = a.width as usize;
    let h = a.height as usize;
    let mut min_x = w;
    let mut min_y = h;
    let mut max_x = 0usize;
    let mut max_y = 0usize;
    let mut changed = 0usize;
    for y in (0..h).step_by(2) {
        for x in (0..w).step_by(2) {
            let idx = (y * w + x) * 3;
            let d = (a.rgb[idx].abs_diff(b.rgb[idx]) as u16)
                + (a.rgb[idx + 1].abs_diff(b.rgb[idx + 1]) as u16)
                + (a.rgb[idx + 2].abs_diff(b.rgb[idx + 2]) as u16);
            if d > 42 {
                changed += 1;
                if x < min_x {
                    min_x = x;
                }
                if y < min_y {
                    min_y = y;
                }
                if x > max_x {
                    max_x = x;
                }
                if y > max_y {
                    max_y = y;
                }
            }
        }
    }
    if changed < 8 || max_x <= min_x || max_y <= min_y {
        return None;
    }
    Some([
        min_x as f64 / w as f64,
        min_y as f64 / h as f64,
        max_x as f64 / w as f64,
        max_y as f64 / h as f64,
    ])
}

struct ActiveStream {
    _portal_conn: Option<Connection>,
    cursor_mode: u32,
    stream_alive: Arc<AtomicBool>,
    latest: Arc<(Mutex<Option<RawFrame>>, Condvar)>,
    ring: Arc<Mutex<VecDeque<ThumbFrame>>>,
    diag: Arc<Mutex<String>>,
    quit_tx: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl ActiveStream {
    fn start(
        portal_conn: Connection,
        pw_fd: OwnedFd,
        node_id: u32,
        cursor_mode: u32,
        stream_origin: Option<(i32, i32)>,
        stream_logical_size: Option<(u32, u32)>,
    ) -> Result<Self, String> {
        let stream_alive = Arc::new(AtomicBool::new(true));
        let alive_state = Arc::clone(&stream_alive);
        let latest: Arc<(Mutex<Option<RawFrame>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));
        let latest_bg = Arc::clone(&latest);
        let latest_state = Arc::clone(&latest);
        let ring: Arc<Mutex<VecDeque<ThumbFrame>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(24)));
        let ring_bg = Arc::clone(&ring);
        let diag: Arc<Mutex<String>> = Arc::new(Mutex::new(String::from("starting")));
        let diag_bg = Arc::clone(&diag);
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

        let handle = thread::Builder::new()
            .name("tetherd-pw-screencast".into())
            .spawn(move || {
                pw::init();
                let mainloop = match pw::main_loop::MainLoopRc::new(None) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire MainLoop init failed: {e}")));
                        return;
                    }
                };
                let context = match pw::context::ContextBox::new(mainloop.loop_(), None) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire Context init failed: {e}")));
                        return;
                    }
                };
                let core = match context.connect_fd(pw_fd, None) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire connect_fd failed: {e}")));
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
                    *pw::keys::MEDIA_TYPE => "Video",
                    *pw::keys::MEDIA_CATEGORY => "Capture",
                    *pw::keys::MEDIA_ROLE => "Screen",
                };
                let stream = match pw::stream::StreamBox::new(&core, "tetherd-wayland-gui", props) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire Stream init failed: {e}")));
                        return;
                    }
                };

                struct UserData {
                    info: VideoInfoRaw,
                    seq: u64,
                    last_thumb_at: Option<Instant>,
                    cursor_pos: Option<(i32, i32)>,
                    cursor_visible: bool,
                    cursor_sprite: Option<CursorSprite>,
                }
                impl Default for UserData {
                    fn default() -> Self {
                        Self {
                            info: VideoInfoRaw::default(),
                            seq: 0,
                            last_thumb_at: None,
                            cursor_pos: None,
                            cursor_visible: false,
                            cursor_sprite: None,
                        }
                    }
                }

                let latest_cb = Arc::clone(&latest_bg);
                let ring_cb = Arc::clone(&ring_bg);
                let diag_state = Arc::clone(&diag_bg);
                let diag_param = Arc::clone(&diag_bg);
                let diag_proc = Arc::clone(&diag_bg);

                let _listener = match stream
                    .add_local_listener_with_user_data(UserData::default())
                    .state_changed(move |_, _, old, new| {
                        if let Ok(mut d) = diag_state.lock() {
                            *d = format!("state {old:?} -> {new:?}");
                        }
                        if matches!(
                            new,
                            pw::stream::StreamState::Error(_)
                        ) || (matches!(new, pw::stream::StreamState::Unconnected)
                            && !matches!(old, pw::stream::StreamState::Unconnected))
                        {
                            alive_state.store(false, Ordering::SeqCst);
                            let (lock, cvar) = &*latest_state;
                            if let Ok(mut g) = lock.lock() {
                                *g = None;
                            }
                            cvar.notify_all();
                        }
                    })
                    .param_changed(move |stream, user_data, id, param| {
                        let Some(param) = param else { return };
                        if id != spa::param::ParamType::Format.as_raw() {
                            return;
                        }
                        if let Ok((media_type, media_subtype)) =
                            spa::param::format_utils::parse_format(param)
                        {
                            if media_type == spa::param::format::MediaType::Video
                                && media_subtype == spa::param::format::MediaSubtype::Raw
                            {
                                if user_data.info.parse(param).is_ok() {
                                    let w = user_data.info.size().width;
                                    let h = user_data.info.size().height;
                                    let fmt = user_data.info.format();
                                    if let Ok(mut d) = diag_param.lock() {
                                        *d = format!("format {w}x{h} {fmt:?}");
                                    }
                                    let data_types = (1i32 << spa::buffer::DataType::MemPtr.as_raw())
                                        | (1i32 << spa::buffer::DataType::MemFd.as_raw());
                                    let buf_obj = spa::pod::Object {
                                        type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
                                        id: spa::param::ParamType::Buffers.as_raw(),
                                        properties: vec![spa::pod::Property {
                                            key: spa::sys::SPA_PARAM_BUFFERS_dataType,
                                            flags: spa::pod::PropertyFlags::empty(),
                                            value: spa::pod::Value::Int(data_types),
                                        }],
                                    };
                                    // Request SPA_META_Cursor metadata slot alongside buffers (up to 64KB for HiDPI cursor sprites)
                                    let meta_obj = spa::pod::Object {
                                        type_: spa::utils::SpaTypes::ObjectParamMeta.as_raw(),
                                        id: spa::param::ParamType::Meta.as_raw(),
                                        properties: vec![
                                            spa::pod::Property {
                                                key: spa::sys::SPA_PARAM_META_type,
                                                flags: spa::pod::PropertyFlags::empty(),
                                                value: spa::pod::Value::Id(spa::utils::Id(
                                                    spa::sys::SPA_META_Cursor,
                                                )),
                                            },
                                            spa::pod::Property {
                                                key: spa::sys::SPA_PARAM_META_size,
                                                flags: spa::pod::PropertyFlags::empty(),
                                                value: spa::pod::Value::Choice(
                                                    spa::pod::ChoiceValue::Int(
                                                        spa::utils::Choice(
                                                            spa::utils::ChoiceFlags::empty(),
                                                            spa::utils::ChoiceEnum::Range {
                                                                default: 65584,
                                                                min: 1,
                                                                max: 1048576,
                                                            },
                                                        ),
                                                    ),
                                                ),
                                            },
                                        ],
                                    };

                                    let buf_bytes = spa::pod::serialize::PodSerializer::serialize(
                                        std::io::Cursor::new(Vec::new()),
                                        &spa::pod::Value::Object(buf_obj),
                                    )
                                    .ok()
                                    .map(|(c, _)| c.into_inner());
                                    let meta_bytes = spa::pod::serialize::PodSerializer::serialize(
                                        std::io::Cursor::new(Vec::new()),
                                        &spa::pod::Value::Object(meta_obj),
                                    )
                                    .ok()
                                    .map(|(c, _)| c.into_inner());

                                    if let (Some(bb), Some(mb)) = (buf_bytes, meta_bytes) {
                                        if let (Some(bp), Some(mp)) =
                                            (Pod::from_bytes(&bb), Pod::from_bytes(&mb))
                                        {
                                            let mut p = [bp, mp];
                                            let _ = stream.update_params(&mut p);
                                        }
                                    }
                                }
                            }
                        }
                    })
                    .process(move |stream, user_data| {
                        let raw_pw_buf = unsafe { stream.dequeue_raw_buffer() };
                        if raw_pw_buf.is_null() {
                            return;
                        }
                        struct RawBufGuard<'a> {
                            stream: &'a pw::stream::Stream,
                            raw: *mut pw::sys::pw_buffer,
                        }
                        impl Drop for RawBufGuard<'_> {
                            fn drop(&mut self) {
                                unsafe { self.stream.queue_raw_buffer(self.raw) };
                            }
                        }
                        let _guard = RawBufGuard { stream, raw: raw_pw_buf };

                        let cursor_meta = unsafe {
                            parse_cursor_meta_from_buffer(
                                raw_pw_buf,
                                &mut user_data.cursor_pos,
                                &mut user_data.cursor_visible,
                                &mut user_data.cursor_sprite,
                            )
                        };

                        let spa_buf = unsafe { (*raw_pw_buf).buffer };
                        if spa_buf.is_null() || unsafe { (*spa_buf).n_datas == 0 || (*spa_buf).datas.is_null() } {
                            return;
                        }
                        let w = user_data.info.size().width;
                        let h = user_data.info.size().height;
                        let fmt = user_data.info.format();
                        if w == 0 || h == 0 {
                            return;
                        }
                        let d0 = unsafe { &*(*spa_buf).datas };
                        if d0.chunk.is_null() {
                            return;
                        }
                        let chunk = unsafe { &*d0.chunk };
                        let offset = chunk.offset as usize;
                        let size = chunk.size as usize;
                        let stride = (chunk.stride as usize).max((w as usize) * 4);
                        if size == 0 {
                            return;
                        }
                        let rgba_opt = if !d0.data.is_null() && offset + size <= d0.maxsize as usize {
                            let slice = unsafe { std::slice::from_raw_parts(d0.data as *const u8, d0.maxsize as usize) };
                            convert_frame_to_rgba(
                                &slice[offset..offset + size],
                                w,
                                h,
                                stride,
                                fmt,
                            )
                        } else {
                            if let Ok(mut d) = diag_proc.lock() {
                                *d = format!(
                                    "process got unmapped data type={} size={size} stride={stride} {w}x{h} {fmt:?}",
                                    d0.type_
                                );
                            }
                            None
                        };
                        if let Some(rgba) = rgba_opt {
                            let now = Instant::now();
                            user_data.seq += 1;

                            let should_push_thumb = user_data
                                .last_thumb_at
                                .map(|t| now.duration_since(t) >= Duration::from_millis(95))
                                .unwrap_or(true);
                            if should_push_thumb {
                                let thumb = make_thumb_rgb(&rgba, w, h, user_data.seq, now);
                                if let Ok(mut r) = ring_cb.lock() {
                                    if r.len() >= 24 {
                                        r.pop_front();
                                    }
                                    r.push_back(thumb);
                                }
                                user_data.last_thumb_at = Some(now);
                            }

                            let frame = RawFrame {
                                width: w,
                                height: h,
                                rgba,
                                seq: user_data.seq,
                                captured_at: now,
                                cursor_meta,
                                stream_origin,
                                stream_logical_size,
                            };
                            let (lock, cvar) = &*latest_cb;
                            *lock.lock().unwrap() = Some(frame);
                            cvar.notify_all();
                        }
                    })
                    .register()
                {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("PipeWire listener register failed: {e}")));
                        return;
                    }
                };

                let obj = spa::pod::object!(
                    spa::utils::SpaTypes::ObjectParamFormat,
                    spa::param::ParamType::EnumFormat,
                    spa::pod::property!(
                        spa::param::format::FormatProperties::MediaType,
                        Id,
                        spa::param::format::MediaType::Video
                    ),
                    spa::pod::property!(
                        spa::param::format::FormatProperties::MediaSubtype,
                        Id,
                        spa::param::format::MediaSubtype::Raw
                    ),
                    spa::pod::property!(
                        spa::param::format::FormatProperties::VideoFormat,
                        Choice,
                        Enum,
                        Id,
                        VideoFormat::BGRx,
                        VideoFormat::BGRx,
                        VideoFormat::BGRA,
                        VideoFormat::RGBx,
                        VideoFormat::RGBA
                    ),
                    spa::pod::property!(
                        spa::param::format::FormatProperties::VideoSize,
                        Choice,
                        Range,
                        Rectangle,
                        spa::utils::Rectangle { width: 1280, height: 800 },
                        spa::utils::Rectangle { width: 1, height: 1 },
                        spa::utils::Rectangle { width: 8192, height: 8192 }
                    ),
                    spa::pod::property!(
                        spa::param::format::FormatProperties::VideoFramerate,
                        Choice,
                        Range,
                        Fraction,
                        spa::utils::Fraction { num: 30, denom: 1 },
                        spa::utils::Fraction { num: 0, denom: 1 },
                        spa::utils::Fraction { num: 120, denom: 1 }
                    ),
                );
                let pod_bytes: Vec<u8> = match spa::pod::serialize::PodSerializer::serialize(
                    std::io::Cursor::new(Vec::new()),
                    &spa::pod::Value::Object(obj),
                ) {
                    Ok((cursor, _)) => cursor.into_inner(),
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("SPA Pod serialize failed: {e:?}")));
                        return;
                    }
                };
                let Some(pod) = Pod::from_bytes(&pod_bytes) else {
                    let _ = ready_tx.send(Err("Invalid SPA Pod bytes".into()));
                    return;
                };
                let mut params = [pod];

                if let Err(e) = stream.connect(
                    spa::utils::Direction::Input,
                    Some(node_id),
                    pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
                    &mut params,
                ) {
                    let _ = ready_tx.send(Err(format!("PipeWire stream.connect failed: {e}")));
                    return;
                }

                let _ = ready_tx.send(Ok(()));
                mainloop.run();
            })
            .map_err(|e| format!("Failed spawning PipeWire thread: {e}"))?;

        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                _portal_conn: Some(portal_conn),
                cursor_mode,
                stream_alive,
                latest,
                ring,
                diag,
                quit_tx,
                thread: Some(handle),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Timed out initializing PipeWire stream".into()),
        }
    }

    fn is_alive(&self) -> bool {
        self.stream_alive.load(Ordering::Acquire)
    }

    fn latest_frame(&self, wait_timeout: Duration) -> Result<RawFrame, String> {
        if !self.is_alive() {
            let d = self.diag.lock().map(|s| s.clone()).unwrap_or_default();
            return Err(format!("PipeWire screen stream disconnected (diag: {d})"));
        }
        let (lock, cvar) = &*self.latest;
        let mut guard = lock.lock().unwrap();
        if let Some(ref frame) = *guard {
            return Ok(frame.clone());
        }
        let (g, _) = cvar.wait_timeout(guard, wait_timeout).unwrap();
        guard = g;
        if !self.is_alive() {
            let d = self.diag.lock().map(|s| s.clone()).unwrap_or_default();
            return Err(format!("PipeWire screen stream disconnected (diag: {d})"));
        }
        guard.clone().ok_or_else(|| {
            let d = self.diag.lock().map(|s| s.clone()).unwrap_or_default();
            format!("Timed out waiting for first PipeWire screen frame (diag: {d})")
        })
    }

    fn recent_thumbs_since(&self, since: Instant) -> Vec<ThumbFrame> {
        let Ok(r) = self.ring.lock() else {
            return Vec::new();
        };
        let mut out: Vec<ThumbFrame> = r
            .iter()
            .filter(|f| f.captured_at + Duration::from_millis(120) >= since)
            .cloned()
            .collect();
        if out.is_empty() {
            if let Some(last) = r.back() {
                out.push(last.clone());
            }
        }
        out
    }

    fn shutdown(&mut self) {
        let _ = self.quit_tx.send(());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self._portal_conn = None;
    }
}

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct ScreenCastManager {
    token_path: PathBuf,
    active: Mutex<Option<ActiveStream>>,
}

impl ScreenCastManager {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            token_path: state_dir.join("screencast_restore_token"),
            active: Mutex::new(None),
        }
    }

    pub fn has_restore_token(&self) -> bool {
        self.read_token().is_some()
    }

    pub fn is_streaming(&self) -> bool {
        self.active.lock().unwrap().is_some()
    }

    pub fn cursor_mode_name(&self) -> &'static str {
        match self.active.lock().unwrap().as_ref().map(|s| s.cursor_mode) {
            Some(4) => "metadata",
            Some(2) => "embedded",
            Some(1) => "hidden",
            _ => "uninitialized",
        }
    }

    fn read_token(&self) -> Option<String> {
        fs::read_to_string(&self.token_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save_token(&self, token: &str) {
        if let Some(parent) = self.token_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&self.token_path, token).is_ok() {
            let _ = fs::set_permissions(&self.token_path, fs::Permissions::from_mode(0o600));
        }
    }

    fn ensure_stream_locked(&self, guard: &mut Option<ActiveStream>) -> Result<(), String> {
        if guard.as_ref().is_some_and(|s| !s.is_alive()) {
            *guard = None;
        }
        if guard.is_none() {
            let saved = self.read_token();
            let session = open_portal_screencast(saved.as_deref())?;
            if let Some(ref tok) = session.restore_token {
                self.save_token(tok);
            }
            let stream = ActiveStream::start(
                session._portal_conn,
                session.pw_fd,
                session.node_id,
                session.cursor_mode,
                session.stream_origin,
                session.stream_logical_size,
            )?;
            *guard = Some(stream);
        }
        Ok(())
    }

    pub fn capture_frame(&self) -> Result<RawFrame, String> {
        let mut guard = self.active.lock().unwrap();
        let was_active = guard.is_some();
        self.ensure_stream_locked(&mut guard)?;
        let res = guard
            .as_ref()
            .unwrap()
            .latest_frame(Duration::from_secs(5));
        match res {
            Ok(frame) => Ok(frame),
            Err(e) => {
                *guard = None;
                if was_active {
                    // Stream died mid-session; reconnect cleanly once.
                    self.ensure_stream_locked(&mut guard)?;
                    let retry = guard
                        .as_ref()
                        .unwrap()
                        .latest_frame(Duration::from_secs(5));
                    if retry.is_err() {
                        *guard = None;
                    }
                    retry
                } else {
                    Err(e)
                }
            }
        }
    }

    pub fn snapshot_thumb_now(&self) -> Option<ThumbFrame> {
        let frame = self.capture_frame().ok()?;
        Some(make_thumb_rgb(
            &frame.rgba,
            frame.width,
            frame.height,
            frame.seq,
            frame.captured_at,
        ))
    }

    pub fn wait_until_stable(
        &self,
        min_wait_ms: u64,
        max_wait_ms: u64,
        diff_threshold: f64,
    ) -> Result<(RawFrame, u64, f64), String> {
        let t0 = Instant::now();
        if min_wait_ms > 0 {
            thread::sleep(Duration::from_millis(min_wait_ms));
        }
        let mut prev_frame = self.capture_frame()?;
        let mut prev_thumb = make_thumb_rgb(
            &prev_frame.rgba,
            prev_frame.width,
            prev_frame.height,
            prev_frame.seq,
            prev_frame.captured_at,
        );
        let deadline = t0 + Duration::from_millis(max_wait_ms.max(min_wait_ms + 120));
        let mut last_diff = 0.0;
        let mut quiet_streak = 0u32;

        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(110));
            let cur_frame = self.capture_frame()?;
            let cur_thumb = make_thumb_rgb(
                &cur_frame.rgba,
                cur_frame.width,
                cur_frame.height,
                cur_frame.seq,
                cur_frame.captured_at,
            );
            last_diff = thumb_mean_diff(&prev_thumb, &cur_thumb);
            prev_frame = cur_frame;
            prev_thumb = cur_thumb;
            if last_diff <= diff_threshold {
                quiet_streak += 1;
                if quiet_streak >= 2 {
                    break;
                }
            } else {
                quiet_streak = 0;
            }
        }
        Ok((prev_frame, t0.elapsed().as_millis() as u64, last_diff))
    }

    /// Return the earliest "before" thumbnail captured at or since `since` for crisp Before/After diff comparison.
    pub fn pick_before_thumb(&self, before_thumb: Option<ThumbFrame>, since: Instant) -> Option<ThumbFrame> {
        if before_thumb.is_some() {
            return before_thumb;
        }
        let guard = self.active.lock().unwrap();
        let recent = guard.as_ref().map(|s| s.recent_thumbs_since(since))?;
        recent.into_iter().next()
    }

    pub fn shutdown(&self) {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut s) = guard.take() {
            s.shutdown();
        }
    }
}

pub fn probe_portal_available() -> Result<u32, String> {
    let conn = Connection::session()
        .map_err(|e| format!("D-Bus session bus unavailable: {e}"))?;
    let proxy = Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast",
    )
    .map_err(|e| format!("ScreenCast proxy error: {e}"))?;
    let version: u32 = proxy
        .get_property("version")
        .map_err(|e| format!("ScreenCast portal property read failed: {e}"))?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_frame_effective_geometry_prefers_portal_stream_bounds() {
        let frame = RawFrame {
            width: 3840,
            height: 2160,
            rgba: Vec::new(),
            seq: 1,
            captured_at: Instant::now(),
            cursor_meta: None,
            stream_origin: Some((1920, 0)),
            stream_logical_size: Some((1920, 1080)),
        };
        let fallback = DisplayGeometry {
            origin_x: 0,
            origin_y: 0,
            logical_w: 3840,
            logical_h: 1080,
            physical_w: 3840,
            physical_h: 2160,
            scale: 1.0,
        };
        let eff = frame.effective_geometry(fallback);
        assert_eq!(eff.origin_x, 1920);
        assert_eq!(eff.origin_y, 0);
        assert_eq!(eff.logical_w, 1920);
        assert_eq!(eff.logical_h, 1080);
        assert_eq!(eff.scale, 2.0);
    }


    #[test]
    #[ignore]
    fn live_screencast_smoke_test() {
        let state_dir = PathBuf::from(std::env::var("HOME").unwrap())
            .join(".local/state/tetherd/plugins/wayland_gui");
        let mgr = ScreenCastManager::new(&state_dir);
        let t0 = Instant::now();
        let f1 = mgr.capture_frame().expect("first frame failed");
        println!(
            "Frame 1: {}x{} seq={} mode={} in {:?}",
            f1.width,
            f1.height,
            f1.seq,
            mgr.cursor_mode_name(),
            t0.elapsed()
        );
        if let Some(ref cm) = f1.cursor_meta {
            println!(
                "CursorMeta: pos={:?} visible={} sprite={:?}",
                cm.phys_pos,
                cm.visible,
                cm.sprite
                    .as_ref()
                    .map(|s| (s.width, s.height, s.hotspot_x, s.hotspot_y, s.shape_hash.clone()))
            );
        } else {
            println!("CursorMeta: None");
        }
        mgr.shutdown();
    }
}
