mod a11y;
mod desktop;
mod recorder;
mod screencast;
mod uinput;
mod wayland;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tetherd_sdk::{
    export_plugin, CallContext, DoctorCheck, Host, HttpRequest, HttpResponse, Plugin,
    PluginManifest, ToolSpec,
};

use crate::a11y::{focus_window, list_windows, probe_a11y_available, query_ui_tree, UiTreeQuery};
use crate::desktop::{
    launch_detached, process_raw_frame, query_display_geometry, DisplayGeometry, LogicalRegion,
    RenderOptions,
};
use crate::recorder::{RecordConfig, RecordResult, ScreenRecorder, WatchConfig};
use crate::screencast::{probe_portal_available, ScreenCastManager, ThumbFrame};
use crate::uinput::{
    is_pure_typeable_ascii, parse_button, parse_key_name, UInputDevice, KEY_LEFTCTRL,
    KEY_LEFTSHIFT, KEY_V,
};
use crate::wayland::{
    clipboard_get_wayland, clipboard_set_wayland, query_display_geometry_wayland,
    query_outputs_wayland, ClipboardOwner,
};

struct CachedGeom {
    geom: DisplayGeometry,
    fetched_at: Instant,
}

struct LatestImage {
    bytes: Vec<u8>,
    mime_type: &'static str,
}

#[derive(Clone, Copy)]
struct OverlayDefaults {
    ruler: bool,
    show_cursor: bool,
    cursor_label: bool,
    cursor_trail: bool,
    loupe: bool,
    cursor_sprite: bool,
}

impl Default for OverlayDefaults {
    fn default() -> Self {
        Self {
            ruler: true,
            show_cursor: true,
            cursor_label: false,
            cursor_trail: true,
            loupe: true,
            cursor_sprite: true,
        }
    }
}

struct ScreenshotParams<'a> {
    region: Option<LogicalRegion>,
    ruler: bool,
    grid: bool,
    loupe: bool,
    cursor_sprite: bool,
    show_cursor: bool,
    cursor_label: bool,
    cursor_trail: bool,
    cursor_style: &'a str,
    wait_stable: bool,
    settle_ms: u64,
    max_dimension: u32,
    format: &'a str,
    inline_preview: bool,
    before_thumb: Option<ThumbFrame>,
    action_started: Option<Instant>,
    filmstrip: bool,
    step_results: Option<Vec<Value>>,
}

pub struct WaylandGuiPlugin {
    host: Host,
    screencast: Arc<ScreenCastManager>,
    recorder: ScreenRecorder,
    uinput: Mutex<Option<UInputDevice>>,
    prev_cursor: Mutex<Option<(f64, f64)>>,
    last_cursor_hash: Mutex<Option<String>>,
    geom_cache: Mutex<Option<CachedGeom>>,
    latest_img: Mutex<Option<LatestImage>>,
    clipboard_owner: Mutex<Option<ClipboardOwner>>,
    defaults: OverlayDefaults,
}

impl WaylandGuiPlugin {
    fn geometry(&self) -> DisplayGeometry {
        let mut cache = self.geom_cache.lock().unwrap();
        if let Some(ref c) = *cache {
            if c.fetched_at.elapsed() < Duration::from_secs(5) {
                return c.geom;
            }
        }
        let geom = query_display_geometry();
        *cache = Some(CachedGeom {
            geom,
            fetched_at: Instant::now(),
        });
        geom
    }

    fn with_uinput<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut UInputDevice, DisplayGeometry) -> Result<T, String>,
    {
        let geom = self.geometry();
        let mut guard = self.uinput.lock().unwrap();
        if guard.is_none() {
            let dev = UInputDevice::open_and_create(
                (geom.logical_w as f64) * 0.5,
                (geom.logical_h as f64) * 0.5,
            )?;
            *guard = Some(dev);
        }
        let dev = guard.as_mut().unwrap();
        let old_pos = (dev.cur_x, dev.cur_y);
        let res = f(dev, geom);
        if (dev.cur_x - old_pos.0).abs() > 2.0 || (dev.cur_y - old_pos.1).abs() > 2.0 {
            *self.prev_cursor.lock().unwrap() = Some(old_pos);
        }
        if res.is_err() {
            dev.release_all();
        }
        res
    }

    fn sync_uinput_cursor_pos(&self, lx: f64, ly: f64) {
        let mut guard = self.uinput.lock().unwrap();
        if let Some(ref mut dev) = *guard {
            dev.cur_x = lx;
            dev.cur_y = ly;
        }
    }

    fn cursor_pos(&self) -> Option<(f64, f64)> {
        let guard = self.uinput.lock().unwrap();
        guard.as_ref().map(|d| (d.cur_x, d.cur_y))
    }

    fn stage_recorded_video(&self, res: RecordResult) -> Result<Value, String> {
        let out_staged = self.host.stage_file(".mp4")?;
        let out_str = out_staged.to_string_lossy().into_owned();
        if let Err(e) = fs::write(&out_staged, &res.mp4_bytes) {
            let _ = self.host.unstage_file(&out_str);
            return Err(format!("Failed writing recorded MP4: {e}"));
        }
        let grant = match self.host.prepare_download(&out_str, "video/mp4", 1800) {
            Ok(g) => {
                let _ = self.host.set_staged_expiry(&out_str, 1800);
                g
            }
            Err(e) => {
                let _ = self.host.unstage_file(&out_str);
                return Err(e);
            }
        };
        Ok(json!({
            "recording": false,
            "format": "video/mp4",
            "duration_secs": res.duration_secs,
            "fps": res.fps,
            "video_size": [res.width, res.height],
            "frames_encoded": res.frames_encoded,
            "audio_included": res.audio_included,
            "audio_bytes": res.audio_bytes,
            "window_secs": res.window_secs,
            "new_from_secs": res.new_from_secs,
            "overlap_secs": res.overlap_secs,
            "size_bytes": res.mp4_bytes.len(),
            "transfer": {
                "url": grant.get("url").cloned().unwrap_or(Value::Null),
                "cloud_filename": grant.get("cloud_filename").cloned().unwrap_or(Value::Null),
                "size_bytes": res.mp4_bytes.len(),
                "cloud_python": grant.get("cloud_python").cloned().unwrap_or(Value::Null),
            },
        }))
    }

    fn take_screenshot(&self, p: ScreenshotParams<'_>) -> Result<Value, String> {
        let t0 = Instant::now();
        let geom = self.geometry();

        let (mut frame, stable_waited_ms, stable_diff) = if p.wait_stable {
            let min_w = p.settle_ms.min(400);
            let max_w = p.settle_ms.max(900).min(5000);
            let (f, w, d) = self.screencast.wait_until_stable(min_w, max_w, 0.85)?;
            (f, Some(w), Some(d))
        } else {
            if p.settle_ms > 0 {
                thread::sleep(Duration::from_millis(p.settle_ms));
            }
            (self.screencast.capture_frame()?, None, None)
        };

        // Cold-start cursor metadata wake-up: on a freshly opened PipeWire ScreenCast stream,
        // KWin omits SPA_META_Cursor until the pointer moves at least 1px. Emit a zero-drift
        // relative micro-nudge (+1px / -1px) and grab the next frame so cursor_pos & bitmap
        // are immediately populated without relocating the user's cursor.
        if p.show_cursor
            && frame.cursor_meta.is_none()
            && self.screencast.cursor_mode_name() == "metadata"
        {
            if self.with_uinput(|dev, _| dev.nudge_cursor_in_place()).is_ok() {
                thread::sleep(Duration::from_millis(25));
                if let Ok(fresh) = self.screencast.capture_frame() {
                    if fresh.cursor_meta.is_some() {
                        frame = fresh;
                    }
                }
            }
        }

        let frame_seq = frame.seq;
        let capture_ms = t0.elapsed().as_millis() as u64;

        let before_thumb = if p.filmstrip && p.region.is_none() {
            let since = p
                .action_started
                .unwrap_or_else(|| Instant::now() - Duration::from_millis(1200));
            self.screencast.pick_before_thumb(p.before_thumb, since)
        } else {
            None
        };

        let geom = frame.effective_geometry(geom);
        let scale_x = (frame.width as f64) / (geom.logical_w.max(1) as f64);
        let scale_y = (frame.height as f64) / (geom.logical_h.max(1) as f64);
        let cursor_meta = frame.cursor_meta.clone();
        let cursor_visible = cursor_meta.as_ref().map(|c| c.visible);
        let cursor_sprite = cursor_meta.as_ref().and_then(|c| c.sprite.clone());
        let cursor_shape_hash = cursor_sprite.as_ref().map(|s| s.shape_hash.clone());
        let cursor_shape_changed = {
            let mut last_h = self.last_cursor_hash.lock().unwrap();
            let changed = match (&*last_h, &cursor_shape_hash) {
                (Some(prev), Some(curr)) => prev != curr,
                _ => false,
            };
            if cursor_shape_hash.is_some() {
                *last_h = cursor_shape_hash.clone();
            }
            changed
        };

        // Keep uinput's tracked cursor position synchronized with the real compositor cursor.
        if let Some(ref cm) = cursor_meta {
            let lx = cm.phys_pos.0 as f64 / scale_x.max(0.01);
            let ly = cm.phys_pos.1 as f64 / scale_y.max(0.01);
            self.sync_uinput_cursor_pos(lx, ly);
        }

        let cursor = if p.show_cursor {
            cursor_meta
                .as_ref()
                .map(|cm| {
                    (
                        cm.phys_pos.0 as f64 / scale_x.max(0.01),
                        cm.phys_pos.1 as f64 / scale_y.max(0.01),
                    )
                })
                .or_else(|| self.cursor_pos())
        } else {
            None
        };
        let prev_cursor = if p.show_cursor {
            *self.prev_cursor.lock().unwrap()
        } else {
            None
        };

        let opts = RenderOptions {
            region: p.region,
            ruler: p.ruler,
            grid: p.grid,
            loupe: p.loupe,
            show_cursor_sprite: p.cursor_sprite,
            cursor_label: p.cursor_label,
            cursor_trail: p.cursor_trail,
            cursor_style: p.cursor_style,
            cursor_logical: cursor,
            prev_cursor_logical: prev_cursor,
            cursor_sprite: cursor_sprite.as_ref(),
            cursor_shape_changed,
            before_thumb: before_thumb.as_ref(),
            show_diff: p.filmstrip,
            max_dimension: p.max_dimension,
            format: p.format,
            include_inline_preview: p.inline_preview,
        };
        let processed = process_raw_frame(frame, geom, &opts)?;

        *self.latest_img.lock().unwrap() = Some(LatestImage {
            bytes: processed.file_bytes.clone(),
            mime_type: processed.mime_type,
        });

        let out_staged = self.host.stage_file(processed.ext)?;
        let out_str = out_staged.to_string_lossy().into_owned();
        if let Err(e) = fs::write(&out_staged, &processed.file_bytes) {
            let _ = self.host.unstage_file(&out_str);
            return Err(format!("Failed writing processed screenshot: {e}"));
        }
        let grant = match self.host.prepare_download(&out_str, processed.mime_type, 1800) {
            Ok(g) => {
                let _ = self.host.set_staged_expiry(&out_str, 1800);
                g
            }
            Err(e) => {
                let _ = self.host.unstage_file(&out_str);
                return Err(e);
            }
        };

        let mut meta = json!({
            "logical_size": [geom.logical_w, geom.logical_h],
            "physical_size": [processed.raw_w, processed.raw_h],
            "scale": geom.scale,
            "image_size": [processed.image_w, processed.image_h],
            "screen_height": processed.screen_h,
            "hud_included": processed.hud_included,
            "cursor_mode": self.screencast.cursor_mode_name(),
            "cursor_visible": cursor_visible,
            "cursor_shape_hash": cursor_shape_hash,
            "cursor_shape_changed": cursor_shape_changed,
            "diff_region": processed.diff_region_logical,
            "format": processed.mime_type,
            "frame_seq": frame_seq,
            "capture_ms": capture_ms,
            "stable_waited_ms": stable_waited_ms,
            "stable_diff": stable_diff.map(|d| (d * 100.0).round() / 100.0),
            "total_ms": t0.elapsed().as_millis() as u64,
            "region": p.region.map(|r| json!({ "x": r.x, "y": r.y, "w": r.w, "h": r.h })),
            "cursor": cursor.map(|(x, y)| json!([x.round() as i64, y.round() as i64])),
            "transfer": {
                "url": grant.get("url").cloned().unwrap_or(Value::Null),
                "cloud_filename": grant.get("cloud_filename").cloned().unwrap_or(Value::Null),
                "size_bytes": processed.file_bytes.len(),
                "cloud_python": grant.get("cloud_python").cloned().unwrap_or(Value::Null),
            },
            "coordinate_note": "Top area y=0..screen_height is 1:1 logical coordinates (0..logical_w, 0..logical_h). Bottom HUD strip (if present) shows 2x native cursor loupe + before/mid/after motion filmstrip without occluding the screen.",
        });
        if let Some(results) = p.step_results {
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("steps_completed".into(), json!(results.len()));
                obj.insert("step_results".into(), Value::Array(results));
            }
        }

        let mut content = Vec::new();
        if let Some(b64) = processed.jpeg_preview_b64 {
            content.push(json!({
                "type": "image",
                "data": b64,
                "mimeType": "image/jpeg",
            }));
        }
        content.push(json!({
            "type": "text",
            "text": meta.to_string(),
        }));
        Ok(json!({ "content": content, "isError": false }))
    }

    fn type_text_smart(
        &self,
        text: &str,
        paste_mode: &str,
        terminal_paste: bool,
        delay_ms: u64,
        ctx: &CallContext,
    ) -> Result<(&'static str, bool), String> {
        let has_url_or_shift_risk = text.chars().any(|c| {
            matches!(c, ':' | '/' | '?' | '=' | '&' | '@' | '#' | '%' | '\\' | '\n')
                || c.is_ascii_uppercase()
        });
        let use_clipboard = match paste_mode {
            "clipboard" => true,
            "uinput" => false,
            _ => !is_pure_typeable_ascii(text) || text.len() > 20 || has_url_or_shift_risk,
        };

        if !use_clipboard {
            self.with_uinput(|dev, _| dev.type_ascii(text, delay_ms, &|| ctx.is_cancelled()))?;
            thread::sleep(Duration::from_millis(55));
            return Ok(("uinput", false));
        }

        let prev = clipboard_get_wayland().ok().filter(|s| !s.is_empty());
        let owner = clipboard_set_wayland(text.to_string())?;
        *self.clipboard_owner.lock().unwrap() = Some(owner);
        thread::sleep(Duration::from_millis(55));
        self.with_uinput(|dev, _| {
            if terminal_paste {
                dev.press_combo(&[KEY_LEFTCTRL, KEY_LEFTSHIFT, KEY_V])
            } else {
                dev.press_combo(&[KEY_LEFTCTRL, KEY_V])
            }
        })?;
        thread::sleep(Duration::from_millis(160));
        let mut restored_ok = false;
        if let Some(old) = prev {
            if let Ok(restored) = clipboard_set_wayland(old) {
                *self.clipboard_owner.lock().unwrap() = Some(restored);
                restored_ok = true;
            }
        }
        Ok(("clipboard", restored_ok))
    }

    fn exec_pointer_step(&self, args: &Value, ctx: &CallContext) -> Result<Value, String> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("click");
        let x = args.get("x").and_then(|v| v.as_f64());
        let y = args.get("y").and_then(|v| v.as_f64());
        let duration_ms = args.get("duration_ms").and_then(|v| v.as_u64());
        let human_curve = args
            .get("human_curve")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let button_str = args
            .get("button")
            .and_then(|v| v.as_str())
            .unwrap_or("left");
        let btn = parse_button(button_str)?;

        self.with_uinput(|dev, geom| {
            let cancel = || ctx.is_cancelled();
            if let (Some(tx), Some(ty)) = (x, y) {
                dev.smooth_move_to(
                    tx - geom.origin_x as f64,
                    ty - geom.origin_y as f64,
                    geom.logical_w,
                    geom.logical_h,
                    duration_ms,
                    human_curve,
                    &cancel,
                )?;
            }
            match action {
                "move" => {}
                "click" => {
                    thread::sleep(Duration::from_millis(22));
                    dev.click_button(btn, 1)?;
                }
                "double_click" => {
                    thread::sleep(Duration::from_millis(22));
                    dev.click_button(btn, 2)?;
                }
                "triple_click" => {
                    thread::sleep(Duration::from_millis(22));
                    dev.click_button(btn, 3)?;
                }
                "down" => dev.key_down(btn)?,
                "up" => dev.key_up(btn)?,
                "drag" => {
                    let to_x = args
                        .get("to_x")
                        .and_then(|v| v.as_f64())
                        .ok_or("drag requires 'to_x'")?;
                    let to_y = args
                        .get("to_y")
                        .and_then(|v| v.as_f64())
                        .ok_or("drag requires 'to_y'")?;
                    thread::sleep(Duration::from_millis(25));
                    dev.key_down(btn)?;
                    thread::sleep(Duration::from_millis(45));
                    dev.smooth_move_to(
                        to_x - geom.origin_x as f64,
                        to_y - geom.origin_y as f64,
                        geom.logical_w,
                        geom.logical_h,
                        duration_ms.or(Some(280)),
                        human_curve,
                        &cancel,
                    )?;
                    thread::sleep(Duration::from_millis(35));
                    dev.key_up(btn)?;
                }
                "scroll" => {
                    let dx = args.get("dx").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let dy = args.get("dy").and_then(|v| v.as_f64()).unwrap_or(3.0);
                    let steps = args
                        .get("steps")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(10) as u32;
                    dev.smooth_scroll(dx, dy, steps, &cancel)?;
                }
                other => return Err(format!("Unknown pointer action '{other}'")),
            }
            Ok(json!({
                "action": action,
                "cursor": [dev.cur_x.round() as i64, dev.cur_y.round() as i64],
            }))
        })
    }

    fn exec_keyboard_step(&self, args: &Value, ctx: &CallContext) -> Result<Value, String> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("type");
        match action {
            "type" => {
                let text = args
                    .get("text")
                    .and_then(|v| v.as_str())
                    .ok_or("type requires 'text'")?;
                let paste_mode = args
                    .get("paste_mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto");
                let terminal_paste = args
                    .get("terminal_paste")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let delay_ms = args
                    .get("delay_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(24);
                let (method, clipboard_restored) =
                    self.type_text_smart(text, paste_mode, terminal_paste, delay_ms, ctx)?;
                Ok(json!({
                    "action": "type",
                    "method": method,
                    "chars": text.chars().count(),
                    "clipboard_restored": clipboard_restored,
                }))
            }
            "key" => {
                let key_name = args
                    .get("key")
                    .and_then(|v| v.as_str())
                    .ok_or("key action requires 'key'")?;
                let code = parse_key_name(key_name)?;
                self.with_uinput(|dev, _| dev.press_combo(&[code]))?;
                thread::sleep(Duration::from_millis(30));
                Ok(json!({ "action": "key", "key": key_name }))
            }
            "combo" => {
                let keys: Vec<String> = args
                    .get("keys")
                    .and_then(|v| v.as_array())
                    .ok_or("combo requires 'keys' array (e.g. ['ctrl', 'c'])")?
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                let mut codes = Vec::with_capacity(keys.len());
                for k in &keys {
                    codes.push(parse_key_name(k)?);
                }
                self.with_uinput(|dev, _| dev.press_combo(&codes))?;
                thread::sleep(Duration::from_millis(30));
                Ok(json!({ "action": "combo", "keys": keys }))
            }
            "down" => {
                let key_name = args
                    .get("key")
                    .and_then(|v| v.as_str())
                    .ok_or("down requires 'key'")?;
                let code = parse_key_name(key_name)?;
                self.with_uinput(|dev, _| dev.key_down(code))?;
                Ok(json!({ "action": "down", "key": key_name }))
            }
            "up" => {
                let key_name = args
                    .get("key")
                    .and_then(|v| v.as_str())
                    .ok_or("up requires 'key'")?;
                let code = parse_key_name(key_name)?;
                self.with_uinput(|dev, _| dev.key_up(code))?;
                Ok(json!({ "action": "up", "key": key_name }))
            }
            other => Err(format!("Unknown keyboard action '{other}'")),
        }
    }
}

fn parse_region(args: &Value) -> Option<LogicalRegion> {
    args.get("region").and_then(|r| {
        Some(LogicalRegion {
            x: r.get("x")?.as_u64()? as u32,
            y: r.get("y")?.as_u64()? as u32,
            w: r.get("w")?.as_u64()? as u32,
            h: r.get("h")?.as_u64()? as u32,
        })
    })
}

impl Plugin for WaylandGuiPlugin {
    fn static_name() -> &'static str {
        "wayland_gui"
    }

    fn init(host: Host) -> Result<Self, String> {
        let state_dir = host.state_dir()?;
        let recorder_tmp = state_dir.join("tmp");
        let screencast = Arc::new(ScreenCastManager::new(&state_dir));
        host.info("wayland_gui plugin initialized (native uinput + wayland + pipewire video/audio + at-spi2)");
        let mut defaults = OverlayDefaults::default();
        if let Ok(cfg) = host.config::<Value>() {
            if let Some(b) = cfg.get("ruler").and_then(|v| v.as_bool()) { defaults.ruler = b; }
            if let Some(b) = cfg.get("show_cursor").and_then(|v| v.as_bool()) { defaults.show_cursor = b; }
            if let Some(b) = cfg.get("cursor_label").and_then(|v| v.as_bool()) { defaults.cursor_label = b; }
            if let Some(b) = cfg.get("cursor_trail").and_then(|v| v.as_bool()) { defaults.cursor_trail = b; }
            if let Some(b) = cfg.get("loupe").and_then(|v| v.as_bool()) { defaults.loupe = b; }
            if let Some(b) = cfg.get("cursor_sprite").and_then(|v| v.as_bool()) { defaults.cursor_sprite = b; }
        }
        Ok(Self {
            host,
            screencast,
            recorder: ScreenRecorder::new(recorder_tmp),
            uinput: Mutex::new(None),
            prev_cursor: Mutex::new(None),
            last_cursor_hash: Mutex::new(None),
            geom_cache: Mutex::new(None),
            latest_img: Mutex::new(None),
            clipboard_owner: Mutex::new(None),
            defaults,
        })
    }

    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            name: "wayland_gui".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Native Wayland GUI automation & screen+audio recording via /dev/uinput, Wayland wire protocol, Portal ScreenCast + PipeWire video/audio, and AT-SPI2 accessibility tree.".into(),
            instructions: Some(
                "For Wayland GUI control, call gui_screenshot (fast JPEG with ruler, cursor reticle/native cursor, and 2x HiDPI loupe) or gui_ui_tree (AT-SPI2 bounds), prefer gui_batch for multi-step actions, and use gui_record (action='clip' or 'start'/'stop') to capture desktop video + system audio clips (MP4) when watching videos or dynamic animations."
                    .into(),
            ),
            requires_write: false,
            requires_shell: false,
            has_http_handler: true,
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        let read_ann = json!({ "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false });
        let gui_ann = json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false });
        vec![
            ToolSpec {
                name: "gui_screenshot".into(),
                description: "Capture the Wayland desktop directly from PipeWire ScreenCast (1:1 logical coordinates + optional 100px edge ruler, 2x native HiDPI cursor loupe, and dynamic motion filmstrip). Fast JPEG by default.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "region": {
                            "type": "object",
                            "properties": {
                                "x": { "type": "integer", "minimum": 0 },
                                "y": { "type": "integer", "minimum": 0 },
                                "w": { "type": "integer", "minimum": 1 },
                                "h": { "type": "integer", "minimum": 1 }
                            },
                            "required": ["x", "y", "w", "h"]
                        },
                        "ruler": { "type": "boolean", "default": true, "description": "Draw lightweight 100px coordinate ruler along top/left edges." },
                        "grid": { "type": "boolean", "default": false },
                        "loupe": { "type": "boolean", "default": true, "description": "Attach 2x native HiDPI zoomed crop around the cursor in the bottom HUD." },
                        "filmstrip": { "type": "boolean", "default": false, "description": "Attach recent before/mid/after keyframes in the bottom HUD." },
                        "wait_stable": { "type": "boolean", "default": false, "description": "Wait until PipeWire frame diff stabilizes before capturing." },
                        "show_cursor": { "type": "boolean", "default": true, "description": "Draw high-contrast hollow double-ring cursor reticle on main screen." },
                        "cursor_label": { "type": "boolean", "default": false, "description": "Draw coordinate text pill next to cursor on main screen (default false to avoid occluding text)." },
                        "cursor_trail": { "type": "boolean", "default": true, "description": "Draw dashed motion trail from previous cursor position." },
                        "cursor_style": { "type": "string", "enum": ["reticle", "native", "none"], "default": "reticle", "description": "Cursor rendering on main screen: reticle (hollow double-ring), native (real OS cursor bitmap), or none." },
                        "cursor_sprite": { "type": "boolean", "default": true, "description": "Show raw cursor sprite tile in bottom HUD." },
                        "diff_panel": { "type": "boolean", "default": false, "description": "Show Before/After diff-region panel in bottom HUD (alias of filmstrip)." },
                        "format": { "type": "string", "enum": ["jpeg", "png"], "default": "jpeg" },
                        "max_dimension": { "type": "integer", "default": 1920, "minimum": 320, "maximum": 4096 },
                        "inline_preview": { "type": "boolean", "default": true }
                    }
                }),
                annotations: Some(read_ann.clone()),
                read_only_safe: true,
                timeout_secs: Some(60),
            },
            ToolSpec {
                name: "gui_record".into(),
                description: "Record or near-realtime watch desktop video + system audio from PipeWire ScreenCast & PipeWire sink monitor into compact MP4 clips. Actions: 'clip' (1-30s clip), 'start'/'stop' (record across actions), 'watch_start'/'watch_pull'/'watch_stop' (continuous ring-buffer with sliding-window overlap for near-realtime watching), 'status'.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["clip", "start", "stop", "watch_start", "watch_pull", "watch_stop", "status"], "default": "clip" },
                        "duration_secs": { "type": "number", "default": 6.0, "minimum": 1.0, "maximum": 30.0, "description": "Clip length in seconds when action='clip'." },
                        "max_duration_secs": { "type": "number", "default": 30.0, "minimum": 1.0, "maximum": 60.0, "description": "Safety auto-stop duration when action='start'." },
                        "chunk_secs": { "type": "number", "default": 4.0, "minimum": 1.0, "maximum": 20.0, "description": "New content window per action='watch_pull'." },
                        "overlap_secs": { "type": "number", "default": 0.75, "minimum": 0.0, "maximum": 3.0, "description": "Sliding-window boundary overlap prepended to each watch_pull slice so words/animations across boundaries stay intact." },
                        "wait_if_short": { "type": "boolean", "default": true, "description": "Wait briefly during watch_pull if less than chunk_secs of new content has elapsed." },
                        "ring_secs": { "type": "number", "default": 30.0, "minimum": 8.0, "maximum": 60.0, "description": "Rolling ring buffer retention in seconds for action='watch_start'." },
                        "max_watch_secs": { "type": "number", "default": 300.0, "minimum": 10.0, "maximum": 600.0, "description": "Safety auto-stop timeout for action='watch_start'." },
                        "fps": { "type": "integer", "default": 15, "minimum": 5, "maximum": 30 },
                        "max_dimension": { "type": "integer", "default": 1280, "minimum": 320, "maximum": 1920 },
                        "include_audio": { "type": "boolean", "default": true, "description": "Capture desktop system audio natively via PipeWire sink monitor." },
                        "cursor_style": { "type": "string", "enum": ["native", "reticle", "none"], "default": "native" },
                        "region": {
                            "type": "object",
                            "properties": {
                                "x": { "type": "integer", "minimum": 0 },
                                "y": { "type": "integer", "minimum": 0 },
                                "w": { "type": "integer", "minimum": 16 },
                                "h": { "type": "integer", "minimum": 16 }
                            },
                            "required": ["x", "y", "w", "h"]
                        }
                    }
                }),
                annotations: Some(read_ann.clone()),
                read_only_safe: true,
                timeout_secs: Some(90),
            },
            ToolSpec {
                name: "gui_pointer".into(),
                description: "Smooth human-like Wayland mouse/pointer control via /dev/uinput (move, click, double_click, triple_click, down, up, drag, scroll). Logical screen pixels; for scroll, positive dy scrolls DOWN and negative dy scrolls UP.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["move", "click", "double_click", "triple_click", "down", "up", "drag", "scroll"], "default": "click" },
                        "x": { "type": "number" },
                        "y": { "type": "number" },
                        "to_x": { "type": "number" },
                        "to_y": { "type": "number" },
                        "button": { "type": "string", "enum": ["left", "right", "middle", "side", "extra"], "default": "left" },
                        "dx": { "type": "number", "default": 0, "description": "Horizontal scroll notches (positive=right, negative=left)." },
                        "dy": { "type": "number", "default": 3, "description": "Vertical scroll notches (positive=DOWN, negative=UP)." },
                        "steps": { "type": "integer", "default": 10, "minimum": 1, "maximum": 40 },
                        "duration_ms": { "type": "integer", "minimum": 0, "maximum": 3000 },
                        "human_curve": { "type": "boolean", "default": true },
                        "screenshot_after": { "type": "boolean", "default": false },
                        "wait_stable": { "type": "boolean", "default": true },
                        "filmstrip": { "type": "boolean", "default": true },
                        "settle_ms": { "type": "integer", "default": 180, "minimum": 0, "maximum": 4000 }
                    }
                }),
                annotations: Some(gui_ann.clone()),
                read_only_safe: false,
                timeout_secs: Some(60),
            },
            ToolSpec {
                name: "gui_keyboard".into(),
                description: "Send Wayland keyboard input via /dev/uinput (type text with automatic native Wayland clipboard paste + auto-restore for Chinese/Unicode/URLs, single key, or hotkey combo like ['ctrl','l']).".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["type", "key", "combo", "down", "up"], "default": "type" },
                        "text": { "type": "string" },
                        "key": { "type": "string" },
                        "keys": { "type": "array", "items": { "type": "string" } },
                        "paste_mode": { "type": "string", "enum": ["auto", "uinput", "clipboard"], "default": "auto" },
                        "terminal_paste": { "type": "boolean", "default": false },
                        "delay_ms": { "type": "integer", "default": 24, "minimum": 5, "maximum": 250 },
                        "screenshot_after": { "type": "boolean", "default": false },
                        "wait_stable": { "type": "boolean", "default": true },
                        "settle_ms": { "type": "integer", "default": 180, "minimum": 0, "maximum": 4000 }
                    }
                }),
                annotations: Some(gui_ann.clone()),
                read_only_safe: false,
                timeout_secs: Some(60),
            },
            ToolSpec {
                name: "gui_batch".into(),
                description: "Execute a sequence of GUI actions smoothly in one round-trip (move, click, double_click, drag, scroll [dy>0 DOWN, dy<0 UP], type, key, combo, sleep, clipboard_set) with per-step status results, automatic PipeWire wait_stable, and before/after diff panel + 2x cursor loupe.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "steps": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 40,
                            "items": { "type": "object" }
                        },
                        "screenshot_after": { "type": "boolean", "default": true },
                        "wait_stable": { "type": "boolean", "default": true, "description": "Wait for PipeWire frames to stop changing (up to settle_ms, min 180ms) instead of blind sleeping." },
                        "settle_ms": { "type": "integer", "default": 1200, "minimum": 0, "maximum": 5000 },
                        "ruler": { "type": "boolean", "default": true },
                        "loupe": { "type": "boolean", "default": true },
                        "show_cursor": { "type": "boolean", "default": true },
                        "cursor_label": { "type": "boolean", "default": false },
                        "cursor_trail": { "type": "boolean", "default": true },
                        "cursor_style": { "type": "string", "enum": ["reticle", "native", "none"], "default": "reticle" },
                        "cursor_sprite": { "type": "boolean", "default": true },
                        "diff_panel": { "type": "boolean", "default": true },
                        "filmstrip": { "type": "boolean", "default": true },
                        "grid": { "type": "boolean", "default": false },
                        "format": { "type": "string", "enum": ["jpeg", "png"], "default": "jpeg" },
                        "max_dimension": { "type": "integer", "default": 1920, "minimum": 320, "maximum": 4096 },
                        "inline_preview": { "type": "boolean", "default": true }
                    },
                    "required": ["steps"]
                }),
                annotations: Some(gui_ann.clone()),
                read_only_safe: false,
                timeout_secs: Some(120),
            },
            ToolSpec {
                name: "gui_ui_tree".into(),
                description: "Query live UI accessibility tree natively over AT-SPI2 D-Bus (zero external CLI): prioritizes active window, prunes hidden subtrees, returns interactive element names, roles, states, exact bounding boxes, and click centers; supports text/role/app filtering or point hit-testing via at_point=[x,y].".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Case-insensitive substring match against element name or role." },
                        "role": { "type": "string", "description": "Optional role filter (e.g. 'push button', 'link', 'entry', 'page tab')." },
                        "app": { "type": "string", "description": "Optional application name filter (e.g. 'plasmashell', 'firefox')." },
                        "at_point": {
                            "type": "array",
                            "items": { "type": "integer" },
                            "minItems": 2,
                            "maxItems": 2,
                            "description": "Optional [x, y] logical coordinate to hit-test the exact UI element under that point."
                        },
                        "active_only": { "type": "boolean", "default": false },
                        "interactive_only": { "type": "boolean", "default": true },
                        "max_depth": { "type": "integer", "default": 12, "minimum": 1, "maximum": 20 },
                        "max_items": { "type": "integer", "default": 60, "minimum": 1, "maximum": 200 },
                        "time_budget_ms": { "type": "integer", "default": 1000, "minimum": 150, "maximum": 5000 }
                    }
                }),
                annotations: Some(read_ann.clone()),
                read_only_safe: true,
                timeout_secs: Some(15),
            },
            ToolSpec {
                name: "gui_clipboard".into(),
                description: "Read or write the Wayland desktop clipboard natively via ext_data_control_manager_v1.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["get", "set"], "default": "get" },
                        "text": { "type": "string" }
                    },
                    "required": ["action"]
                }),
                annotations: Some(gui_ann.clone()),
                read_only_safe: false,
                timeout_secs: Some(15),
            },
            ToolSpec {
                name: "gui_desktop".into(),
                description: "Inspect Wayland display/multi-monitor geometry & state (action='state'), list top-level windows (action='windows'), focus a window by title/app (action='focus_window'), or launch a desktop application/URL detached (action='launch').".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["state", "windows", "focus_window", "launch"], "default": "state" },
                        "program": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" }, "default": [] },
                        "query": { "type": "string", "description": "Window title or app substring for action='focus_window'." },
                        "app": { "type": "string", "description": "Optional app name filter for action='windows' or 'focus_window'." }
                    }
                }),
                annotations: Some(read_ann),
                read_only_safe: false,
                timeout_secs: Some(30),
            },
        ]
    }

    fn call(&self, tool: &str, args: Value, ctx: &CallContext) -> Result<Value, String> {
        match tool {
            "gui_screenshot" => {
                let d = self.defaults;
                let ruler = args.get("ruler").and_then(|v| v.as_bool()).unwrap_or(d.ruler);
                let grid = args.get("grid").and_then(|v| v.as_bool()).unwrap_or(false);
                let loupe = args.get("loupe").and_then(|v| v.as_bool()).unwrap_or(d.loupe);
                let cursor_sprite = args.get("cursor_sprite").and_then(|v| v.as_bool()).unwrap_or(d.cursor_sprite);
                let filmstrip = args
                    .get("diff_panel")
                    .or_else(|| args.get("filmstrip"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wait_stable = args
                    .get("wait_stable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let show_cursor = args
                    .get("show_cursor")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(d.show_cursor);
                let cursor_label = args
                    .get("cursor_label")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(d.cursor_label);
                let cursor_trail = args
                    .get("cursor_trail")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(d.cursor_trail);
                let cursor_style = args
                    .get("cursor_style")
                    .and_then(|v| v.as_str())
                    .unwrap_or(if show_cursor { "reticle" } else { "none" });
                let format = args
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("jpeg");
                let max_dimension = args
                    .get("max_dimension")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1920) as u32;
                let inline_preview = args
                    .get("inline_preview")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let region = parse_region(&args);
                self.take_screenshot(ScreenshotParams {
                    region,
                    ruler,
                    grid,
                    loupe,
                    cursor_sprite,
                    show_cursor: show_cursor || !cursor_style.eq_ignore_ascii_case("none"),
                    cursor_label,
                    cursor_trail,
                    cursor_style,
                    wait_stable,
                    settle_ms: 0,
                    max_dimension,
                    format,
                    inline_preview,
                    before_thumb: None,
                    action_started: None,
                    filmstrip,
                    step_results: None,
                })
            }
            "gui_record" => {
                let action = args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("clip");
                let cfg = RecordConfig {
                    fps: args.get("fps").and_then(|v| v.as_u64()).unwrap_or(15) as u32,
                    max_dimension: args
                        .get("max_dimension")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1280) as u32,
                    include_audio: args
                        .get("include_audio")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    cursor_style: args
                        .get("cursor_style")
                        .and_then(|v| v.as_str())
                        .unwrap_or("native")
                        .to_string(),
                    region: parse_region(&args),
                    max_duration_secs: args
                        .get("max_duration_secs")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(30.0),
                };
                match action {
                    "clip" => {
                        let dur = args
                            .get("duration_secs")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(6.0);
                        let geom = self.geometry();
                        let res = self.recorder.record_clip(
                            Arc::clone(&self.screencast),
                            geom,
                            cfg,
                            dur,
                            &|| ctx.is_cancelled(),
                        )?;
                        self.stage_recorded_video(res)
                    }
                    "start" => {
                        let geom = self.geometry();
                        self.recorder.start(Arc::clone(&self.screencast), geom, cfg)
                    }
                    "stop" => {
                        let res = self.recorder.stop()?;
                        self.stage_recorded_video(res)
                    }
                    "watch_start" => {
                        let wcfg = WatchConfig {
                            fps: args.get("fps").and_then(|v| v.as_u64()).unwrap_or(12) as u32,
                            max_dimension: cfg.max_dimension,
                            include_audio: cfg.include_audio,
                            cursor_style: cfg.cursor_style,
                            region: cfg.region,
                            ring_secs: args.get("ring_secs").and_then(|v| v.as_f64()).unwrap_or(30.0),
                            max_watch_secs: args.get("max_watch_secs").and_then(|v| v.as_f64()).unwrap_or(300.0),
                        };
                        let geom = self.geometry();
                        self.recorder.watch_start(Arc::clone(&self.screencast), geom, wcfg)
                    }
                    "watch_pull" => {
                        let chunk_secs = args.get("chunk_secs").and_then(|v| v.as_f64()).unwrap_or(4.0);
                        let overlap_secs = args.get("overlap_secs").and_then(|v| v.as_f64()).unwrap_or(0.75);
                        let wait_if_short = args.get("wait_if_short").and_then(|v| v.as_bool()).unwrap_or(true);
                        let res = self.recorder.watch_pull(
                            chunk_secs,
                            overlap_secs,
                            wait_if_short,
                            &|| ctx.is_cancelled(),
                        )?;
                        self.stage_recorded_video(res)
                    }
                    "watch_stop" => self.recorder.watch_stop(),
                    "status" => Ok(self.recorder.status()),
                    other => Err(format!("Unknown gui_record action '{other}'")),
                }
            }
            "gui_pointer" => {
                let want_shot = args
                    .get("screenshot_after")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let filmstrip = args
                    .get("diff_panel")
                    .or_else(|| args.get("filmstrip"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let started = Instant::now();
                let before_thumb = if want_shot && filmstrip {
                    self.screencast.snapshot_thumb_now()
                } else {
                    None
                };

                let res = self.exec_pointer_step(&args, ctx)?;
                if want_shot {
                    let settle = args
                        .get("settle_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(180);
                    let wait_stable = args
                        .get("wait_stable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let d = self.defaults;
                    return self.take_screenshot(ScreenshotParams {
                        region: None,
                        ruler: d.ruler,
                        grid: false,
                        loupe: d.loupe,
                        cursor_sprite: d.cursor_sprite,
                        show_cursor: d.show_cursor,
                        cursor_label: d.cursor_label,
                        cursor_trail: d.cursor_trail,
                        cursor_style: if d.show_cursor { "reticle" } else { "none" },
                        wait_stable,
                        settle_ms: settle,
                        max_dimension: 1920,
                        format: "jpeg",
                        inline_preview: true,
                        before_thumb,
                        action_started: Some(started),
                        filmstrip,
                        step_results: None,
                    });
                }
                Ok(res)
            }
            "gui_keyboard" => {
                let want_shot = args
                    .get("screenshot_after")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let started = Instant::now();
                let before_thumb = if want_shot {
                    self.screencast.snapshot_thumb_now()
                } else {
                    None
                };
                let res = self.exec_keyboard_step(&args, ctx)?;
                if want_shot {
                    let settle = args
                        .get("settle_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(180);
                    let wait_stable = args
                        .get("wait_stable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let d = self.defaults;
                    return self.take_screenshot(ScreenshotParams {
                        region: None,
                        ruler: d.ruler,
                        grid: false,
                        loupe: d.loupe,
                        cursor_sprite: d.cursor_sprite,
                        show_cursor: d.show_cursor,
                        cursor_label: d.cursor_label,
                        cursor_trail: d.cursor_trail,
                        cursor_style: if d.show_cursor { "reticle" } else { "none" },
                        wait_stable,
                        settle_ms: settle,
                        max_dimension: 1920,
                        format: "jpeg",
                        inline_preview: true,
                        before_thumb,
                        action_started: Some(started),
                        filmstrip: true,
                        step_results: None,
                    });
                }
                Ok(res)
            }
            "gui_batch" => {
                let steps = args
                    .get("steps")
                    .and_then(|v| v.as_array())
                    .ok_or("gui_batch requires a 'steps' array")?;
                let want_shot = args
                    .get("screenshot_after")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let filmstrip = args
                    .get("diff_panel")
                    .or_else(|| args.get("filmstrip"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let started = Instant::now();
                let before_thumb = if want_shot && filmstrip {
                    self.screencast.snapshot_thumb_now()
                } else {
                    None
                };

                let mut step_results = Vec::with_capacity(steps.len());
                let mut prev_kind = "";
                for (idx, step) in steps.iter().enumerate() {
                    if ctx.is_cancelled() {
                        return Err(format!("Cancelled after {idx} steps"));
                    }
                    let kind = step
                        .get("action")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| format!("Step {idx} in gui_batch requires 'action'"))?;

                    if prev_kind == "type" && matches!(kind, "key" | "combo") {
                        thread::sleep(Duration::from_millis(55));
                    }

                    let st0 = Instant::now();
                    let step_out: Result<Value, String> = match kind {
                        "move" | "click" | "double_click" | "triple_click" | "down" | "up"
                        | "drag" | "scroll" => self.exec_pointer_step(step, ctx),
                        "type" | "key" | "combo" => self.exec_keyboard_step(step, ctx),
                        "sleep" => {
                            let ms = step.get("ms").and_then(|v| v.as_u64()).unwrap_or(200);
                            thread::sleep(Duration::from_millis(ms.min(10_000)));
                            Ok(json!({ "action": "sleep", "ms": ms.min(10_000) }))
                        }
                        "clipboard_set" => {
                            let text = step
                                .get("text")
                                .and_then(|v| v.as_str())
                                .ok_or("clipboard_set step requires 'text'")?;
                            let owner = clipboard_set_wayland(text.to_string())?;
                            *self.clipboard_owner.lock().unwrap() = Some(owner);
                            Ok(json!({ "action": "clipboard_set", "chars": text.chars().count() }))
                        }
                        other => Err(format!("Unsupported batch step action '{other}'")),
                    };

                    let elapsed_ms = st0.elapsed().as_millis() as u64;
                    match step_out {
                        Ok(detail) => {
                            step_results.push(json!({
                                "step": idx,
                                "ok": true,
                                "elapsed_ms": elapsed_ms,
                                "detail": detail,
                            }));
                        }
                        Err(err) => {
                            return Err(format!("gui_batch failed at step {idx} ({kind}): {err}"));
                        }
                    }
                    prev_kind = kind;
                }

                if want_shot {
                    let settle = args
                        .get("settle_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1200);
                    let wait_stable = args
                        .get("wait_stable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let d = self.defaults;
                    let ruler = args.get("ruler").and_then(|v| v.as_bool()).unwrap_or(d.ruler);
                    let loupe = args.get("loupe").and_then(|v| v.as_bool()).unwrap_or(d.loupe);
                    let cursor_sprite = args.get("cursor_sprite").and_then(|v| v.as_bool()).unwrap_or(d.cursor_sprite);
                    let show_cursor = args.get("show_cursor").and_then(|v| v.as_bool()).unwrap_or(d.show_cursor);
                    let cursor_label = args.get("cursor_label").and_then(|v| v.as_bool()).unwrap_or(d.cursor_label);
                    let cursor_trail = args.get("cursor_trail").and_then(|v| v.as_bool()).unwrap_or(d.cursor_trail);
                    let cursor_style = args
                        .get("cursor_style")
                        .and_then(|v| v.as_str())
                        .unwrap_or(if show_cursor { "reticle" } else { "none" });
                    let grid = args.get("grid").and_then(|v| v.as_bool()).unwrap_or(false);
                    let format = args
                        .get("format")
                        .and_then(|v| v.as_str())
                        .unwrap_or("jpeg");
                    let max_dimension = args
                        .get("max_dimension")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1920) as u32;
                    let inline_preview = args
                        .get("inline_preview")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    return self.take_screenshot(ScreenshotParams {
                        region: None,
                        ruler,
                        grid,
                        loupe,
                        cursor_sprite,
                        show_cursor: show_cursor || !cursor_style.eq_ignore_ascii_case("none"),
                        cursor_label,
                        cursor_trail,
                        cursor_style,
                        wait_stable,
                        settle_ms: settle,
                        max_dimension,
                        format,
                        inline_preview,
                        before_thumb,
                        action_started: Some(started),
                        filmstrip,
                        step_results: Some(step_results),
                    });
                }
                Ok(json!({
                    "steps_completed": step_results.len(),
                    "step_results": step_results,
                    "cursor": self.cursor_pos().map(|(x, y)| json!([x.round() as i64, y.round() as i64])),
                }))
            }
            "gui_ui_tree" => {
                let mut q = UiTreeQuery::default();
                q.text_query = args.get("query").and_then(|v| v.as_str()).map(String::from);
                q.role_filter = args.get("role").and_then(|v| v.as_str()).map(String::from);
                q.app_filter = args.get("app").and_then(|v| v.as_str()).map(String::from);
                if let Some(arr) = args.get("at_point").and_then(|v| v.as_array()) {
                    if arr.len() == 2 {
                        if let (Some(x), Some(y)) = (arr[0].as_i64(), arr[1].as_i64()) {
                            q.at_point = Some((x as i32, y as i32));
                        }
                    }
                }
                if let Some(b) = args.get("active_only").and_then(|v| v.as_bool()) {
                    q.active_only = b;
                }
                if let Some(b) = args.get("interactive_only").and_then(|v| v.as_bool()) {
                    q.interactive_only = b;
                }
                if let Some(n) = args.get("max_depth").and_then(|v| v.as_u64()) {
                    q.max_depth = (n as usize).clamp(1, 20);
                }
                if let Some(n) = args.get("max_items").and_then(|v| v.as_u64()) {
                    q.max_items = (n as usize).clamp(1, 200);
                }
                if let Some(ms) = args.get("time_budget_ms").and_then(|v| v.as_u64()) {
                    q.time_budget_ms = ms.clamp(150, 5000);
                }
                query_ui_tree(&q)
            }
            "gui_clipboard" => {
                let action = args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("get");
                match action {
                    "get" => Ok(json!({ "text": clipboard_get_wayland()? })),
                    "set" => {
                        let text = args
                            .get("text")
                            .and_then(|v| v.as_str())
                            .ok_or("clipboard set requires 'text'")?;
                        let owner = clipboard_set_wayland(text.to_string())?;
                        *self.clipboard_owner.lock().unwrap() = Some(owner);
                        Ok(json!({ "ok": true, "chars": text.chars().count() }))
                    }
                    other => Err(format!("Unknown clipboard action '{other}'")),
                }
            }
            "gui_desktop" => {
                let action = args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("state");
                match action {
                    "state" => {
                        let (geom, outputs) = match query_outputs_wayland() {
                            Ok(pair) => pair,
                            Err(_) => (self.geometry(), Vec::new()),
                        };
                        let info = self.host.host_info()?;
                        let uinput_ready = self.uinput.lock().unwrap().is_some();
                        let outputs_json: Vec<Value> = outputs
                            .into_iter()
                            .map(|o| {
                                json!({
                                    "name": o.name,
                                    "logical_pos": [o.logical_x, o.logical_y],
                                    "logical_size": [o.logical_w, o.logical_h],
                                    "physical_size": [o.physical_w, o.physical_h],
                                    "scale": o.scale,
                                })
                            })
                            .collect();
                        Ok(json!({
                            "logical_size": [geom.logical_w, geom.logical_h],
                            "physical_size": [geom.physical_w, geom.physical_h],
                            "scale": geom.scale,
                            "outputs": outputs_json,
                            "cursor": self.cursor_pos().map(|(x, y)| json!([x.round() as i64, y.round() as i64])),
                            "uinput_attached": uinput_ready,
                            "pipewire_streaming": self.screencast.is_streaming(),
                            "screencast_token_saved": self.screencast.has_restore_token(),
                            "recording": self.recorder.status(),
                            "desktop_env": info.desktop_env,
                        }))
                    }
                    "windows" => {
                        let app_filter = args.get("app").and_then(|v| v.as_str());
                        list_windows(app_filter)
                    }
                    "focus_window" => {
                        let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                        let app_filter = args.get("app").and_then(|v| v.as_str());
                        focus_window(query, app_filter)
                    }
                    "launch" => {
                        let info = self.host.host_info()?;
                        if info.disable_shell {
                            return Err(
                                "Launching programs via gui_desktop(action='launch') is disabled when shell execution is disabled (--disable-shell)"
                                    .into(),
                            );
                        }
                        if info.read_only {
                            return Err(
                                "Launching programs via gui_desktop(action='launch') is disabled in read-only mode"
                                    .into(),
                            );
                        }
                        let program = args
                            .get("program")
                            .and_then(|v| v.as_str())
                            .ok_or("launch requires 'program'")?;
                        let launch_args: Vec<String> = args
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let pid = launch_detached(program, &launch_args)?;
                        Ok(json!({ "launched": program, "pid": pid }))
                    }
                    other => Err(format!("Unknown gui_desktop action '{other}'")),
                }
            }
            other => Err(format!("Unknown tool '{other}' in wayland_gui")),
        }
    }

    fn handle_http(&self, req: HttpRequest) -> HttpResponse {
        match req.subpath.trim_matches('/') {
            "latest.jpg" | "latest.png" | "latest" => {
                let guard = self.latest_img.lock().unwrap();
                if let Some(ref img) = *guard {
                    HttpResponse::bytes(200, img.mime_type, img.bytes.clone())
                } else {
                    HttpResponse::json(404, &json!({ "error": "No screenshot captured yet" }))
                }
            }
            "" | "state" => {
                let geom = self.geometry();
                HttpResponse::json(
                    200,
                    &json!({
                        "plugin": "wayland_gui",
                        "logical_size": [geom.logical_w, geom.logical_h],
                        "scale": geom.scale,
                        "uinput_attached": self.uinput.lock().unwrap().is_some(),
                        "pipewire_streaming": self.screencast.is_streaming(),
                        "screencast_token_saved": self.screencast.has_restore_token(),
                        "recording": self.recorder.status(),
                    }),
                )
            }
            _ => HttpResponse::not_found(),
        }
    }

    fn doctor(&self) -> Vec<DoctorCheck> {
        let mut checks = Vec::new();
        let uinput_ok = Path::new("/dev/uinput").exists()
            && fs::OpenOptions::new().write(true).open("/dev/uinput").is_ok();
        if uinput_ok {
            checks.push(DoctorCheck::ok("wayland_gui/uinput", "/dev/uinput writable"));
        } else {
            checks.push(DoctorCheck::fail(
                "wayland_gui/uinput",
                "/dev/uinput not writable by current user",
            ));
        }

        match query_display_geometry_wayland() {
            Ok(geom) => checks.push(DoctorCheck::ok(
                "wayland_gui/wayland",
                format!(
                    "native wl_output+xdg_output ({}x{} logical, {}x{} physical, scale={}x)",
                    geom.logical_w, geom.logical_h, geom.physical_w, geom.physical_h, geom.scale
                ),
            )),
            Err(e) => checks.push(DoctorCheck::fail("wayland_gui/wayland", e)),
        }

        match clipboard_get_wayland() {
            Ok(_) => checks.push(DoctorCheck::ok(
                "wayland_gui/clipboard",
                "native ext_data_control_manager_v1",
            )),
            Err(e) => checks.push(DoctorCheck::warn("wayland_gui/clipboard", e)),
        }

        match probe_portal_available() {
            Ok(ver) => {
                let tok_note = if self.screencast.has_restore_token() {
                    "restore_token saved"
                } else {
                    "first capture will prompt once to save restore_token"
                };
                checks.push(DoctorCheck::ok(
                    "wayland_gui/capture",
                    format!("native Portal ScreenCast v{ver} + PipeWire ({tok_note})"),
                ));
            }
            Err(e) => checks.push(DoctorCheck::fail("wayland_gui/capture", e)),
        }

        match probe_a11y_available() {
            Ok(apps) => checks.push(DoctorCheck::ok(
                "wayland_gui/at-spi2",
                format!("native AT-SPI2 bus reachable ({apps} registered apps)"),
            )),
            Err(e) => checks.push(DoctorCheck::warn("wayland_gui/at-spi2", e)),
        }

        checks
    }

    fn shutdown(&self) {
        self.recorder.shutdown();
        self.screencast.shutdown();
        let mut guard = self.uinput.lock().unwrap();
        if let Some(mut dev) = guard.take() {
            dev.release_all();
            drop(dev);
        }
        *self.clipboard_owner.lock().unwrap() = None;
        self.host.info("wayland_gui plugin shut down cleanly");
    }
}

export_plugin!(WaylandGuiPlugin);
