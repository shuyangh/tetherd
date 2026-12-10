use std::io::Cursor;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, RgbImage, Rgba, RgbaImage};

use crate::screencast::{make_thumb_rgb, thumb_diff_bbox, CursorSprite, RawFrame, ThumbFrame};
use crate::wayland;

#[derive(Clone, Copy, Debug)]
pub struct DisplayGeometry {
    pub origin_x: i32,
    pub origin_y: i32,
    pub logical_w: u32,
    pub logical_h: u32,
    pub physical_w: u32,
    pub physical_h: u32,
    pub scale: f64,
}

impl Default for DisplayGeometry {
    fn default() -> Self {
        Self {
            origin_x: 0,
            origin_y: 0,
            logical_w: 1280,
            logical_h: 800,
            physical_w: 1280,
            physical_h: 800,
            scale: 1.0,
        }
    }
}

/// Query exact display geometry directly via pure-Rust Wayland wire protocol (`wl_output` + `zxdg_output_manager_v1`).
pub fn query_display_geometry() -> DisplayGeometry {
    wayland::query_display_geometry_wayland().unwrap_or_default()
}

#[derive(Clone, Copy, Debug)]
pub struct LogicalRegion {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

pub struct RenderOptions<'a> {
    pub region: Option<LogicalRegion>,
    pub ruler: bool,
    pub grid: bool,
    pub loupe: bool,
    pub show_cursor_sprite: bool,
    pub cursor_label: bool,
    pub cursor_trail: bool,
    pub cursor_style: &'a str, // "reticle", "native", "none"
    pub cursor_logical: Option<(f64, f64)>,
    pub prev_cursor_logical: Option<(f64, f64)>,
    pub cursor_sprite: Option<&'a CursorSprite>,
    pub cursor_shape_changed: bool,
    pub before_thumb: Option<&'a ThumbFrame>,
    pub show_diff: bool,
    pub max_dimension: u32,
    pub format: &'a str, // "jpeg" (fast default) or "png"
    pub include_inline_preview: bool,
}

pub struct ProcessedScreenshot {
    pub file_bytes: Vec<u8>,
    pub mime_type: &'static str,
    pub ext: &'static str,
    pub jpeg_preview_b64: Option<String>,
    pub image_w: u32,
    pub image_h: u32,
    pub screen_h: u32,
    pub hud_included: bool,
    pub diff_region_logical: Option<[u32; 4]>,
    pub raw_w: u32,
    pub raw_h: u32,
}

// ---------------------------------------------------------------------------
// Minimal 5x7 ASCII bitmap font (zero external font dependencies)
// ---------------------------------------------------------------------------
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x0A, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        _ => [0x00; 7],
    }
}

fn blend_pixel(img: &mut RgbaImage, x: u32, y: u32, color: [u8; 4]) {
    if x >= img.width() || y >= img.height() {
        return;
    }
    let dst = img.get_pixel_mut(x, y);
    let a = color[3] as f32 / 255.0;
    let inv = 1.0 - a;
    dst[0] = (color[0] as f32 * a + dst[0] as f32 * inv).round() as u8;
    dst[1] = (color[1] as f32 * a + dst[1] as f32 * inv).round() as u8;
    dst[2] = (color[2] as f32 * a + dst[2] as f32 * inv).round() as u8;
    dst[3] = 255;
}

fn fill_rect(img: &mut RgbaImage, x: u32, y: u32, w: u32, h: u32, color: [u8; 4]) {
    let x1 = (x + w).min(img.width());
    let y1 = (y + h).min(img.height());
    for py in y..y1 {
        for px in x..x1 {
            blend_pixel(img, px, py, color);
        }
    }
}

fn stroke_rect(img: &mut RgbaImage, x: u32, y: u32, w: u32, h: u32, thickness: u32, color: [u8; 4]) {
    if w == 0 || h == 0 {
        return;
    }
    fill_rect(img, x, y, w, thickness, color);
    fill_rect(img, x, (y + h).saturating_sub(thickness), w, thickness, color);
    fill_rect(img, x, y, thickness, h, color);
    fill_rect(img, (x + w).saturating_sub(thickness), y, thickness, h, color);
}

fn draw_text_pill(
    img: &mut RgbaImage,
    x: i32,
    y: i32,
    text: &str,
    fg: [u8; 4],
    bg: [u8; 4],
) {
    let char_w = 6i32;
    let pad_x = 4i32;
    let pad_y = 3i32;
    let bw = (text.len() as i32) * char_w + pad_x * 2 - 1;
    let bh = 7 + pad_y * 2;
    let bx = x.clamp(0, (img.width() as i32 - bw).max(0)) as u32;
    let by = y.clamp(0, (img.height() as i32 - bh).max(0)) as u32;

    fill_rect(img, bx, by, bw as u32, bh as u32, bg);
    for (ci, ch) in text.chars().enumerate() {
        let rows = glyph_5x7(ch);
        let gx = bx + pad_x as u32 + (ci as u32) * (char_w as u32);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5u32 {
                if (bits & (1 << (4 - rx))) != 0 {
                    blend_pixel(img, gx + rx, by + pad_y as u32 + ry as u32, fg);
                }
            }
        }
    }
}

fn draw_edge_ruler(img: &mut RgbaImage, logical_w: u32, logical_h: u32, scale_x: f64, scale_y: f64) {
    let w = img.width();
    let h = img.height();
    let faint_dot = [0u8, 220, 255, 34];
    let tick_col = [255u8, 230, 80, 220];
    let pill_bg = [12u8, 16, 24, 195];
    let pill_fg = [255u8, 240, 140, 255];

    let mut lx = 100u32;
    while lx < logical_w {
        let px = ((lx as f64) * scale_x).round() as u32;
        if px < w {
            for py in 0..10.min(h) {
                blend_pixel(img, px, py, tick_col);
            }
            for py in (10..h).step_by(8) {
                blend_pixel(img, px, py, faint_dot);
            }
            draw_text_pill(img, px as i32 - 10, 2, &lx.to_string(), pill_fg, pill_bg);
        }
        lx += 100;
    }

    let mut ly = 100u32;
    while ly < logical_h {
        let py = ((ly as f64) * scale_y).round() as u32;
        if py < h {
            for px in 0..10.min(w) {
                blend_pixel(img, px, py, tick_col);
            }
            for px in (10..w).step_by(8) {
                blend_pixel(img, px, py, faint_dot);
            }
            draw_text_pill(img, 2, py as i32 - 6, &ly.to_string(), pill_fg, pill_bg);
        }
        ly += 100;
    }
}

fn draw_grid(img: &mut RgbaImage, step: u32) {
    let w = img.width();
    let h = img.height();
    let line_col = [0u8, 220, 255, 70];
    let tick_col = [255u8, 230, 0, 140];
    let mut x = step;
    while x < w {
        for y in 0..h {
            blend_pixel(img, x, y, if y % 10 == 0 { tick_col } else { line_col });
        }
        x += step;
    }
    let mut y = step;
    while y < h {
        for x in 0..w {
            blend_pixel(img, x, y, if x % 10 == 0 { tick_col } else { line_col });
        }
        y += step;
    }
}

fn draw_dashed_line(img: &mut RgbaImage, x0: f64, y0: f64, x1: f64, y1: f64, color: [u8; 4]) {
    let dist = ((x1 - x0).powi(2) + (y1 - y0).powi(2)).sqrt();
    if dist < 4.0 {
        return;
    }
    let steps = (dist as usize).min(2000);
    for i in 0..=steps {
        if (i / 5) % 2 == 1 {
            continue;
        }
        let t = i as f64 / steps as f64;
        let px = (x0 + (x1 - x0) * t).round() as i32;
        let py = (y0 + (y1 - y0) * t).round() as i32;
        if px >= 0 && py >= 0 {
            blend_pixel(img, px as u32, py as u32, color);
            blend_pixel(img, (px + 1) as u32, py as u32, color);
        }
    }
}

/// Hollow crosshair so the exact pixel under the pointer stays 100% unobstructed.
fn draw_hollow_crosshair(img: &mut RgbaImage, cx: i32, cy: i32, gap: i32, arm: i32) {
    for d in -arm..=arm {
        if d.abs() < gap {
            continue;
        }
        let hx = cx + d;
        if hx >= 0 && cy >= 0 && (hx as u32) < img.width() && (cy as u32) < img.height() {
            blend_pixel(img, hx as u32, cy as u32, [255, 50, 50, 235]);
            if cy > 0 {
                blend_pixel(img, hx as u32, (cy - 1) as u32, [0, 0, 0, 120]);
            }
        }
        let vy = cy + d;
        if cx >= 0 && vy >= 0 && (cx as u32) < img.width() && (vy as u32) < img.height() {
            blend_pixel(img, cx as u32, vy as u32, [255, 50, 50, 235]);
            if cx > 0 {
                blend_pixel(img, (cx - 1) as u32, vy as u32, [0, 0, 0, 120]);
            }
        }
    }
}

/// High-contrast hollow double-ring target reticle (visible on both dark and light UIs without covering target text).
fn draw_cursor_marker(img: &mut RgbaImage, cx: i32, cy: i32, logical_coord: (i64, i64), draw_label: bool) {
    let w = img.width() as i32;
    let h = img.height() as i32;

    // Double-ring halo (hollow center r < 6px so exact pixel/letter stays unobstructed)
    for dy in -12i32..=12 {
        for dx in -12i32..=12 {
            let px = cx + dx;
            let py = cy + dy;
            if px < 0 || py < 0 || px >= w || py >= h {
                continue;
            }
            let d = ((dx * dx + dy * dy) as f32).sqrt();
            if (6.0..7.6).contains(&d) {
                blend_pixel(img, px as u32, py as u32, [255, 45, 65, 245]);
            } else if (7.6..9.4).contains(&d) {
                blend_pixel(img, px as u32, py as u32, [255, 255, 255, 240]);
            } else if (9.4..11.0).contains(&d) {
                blend_pixel(img, px as u32, py as u32, [15, 18, 24, 210]);
            }
        }
    }

    // 4 outer high-contrast ticks (r = 12..21)
    for d in 12i32..=21 {
        for &(sx, sy) in &[(d, 0), (-d, 0), (0, d), (0, -d)] {
            let px = cx + sx;
            let py = cy + sy;
            if px >= 1 && py >= 1 && px + 1 < w && py + 1 < h {
                // Dark halo perpendicular to tick
                if sy == 0 {
                    blend_pixel(img, px as u32, (py - 1) as u32, [15, 18, 24, 190]);
                    blend_pixel(img, px as u32, (py + 1) as u32, [15, 18, 24, 190]);
                } else {
                    blend_pixel(img, (px - 1) as u32, py as u32, [15, 18, 24, 190]);
                    blend_pixel(img, (px + 1) as u32, py as u32, [15, 18, 24, 190]);
                }
                blend_pixel(img, px as u32, py as u32, [255, 55, 70, 245]);
            }
        }
    }

    if draw_label {
        let tag = format!("{},{}", logical_coord.0, logical_coord.1);
        let tx = if cx + 22 + 64 < w { cx + 22 } else { cx - 76 };
        let ty = if cy - 24 > 14 { cy - 24 } else { cy + 20 };
        draw_text_pill(img, tx, ty, &tag, [255, 255, 255, 255], [200, 30, 30, 225]);
    }
}

/// Render the raw `SPA_META_Cursor` bitmap onto a checkerboard tile inside the HUD (100% theme-agnostic).
fn draw_cursor_sprite_tile(
    canvas: &mut RgbaImage,
    tile_x: u32,
    tile_y: u32,
    tile_size: u32,
    sprite: Option<&CursorSprite>,
    changed: bool,
) {
    // Dark checkerboard so both light and dark cursors have crisp contrast
    for py in 0..tile_size {
        for px in 0..tile_size {
            let checker = ((px / 8) + (py / 8)) % 2 == 0;
            let c = if checker {
                [46, 50, 60, 255]
            } else {
                [30, 34, 42, 255]
            };
            blend_pixel(canvas, tile_x + px, tile_y + py, c);
        }
    }

    if let Some(sp) = sprite {
        if let Some(sp_img) = RgbaImage::from_raw(sp.width, sp.height, sp.rgba.clone()) {
            // Fit sprite cleanly into tile (preserving aspect ratio, crisp nearest-neighbor)
            let max_inner = tile_size.saturating_sub(8).max(8);
            let scale = (max_inner as f64 / sp.width.max(sp.height).max(1) as f64).clamp(0.25, 2.0);
            let dw = ((sp.width as f64) * scale).round().max(1.0) as u32;
            let dh = ((sp.height as f64) * scale).round().max(1.0) as u32;
            let resized = DynamicImage::ImageRgba8(sp_img)
                .resize_exact(dw, dh, FilterType::Nearest)
                .to_rgba8();
            let ox = tile_x + (tile_size.saturating_sub(dw)) / 2;
            let oy = tile_y + (tile_size.saturating_sub(dh)) / 2;
            for sy in 0..dh {
                for sx in 0..dw {
                    let p = resized.get_pixel(sx, sy);
                    if p[3] > 0 {
                        blend_pixel(canvas, ox + sx, oy + sy, [p[0], p[1], p[2], p[3]]);
                    }
                }
            }
            // Mark true hotspot with a tiny crisp red dot
            let hx = ox as i32 + ((sp.hotspot_x as f64) * scale).round() as i32;
            let hy = oy as i32 + ((sp.hotspot_y as f64) * scale).round() as i32;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let px = hx + dx;
                    let py = hy + dy;
                    if px >= tile_x as i32
                        && py >= tile_y as i32
                        && (px as u32) < tile_x + tile_size
                        && (py as u32) < tile_y + tile_size
                    {
                        blend_pixel(canvas, px as u32, py as u32, [255, 50, 50, 230]);
                    }
                }
            }
        }
    } else {
        draw_text_pill(
            canvas,
            tile_x as i32 + 12,
            tile_y as i32 + (tile_size as i32 / 2) - 6,
            "NONE",
            [170, 175, 190, 255],
            [24, 28, 36, 220],
        );
    }

    let border = if changed {
        [255, 200, 40, 240]
    } else {
        [95, 110, 135, 220]
    };
    stroke_rect(canvas, tile_x, tile_y, tile_size, tile_size, 2, border);
}

/// Fit an image into `(slot_w, slot_h)` preserving aspect ratio and centering it on a dark frame.
fn place_fit(canvas: &mut RgbaImage, src: &DynamicImage, slot_x: u32, slot_y: u32, slot_w: u32, slot_h: u32) {
    let sw = src.width().max(1) as f64;
    let sh = src.height().max(1) as f64;
    let scale = (slot_w as f64 / sw).min(slot_h as f64 / sh);
    let dw = (sw * scale).round().max(1.0) as u32;
    let dh = (sh * scale).round().max(1.0) as u32;
    let resized = src.resize_exact(dw, dh, FilterType::Triangle).to_rgba8();
    let ox = slot_x + (slot_w.saturating_sub(dw)) / 2;
    let oy = slot_y + (slot_h.saturating_sub(dh)) / 2;
    fill_rect(canvas, slot_x, slot_y, slot_w, slot_h, [12, 14, 18, 255]);
    image::imageops::replace(canvas, &resized, ox as i64, oy as i64);
}

/// Process an in-memory PipeWire `RawFrame` into a crisp 1:1 logical-coordinate image
/// with a zero-occlusion universal bottom HUD:
/// - Left: 2x native HiDPI unobstructed cursor loupe (hollow crosshair)
/// - Middle: 64x64 raw `SPA_META_Cursor` sprite tile (100% theme-agnostic)
/// - Right: High-clarity Before/After diff-region comparison (cropped to changed area)
pub fn process_raw_frame(
    frame: RawFrame,
    geom: DisplayGeometry,
    opts: &RenderOptions<'_>,
) -> Result<ProcessedScreenshot, String> {
    let geom = frame.effective_geometry(geom);
    let raw_w = frame.width;
    let raw_h = frame.height;
    let frame_time = frame.captured_at;

    // Build an after-thumbnail before moving `frame.rgba` into `RgbaImage`
    let after_thumb = if opts.show_diff && opts.before_thumb.is_some() && opts.region.is_none() {
        Some(make_thumb_rgb(&frame.rgba, raw_w, raw_h, frame.seq, frame_time))
    } else {
        None
    };

    let mut raw_rgba = RgbaImage::from_raw(raw_w, raw_h, frame.rgba)
        .ok_or("Invalid PipeWire RGBA frame dimensions")?;

    let scale_x = (raw_w as f64) / (geom.logical_w.max(1) as f64);
    let scale_y = (raw_h as f64) / (geom.logical_h.max(1) as f64);

    // If cursor_style == "native", composite the real OS cursor sprite directly onto the full-res frame
    // at exact (phys_pos - hotspot) before downscaling so it matches a native OS screenshot.
    if opts.cursor_style.eq_ignore_ascii_case("native") {
        if let (Some((cx, cy)), Some(sp)) = (opts.cursor_logical, opts.cursor_sprite) {
            let phys_x = (cx * scale_x).round() as i32 - sp.hotspot_x;
            let phys_y = (cy * scale_y).round() as i32 - sp.hotspot_y;
            let sw = sp.width as usize;
            let sh = sp.height as usize;
            if sp.rgba.len() >= sw * sh * 4 {
                for sy in 0..sh {
                    let dy = phys_y + sy as i32;
                    if dy < 0 || dy as u32 >= raw_h {
                        continue;
                    }
                    for sx in 0..sw {
                        let dx = phys_x + sx as i32;
                        if dx < 0 || dx as u32 >= raw_w {
                            continue;
                        }
                        let i = (sy * sw + sx) * 4;
                        let a = sp.rgba[i + 3];
                        if a > 0 {
                            blend_pixel(&mut raw_rgba, dx as u32, dy as u32, [sp.rgba[i], sp.rgba[i + 1], sp.rgba[i + 2], a]);
                        }
                    }
                }
            }
        }
    }

    let dyn_img = DynamicImage::ImageRgba8(raw_rgba);

    let (mut screen_rgba, origin_x, origin_y, img_scale_x, img_scale_y) = if let Some(r) = opts.region {
        let px = ((r.x as f64) * scale_x)
            .round()
            .clamp(0.0, raw_w.saturating_sub(1) as f64) as u32;
        let py = ((r.y as f64) * scale_y)
            .round()
            .clamp(0.0, raw_h.saturating_sub(1) as f64) as u32;
        let pw = ((r.w as f64) * scale_x).round().max(1.0) as u32;
        let ph = ((r.h as f64) * scale_y).round().max(1.0) as u32;
        let cw = pw.min(raw_w.saturating_sub(px)).max(1);
        let ch = ph.min(raw_h.saturating_sub(py)).max(1);
        let cropped = dyn_img.crop_imm(px, py, cw, ch).to_rgba8();
        (cropped, r.x as f64, r.y as f64, scale_x, scale_y)
    } else {
        let target_w = geom.logical_w.min(opts.max_dimension.max(320));
        let target_h = if target_w < geom.logical_w {
            ((geom.logical_h as f64) * (target_w as f64 / geom.logical_w as f64)).round() as u32
        } else {
            geom.logical_h
        };
        let resized = if raw_w != target_w || raw_h != target_h {
            dyn_img
                .resize_exact(target_w.max(1), target_h.max(1), FilterType::Triangle)
                .to_rgba8()
        } else {
            dyn_img.to_rgba8()
        };
        let sx = (resized.width() as f64) / (geom.logical_w.max(1) as f64);
        let sy = (resized.height() as f64) / (geom.logical_h.max(1) as f64);
        (resized, 0.0, 0.0, sx, sy)
    };

    if opts.grid {
        let step = ((100.0 * img_scale_x).round() as u32).max(40);
        draw_grid(&mut screen_rgba, step);
    } else if opts.ruler && opts.region.is_none() {
        draw_edge_ruler(&mut screen_rgba, geom.logical_w, geom.logical_h, img_scale_x, img_scale_y);
    }

    if opts.cursor_trail {
        if let (Some((px, py)), Some((cx, cy))) = (opts.prev_cursor_logical, opts.cursor_logical) {
            let sx0 = (px - origin_x) * img_scale_x;
            let sy0 = (py - origin_y) * img_scale_y;
            let sx1 = (cx - origin_x) * img_scale_x;
            let sy1 = (cy - origin_y) * img_scale_y;
            draw_dashed_line(&mut screen_rgba, sx0, sy0, sx1, sy1, [255, 80, 80, 185]);
        }
    }

    if opts.cursor_style.eq_ignore_ascii_case("reticle") {
        if let Some((cx, cy)) = opts.cursor_logical {
            let mx = ((cx - origin_x) * img_scale_x).round() as i32;
            let my = ((cy - origin_y) * img_scale_y).round() as i32;
            if mx >= 0 && my >= 0 && (mx as u32) < screen_rgba.width() && (my as u32) < screen_rgba.height() {
                draw_cursor_marker(&mut screen_rgba, mx, my, (cx.round() as i64, cy.round() as i64), opts.cursor_label);
            }
        }
    }

    // Compute changed region bounding box if before/after thumbnails exist
    let diff_bbox_norm = match (opts.before_thumb, after_thumb.as_ref()) {
        (Some(bt), Some(at)) => thumb_diff_bbox(bt, at).map(|[x0, y0, x1, y1]| {
            // Pad slightly (4%) for visual context
            [
                (x0 - 0.04).max(0.0),
                (y0 - 0.04).max(0.0),
                (x1 + 0.04).min(1.0),
                (y1 + 0.04).min(1.0),
            ]
        }),
        _ => None,
    };

    let diff_region_logical = diff_bbox_norm.map(|[x0, y0, x1, y1]| {
        let lx = (x0 * geom.logical_w as f64).round() as u32;
        let ly = (y0 * geom.logical_h as f64).round() as u32;
        let lw = ((x1 - x0) * geom.logical_w as f64).round().max(1.0) as u32;
        let lh = ((y1 - y0) * geom.logical_h as f64).round().max(1.0) as u32;
        [lx, ly, lw, lh]
    });

    let screen_w = screen_rgba.width();
    let screen_h = screen_rgba.height();
    let show_loupe = opts.loupe && opts.region.is_none() && opts.cursor_logical.is_some();
    let show_sprite = opts.show_cursor_sprite && opts.region.is_none() && (opts.cursor_sprite.is_some() || opts.cursor_logical.is_some());
    let show_diff_panel = opts.show_diff && opts.region.is_none() && opts.before_thumb.is_some();
    let hud_included = show_loupe || show_sprite || show_diff_panel;

    let final_rgba = if hud_included && screen_w >= 640 {
        let hud_h = 240u32;
        let mut canvas = RgbaImage::from_pixel(screen_w, screen_h + hud_h, Rgba([18, 20, 26, 255]));
        image::imageops::replace(&mut canvas, &screen_rgba, 0, 0);
        fill_rect(&mut canvas, 0, screen_h, screen_w, 2, [0, 200, 255, 255]);

        let mut next_x = 10u32;

        // 1. Left: 2x Native HiDPI Unobstructed Cursor Loupe
        if show_loupe {
            if let Some((cx, cy)) = opts.cursor_logical {
                let loupe_w = if show_diff_panel {
                    340u32.min(screen_w / 3)
                } else {
                    520u32.min(screen_w / 2)
                };
                let loupe_h = 208u32;
                let lx = next_x;
                let ly = screen_h + 22;

                let phys_cx = (cx * scale_x).round() as i32;
                let phys_cy = (cy * scale_y).round() as i32;
                let src_x = (phys_cx - (loupe_w as i32 / 2))
                    .clamp(0, (raw_w as i32 - loupe_w as i32).max(0)) as u32;
                let src_y = (phys_cy - (loupe_h as i32 / 2))
                    .clamp(0, (raw_h as i32 - loupe_h as i32).max(0)) as u32;
                let cw = loupe_w.min(raw_w.saturating_sub(src_x)).max(1);
                let ch = loupe_h.min(raw_h.saturating_sub(src_y)).max(1);
                let crop = dyn_img.crop_imm(src_x, src_y, cw, ch).to_rgba8();
                image::imageops::replace(&mut canvas, &crop, lx as i64, ly as i64);

                // Hollow crosshair inside loupe (center 10px open -> zero occlusion of target letters!)
                let rel_cx = (phys_cx - src_x as i32).clamp(0, cw as i32 - 1) + lx as i32;
                let rel_cy = (phys_cy - src_y as i32).clamp(0, ch as i32 - 1) + ly as i32;
                draw_hollow_crosshair(&mut canvas, rel_cx, rel_cy, 7, 22);

                stroke_rect(&mut canvas, lx, ly, cw, ch, 2, [0, 200, 255, 220]);
                let title = format!("2X LOUPE {},{}", cx.round() as i64, cy.round() as i64);
                draw_text_pill(&mut canvas, lx as i32, screen_h as i32 + 5, &title, [255, 255, 255, 255], [14, 18, 28, 235]);
                next_x = lx + cw + 12;

            }
        }

        // 2. Middle: 72x72 Raw Cursor Sprite Box (independently toggleable, 100% theme-agnostic)
        if show_sprite && next_x + 84 < screen_w {
            let tile_size = 72u32;
            let tile_y = screen_h + 22;
            draw_text_pill(
                &mut canvas,
                next_x as i32,
                screen_h as i32 + 5,
                if opts.cursor_shape_changed { "CURSOR CHG" } else { "CURSOR" },
                if opts.cursor_shape_changed { [255, 220, 80, 255] } else { [180, 210, 235, 255] },
                [18, 20, 26, 255],
            );
            draw_cursor_sprite_tile(
                &mut canvas,
                next_x,
                tile_y,
                tile_size,
                opts.cursor_sprite,
                opts.cursor_shape_changed,
            );
            if let Some(sp) = opts.cursor_sprite {
                let info1 = format!("{}X{}", sp.width, sp.height);
                let info2 = format!("HS {},{}", sp.hotspot_x, sp.hotspot_y);
                draw_text_pill(&mut canvas, next_x as i32, (tile_y + tile_size + 6) as i32, &info1, [190, 200, 215, 255], [18, 20, 26, 255]);
                draw_text_pill(&mut canvas, next_x as i32, (tile_y + tile_size + 22) as i32, &info2, [190, 200, 215, 255], [18, 20, 26, 255]);
            }
            next_x += tile_size + 14;
        }

        // 3. Right: High-Clarity Before / After Diff-Region Comparison
        if show_diff_panel && next_x + 220 < screen_w {
            let avail_w = screen_w - next_x - 10;
            let gap = 10u32;
            let slot_w = (avail_w.saturating_sub(gap)) / 2;
            let slot_h = 208u32;
            let fy = screen_h + 22;

            if let (Some(bt), Some([x0, y0, x1, y1])) = (opts.before_thumb, diff_bbox_norm) {
                let header = if let Some([lx, ly, lw, lh]) = diff_region_logical {
                    format!("DIFF REGION BEFORE VS AFTER ({lx},{ly} {lw}X{lh})")
                } else {
                    "DIFF REGION BEFORE VS AFTER".to_string()
                };
                draw_text_pill(&mut canvas, next_x as i32, screen_h as i32 + 5, &header, [255, 215, 95, 255], [18, 20, 26, 255]);

                // Crop BEFORE from thumbnail
                if let Some(b_rgb) = RgbImage::from_raw(bt.width, bt.height, bt.rgb.clone()) {
                    let bx = (x0 * bt.width as f64).round().clamp(0.0, bt.width.saturating_sub(1) as f64) as u32;
                    let by = (y0 * bt.height as f64).round().clamp(0.0, bt.height.saturating_sub(1) as f64) as u32;
                    let bw = ((x1 - x0) * bt.width as f64).round().max(1.0) as u32;
                    let bh = ((y1 - y0) * bt.height as f64).round().max(1.0) as u32;
                    let b_crop = DynamicImage::ImageRgb8(b_rgb).crop_imm(
                        bx,
                        by,
                        bw.min(bt.width.saturating_sub(bx)).max(1),
                        bh.min(bt.height.saturating_sub(by)).max(1),
                    );
                    place_fit(&mut canvas, &b_crop, next_x, fy, slot_w, slot_h);
                    stroke_rect(&mut canvas, next_x, fy, slot_w, slot_h, 2, [130, 145, 170, 220]);
                    let dt_ms = frame_time.saturating_duration_since(bt.captured_at).as_millis();
                    draw_text_pill(&mut canvas, next_x as i32 + 4, fy as i32 + 4, &format!("BEFORE -{dt_ms}MS"), [255, 255, 255, 255], [0, 0, 0, 205]);
                }

                // Crop AFTER directly from full-res 2560x1600 PipeWire frame (razor sharp!)
                let ax = (x0 * raw_w as f64).round().clamp(0.0, raw_w.saturating_sub(1) as f64) as u32;
                let ay = (y0 * raw_h as f64).round().clamp(0.0, raw_h.saturating_sub(1) as f64) as u32;
                let aw = ((x1 - x0) * raw_w as f64).round().max(1.0) as u32;
                let ah = ((y1 - y0) * raw_h as f64).round().max(1.0) as u32;
                let a_crop = dyn_img.crop_imm(
                    ax,
                    ay,
                    aw.min(raw_w.saturating_sub(ax)).max(1),
                    ah.min(raw_h.saturating_sub(ay)).max(1),
                );
                let ax_slot = next_x + slot_w + gap;
                place_fit(&mut canvas, &a_crop, ax_slot, fy, slot_w, slot_h);
                stroke_rect(&mut canvas, ax_slot, fy, slot_w, slot_h, 2, [255, 200, 40, 235]);
                draw_text_pill(&mut canvas, ax_slot as i32 + 4, fy as i32 + 4, "AFTER 0MS", [255, 255, 255, 255], [0, 0, 0, 205]);
            } else {
                draw_text_pill(
                    &mut canvas,
                    next_x as i32,
                    screen_h as i32 + 5,
                    "DIFF REGION: NO SCREEN CHANGE",
                    [150, 165, 185, 255],
                    [18, 20, 26, 255],
                );
                stroke_rect(&mut canvas, next_x, fy, avail_w, slot_h, 1, [60, 68, 82, 200]);
            }
        }
        canvas
    } else {
        screen_rgba
    };

    let image_w = final_rgba.width();
    let image_h = final_rgba.height();
    let final_dyn = DynamicImage::ImageRgba8(final_rgba);

    let want_png = opts.format.eq_ignore_ascii_case("png");
    let (file_bytes, mime_type, ext, jpeg_bytes_opt) = if want_png {
        let mut png = Vec::new();
        final_dyn
            .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
            .map_err(|e| format!("Failed encoding PNG: {e}"))?;
        let jpg_opt = if opts.include_inline_preview {
            let rgb = final_dyn.to_rgb8();
            let mut jpg = Vec::new();
            let mut enc = JpegEncoder::new_with_quality(&mut jpg, 82);
            enc.encode_image(&rgb).ok().map(|_| jpg)
        } else {
            None
        };
        (png, "image/png", ".png", jpg_opt)
    } else {
        let rgb = final_dyn.to_rgb8();
        let mut jpg = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut jpg, 82);
        enc.encode_image(&rgb)
            .map_err(|e| format!("Failed encoding JPEG: {e}"))?;
        let preview = if opts.include_inline_preview {
            Some(jpg.clone())
        } else {
            None
        };
        (jpg, "image/jpeg", ".jpg", preview)
    };

    let jpeg_preview_b64 = jpeg_bytes_opt
        .map(|b| base64::engine::general_purpose::STANDARD.encode(&b));

    Ok(ProcessedScreenshot {
        file_bytes,
        mime_type,
        ext,
        jpeg_preview_b64,
        image_w,
        image_h,
        screen_h,
        hud_included,
        diff_region_logical,
        raw_w,
        raw_h,
    })
}

pub fn launch_detached(program: &str, args: &[String]) -> Result<u32, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed launching '{program}': {e}"))?;
    let pid = child.id();
    // Reap detached child in a tiny background thread so short-lived processes never become zombies.
    let _ = std::thread::Builder::new()
        .name(format!("tetherd-reap-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(pid)
}
