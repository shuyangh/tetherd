use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::thread;
use std::time::Duration;

// Linux uinput / input-event-codes constants (x86_64 / asm-generic).
const UI_DEV_CREATE: libc::c_ulong = 0x5501;
const UI_DEV_DESTROY: libc::c_ulong = 0x5502;
const UI_DEV_SETUP: libc::c_ulong = 0x405c_5503;
const UI_ABS_SETUP: libc::c_ulong = 0x401c_5504;
const UI_SET_EVBIT: libc::c_ulong = 0x4004_5564;
const UI_SET_KEYBIT: libc::c_ulong = 0x4004_5565;
const UI_SET_RELBIT: libc::c_ulong = 0x4004_5566;
const UI_SET_ABSBIT: libc::c_ulong = 0x4004_5567;
const UI_SET_PROPBIT: libc::c_ulong = 0x4004_556e;

const BUS_VIRTUAL: u16 = 0x06;
const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const SYN_REPORT: u16 = 0x00;

const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_MAX: i32 = 65535;

const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const REL_HWHEEL: u16 = 0x06;
const REL_WHEEL: u16 = 0x08;
const REL_WHEEL_HI_RES: u16 = 0x0b;
const REL_HWHEEL_HI_RES: u16 = 0x0c;

const INPUT_PROP_DIRECT: libc::c_int = 0x01;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_SIDE: u16 = 0x113;
pub const BTN_EXTRA: u16 = 0x114;

pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_V: u16 = 47;

#[repr(C)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
struct UinputSetup {
    id: InputId,
    name: [u8; 80],
    ff_effects_max: u32,
}

#[repr(C)]
struct InputAbsinfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

#[repr(C)]
struct UinputAbsSetup {
    code: u16,
    _pad: u16,
    absinfo: InputAbsinfo,
}

#[repr(C)]
struct InputEvent {
    tv_sec: libc::time_t,
    tv_usec: libc::suseconds_t,
    type_: u16,
    code: u16,
    value: i32,
}

/// Persistent kernel `/dev/uinput` virtual absolute-pointer + keyboard device.
pub struct UInputDevice {
    file: File,
    pub cur_x: f64,
    pub cur_y: f64,
    pressed: HashSet<u16>,
}

fn ioctl_int(fd: libc::c_int, req: libc::c_ulong, val: libc::c_int) -> Result<(), String> {
    let rc = unsafe { libc::ioctl(fd, req, val) };
    if rc < 0 {
        Err(format!(
            "uinput ioctl 0x{req:x} failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

impl UInputDevice {
    pub fn open_and_create(initial_x: f64, initial_y: f64) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/uinput")
            .map_err(|e| format!("Cannot open /dev/uinput: {e}"))?;
        let fd = file.as_raw_fd();

        // Enable EV_KEY, EV_REL, EV_ABS.
        ioctl_int(fd, UI_SET_EVBIT, EV_KEY as libc::c_int)?;
        ioctl_int(fd, UI_SET_EVBIT, EV_REL as libc::c_int)?;
        ioctl_int(fd, UI_SET_EVBIT, EV_ABS as libc::c_int)?;

        // Pointer buttons.
        for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
            ioctl_int(fd, UI_SET_KEYBIT, btn as libc::c_int)?;
        }
        // Full standard keyboard keycodes (KEY_ESC=1 .. KEY_COMPOSE=127 + media keys).
        for code in 1..=127u16 {
            ioctl_int(fd, UI_SET_KEYBIT, code as libc::c_int)?;
        }
        for code in [163u16, 164, 165, 166, 113, 114, 115] {
            ioctl_int(fd, UI_SET_KEYBIT, code as libc::c_int)?;
        }

        // Relative pointer axes (for zero-drift cursor wake nudge) + smooth hi-res wheel.
        for rel in [
            REL_X,
            REL_Y,
            REL_WHEEL,
            REL_HWHEEL,
            REL_WHEEL_HI_RES,
            REL_HWHEEL_HI_RES,
        ] {
            ioctl_int(fd, UI_SET_RELBIT, rel as libc::c_int)?;
        }

        // Absolute pointer axes mapped across the full desktop (0..65535).
        ioctl_int(fd, UI_SET_ABSBIT, ABS_X as libc::c_int)?;
        ioctl_int(fd, UI_SET_ABSBIT, ABS_Y as libc::c_int)?;
        ioctl_int(fd, UI_SET_PROPBIT, INPUT_PROP_DIRECT)?;

        for axis in [ABS_X, ABS_Y] {
            let abs = UinputAbsSetup {
                code: axis,
                _pad: 0,
                absinfo: InputAbsinfo {
                    value: 0,
                    minimum: 0,
                    maximum: ABS_MAX,
                    fuzz: 0,
                    flat: 0,
                    resolution: 100,
                },
            };
            let rc = unsafe { libc::ioctl(fd, UI_ABS_SETUP, &abs) };
            if rc < 0 {
                return Err(format!(
                    "UI_ABS_SETUP failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        let mut name = [0u8; 80];
        let label = b"tetherd-wayland-gui";
        name[..label.len()].copy_from_slice(label);
        let setup = UinputSetup {
            id: InputId {
                bustype: BUS_VIRTUAL,
                vendor: 0x1d6b,
                product: 0x0104,
                version: 1,
            },
            name,
            ff_effects_max: 0,
        };
        if unsafe { libc::ioctl(fd, UI_DEV_SETUP, &setup) } < 0 {
            return Err(format!(
                "UI_DEV_SETUP failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::ioctl(fd, UI_DEV_CREATE) } < 0 {
            return Err(format!(
                "UI_DEV_CREATE failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // Give udev / libinput / kwin_wayland a brief moment to attach the new virtual device.
        thread::sleep(Duration::from_millis(180));

        Ok(Self {
            file,
            cur_x: initial_x,
            cur_y: initial_y,
            pressed: HashSet::new(),
        })
    }

    fn emit_raw(&mut self, type_: u16, code: u16, value: i32) -> Result<(), String> {
        let ev = InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            type_,
            code,
            value,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&ev as *const InputEvent) as *const u8,
                std::mem::size_of::<InputEvent>(),
            )
        };
        self.file
            .write_all(bytes)
            .map_err(|e| format!("uinput write failed: {e}"))
    }

    fn syn(&mut self) -> Result<(), String> {
        self.emit_raw(EV_SYN, SYN_REPORT, 0)
    }

    /// Zero-drift relative micro-nudge (+1px then -1px) to wake compositor SPA_META_Cursor
    /// delivery on a freshly opened PipeWire ScreenCast stream without moving the cursor.
    pub fn nudge_cursor_in_place(&mut self) -> Result<(), String> {
        self.emit_raw(EV_REL, REL_X, 1)?;
        self.syn()?;
        thread::sleep(Duration::from_millis(14));
        self.emit_raw(EV_REL, REL_X, -1)?;
        self.syn()?;
        Ok(())
    }

    fn move_abs_instant(&mut self, x: f64, y: f64, w: u32, h: u32) -> Result<(), String> {
        let max_x = (w.max(1) - 1) as f64;
        let max_y = (h.max(1) - 1) as f64;
        let cx = x.clamp(0.0, max_x);
        let cy = y.clamp(0.0, max_y);
        let ax = ((cx / max_x.max(1.0)) * (ABS_MAX as f64)).round() as i32;
        let ay = ((cy / max_y.max(1.0)) * (ABS_MAX as f64)).round() as i32;
        self.emit_raw(EV_ABS, ABS_X, ax.clamp(0, ABS_MAX))?;
        self.emit_raw(EV_ABS, ABS_Y, ay.clamp(0, ABS_MAX))?;
        self.syn()?;
        self.cur_x = cx;
        self.cur_y = cy;
        Ok(())
    }

    /// Move pointer smoothly along a human-like ease-in-out curve (~120Hz) with optional subtle Bezier arc.
    pub fn smooth_move_to(
        &mut self,
        target_x: f64,
        target_y: f64,
        w: u32,
        h: u32,
        duration_ms: Option<u64>,
        human_curve: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let sx = self.cur_x;
        let sy = self.cur_y;
        let dx = target_x - sx;
        let dy = target_y - sy;
        let dist = (dx * dx + dy * dy).sqrt();

        if dist < 1.0 {
            return self.move_abs_instant(target_x, target_y, w, h);
        }

        let total_ms = duration_ms.unwrap_or_else(|| {
            // Natural Fitts's-Law-inspired timing: ~95ms for short moves, up to ~380ms across screen.
            (75.0 + dist.sqrt() * 8.5).clamp(90.0, 380.0) as u64
        });

        if total_ms <= 8 {
            return self.move_abs_instant(target_x, target_y, w, h);
        }

        let steps = ((total_ms as f64) / 8.0).round().clamp(4.0, 180.0) as usize;
        let step_sleep = Duration::from_micros(((total_ms * 1000) / steps as u64).max(1000));

        // Gentle perpendicular quadratic Bezier control point for natural wrist arc.
        let (cx, cy) = if human_curve && dist > 30.0 {
            let perp_x = -dy / dist;
            let perp_y = dx / dist;
            let arc = (dist * 0.06).min(18.0);
            ((sx + target_x) * 0.5 + perp_x * arc, (sy + target_y) * 0.5 + perp_y * arc)
        } else {
            ((sx + target_x) * 0.5, (sy + target_y) * 0.5)
        };

        for i in 1..=steps {
            if is_cancelled() {
                return Err("Cancelled during pointer movement".into());
            }
            let raw_t = (i as f64) / (steps as f64);
            // Smoothstep ease-in-out: accelerates gently, decelerates cleanly onto the target pixel.
            let t = raw_t * raw_t * (3.0 - 2.0 * raw_t);
            let inv = 1.0 - t;
            let px = inv * inv * sx + 2.0 * inv * t * cx + t * t * target_x;
            let py = inv * inv * sy + 2.0 * inv * t * cy + t * t * target_y;
            self.move_abs_instant(px, py, w, h)?;
            if i < steps {
                thread::sleep(step_sleep);
            }
        }
        Ok(())
    }

    pub fn key_down(&mut self, code: u16) -> Result<(), String> {
        self.emit_raw(EV_KEY, code, 1)?;
        self.syn()?;
        self.pressed.insert(code);
        Ok(())
    }

    pub fn key_up(&mut self, code: u16) -> Result<(), String> {
        self.emit_raw(EV_KEY, code, 0)?;
        self.syn()?;
        self.pressed.remove(&code);
        Ok(())
    }

    pub fn click_button(&mut self, btn: u16, count: u32) -> Result<(), String> {
        for i in 0..count.clamp(1, 3) {
            self.key_down(btn)?;
            thread::sleep(Duration::from_millis(28));
            self.key_up(btn)?;
            if i + 1 < count {
                thread::sleep(Duration::from_millis(65));
            }
        }
        Ok(())
    }

    /// Smooth high-resolution scroll (positive dy scrolls down, negative dy scrolls up; dx positive = right).
    pub fn smooth_scroll(
        &mut self,
        dx: f64,
        dy: f64,
        steps: u32,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        // Linux REL_WHEEL_HI_RES: 120 units = 1 traditional wheel notch; positive = up, negative = down.
        let total_v = (-dy * 120.0).round() as i32;
        let total_h = (dx * 120.0).round() as i32;
        let n = steps.clamp(1, 40) as i32;
        let mut acc_v = 0i32;
        let mut acc_h = 0i32;

        for i in 1..=n {
            if is_cancelled() {
                return Err("Cancelled during scroll".into());
            }
            let target_v = (total_v * i) / n;
            let dv = target_v - acc_v;
            acc_v = target_v;

            let target_h = (total_h * i) / n;
            let dh = target_h - acc_h;
            acc_h = target_h;

            if dv != 0 {
                self.emit_raw(EV_REL, REL_WHEEL_HI_RES, dv)?;
            }
            if dh != 0 {
                self.emit_raw(EV_REL, REL_HWHEEL_HI_RES, dh)?;
            }
            if dv != 0 || dh != 0 {
                self.syn()?;
            }
            if i < n {
                thread::sleep(Duration::from_millis(12));
            }
        }
        Ok(())
    }

    pub fn press_combo(&mut self, codes: &[u16]) -> Result<(), String> {
        if codes.is_empty() {
            return Err("Empty key combo".into());
        }
        for &c in codes {
            self.key_down(c)?;
            thread::sleep(Duration::from_millis(16));
        }
        thread::sleep(Duration::from_millis(26));
        for &c in codes.iter().rev() {
            self.key_up(c)?;
            thread::sleep(Duration::from_millis(14));
        }
        Ok(())
    }

    pub fn type_ascii(
        &mut self,
        text: &str,
        delay_ms: u64,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let cadence = Duration::from_millis(delay_ms.clamp(5, 250));
        for ch in text.chars() {
            if is_cancelled() {
                self.release_all();
                return Err("Cancelled during typing".into());
            }
            let Some((code, shift)) = ascii_to_keycode(ch) else {
                return Err(format!("Unsupported ASCII character '{ch}' for uinput typing"));
            };
            if shift {
                self.key_down(KEY_LEFTSHIFT)?;
                thread::sleep(Duration::from_millis(14));
            }
            self.key_down(code)?;
            thread::sleep(Duration::from_millis(18));
            self.key_up(code)?;
            if shift {
                thread::sleep(Duration::from_millis(14));
                self.key_up(KEY_LEFTSHIFT)?;
            }
            thread::sleep(cadence);
        }
        Ok(())
    }

    /// Safety guard: release every currently held key/button so modifiers never get stuck.
    pub fn release_all(&mut self) {
        let held: Vec<u16> = self.pressed.iter().copied().collect();
        for code in held {
            let _ = self.emit_raw(EV_KEY, code, 0);
        }
        if !self.pressed.is_empty() {
            let _ = self.syn();
            self.pressed.clear();
        }
    }
}

impl Drop for UInputDevice {
    fn drop(&mut self) {
        self.release_all();
        let fd = self.file.as_raw_fd();
        unsafe {
            libc::ioctl(fd, UI_DEV_DESTROY);
        }
    }
}

pub fn parse_button(name: &str) -> Result<u16, String> {
    match name.to_ascii_lowercase().as_str() {
        "left" | "l" | "1" | "" => Ok(BTN_LEFT),
        "right" | "r" | "3" => Ok(BTN_RIGHT),
        "middle" | "m" | "2" => Ok(BTN_MIDDLE),
        "side" | "back" => Ok(BTN_SIDE),
        "extra" | "forward" => Ok(BTN_EXTRA),
        other => Err(format!(
            "Unknown mouse button '{other}'; use left, right, middle, side, or extra"
        )),
    }
}

pub fn parse_key_name(name: &str) -> Result<u16, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "esc" | "escape" => Ok(1),
        "1" => Ok(2),
        "2" => Ok(3),
        "3" => Ok(4),
        "4" => Ok(5),
        "5" => Ok(6),
        "6" => Ok(7),
        "7" => Ok(8),
        "8" => Ok(9),
        "9" => Ok(10),
        "0" => Ok(11),
        "-" | "minus" => Ok(12),
        "=" | "equal" => Ok(13),
        "backspace" | "bs" => Ok(14),
        "tab" => Ok(15),
        "q" => Ok(16),
        "w" => Ok(17),
        "e" => Ok(18),
        "r" => Ok(19),
        "t" => Ok(20),
        "y" => Ok(21),
        "u" => Ok(22),
        "i" => Ok(23),
        "o" => Ok(24),
        "p" => Ok(25),
        "[" | "leftbrace" => Ok(26),
        "]" | "rightbrace" => Ok(27),
        "enter" | "return" => Ok(28),
        "ctrl" | "control" | "lctrl" | "leftctrl" => Ok(29),
        "a" => Ok(30),
        "s" => Ok(31),
        "d" => Ok(32),
        "f" => Ok(33),
        "g" => Ok(34),
        "h" => Ok(35),
        "j" => Ok(36),
        "k" => Ok(37),
        "l" => Ok(38),
        ";" | "semicolon" => Ok(39),
        "'" | "apostrophe" => Ok(40),
        "`" | "grave" => Ok(41),
        "shift" | "lshift" | "leftshift" => Ok(42),
        "\\" | "backslash" => Ok(43),
        "z" => Ok(44),
        "x" => Ok(45),
        "c" => Ok(46),
        "v" => Ok(47),
        "b" => Ok(48),
        "n" => Ok(49),
        "m" => Ok(50),
        "," | "comma" => Ok(51),
        "." | "dot" => Ok(52),
        "/" | "slash" => Ok(53),
        "rshift" | "rightshift" => Ok(54),
        "alt" | "lalt" | "leftalt" => Ok(56),
        "space" | " " => Ok(57),
        "capslock" => Ok(58),
        "f1" => Ok(59),
        "f2" => Ok(60),
        "f3" => Ok(61),
        "f4" => Ok(62),
        "f5" => Ok(63),
        "f6" => Ok(64),
        "f7" => Ok(65),
        "f8" => Ok(66),
        "f9" => Ok(67),
        "f10" => Ok(68),
        "f11" => Ok(87),
        "f12" => Ok(88),
        "rctrl" | "rightctrl" => Ok(97),
        "ralt" | "rightalt" => Ok(100),
        "home" => Ok(102),
        "up" => Ok(103),
        "pageup" | "pgup" => Ok(104),
        "left" => Ok(105),
        "right" => Ok(106),
        "end" => Ok(107),
        "down" => Ok(108),
        "pagedown" | "pgdn" => Ok(109),
        "insert" | "ins" => Ok(110),
        "delete" | "del" => Ok(111),
        "mute" => Ok(113),
        "volumedown" => Ok(114),
        "volumeup" => Ok(115),
        "super" | "meta" | "win" | "lmeta" | "leftmeta" => Ok(125),
        "rmeta" | "rightmeta" => Ok(126),
        "menu" | "compose" => Ok(127),
        "playpause" => Ok(164),
        "nextsong" => Ok(163),
        "prevsong" => Ok(165),
        other => Err(format!("Unknown key name '{other}'")),
    }
}

pub fn ascii_to_keycode(ch: char) -> Option<(u16, bool)> {
    match ch {
        'a'..='z' => Some((parse_key_name(&ch.to_string()).ok()?, false)),
        'A'..='Z' => Some((parse_key_name(&ch.to_ascii_lowercase().to_string()).ok()?, true)),
        '0'..='9' => Some((parse_key_name(&ch.to_string()).ok()?, false)),
        ' ' => Some((57, false)),
        '\n' => Some((28, false)),
        '\t' => Some((15, false)),
        '-' => Some((12, false)),
        '_' => Some((12, true)),
        '=' => Some((13, false)),
        '+' => Some((13, true)),
        '[' => Some((26, false)),
        '{' => Some((26, true)),
        ']' => Some((27, false)),
        '}' => Some((27, true)),
        ';' => Some((39, false)),
        ':' => Some((39, true)),
        '\'' => Some((40, false)),
        '"' => Some((40, true)),
        '`' => Some((41, false)),
        '~' => Some((41, true)),
        '\\' => Some((43, false)),
        '|' => Some((43, true)),
        ',' => Some((51, false)),
        '<' => Some((51, true)),
        '.' => Some((52, false)),
        '>' => Some((52, true)),
        '/' => Some((53, false)),
        '?' => Some((53, true)),
        '!' => Some((2, true)),
        '@' => Some((3, true)),
        '#' => Some((4, true)),
        '$' => Some((5, true)),
        '%' => Some((6, true)),
        '^' => Some((7, true)),
        '&' => Some((8, true)),
        '*' => Some((9, true)),
        '(' => Some((10, true)),
        ')' => Some((11, true)),
        _ => None,
    }
}

pub fn is_pure_typeable_ascii(s: &str) -> bool {
    s.chars().all(|c| ascii_to_keycode(c).is_some())
}
