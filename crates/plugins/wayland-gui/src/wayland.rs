//! Minimal, zero-dependency pure-Rust Wayland wire protocol client.
//!
//! Directly speaks to `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` over Unix domain socket:
//! - `wl_output` + `zxdg_output_manager_v1` -> logical/physical display geometry & per-output info (< 1 ms, no `kscreen-doctor`)
//! - `ext_data_control_manager_v1` (or `zwlr_data_control_manager_v1`) -> native clipboard read/write (no `gdbus`/`klipper`/`wl-copy`)

use std::collections::{HashMap, VecDeque};
use std::env;
use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::desktop::DisplayGeometry;

#[derive(Clone, Debug)]
pub struct OutputMonitorInfo {
    pub name: String,
    pub logical_x: i32,
    pub logical_y: i32,
    pub logical_w: u32,
    pub logical_h: u32,
    pub physical_w: u32,
    pub physical_h: u32,
    pub scale: f64,
}

fn wayland_socket_path() -> Result<PathBuf, String> {
    let display = env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wayland-0".into());
    if display.starts_with('/') {
        return Ok(PathBuf::from(display));
    }
    let runtime = env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("XDG_RUNTIME_DIR is not set")?;
    Ok(PathBuf::from(runtime).join(display))
}

struct WlConn {
    stream: UnixStream,
    buf: Vec<u8>,
    fds: VecDeque<RawFd>,
    next_id: u32,
}

impl WlConn {
    fn connect() -> Result<Self, String> {
        let path = wayland_socket_path()?;
        let stream = UnixStream::connect(&path)
            .map_err(|e| format!("Cannot connect to Wayland socket {}: {e}", path.display()))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        Ok(Self {
            stream,
            buf: Vec::with_capacity(8192),
            fds: VecDeque::new(),
            next_id: 2, // 1 is wl_display
        })
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send_msg(&mut self, obj_id: u32, opcode: u16, payload: &[u8], fd: Option<RawFd>) -> Result<(), String> {
        let total_len = 8 + payload.len();
        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&obj_id.to_ne_bytes());
        let size_op: u32 = ((total_len as u32) << 16) | (opcode as u32);
        frame.extend_from_slice(&size_op.to_ne_bytes());
        frame.extend_from_slice(payload);

        if let Some(send_fd) = fd {
            send_with_fd(self.stream.as_raw_fd(), &frame, send_fd)
        } else {
            self.stream
                .write_all(&frame)
                .map_err(|e| format!("Wayland write failed: {e}"))
        }
    }

    fn recv_more(&mut self) -> Result<usize, String> {
        let mut tmp = [0u8; 8192];
        let (n, mut new_fds) = recv_with_fds(self.stream.as_raw_fd(), &mut tmp)?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        self.fds.append(&mut new_fds);
        Ok(n)
    }

    fn next_event(&mut self) -> Result<Option<(u32, u16, Vec<u8>)>, String> {
        loop {
            if self.buf.len() >= 8 {
                let obj_id = u32::from_ne_bytes(self.buf[0..4].try_into().unwrap());
                let size_op = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap());
                let size = (size_op >> 16) as usize;
                let opcode = (size_op & 0xffff) as u16;
                if size < 8 {
                    return Err("Malformed Wayland message (size < 8)".into());
                }
                if self.buf.len() >= size {
                    let payload = self.buf[8..size].to_vec();
                    self.buf.drain(..size);
                    return Ok(Some((obj_id, opcode, payload)));
                }
            }
            let n = self.recv_more()?;
            if n == 0 {
                return Ok(None);
            }
        }
    }

    fn roundtrip_sync(&mut self) -> Result<u32, String> {
        let cb = self.alloc_id();
        self.send_msg(1, 0, &cb.to_ne_bytes(), None)?;
        Ok(cb)
    }

    fn get_registry(&mut self) -> Result<u32, String> {
        let reg = self.alloc_id();
        self.send_msg(1, 1, &reg.to_ne_bytes(), None)?;
        Ok(reg)
    }

    fn bind_global(&mut self, reg: u32, name: u32, iface: &str, version: u32) -> Result<u32, String> {
        let new_id = self.alloc_id();
        let mut payload = Vec::new();
        payload.extend_from_slice(&name.to_ne_bytes());
        put_wl_string(&mut payload, iface);
        payload.extend_from_slice(&version.to_ne_bytes());
        payload.extend_from_slice(&new_id.to_ne_bytes());
        self.send_msg(reg, 0, &payload, None)?;
        Ok(new_id)
    }
}

impl Drop for WlConn {
    fn drop(&mut self) {
        while let Some(fd) = self.fds.pop_front() {
            unsafe { libc::close(fd) };
        }
    }
}

fn put_wl_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len_with_nul = (bytes.len() + 1) as u32;
    out.extend_from_slice(&len_with_nul.to_ne_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn read_u32(slice: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > slice.len() {
        return None;
    }
    let v = u32::from_ne_bytes(slice[*off..*off + 4].try_into().ok()?);
    *off += 4;
    Some(v)
}

fn read_i32(slice: &[u8], off: &mut usize) -> Option<i32> {
    read_u32(slice, off).map(|v| v as i32)
}

fn read_wl_string(slice: &[u8], off: &mut usize) -> Option<String> {
    let slen = read_u32(slice, off)? as usize;
    if slen == 0 || *off + slen > slice.len() {
        return None;
    }
    let raw = &slice[*off..*off + slen - 1];
    let padded = (slen + 3) & !3;
    *off = (*off + padded).min(slice.len());
    Some(String::from_utf8_lossy(raw).into_owned())
}

fn send_with_fd(sock: RawFd, data: &[u8], fd: RawFd) -> Result<(), String> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd) as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    let rc = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if rc < 0 {
        Err(format!(
            "Wayland sendmsg(SCM_RIGHTS) failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

fn recv_with_fds(sock: RawFd, buf: &mut [u8]) -> Result<(usize, VecDeque<RawFd>), String> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; 256];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len();

    let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("Wayland recvmsg failed: {err}"));
    }

    let mut fds = VecDeque::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let payload_len = ((*cmsg).cmsg_len as usize).saturating_sub(hdr_len);
                let count = payload_len / std::mem::size_of::<RawFd>();
                let ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                for i in 0..count {
                    fds.push_back(std::ptr::read_unaligned(ptr.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok((rc as usize, fds))
}

/// Query exact display geometry (total virtual desktop bounding box + per-monitor details)
/// directly via Wayland `wl_output` + `zxdg_output_manager_v1` — zero external binaries.
pub fn query_outputs_wayland() -> Result<(DisplayGeometry, Vec<OutputMonitorInfo>), String> {
    let mut conn = WlConn::connect()?;
    let reg = conn.get_registry()?;
    let sync1 = conn.roundtrip_sync()?;

    let mut outputs: Vec<(u32, u32)> = Vec::new(); // (name, version)
    let mut xdg_out_mgr: Option<(u32, u32)> = None;

    while let Some((obj, op, payload)) = conn.next_event()? {
        if obj == reg && op == 0 {
            let mut off = 0;
            if let (Some(name), Some(iface), Some(ver)) = (
                read_u32(&payload, &mut off),
                read_wl_string(&payload, &mut off),
                read_u32(&payload, &mut off),
            ) {
                if iface == "wl_output" {
                    outputs.push((name, ver.min(4)));
                } else if iface == "zxdg_output_manager_v1" {
                    xdg_out_mgr = Some((name, ver.min(3)));
                }
            }
        } else if obj == sync1 && op == 0 {
            break;
        }
    }

    if outputs.is_empty() {
        return Err("No wl_output advertised by Wayland compositor".into());
    }

    let mut wl_out_ids = Vec::new();
    for (name, ver) in &outputs {
        let id = conn.bind_global(reg, *name, "wl_output", *ver)?;
        wl_out_ids.push(id);
    }

    let mut xdg_out_to_wl: HashMap<u32, u32> = HashMap::new();
    if let Some((mgr_name, mgr_ver)) = xdg_out_mgr {
        let mgr_id = conn.bind_global(reg, mgr_name, "zxdg_output_manager_v1", mgr_ver)?;
        for &wl_id in &wl_out_ids {
            let xdg_id = conn.alloc_id();
            let mut p = Vec::new();
            p.extend_from_slice(&xdg_id.to_ne_bytes());
            p.extend_from_slice(&wl_id.to_ne_bytes());
            // zxdg_output_manager_v1.get_xdg_output (opcode 1)
            conn.send_msg(mgr_id, 1, &p, None)?;
            xdg_out_to_wl.insert(xdg_id, wl_id);
        }
    }

    let sync2 = conn.roundtrip_sync()?;

    #[derive(Default)]
    struct OutInfo {
        name: String,
        phys_w: u32,
        phys_h: u32,
        scale: u32,
        log_x: i32,
        log_y: i32,
        log_w: u32,
        log_h: u32,
    }
    let mut infos: HashMap<u32, OutInfo> = HashMap::new();
    for &id in &wl_out_ids {
        infos.insert(
            id,
            OutInfo {
                scale: 1,
                ..Default::default()
            },
        );
    }

    while let Some((obj, op, payload)) = conn.next_event()? {
        if let Some(info) = infos.get_mut(&obj) {
            if op == 1 {
                // wl_output.mode(flags, width, height, refresh)
                let mut off = 0;
                if let (Some(flags), Some(w), Some(h)) = (
                    read_u32(&payload, &mut off),
                    read_i32(&payload, &mut off),
                    read_i32(&payload, &mut off),
                ) {
                    if (flags & 1) != 0 && w > 0 && h > 0 {
                        info.phys_w = w as u32;
                        info.phys_h = h as u32;
                    }
                }
            } else if op == 3 {
                // wl_output.scale(factor)
                let mut off = 0;
                if let Some(sc) = read_i32(&payload, &mut off) {
                    if sc > 0 {
                        info.scale = sc as u32;
                    }
                }
            } else if op == 4 {
                // wl_output.name(name) (v4+)
                let mut off = 0;
                if let Some(n) = read_wl_string(&payload, &mut off) {
                    if !n.is_empty() {
                        info.name = n;
                    }
                }
            }
        } else if let Some(&wl_id) = xdg_out_to_wl.get(&obj) {
            if let Some(info) = infos.get_mut(&wl_id) {
                let mut off = 0;
                if op == 0 {
                    // logical_position
                    if let (Some(x), Some(y)) = (read_i32(&payload, &mut off), read_i32(&payload, &mut off)) {
                        info.log_x = x;
                        info.log_y = y;
                    }
                } else if op == 1 {
                    // logical_size
                    if let (Some(w), Some(h)) = (read_i32(&payload, &mut off), read_i32(&payload, &mut off)) {
                        if w > 0 && h > 0 {
                            info.log_w = w as u32;
                            info.log_h = h as u32;
                        }
                    }
                } else if op == 3 {
                    // zxdg_output_v1.name(name)
                    if let Some(n) = read_wl_string(&payload, &mut off) {
                        if info.name.is_empty() && !n.is_empty() {
                            info.name = n;
                        }
                    }
                }
            }
        } else if obj == sync2 && op == 0 {
            break;
        }
    }

    let mut monitors = Vec::with_capacity(wl_out_ids.len());

    for (idx, id) in wl_out_ids.iter().enumerate() {
        let Some(info) = infos.get(id) else {
            continue;
        };
        let lw = if info.log_w > 0 {
            info.log_w
        } else {
            info.phys_w / info.scale.max(1)
        };
        let lh = if info.log_h > 0 {
            info.log_h
        } else {
            info.phys_h / info.scale.max(1)
        };
        let eff_scale = if lw > 0 && info.phys_w > 0 {
            (info.phys_w as f64) / (lw as f64)
        } else {
            info.scale as f64
        };

        monitors.push(OutputMonitorInfo {
            name: if info.name.is_empty() {
                format!("output-{idx}")
            } else {
                info.name.clone()
            },
            logical_x: info.log_x,
            logical_y: info.log_y,
            logical_w: lw,
            logical_h: lh,
            physical_w: info.phys_w.max(lw),
            physical_h: info.phys_h.max(lh),
            scale: (eff_scale * 100.0).round() / 100.0,
        });
    }

    let geom = compute_virtual_desktop_geometry(&monitors)
        .ok_or_else(|| "Wayland compositor reported zero logical output dimensions".to_string())?;
    Ok((geom, monitors))
}

/// Compute the true logical bounding box across all outputs, preserving negative offsets
/// (e.g. a secondary monitor positioned to the left of or above the primary display).
pub fn compute_virtual_desktop_geometry(monitors: &[OutputMonitorInfo]) -> Option<DisplayGeometry> {
    let mut min_x = i64::MAX;
    let mut min_y = i64::MAX;
    let mut max_x = i64::MIN;
    let mut max_y = i64::MIN;
    let mut max_phys_w = 0u32;
    let mut max_phys_h = 0u32;
    let mut max_scale = 1.0f64;

    for m in monitors {
        if m.logical_w == 0 || m.logical_h == 0 {
            continue;
        }
        let x0 = m.logical_x as i64;
        let y0 = m.logical_y as i64;
        let x1 = x0 + (m.logical_w as i64);
        let y1 = y0 + (m.logical_h as i64);
        min_x = min_x.min(x0);
        min_y = min_y.min(y0);
        max_x = max_x.max(x1);
        max_y = max_y.max(y1);
        max_phys_w = max_phys_w.max(m.physical_w);
        max_phys_h = max_phys_h.max(m.physical_h);
        max_scale = max_scale.max(m.scale);
    }

    if min_x == i64::MAX || max_x <= min_x || max_y <= min_y {
        return None;
    }
    let total_log_w = (max_x - min_x) as u32;
    let total_log_h = (max_y - min_y) as u32;
    Some(DisplayGeometry {
        origin_x: min_x as i32,
        origin_y: min_y as i32,
        logical_w: total_log_w,
        logical_h: total_log_h,
        physical_w: max_phys_w.max(total_log_w),
        physical_h: max_phys_h.max(total_log_h),
        scale: max_scale,
    })
}

pub fn query_display_geometry_wayland() -> Result<DisplayGeometry, String> {
    query_outputs_wayland().map(|(geom, _)| geom)
}

fn find_data_control(conn: &mut WlConn) -> Result<(u32, u32, String), String> {
    let reg = conn.get_registry()?;
    let sync = conn.roundtrip_sync()?;
    let mut seat: Option<(u32, u32)> = None;
    let mut ext_mgr: Option<(u32, u32)> = None;
    let mut wlr_mgr: Option<(u32, u32)> = None;

    while let Some((obj, op, payload)) = conn.next_event()? {
        if obj == reg && op == 0 {
            let mut off = 0;
            if let (Some(name), Some(iface), Some(ver)) = (
                read_u32(&payload, &mut off),
                read_wl_string(&payload, &mut off),
                read_u32(&payload, &mut off),
            ) {
                match iface.as_str() {
                    "wl_seat" if seat.is_none() => seat = Some((name, ver.min(7))),
                    "ext_data_control_manager_v1" => ext_mgr = Some((name, ver.min(1))),
                    "zwlr_data_control_manager_v1" => wlr_mgr = Some((name, ver.min(2))),
                    _ => {}
                }
            }
        } else if obj == sync && op == 0 {
            break;
        }
    }

    let (seat_name, seat_ver) = seat.ok_or("No wl_seat found on Wayland compositor")?;
    let seat_id = conn.bind_global(reg, seat_name, "wl_seat", seat_ver)?;

    let (mgr_iface, mgr_name, mgr_ver) = if let Some((n, v)) = ext_mgr {
        ("ext_data_control_manager_v1", n, v)
    } else if let Some((n, v)) = wlr_mgr {
        ("zwlr_data_control_manager_v1", n, v)
    } else {
        return Err("Compositor does not expose ext_data_control_manager_v1 or zwlr_data_control_manager_v1".into());
    };
    let mgr_id = conn.bind_global(reg, mgr_name, mgr_iface, mgr_ver)?;
    Ok((mgr_id, seat_id, mgr_iface.to_string()))
}

/// Read current Wayland clipboard text directly via `ext_data_control_manager_v1` / `zwlr_data_control_manager_v1`.
pub fn clipboard_get_wayland() -> Result<String, String> {
    let mut conn = WlConn::connect()?;
    let (mgr_id, seat_id, _) = find_data_control(&mut conn)?;

    // get_data_device(new_id, seat) — opcode 1
    let dev_id = conn.alloc_id();
    let mut p = Vec::new();
    p.extend_from_slice(&dev_id.to_ne_bytes());
    p.extend_from_slice(&seat_id.to_ne_bytes());
    conn.send_msg(mgr_id, 1, &p, None)?;
    let sync = conn.roundtrip_sync()?;

    let mut offers: HashMap<u32, Vec<String>> = HashMap::new();
    let mut selection_offer: Option<u32> = None;

    while let Some((obj, op, payload)) = conn.next_event()? {
        if obj == dev_id && op == 0 {
            // data_offer(new_id)
            let mut off = 0;
            if let Some(offer_id) = read_u32(&payload, &mut off) {
                offers.insert(offer_id, Vec::new());
            }
        } else if obj == dev_id && op == 1 {
            // selection(id)
            let mut off = 0;
            if let Some(offer_id) = read_u32(&payload, &mut off) {
                selection_offer = if offer_id == 0 { None } else { Some(offer_id) };
            }
        } else if op == 0 {
            if let Some(mimes) = offers.get_mut(&obj) {
                let mut off = 0;
                if let Some(mime) = read_wl_string(&payload, &mut off) {
                    mimes.push(mime);
                }
            } else if obj == sync {
                break;
            }
        }
    }

    let Some(offer_id) = selection_offer else {
        return Ok(String::new());
    };
    let mimes = offers.get(&offer_id).cloned().unwrap_or_default();
    let chosen_mime = [
        "text/plain;charset=utf-8",
        "UTF8_STRING",
        "text/plain",
        "STRING",
    ]
    .iter()
    .find(|&&m| mimes.iter().any(|x| x == m))
    .copied()
    .or_else(|| mimes.first().map(|s| s.as_str()))
    .ok_or("Clipboard selection has no text MIME types")?;

    let mut pipe_fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err("pipe2() failed for Wayland clipboard read".into());
    }
    let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);

    // offer.receive(mime_type, fd) — opcode 0
    let mut rp = Vec::new();
    put_wl_string(&mut rp, chosen_mime);
    let send_res = conn.send_msg(offer_id, 0, &rp, Some(write_fd));
    unsafe { libc::close(write_fd) };
    if let Err(e) = send_res {
        unsafe { libc::close(read_fd) };
        return Err(e);
    }

    // Flush the Wayland request before reading the pipe.
    let _ = conn.roundtrip_sync();
    let mut reader = unsafe { std::fs::File::from_raw_fd(read_fd) };
    set_fd_nonblocking(reader.as_raw_fd());
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let max_clip = 4 * 1024 * 1024;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().min(2000) as i32;
        let mut pfd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if pr <= 0 {
            if pr < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if data.len() + n > max_clip {
                    data.extend_from_slice(&chunk[..max_clip - data.len()]);
                    break;
                }
                data.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::Interrupted => {
                continue;
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn set_fd_nonblocking(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

fn write_all_with_timeout(fd: RawFd, data: &[u8], timeout: Duration, stop: &AtomicBool) {
    set_fd_nonblocking(fd);
    let mut written = 0usize;
    let deadline = Instant::now() + timeout;
    while written < data.len() && !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().min(200) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if pr == 0 {
            continue;
        }
        if pr < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        } else {
            break;
        }
    }
}

/// Active Wayland clipboard selection owner running in a tiny background thread until cancelled or superseded.
pub struct ClipboardOwner {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for ClipboardOwner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Set Wayland clipboard text directly via `ext_data_control_manager_v1` / `zwlr_data_control_manager_v1`.
/// Spawns a lightweight background responder thread that exits automatically when another app takes
/// ownership (`cancelled` event) or when the returned `ClipboardOwner` is replaced/dropped.
pub fn clipboard_set_wayland(text: String) -> Result<ClipboardOwner, String> {
    let mut conn = WlConn::connect()?;
    let (mgr_id, seat_id, _) = find_data_control(&mut conn)?;

    // create_data_source(new_id) — opcode 0
    let src_id = conn.alloc_id();
    conn.send_msg(mgr_id, 0, &src_id.to_ne_bytes(), None)?;

    // offer MIME types — opcode 0 on source
    for mime in ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING"] {
        let mut mp = Vec::new();
        put_wl_string(&mut mp, mime);
        conn.send_msg(src_id, 0, &mp, None)?;
    }

    // get_data_device(new_id, seat) — opcode 1
    let dev_id = conn.alloc_id();
    let mut dp = Vec::new();
    dp.extend_from_slice(&dev_id.to_ne_bytes());
    dp.extend_from_slice(&seat_id.to_ne_bytes());
    conn.send_msg(mgr_id, 1, &dp, None)?;

    // set_selection(source) — opcode 0 on device
    conn.send_msg(dev_id, 0, &src_id.to_ne_bytes(), None)?;
    let sync = conn.roundtrip_sync()?;
    while let Some((obj, op, _)) = conn.next_event()? {
        if obj == sync && op == 0 {
            break;
        }
    }

    let _ = conn.stream.set_read_timeout(Some(Duration::from_millis(250)));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::Builder::new()
        .name("tetherd-wl-clipboard".into())
        .spawn(move || {
            let bytes = text.into_bytes();
            while !stop_bg.load(Ordering::Relaxed) {
                match conn.next_event() {
                    Ok(Some((obj, op, _payload))) => {
                        if obj == src_id && op == 0 {
                            // send(mime_type, fd)
                            if let Some(fd) = conn.fds.pop_front() {
                                let f = unsafe { std::fs::File::from_raw_fd(fd) };
                                write_all_with_timeout(
                                    f.as_raw_fd(),
                                    &bytes,
                                    Duration::from_secs(2),
                                    &stop_bg,
                                );
                            }
                        } else if obj == src_id && op == 1 {
                            // cancelled: another client took clipboard ownership
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        // Timeout or socket closed; loop checks stop_bg.
                    }
                }
            }
        })
        .map_err(|e| format!("Failed spawning clipboard thread: {e}"))?;

    Ok(ClipboardOwner {
        stop,
        handle: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_desktop_geometry_preserves_negative_monitor_offsets() {
        let monitors = vec![
            OutputMonitorInfo {
                name: "DP-1".into(),
                logical_x: -1920,
                logical_y: 0,
                logical_w: 1920,
                logical_h: 1080,
                physical_w: 1920,
                physical_h: 1080,
                scale: 1.0,
            },
            OutputMonitorInfo {
                name: "eDP-1".into(),
                logical_x: 0,
                logical_y: 0,
                logical_w: 2560,
                logical_h: 1440,
                physical_w: 2560,
                physical_h: 1440,
                scale: 1.0,
            },
        ];
        let geom = compute_virtual_desktop_geometry(&monitors).unwrap();
        assert_eq!(geom.origin_x, -1920);
        assert_eq!(geom.origin_y, 0);
        assert_eq!(geom.logical_w, 4480);
        assert_eq!(geom.logical_h, 1440);
    }
}
