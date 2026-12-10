//! Native pure-Rust AT-SPI2 accessibility tree client over D-Bus (`zbus`).
//!
//! Zero external binaries or Python scripts:
//! 1. Connects to the session bus, ensures `org.a11y.Status.IsEnabled = true`, and queries
//!    `org.a11y.Bus.GetAddress`.
//! 2. Connects directly to the AT-SPI2 bus and inspects applications, windows, and UI elements
//!    (role, name/text, states, and exact screen bounding boxes) within strict time/node budgets.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zbus::blocking::{connection::Builder as ConnBuilder, Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value as ZValue};

const ATSPI_REGISTRY: &str = "org.a11y.atspi.Registry";
const ATSPI_ROOT_PATH: &str = "/org/a11y/atspi/accessible/root";

// Exact AT-SPI2 AtspiStateType bit indices (atspi-constants.h, split across two u32 words:
// word = bit / 32, mask = 1 << (bit % 32)).
const STATE_ACTIVE: usize = 1;
const STATE_CHECKED: usize = 4;
const STATE_EDITABLE: usize = 7;
const STATE_ENABLED: usize = 8;
const STATE_EXPANDABLE: usize = 9;
const STATE_EXPANDED: usize = 10;
const STATE_FOCUSABLE: usize = 11;
const STATE_FOCUSED: usize = 12;
const STATE_SELECTED: usize = 23;
const STATE_SENSITIVE: usize = 24;
const STATE_SHOWING: usize = 25;
const STATE_VISIBLE: usize = 30;

fn has_state(words: &[u32], bit: usize) -> bool {
    let idx = bit / 32;
    let shift = bit % 32;
    words
        .get(idx)
        .map(|w| (w & (1u32 << shift)) != 0)
        .unwrap_or(false)
}

fn decode_states(words: &[u32]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (bit, name) in [
        (STATE_ACTIVE, "active"),
        (STATE_FOCUSED, "focused"),
        (STATE_SHOWING, "showing"),
        (STATE_VISIBLE, "visible"),
        (STATE_SENSITIVE, "sensitive"),
        (STATE_ENABLED, "enabled"),
        (STATE_EDITABLE, "editable"),
        (STATE_CHECKED, "checked"),
        (STATE_SELECTED, "selected"),
        (STATE_EXPANDABLE, "expandable"),
        (STATE_EXPANDED, "expanded"),
        (STATE_FOCUSABLE, "focusable"),
    ] {
        if has_state(words, bit) {
            out.push(name);
        }
    }
    out
}

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role,
        "push button"
            | "toggle button"
            | "radio button"
            | "check box"
            | "link"
            | "entry"
            | "password text"
            | "spin button"
            | "combo box"
            | "menu item"
            | "check menu item"
            | "radio menu item"
            | "menu"
            | "page tab"
            | "list item"
            | "tree item"
            | "table cell"
            | "slider"
            | "scroll bar"
            | "icon"
            | "heading"
            | "document web"
    )
}

/// Ensure `org.a11y.Status.IsEnabled = true` on the session bus and return the AT-SPI2 bus address.
pub fn get_a11y_bus_address(enable_if_off: bool) -> Result<String, String> {
    let session = Connection::session()
        .map_err(|e| format!("Cannot connect to D-Bus session bus: {e}"))?;

    if enable_if_off {
        if let Ok(props) = Proxy::new(
            &session,
            "org.a11y.Bus",
            "/org/a11y/bus",
            "org.freedesktop.DBus.Properties",
        ) {
            let enabled: Result<OwnedValue, _> =
                props.call("Get", &("org.a11y.Status", "IsEnabled"));
            let is_on = enabled
                .ok()
                .and_then(|v| bool::try_from(v).ok())
                .unwrap_or(false);
            if !is_on {
                let _ = props.call::<_, _, ()>(
                    "Set",
                    &("org.a11y.Status", "IsEnabled", ZValue::from(true)),
                );
            }
        }
    }

    let bus_proxy = Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus")
        .map_err(|e| format!("Cannot create org.a11y.Bus proxy: {e}"))?;
    let addr: String = bus_proxy
        .call("GetAddress", &())
        .map_err(|e| format!("org.a11y.Bus.GetAddress failed: {e}"))?;
    if addr.trim().is_empty() {
        return Err("AT-SPI2 bus address is empty".into());
    }
    Ok(addr)
}

fn connect_a11y(enable_if_off: bool) -> Result<Connection, String> {
    let addr = get_a11y_bus_address(enable_if_off)?;
    ConnBuilder::address(addr.as_str())
        .map_err(|e| format!("Invalid AT-SPI2 bus address '{addr}': {e}"))?
        .build()
        .map_err(|e| format!("Cannot connect to AT-SPI2 bus: {e}"))
}

fn get_children(conn: &Connection, dest: &str, path: &str) -> Vec<(String, String)> {
    let Ok(proxy) = Proxy::new(conn, dest, path, "org.a11y.atspi.Accessible") else {
        return Vec::new();
    };
    let Ok(children): Result<Vec<(String, OwnedObjectPath)>, _> = proxy.call("GetChildren", &())
    else {
        return Vec::new();
    };
    children
        .into_iter()
        .map(|(d, p)| (d, p.as_str().to_string()))
        .collect()
}

fn get_name(conn: &Connection, dest: &str, path: &str) -> String {
    // Call org.freedesktop.DBus.Properties.Get directly instead of Proxy::get_property
    // because zbus's default property cache calls GetAll, which many Qt/AT-SPI2 objects reject.
    let Ok(props) = Proxy::new(conn, dest, path, "org.freedesktop.DBus.Properties") else {
        return String::new();
    };
    let Ok(val) = props.call::<_, _, OwnedValue>("Get", &("org.a11y.atspi.Accessible", "Name"))
    else {
        return String::new();
    };
    String::try_from(val).unwrap_or_default()
}

fn get_role_name(conn: &Connection, dest: &str, path: &str) -> String {
    let Ok(proxy) = Proxy::new(conn, dest, path, "org.a11y.atspi.Accessible") else {
        return String::new();
    };
    proxy.call::<_, _, String>("GetRoleName", &()).unwrap_or_default()
}

fn get_state_words(conn: &Connection, dest: &str, path: &str) -> Vec<u32> {
    let Ok(proxy) = Proxy::new(conn, dest, path, "org.a11y.atspi.Accessible") else {
        return Vec::new();
    };
    proxy.call::<_, _, Vec<u32>>("GetState", &()).unwrap_or_default()
}

fn get_extents(conn: &Connection, dest: &str, path: &str) -> Option<(i32, i32, i32, i32)> {
    let proxy = Proxy::new(conn, dest, path, "org.a11y.atspi.Component").ok()?;
    // 0 = ATSPI_COORD_TYPE_SCREEN
    proxy.call::<_, _, (i32, i32, i32, i32)>("GetExtents", &(0u32,)).ok()
}

fn grab_focus(conn: &Connection, dest: &str, path: &str) -> bool {
    let Ok(proxy) = Proxy::new(conn, dest, path, "org.a11y.atspi.Component") else {
        return false;
    };
    proxy.call::<_, _, bool>("GrabFocus", &()).unwrap_or(false)
}

fn get_text_snippet(conn: &Connection, dest: &str, path: &str) -> Option<String> {
    let proxy = Proxy::new(conn, dest, path, "org.a11y.atspi.Text").ok()?;
    let txt: String = proxy.call("GetText", &(0i32, 120i32)).ok()?;
    let trimmed = txt.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn get_accessible_at_point(
    conn: &Connection,
    dest: &str,
    path: &str,
    x: i32,
    y: i32,
) -> Option<(String, String)> {
    let proxy = Proxy::new(conn, dest, path, "org.a11y.atspi.Component").ok()?;
    let (d, p): (String, OwnedObjectPath) = proxy
        .call("GetAccessibleAtPoint", &(x, y, 0u32))
        .ok()?;
    if d.is_empty() || p.as_str() == "/org/a11y/atspi/null" {
        None
    } else {
        Some((d, p.as_str().to_string()))
    }
}

pub struct UiTreeQuery {
    pub app_filter: Option<String>,
    pub text_query: Option<String>,
    pub role_filter: Option<String>,
    pub at_point: Option<(i32, i32)>,
    pub active_only: bool,
    pub interactive_only: bool,
    pub max_depth: usize,
    pub max_items: usize,
    pub time_budget_ms: u64,
}

impl Default for UiTreeQuery {
    fn default() -> Self {
        Self {
            app_filter: None,
            text_query: None,
            role_filter: None,
            at_point: None,
            active_only: false,
            interactive_only: true,
            max_depth: 12,
            max_items: 60,
            time_budget_ms: 1000,
        }
    }
}

struct WindowCandidate {
    app_name: String,
    win_dest: String,
    win_path: String,
    title: String,
    is_active: bool,
    is_showing: bool,
    bounds: Option<(i32, i32, i32, i32)>,
}

fn collect_window_candidates(
    conn: &Connection,
    app_filter_lc: Option<&str>,
    deadline: Instant,
) -> (Vec<Value>, Vec<WindowCandidate>) {
    let apps = get_children(conn, ATSPI_REGISTRY, ATSPI_ROOT_PATH);
    let mut app_summaries = Vec::new();
    let mut candidates = Vec::new();

    for (app_dest, app_path) in apps {
        if Instant::now() > deadline {
            break;
        }
        let app_name = get_name(conn, &app_dest, &app_path);
        if let Some(af) = app_filter_lc {
            if !app_name.to_ascii_lowercase().contains(af) {
                continue;
            }
        }
        let windows = get_children(conn, &app_dest, &app_path);
        if windows.is_empty() {
            continue;
        }
        app_summaries.push(json!({
            "app": app_name,
            "windows": windows.len(),
        }));
        for (win_dest, win_path) in windows {
            if Instant::now() > deadline {
                break;
            }
            let win_states = get_state_words(conn, &win_dest, &win_path);
            let is_active = has_state(&win_states, STATE_ACTIVE);
            let is_showing = has_state(&win_states, STATE_SHOWING);
            let title = get_name(conn, &win_dest, &win_path);
            let bounds = get_extents(conn, &win_dest, &win_path);
            candidates.push(WindowCandidate {
                app_name: app_name.clone(),
                win_dest,
                win_path,
                title,
                is_active,
                is_showing,
                bounds,
            });
        }
    }

    // Always prioritize active/focused windows first, then showing windows, so background shells
    // (like plasmashell panels) never starve the foreground browser or editor.
    candidates.sort_by_key(|c| (!c.is_active, !c.is_showing));
    (app_summaries, candidates)
}

pub fn query_ui_tree(q: &UiTreeQuery) -> Result<Value, String> {
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(q.time_budget_ms.clamp(150, 5000));
    let conn = connect_a11y(true)?;

    let app_filter_lc = q.app_filter.as_ref().map(|s| s.to_ascii_lowercase());
    let text_query_lc = q.text_query.as_ref().map(|s| s.to_ascii_lowercase());
    let role_filter_lc = q.role_filter.as_ref().map(|s| s.to_ascii_lowercase());

    let (app_summaries, windows) =
        collect_window_candidates(&conn, app_filter_lc.as_deref(), deadline);

    let mut elements = Vec::new();
    let mut visited = 0usize;
    let max_visited = 900usize;

    for win in windows {
        if Instant::now() > deadline || elements.len() >= q.max_items || visited >= max_visited {
            break;
        }
        if q.active_only && !win.is_active {
            continue;
        }

        // Fast path: direct hit-test under a point (e.g. cursor position)
        if let Some((px, py)) = q.at_point {
            if let Some((wx, wy, ww, wh)) = win.bounds {
                if ww > 0 && wh > 0 && (px < wx || py < wy || px >= wx + ww || py >= wy + wh) {
                    continue;
                }
            }
            let mut cur = (win.win_dest.clone(), win.win_path.clone());
            let mut deepest = None;
            for _ in 0..20 {
                if let Some(next) = get_accessible_at_point(&conn, &cur.0, &cur.1, px, py) {
                    if next == cur {
                        break;
                    }
                    deepest = Some(next.clone());
                    cur = next;
                } else {
                    break;
                }
            }
            if let Some((hd, hp)) = deepest {
                let role = get_role_name(&conn, &hd, &hp);
                let mut name = get_name(&conn, &hd, &hp);
                if name.is_empty() {
                    if let Some(t) = get_text_snippet(&conn, &hd, &hp) {
                        name = t;
                    }
                }
                let states = decode_states(&get_state_words(&conn, &hd, &hp));
                let ext = get_extents(&conn, &hd, &hp);
                elements.push(json!({
                    "app": win.app_name,
                    "window": win.title,
                    "name": name,
                    "role": role,
                    "states": states,
                    "bounds": ext.map(|(x, y, w, h)| json!([x, y, w, h])),
                    "center": ext.map(|(x, y, w, h)| json!([x + w / 2, y + h / 2])),
                }));
            }
            continue;
        }

        // BFS traversal of window tree within depth & time budget, pruning hidden subtrees
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((win.win_dest, win.win_path, 0usize));

        while let Some((dest, path, depth)) = queue.pop_front() {
            if Instant::now() > deadline
                || elements.len() >= q.max_items
                || visited >= max_visited
            {
                break;
            }
            visited += 1;

            let states_raw = get_state_words(&conn, &dest, &path);
            let showing = has_state(&states_raw, STATE_SHOWING);
            // Strict showing check on children prunes background browser tabs & hidden DOM nodes
            if depth > 0 && !showing {
                continue;
            }

            let role = get_role_name(&conn, &dest, &path);
            let mut name = get_name(&conn, &dest, &path);
            if name.is_empty() && is_interactive_role(&role) {
                if let Some(t) = get_text_snippet(&conn, &dest, &path) {
                    name = t;
                }
            }

            let ext = get_extents(&conn, &dest, &path);
            let valid_box = ext.map(|(_, _, w, h)| w > 0 && h > 0).unwrap_or(false);

            let role_ok = role_filter_lc
                .as_ref()
                .map(|rf| role.to_ascii_lowercase().contains(rf))
                .unwrap_or(true);
            let text_ok = text_query_lc
                .as_ref()
                .map(|tq| {
                    name.to_ascii_lowercase().contains(tq)
                        || role.to_ascii_lowercase().contains(tq)
                })
                .unwrap_or(true);
            let interactive_ok = !q.interactive_only || is_interactive_role(&role) || depth == 0;

            if valid_box
                && role_ok
                && text_ok
                && interactive_ok
                && (!name.is_empty() || depth == 0)
            {
                let (x, y, w, h) = ext.unwrap();
                elements.push(json!({
                    "app": win.app_name,
                    "name": name,
                    "role": role,
                    "depth": depth,
                    "states": decode_states(&states_raw),
                    "bounds": [x, y, w, h],
                    "center": [x + w / 2, y + h / 2],
                }));
            }

            if depth < q.max_depth {
                for (cd, cp) in get_children(&conn, &dest, &path) {
                    queue.push_back((cd, cp, depth + 1));
                }
            }
        }
    }

    Ok(json!({
        "apps_with_windows": app_summaries,
        "count": elements.len(),
        "visited_nodes": visited,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
        "elements": elements,
    }))
}

/// List all top-level windows across applications via AT-SPI2 (active windows sorted first).
pub fn list_windows(app_filter: Option<&str>) -> Result<Value, String> {
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(1200);
    let conn = connect_a11y(true)?;
    let af_lc = app_filter.map(|s| s.to_ascii_lowercase());
    let (_, candidates) = collect_window_candidates(&conn, af_lc.as_deref(), deadline);

    let windows: Vec<Value> = candidates
        .into_iter()
        .filter(|c| !c.title.is_empty() || c.bounds.map(|(_, _, w, h)| w > 0 && h > 0).unwrap_or(false))
        .map(|c| {
            json!({
                "app": c.app_name,
                "title": c.title,
                "active": c.is_active,
                "showing": c.is_showing,
                "bounds": c.bounds.map(|(x, y, w, h)| json!([x, y, w, h])),
                "center": c.bounds.map(|(x, y, w, h)| json!([x + w / 2, y + h / 2])),
            })
        })
        .collect();

    Ok(json!({
        "count": windows.len(),
        "elapsed_ms": t0.elapsed().as_millis() as u64,
        "windows": windows,
    }))
}

/// Find a window by title/app substring and attempt to focus it via AT-SPI2 Component.GrabFocus.
/// Returns the matched window metadata (including bounds/center for optional click fallback).
pub fn focus_window(query: &str, app_filter: Option<&str>) -> Result<Value, String> {
    let q_lc = query.trim().to_ascii_lowercase();
    if q_lc.is_empty() && app_filter.is_none() {
        return Err("focus_window requires 'query' or 'app'".into());
    }
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(1200);
    let conn = connect_a11y(true)?;
    let af_lc = app_filter.map(|s| s.to_ascii_lowercase());
    let (_, candidates) = collect_window_candidates(&conn, af_lc.as_deref(), deadline);

    let matched = candidates.into_iter().find(|c| {
        if q_lc.is_empty() {
            true
        } else {
            c.title.to_ascii_lowercase().contains(&q_lc)
                || c.app_name.to_ascii_lowercase().contains(&q_lc)
        }
    });

    let Some(win) = matched else {
        return Err(format!("No window matching query '{query}' found via AT-SPI2"));
    };

    let focused = grab_focus(&conn, &win.win_dest, &win.win_path);
    Ok(json!({
        "app": win.app_name,
        "title": win.title,
        "was_active": win.is_active,
        "showing": win.is_showing,
        "grab_focus_ok": focused,
        "bounds": win.bounds.map(|(x, y, w, h)| json!([x, y, w, h])),
        "center": win.bounds.map(|(x, y, w, h)| json!([x + w / 2, y + h / 2])),
        "elapsed_ms": t0.elapsed().as_millis() as u64,
    }))
}

/// Quick read-only health check for `tetherd doctor`.
pub fn probe_a11y_available() -> Result<usize, String> {
    let conn = connect_a11y(false)?;
    let apps = get_children(&conn, ATSPI_REGISTRY, ATSPI_ROOT_PATH);
    Ok(apps.len())
}
