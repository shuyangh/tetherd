use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::config::expand_tilde;

// Linux Landlock ABI constants (universal across x86_64/aarch64/riscv64).
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2+
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3+

const FS_READ_MASK: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const FS_EXEC_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE;
const FS_WRITE_BASE: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermMode {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl PermMode {
    pub const ALL: Self = Self {
        read: true,
        write: true,
        exec: true,
    };
    pub const NONE: Self = Self {
        read: false,
        write: false,
        exec: false,
    };

    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim().to_lowercase();
        if s.is_empty() || s == "-" || s == "none" || s == "deny" {
            return Ok(Self::NONE);
        }
        let mut mode = Self::NONE;
        for ch in s.chars() {
            match ch {
                'r' => mode.read = true,
                'w' => mode.write = true,
                'x' => mode.exec = true,
                '-' => {}
                other => {
                    return Err(format!(
                        "Invalid permission character '{other}' in '{spec}'; use combinations of r, w, x, or '-'"
                    ));
                }
            }
        }
        Ok(mode)
    }

    pub fn is_none(&self) -> bool {
        !self.read && !self.write && !self.exec
    }

    /// True if `self` grants every bit that `other` grants.
    pub fn subsumes(&self, other: Self) -> bool {
        (!other.read || self.read) && (!other.write || self.write) && (!other.exec || self.exec)
    }

    fn to_landlock_mask(self, abi: i64, is_dir: bool) -> u64 {
        let mut mask = 0u64;
        if self.read {
            mask |= LANDLOCK_ACCESS_FS_READ_FILE;
            if is_dir {
                mask |= LANDLOCK_ACCESS_FS_READ_DIR;
            }
        }
        if self.exec {
            mask |= FS_EXEC_MASK;
        }
        if self.write {
            if is_dir {
                mask |= FS_WRITE_BASE;
                if abi >= 2 {
                    mask |= LANDLOCK_ACCESS_FS_REFER;
                }
                if abi >= 3 {
                    mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
                }
            } else {
                mask |= LANDLOCK_ACCESS_FS_WRITE_FILE;
                if abi >= 3 {
                    mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
                }
            }
        }
        mask
    }
}

impl fmt::Display for PermMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_none() {
            return f.write_str("-");
        }
        if self.read {
            f.write_str("r")?;
        }
        if self.write {
            f.write_str("w")?;
        }
        if self.exec {
            f.write_str("x")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PermissionPolicy {
    pub default: PermMode,
    pub enforce_landlock: bool,
    /// Sorted by path component count descending (longest-prefix-match first).
    pub rules: Vec<(PathBuf, PermMode)>,
}

impl Default for PermissionPolicy {
    fn default() -> Self {
        Self {
            default: PermMode::ALL,
            enforce_landlock: false,
            rules: Vec::new(),
        }
    }
}

impl PermissionPolicy {
    pub fn build(
        root: &Path,
        default: PermMode,
        enforce_landlock: bool,
        raw_paths: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(raw_paths.len());
        let mut seen = HashSet::new();
        for (raw_path, perm_str) in raw_paths {
            let mode = PermMode::parse(perm_str)?;
            let expanded = expand_tilde(raw_path);
            let abs = if expanded.is_absolute() {
                expanded
            } else {
                root.join(expanded)
            };
            let normalized = fs::canonicalize(&abs).unwrap_or(abs);
            if !seen.insert(normalized.clone()) {
                return Err(format!(
                    "Duplicate normalized permission rule for '{}'",
                    normalized.display()
                ));
            }
            rules.push((normalized, mode));
        }

        // Longest (most specific) path prefix wins.
        rules.sort_by(|a, b| {
            b.0.components()
                .count()
                .cmp(&a.0.components().count())
                .then_with(|| b.0.as_os_str().len().cmp(&a.0.as_os_str().len()))
        });

        // Validate Landlock expressibility at startup so users never get a false sense of confinement.
        if enforce_landlock {
            let Some(abi) = landlock_abi_version() else {
                return Err("enforce_landlock=true requires Linux kernel >= 6.2 with Landlock ABI >= 3".into());
            };
            if abi < 3 {
                return Err(format!(
                    "enforce_landlock=true requires Landlock ABI >= 3 (TRUNCATE support), found ABI v{abi}"
                ));
            }
            if !default.is_none() {
                return Err(
                    "enforce_landlock=true requires [permissions].default = \"-\" (pure allowlist); Landlock cannot subtract denied subtrees from a broader default"
                        .into(),
                );
            }
            for (child_path, child_mode) in &rules {
                for (parent_path, parent_mode) in &rules {
                    if child_path != parent_path
                        && child_path.starts_with(parent_path)
                        && !child_mode.subsumes(*parent_mode)
                    {
                        return Err(format!(
                            "enforce_landlock=true cannot enforce narrower rule '{}' ({child_mode}) under broader parent '{}' ({parent_mode}); list allowed subtrees individually instead",
                            child_path.display(),
                            parent_path.display()
                        ));
                    }
                }
            }
        }

        Ok(Self {
            default,
            enforce_landlock,
            rules,
        })
    }

    pub fn effective_mode(&self, path: &Path) -> PermMode {
        for (prefix, mode) in &self.rules {
            if path.starts_with(prefix) {
                return *mode;
            }
        }
        self.default
    }

    pub fn check_read(&self, path: &Path) -> Result<(), String> {
        let mode = self.effective_mode(path);
        if mode.read {
            Ok(())
        } else {
            Err(format!(
                "Permission denied: '{}' lacks 'r' permission (effective: '{mode}')",
                path.display()
            ))
        }
    }

    pub fn check_write(&self, path: &Path) -> Result<(), String> {
        let mode = self.effective_mode(path);
        if mode.write {
            Ok(())
        } else {
            Err(format!(
                "Permission denied: '{}' lacks 'w' permission (effective: '{mode}')",
                path.display()
            ))
        }
    }

    pub fn check_exec(&self, path: &Path) -> Result<(), String> {
        let mode = self.effective_mode(path);
        if mode.exec {
            Ok(())
        } else {
            Err(format!(
                "Permission denied: '{}' lacks 'x' permission (effective: '{mode}')",
                path.display()
            ))
        }
    }

    /// True if the user explicitly configured a deny (`-`) rule covering `sys_path` or a subtree of it.
    fn explicitly_denied(&self, sys_path: &Path) -> bool {
        self.rules.iter().any(|(rule_path, mode)| {
            mode.is_none() && (sys_path.starts_with(rule_path) || rule_path.starts_with(sys_path))
        })
    }

    /// Prepare an async-signal-safe Landlock plan (pre-opening O_PATH fds before fork).
    /// Returns `Ok(None)` when `enforce_landlock` is false.
    pub fn prepare_landlock(
        &self,
        extra_paths: &[(PathBuf, PermMode)],
    ) -> Result<Option<LandlockPlan>, String> {
        if !self.enforce_landlock {
            return Ok(None);
        }
        let Some(abi) = landlock_abi_version() else {
            return Err("enforce_landlock=true requires Linux kernel with Landlock enabled".into());
        };
        if abi < 3 {
            return Err(format!(
                "enforce_landlock=true requires Landlock ABI >= 3, found ABI v{abi}"
            ));
        }
        let handled = handled_fs_mask(abi);
        let mut entries: Vec<(i32, u64)> = Vec::new();

        // System runtime essentials so bash/ffmpeg/dynamic linker can execute cleanly,
        // unless the user explicitly denied that path (or a subtree beneath it) in [permissions.paths].
        let system_rx = [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/etc/ld.so.preload",
            "/etc/localtime",
            "/etc/nsswitch.conf",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/ssl/certs",
            "/sys/devices/system/cpu",
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
        ];
        for sys_path in system_rx {
            let p = Path::new(sys_path);
            if self.explicitly_denied(p) {
                continue;
            }
            let mode = if sys_path == "/dev/null" {
                PermMode {
                    read: true,
                    write: true,
                    exec: false,
                }
            } else if sys_path.starts_with("/etc/") || sys_path.starts_with("/sys/") || sys_path.starts_with("/dev/") {
                PermMode {
                    read: true,
                    write: false,
                    exec: false,
                }
            } else {
                PermMode {
                    read: true,
                    write: false,
                    exec: true,
                }
            };
            let _ = push_open_rule(&mut entries, p, mode, abi, false);
        }

        for (path, mode) in &self.rules {
            if !mode.is_none() {
                push_open_rule(&mut entries, path, *mode, abi, false)?;
            }
        }
        for (path, mode) in extra_paths {
            if !mode.is_none() {
                push_open_rule(&mut entries, path, *mode, abi, true)?;
            }
        }

        Ok(Some(LandlockPlan { handled, entries }))
    }
}

fn handled_fs_mask(abi: i64) -> u64 {
    let mut mask = FS_READ_MASK | FS_EXEC_MASK | FS_WRITE_BASE;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

fn push_open_rule(
    entries: &mut Vec<(i32, u64)>,
    path: &Path,
    mode: PermMode,
    abi: i64,
    required: bool,
) -> Result<(), String> {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        if required {
            return Err(format!("Invalid path for Landlock rule: {}", path.display()));
        }
        return Ok(());
    };
    // SAFETY: valid NUL-terminated path; O_PATH | O_CLOEXEC opens only a path reference.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        if required {
            return Err(format!(
                "Cannot open '{}' for Landlock rule: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        return Ok(());
    }

    // Inspect file type directly on the opened fd so metadata matches the exact descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        if required {
            return Err(format!("Cannot fstat '{}': {err}", path.display()));
        }
        return Ok(());
    }
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let access = mode.to_landlock_mask(abi, is_dir);
    if access == 0 {
        unsafe {
            libc::close(fd);
        }
        return Ok(());
    }
    entries.push((fd, access));
    Ok(())
}

pub fn landlock_abi_version() -> Option<i64> {
    // SAFETY: querying Landlock ABI version has no side effects.
    let ver = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ver >= 1 {
        Some(ver as i64)
    } else {
        None
    }
}

/// Pre-opened Landlock ruleset descriptors safe to apply inside `Command::pre_exec` (zero heap alloc).
pub struct LandlockPlan {
    handled: u64,
    entries: Vec<(i32, u64)>,
}

impl LandlockPlan {
    /// Apply Landlock restrictions to the current (child) process.
    ///
    /// # Safety
    /// Only calls async-signal-safe syscalls (`prctl`, `syscall`, `close`) with no heap allocation.
    pub unsafe fn apply_in_pre_exec(&self) -> io::Result<()> {
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled,
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        } as i32;
        if ruleset_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        for &(fd, access) in &self.entries {
            let rule = LandlockPathBeneathAttr {
                allowed_access: access,
                parent_fd: fd,
            };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &rule as *const LandlockPathBeneathAttr,
                    0u32,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }
        }

        let restrict_rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
        let restrict_err = if restrict_rc != 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            libc::close(ruleset_fd);
        }
        if let Some(err) = restrict_err {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for LandlockPlan {
    fn drop(&mut self) {
        for &(fd, _) in &self.entries {
            unsafe {
                libc::close(fd);
            }
        }
    }
}
