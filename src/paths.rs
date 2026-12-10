use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use crate::config::expand_tilde;

pub fn working_directory(
    default_root: &Path,
    cwd: &str,
    sandbox_root: bool,
) -> Result<PathBuf, String> {
    let candidate = if cwd.is_empty() {
        default_root.to_path_buf()
    } else {
        let req = expand_tilde(cwd);
        if req.is_absolute() {
            req
        } else {
            default_root.join(req)
        }
    };
    let resolved = std::fs::canonicalize(&candidate)
        .map_err(|_| "cwd must be an existing directory".to_string())?;
    if !resolved.is_dir() {
        return Err("cwd must be an existing directory".into());
    }
    if sandbox_root && !resolved.starts_with(default_root) {
        return Err("cwd is outside the configured root directory".into());
    }
    Ok(resolved)
}

/// Strictly resolve an existing file or directory path (no lexical fallback on failure).
pub fn resolve_existing(
    default_root: &Path,
    path: &str,
    cwd: &str,
    sandbox_root: bool,
) -> Result<PathBuf, String> {
    let req = expand_tilde(path);
    let combined = if req.is_absolute() {
        req
    } else {
        working_directory(default_root, cwd, sandbox_root)?.join(req)
    };
    let resolved =
        std::fs::canonicalize(&combined).map_err(|e| format!("Path not accessible: {e}"))?;
    if sandbox_root && !resolved.starts_with(default_root) {
        return Err("Path is outside the configured root directory".into());
    }
    Ok(resolved)
}

/// Resolve a destination path for writing/creating a file:
/// - Rejects raw paths ending in `/`, `/.`, `/..`, or equal to `.`/`..` before normalization.
/// - Strictly canonicalizes the parent directory and verifies root containment.
/// - Refuses to overwrite a terminal symlink (consistent with transfer/import atomic publish).
pub fn resolve_write_target(
    default_root: &Path,
    path: &str,
    cwd: &str,
    sandbox_root: bool,
) -> Result<PathBuf, String> {
    if path.is_empty()
        || path.ends_with('/')
        || path == "."
        || path == ".."
        || path.ends_with("/.")
        || path.ends_with("/..")
    {
        return Err("Destination must be a file path with a valid filename".into());
    }

    let req = expand_tilde(path);
    let combined = if req.is_absolute() {
        req
    } else {
        working_directory(default_root, cwd, sandbox_root)?.join(req)
    };

    let last_normal = match combined.components().next_back() {
        Some(Component::Normal(name)) => name.to_os_string(),
        _ => return Err("Destination must be a file path with a valid filename".into()),
    };
    let Some(parent) = combined.parent() else {
        return Err("Parent directory must exist".into());
    };
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|_| "Parent directory must exist".to_string())?;
    if !canonical_parent.is_dir() {
        return Err("Parent directory must exist".into());
    }
    if sandbox_root && !canonical_parent.starts_with(default_root) {
        return Err("Path is outside the configured root directory".into());
    }

    let candidate = canonical_parent.join(last_normal);
    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err("Destination must not be a symlink".into());
        }
    }
    Ok(candidate)
}

/// Open a validated regular file via its parent directory FD with `O_NOFOLLOW | O_CLOEXEC`,
/// closing the symlink-swap TOCTOU gap between path check and open.
pub fn open_existing_regular_nofollow(target: &Path) -> Result<File, String> {
    let parent = target
        .parent()
        .ok_or_else(|| "Target has no parent directory".to_string())?;
    let fname = target
        .file_name()
        .ok_or_else(|| "Target has no filename".to_string())?;
    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| "Invalid parent path".to_string())?;
    let c_name =
        CString::new(fname.as_bytes()).map_err(|_| "Invalid filename".to_string())?;

    let dir_fd_raw = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd_raw < 0 {
        return Err(format!(
            "Cannot open parent directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_fd_raw) };

    let fd = unsafe {
        libc::openat(
            std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "Cannot open file: {}",
            std::io::Error::last_os_error()
        ));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat file: {e}"))?;
    if !meta.is_file() {
        return Err("Target is not a regular file".into());
    }
    Ok(file)
}

/// Atomically write bytes to `target` anchored to its parent directory FD using `openat(O_EXCL | O_NOFOLLOW)`,
/// `linkat` (when `overwrite == false`), or `fstatat(AT_SYMLINK_NOFOLLOW)` + `renameat` (when `overwrite == true`),
/// eliminating path-swap TOCTOU races.
pub fn write_file_atomic_in_dir(target: &Path, data: &[u8], overwrite: bool) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "Parent directory must exist".to_string())?;
    let fname = target
        .file_name()
        .ok_or_else(|| "Destination must have a filename".to_string())?;
    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| "Invalid parent path".to_string())?;
    let c_name =
        CString::new(fname.as_bytes()).map_err(|_| "Invalid filename".to_string())?;

    let dir_fd_raw = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd_raw < 0 {
        return Err(format!(
            "Cannot open parent directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_fd_raw) };
    let raw_dir = std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd);

    // Check existing target via fstatat(AT_SYMLINK_NOFOLLOW) on the pinned dirfd.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let exists = unsafe {
        libc::fstatat(raw_dir, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0
    };
    if exists {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err("Destination must not be a symlink".into());
        }
        if !overwrite {
            return Err("File exists; use overwrite=true to replace it".into());
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            return Err("Destination is a directory".into());
        }
    }

    let tmp_name = format!(".tetherd-write-{}", uuid::Uuid::new_v4().simple());
    let c_tmp = CString::new(tmp_name.as_bytes()).unwrap();
    let mode: libc::mode_t = if exists {
        (st.st_mode & 0o777) as libc::mode_t
    } else {
        0o644
    };
    let tmp_fd = unsafe {
        libc::openat(
            raw_dir,
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if tmp_fd < 0 {
        return Err(format!(
            "Cannot create temporary file: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
    if let Err(e) = tmp_file.write_all(data).and_then(|_| tmp_file.flush()) {
        drop(tmp_file);
        unsafe {
            libc::unlinkat(raw_dir, c_tmp.as_ptr(), 0);
        }
        return Err(format!("Cannot write file: {e}"));
    }
    drop(tmp_file);

    if overwrite {
        // Re-check no symlink appeared right before renameat.
        let mut st2: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(raw_dir, c_name.as_ptr(), &mut st2, libc::AT_SYMLINK_NOFOLLOW) }
            == 0
            && (st2.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            unsafe {
                libc::unlinkat(raw_dir, c_tmp.as_ptr(), 0);
            }
            return Err("Destination must not be a symlink".into());
        }
        if unsafe { libc::renameat(raw_dir, c_tmp.as_ptr(), raw_dir, c_name.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(raw_dir, c_tmp.as_ptr(), 0);
            }
            return Err(format!("Cannot publish file: {err}"));
        }
    } else {
        let rc = unsafe { libc::linkat(raw_dir, c_tmp.as_ptr(), raw_dir, c_name.as_ptr(), 0) };
        let err = if rc != 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            libc::unlinkat(raw_dir, c_tmp.as_ptr(), 0);
        }
        if let Some(e) = err {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Err("File exists; use overwrite=true to replace it".into());
            }
            return Err(format!("Cannot create file: {e}"));
        }
    }
    let _ = fs::metadata(target);
    Ok(())
}

pub fn display_path(path: &Path, default_root: &Path) -> String {
    match path.strip_prefix(default_root) {
        Ok(rel) => rel.to_string_lossy().into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;

    #[test]
    fn nofollow_open_and_atomic_write_reject_symlinks() {
        let base = std::env::temp_dir().join(format!("tetherd-paths-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let real = base.join("real.txt");
        let link = base.join("link.txt");
        fs::write(&real, b"original").unwrap();
        symlink(&real, &link).unwrap();

        // Regular file opens cleanly and returns expected bytes
        let mut f = open_existing_regular_nofollow(&real).unwrap();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"original");

        // Symlink is rejected by O_NOFOLLOW open
        assert!(open_existing_regular_nofollow(&link).is_err());

        // Atomic write refuses to overwrite a symlink target
        assert!(write_file_atomic_in_dir(&link, b"pwned", true).is_err());
        assert_eq!(fs::read(&real).unwrap(), b"original");

        // Atomic write succeeds for a new file and for overwriting a regular file
        let created = base.join("created.txt");
        write_file_atomic_in_dir(&created, b"v1", false).unwrap();
        assert_eq!(fs::read(&created).unwrap(), b"v1");
        assert!(write_file_atomic_in_dir(&created, b"v2", false).is_err());
        write_file_atomic_in_dir(&created, b"v2", true).unwrap();
        assert_eq!(fs::read(&created).unwrap(), b"v2");

        let _ = fs::remove_dir_all(&base);
    }
}
