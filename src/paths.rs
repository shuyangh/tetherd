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
/// - Rejects paths ending in `..`, `.`, or `/` (no lexical fallback).
/// - Strictly canonicalizes the parent directory and verifies root containment.
/// - If the target already exists, strictly canonicalizes the target too so symlinks cannot escape root.
pub fn resolve_write_target(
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

    // Ensure the final component is a normal filename (not `..`, `.`, or root).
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
            if sandbox_root {
                let real = std::fs::canonicalize(&candidate)
                    .map_err(|_| "Destination symlink target is not accessible".to_string())?;
                if !real.starts_with(default_root) {
                    return Err("Path is outside the configured root directory".into());
                }
            }
        }
    }
    Ok(candidate)
}

pub fn display_path(path: &Path, default_root: &Path) -> String {
    match path.strip_prefix(default_root) {
        Ok(rel) => rel.to_string_lossy().into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}
