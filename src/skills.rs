use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::config::Config;
use crate::paths::working_directory;

const MAX_SKILL_READ_BYTES: u64 = 256 * 1024;
const MAX_RESOURCE_FILES: usize = 100;
const MAX_RESOURCE_DEPTH: usize = 3;
const MAX_VISITED_ENTRIES: usize = 512;
const MAX_RAW_DIR_SCAN: usize = 4096;

#[derive(Clone, Debug)]
pub struct SkillEntry {
    pub name: String,
    pub description: String,
    pub source: String,
    pub entry_file: PathBuf,
    pub base_dir: Option<PathBuf>,
}

fn parse_frontmatter(text: &str) -> (Option<String>, Option<String>) {
    let trimmed = text.trim_start_matches('\u{feff}');
    let mut lines = trimmed.lines();
    if lines.next().map(|l| l.trim_end()) != Some("---") {
        return (None, None);
    }

    let mut fm_lines = Vec::new();
    let mut closed = false;
    for line in lines {
        if line.trim_end() == "---" {
            closed = true;
            break;
        }
        fm_lines.push(line);
        if fm_lines.len() > 200 {
            break;
        }
    }
    if !closed {
        return (None, None);
    }

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut i = 0;
    while i < fm_lines.len() {
        let line = fm_lines[i];
        if line.starts_with(' ') || line.starts_with('\t') || line.trim().is_empty() {
            i += 1;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key == "name" && !val.is_empty() {
                name = Some(unquote(val));
            } else if key == "description" {
                if matches!(val, ">" | "|" | ">-" | "|-") {
                    let mut block = Vec::new();
                    i += 1;
                    while i < fm_lines.len() {
                        let next = fm_lines[i];
                        if next.starts_with(' ') || next.starts_with('\t') {
                            block.push(next.trim());
                            i += 1;
                        } else if next.trim().is_empty() {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if !block.is_empty() {
                        description = Some(block.join(" "));
                    }
                    continue;
                } else if !val.is_empty() {
                    description = Some(unquote(val));
                }
            }
        }
        i += 1;
    }
    (name, description)
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn read_prefix_utf8(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("Cannot stat file: {e}"))?;
    if !meta.is_file() {
        return Err("Target is not a regular file".into());
    }
    let file = fs::File::open(path).map_err(|e| format!("Cannot open file: {e}"))?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read file: {e}"))?;
    if buf.len() as u64 > max_bytes {
        buf.truncate(max_bytes as usize);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn collect_resources(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_RESOURCE_DEPTH
        || out.len() >= MAX_RESOURCE_FILES
        || *visited >= MAX_VISITED_ENTRIES
    {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    // Filter ignored/hidden entries BEFORE sorting and applying visit budget.
    let mut items: Vec<_> = entries
        .flatten()
        .take(MAX_RAW_DIR_SCAN)
        .filter(|entry| {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            !name_s.starts_with('.') && name_s != "__pycache__" && name_s != "node_modules"
        })
        .collect();
    items.sort_by_key(|e| e.file_name());

    for item in items {
        if out.len() >= MAX_RESOURCE_FILES || *visited >= MAX_VISITED_ENTRIES {
            break;
        }
        *visited += 1;
        let path = item.path();
        // Do not follow symlinks when enumerating resources inside a skill bundle.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_resources(root, &path, depth + 1, visited, out);
        } else if meta.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_s = rel.to_string_lossy().into_owned();
                if rel_s != "SKILL.md" && rel_s != "extension.toml" {
                    out.push(rel_s);
                }
            }
        }
    }
}

fn scan_skill_root(
    dir: &Path,
    source: &str,
    confinement: Option<&Path>,
    out: &mut BTreeMap<String, SkillEntry>,
) {
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return;
    };
    if !canon_dir.is_dir() {
        return;
    }
    if let Some(bound) = confinement {
        if !canon_dir.starts_with(bound) {
            return;
        }
    }
    let Ok(entries) = fs::read_dir(&canon_dir) else {
        return;
    };
    // Filter out hidden/unrelated files BEFORE sorting and applying MAX_VISITED_ENTRIES cap.
    let mut items: Vec<_> = entries
        .flatten()
        .take(MAX_RAW_DIR_SCAN)
        .filter(|entry| {
            let fname = entry.file_name();
            let fname_s = fname.to_string_lossy();
            if fname_s.starts_with('.') {
                return false;
            }
            if fname_s.ends_with(".md") {
                return true;
            }
            entry.path().is_dir()
        })
        .collect();
    items.sort_by_key(|e| e.file_name());
    items.truncate(MAX_VISITED_ENTRIES);

    for item in items {
        let fname = item.file_name();
        let fname_s = fname.to_string_lossy();
        let path = item.path();
        let Ok(canon_item) = fs::canonicalize(&path) else {
            continue;
        };
        if let Some(bound) = confinement {
            if !canon_item.starts_with(bound) {
                continue;
            }
        }

        if canon_item.is_dir() {
            let skill_md = canon_item.join("SKILL.md");
            let Ok(canon_md) = fs::canonicalize(&skill_md) else {
                continue;
            };
            if !canon_md.is_file() || !canon_md.starts_with(&canon_item) {
                continue;
            }
            if let Some(bound) = confinement {
                if !canon_md.starts_with(bound) {
                    continue;
                }
            }
            let text = read_prefix_utf8(&canon_md, 16 * 1024).unwrap_or_default();
            let (fm_name, fm_desc) = parse_frontmatter(&text);
            let name = fm_name.unwrap_or_else(|| fname_s.into_owned());
            let key = name.to_lowercase();
            out.entry(key).or_insert(SkillEntry {
                name,
                description: fm_desc.unwrap_or_default(),
                source: source.to_string(),
                entry_file: canon_md,
                base_dir: Some(canon_item),
            });
        } else if canon_item.is_file() && fname_s.ends_with(".md") {
            let text = read_prefix_utf8(&canon_item, 16 * 1024).unwrap_or_default();
            let (fm_name, fm_desc) = parse_frontmatter(&text);
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("skill")
                .to_string();
            let name = fm_name.unwrap_or(stem);
            let key = name.to_lowercase();
            out.entry(key).or_insert(SkillEntry {
                name,
                description: fm_desc.unwrap_or_default(),
                source: source.to_string(),
                entry_file: canon_item,
                base_dir: None,
            });
        }
    }
}

pub fn discover_skills(cfg: &Config, cwd: &str) -> Result<Vec<SkillEntry>, String> {
    let mut map: BTreeMap<String, SkillEntry> = BTreeMap::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Project-local skills (<cwd>/.agents/skills). Strictly confined when sandbox_root=true.
    if !cwd.is_empty() {
        let dir = working_directory(&cfg.root, cwd, cfg.sandbox_root)?;
        let project_skills = dir.join(".agents").join("skills");
        if let Ok(canon) = fs::canonicalize(&project_skills) {
            let bound = if cfg.sandbox_root {
                Some(cfg.root.as_path())
            } else {
                None
            };
            if bound.map(|b| canon.starts_with(b)).unwrap_or(true) && seen_dirs.insert(canon) {
                scan_skill_root(&project_skills, "project", bound, &mut map);
            }
        }
    }

    // 2. Explicitly configured global/host skill roots.
    for (idx, root) in cfg.skill_dirs.iter().enumerate() {
        if let Ok(canon) = fs::canonicalize(root) {
            if seen_dirs.insert(canon) {
                let label = if idx == 0 {
                    "tetherd"
                } else {
                    root.parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        .unwrap_or("global")
                };
                scan_skill_root(root, label, None, &mut map);
            }
        }
    }

    // Enforce [permissions] read policy uniformly across BOTH project and global skill roots.
    Ok(map
        .into_values()
        .filter(|s| cfg.skill_allowed(&s.name) && cfg.permissions.check_read(&s.entry_file).is_ok())
        .collect())
}

pub fn list_skills_json(cfg: &Config, cwd: &str) -> Result<Value, String> {
    let skills = discover_skills(cfg, cwd)?;
    let items: Vec<Value> = skills
        .into_iter()
        .map(|s| {
            let mut resources = Vec::new();
            let mut visited = 0usize;
            if let Some(ref base) = s.base_dir {
                collect_resources(base, base, 0, &mut visited, &mut resources);
            }
            json!({
                "name": s.name,
                "description": s.description,
                "source": s.source,
                "resources": resources,
            })
        })
        .collect();
    Ok(json!({
        "count": items.len(),
        "skills": items,
    }))
}

pub fn read_skill_json(cfg: &Config, name: &str, resource: &str, cwd: &str) -> Result<Value, String> {
    let skills = discover_skills(cfg, cwd)?;
    let skill = skills
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            format!("Skill '{name}' not found; call list_skills to inspect available skills")
        })?;

    if resource.is_empty() {
        cfg.permissions.check_read(&skill.entry_file)?;
        let content = read_prefix_utf8(&skill.entry_file, MAX_SKILL_READ_BYTES)?;
        let mut resources = Vec::new();
        let mut visited = 0usize;
        if let Some(ref base) = skill.base_dir {
            collect_resources(base, base, 0, &mut visited, &mut resources);
        }
        return Ok(json!({
            "name": skill.name,
            "source": skill.source,
            "path": skill.entry_file.to_string_lossy(),
            "base_dir": skill.base_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "resources": resources,
            "content": content,
        }));
    }

    let Some(base) = skill.base_dir else {
        return Err(format!(
            "Skill '{}' is a single-file skill and has no bundled resources",
            skill.name
        ));
    };
    let candidate = base.join(resource);
    let resolved = fs::canonicalize(&candidate)
        .map_err(|_| format!("Resource '{resource}' not found in skill '{}'", skill.name))?;
    if !resolved.starts_with(&base) {
        return Err("Resource path escapes the skill directory".into());
    }
    if skill.source == "project" && cfg.sandbox_root && !resolved.starts_with(&cfg.root) {
        return Err("Resource path escapes the configured root directory".into());
    }
    // Enforce [permissions] uniformly on bundled resources regardless of skill source.
    cfg.permissions.check_read(&resolved)?;
    let content = read_prefix_utf8(&resolved, MAX_SKILL_READ_BYTES)?;
    Ok(json!({
        "name": skill.name,
        "resource": resource,
        "path": resolved.to_string_lossy(),
        "content": content,
    }))
}

pub fn instructions_summary(cfg: &Config) -> String {
    let Ok(skills) = discover_skills(cfg, "") else {
        return String::new();
    };
    if skills.is_empty() {
        return String::new();
    }
    let mut out = String::from(" Available local skills (use list_skills/read_skill): ");
    for (idx, s) in skills.iter().take(24).enumerate() {
        if idx > 0 {
            out.push_str("; ");
        }
        out.push_str(&s.name);
        if !s.description.is_empty() {
            let short: String = s.description.chars().take(90).collect();
            out.push_str(" (");
            out.push_str(&short);
            if s.description.chars().count() > 90 {
                out.push('…');
            }
            out.push(')');
        }
        if out.len() > 2400 {
            break;
        }
    }
    out.push('.');
    out
}
