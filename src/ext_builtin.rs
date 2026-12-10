use std::fs;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::Config;
use crate::file_inputs::PrepareRequest;
use crate::importers::{import_base64, import_url};
use crate::kernel::{tool_ok_json, BoxFuture, Extension, KernelContext, ToolEntry};
use crate::media::{decode_and_encode_jpeg, extract_video_frames, media_info};
use crate::paths::{display_path, open_existing_regular_nofollow, resolve_existing, resolve_write_target, working_directory, write_file_atomic_in_dir};
use crate::skills;
use crate::transfers::TransferMode;

const MAX_READ_FILE_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_CMD_OUTPUT_BYTES: usize = 65_536;

/// Built-in core Linux capabilities (filesystem, shell, media, transfers, local skills).
pub struct BuiltinCoreExtension;

impl Extension for BuiltinCoreExtension {
    fn name(&self) -> &str {
        "core"
    }

    fn description(&self) -> &str {
        "Built-in filesystem, shell, media preparation, streaming transfers, and local skills"
    }

    fn instructions(&self, ctx: &KernelContext) -> Option<String> {
        let s = skills::instructions_summary(&ctx.config);
        if s.is_empty() { None } else { Some(s) }
    }

    fn tools<'a>(&'a self, ctx: &'a KernelContext) -> BoxFuture<'a, Vec<ToolEntry>> {
        let cfg = &ctx.config;
        let defs = tool_definitions(cfg);
        let entries = defs
            .into_iter()
            .filter_map(|def| {
                let name = def.get("name")?.as_str()?.to_string();
                let read_only_safe = !matches!(
                    name.as_str(),
                    "write_file"
                        | "write_file_base64"
                        | "download_file"
                        | "prepare_file_upload"
                        | "run_command"
                );
                let timeout_secs = match name.as_str() {
                    "prepare_file_read" | "prepare_files_read" | "download_file" => 300,
                    _ => 90,
                };
                Some(ToolEntry {
                    name,
                    definition: def,
                    read_only_safe,
                    timeout_secs,
                })
            })
            .collect();
        Box::pin(async move { entries })
    }

    fn call<'a>(
        &'a self,
        ctx: &'a KernelContext,
        tool: &'a str,
        args: Value,
        _cancelled: Arc<AtomicBool>,
        _depth: u8,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let cfg = &ctx.config;
            if cfg.disable_shell && tool == "run_command" {
                return Err("Shell execution is disabled on this tetherd instance".into());
            }
            match tool {
                "list_files" => tool_list_files(cfg, &args),
                "read_file" => tool_read_file(cfg, &args).await,
                "write_file" => tool_write_file(cfg, &args),
                "run_command" => tool_run_command(cfg, &args).await,
                "read_image" => tool_read_image(cfg, &args).await,
                "inspect_media" => tool_inspect_media(cfg, &args).await,
                "read_video_frames" => tool_read_video_frames(cfg, &args).await,
                "prepare_file_download" => tool_prepare_download(ctx, &args),
                "prepare_file_upload" => tool_prepare_upload(ctx, &args),
                "prepare_file_read" => tool_prepare_file_read(ctx, &args).await,
                "prepare_files_read" => tool_prepare_files_read(ctx, &args).await,
                "download_file" => tool_download_file(cfg, &args).await,
                "write_file_base64" => tool_write_file_base64(cfg, &args).await,
                "list_skills" => tool_list_skills(cfg, &args).await,
                "read_skill" => tool_read_skill(cfg, &args).await,
                other => Err(format!("Unknown core tool: {other}")),
            }
        })
    }
}

/// Built-in lazy proxy for external standard `mcp.json` and inline `[mcp_servers.*]` servers.
pub struct McpProxyExtension;

impl Extension for McpProxyExtension {
    fn name(&self) -> &str {
        "mcp_proxy"
    }

    fn description(&self) -> &str {
        "Lazy proxy for external standard mcp.json and inline downstream MCP servers"
    }

    fn instructions(&self, ctx: &KernelContext) -> Option<String> {
        if ctx.config.disable_mcp_proxy {
            return None;
        }
        Some(
            "Use mcp(action='list'|'describe'|'call'|'disconnect') to lazily discover and invoke local MCP servers configured in mcp.json or config.toml."
                .into(),
        )
    }

    fn tools<'a>(&'a self, ctx: &'a KernelContext) -> BoxFuture<'a, Vec<ToolEntry>> {
        Box::pin(async move {
            if ctx.config.read_only || ctx.config.disable_mcp_proxy {
                return Vec::new();
            }
            let write_open_ann = json!({
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": true
            });
            let mut entries = vec![ToolEntry {
                name: "mcp".into(),
                definition: json!({
                    "name": "mcp",
                    "description": "Lazy proxy for local MCP servers configured in standard mcp.json files or config.toml. Use action='list' to see servers, 'describe' to inspect a server's tools or a single tool schema, 'call' to invoke a tool, or 'disconnect' to stop a running server.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["list", "describe", "call", "disconnect"] },
                            "server": { "type": "string", "default": "" },
                            "tool": { "type": "string", "default": "" },
                            "arguments": { "type": "object", "default": {} },
                            "cwd": { "type": "string", "default": "" }
                        },
                        "required": ["action"]
                    },
                    "annotations": write_open_ann
                }),
                read_only_safe: false,
                timeout_secs: 90,
            }];

            for def in ctx.mcp_proxy.list_direct_tools().await {
                if let Some(name) = def.get("name").and_then(|v| v.as_str()) {
                    entries.push(ToolEntry {
                        name: name.to_string(),
                        definition: def,
                        read_only_safe: false,
                        timeout_secs: 90,
                    });
                }
            }
            entries
        })
    }

    fn resolve_tool<'a>(
        &'a self,
        ctx: &'a KernelContext,
        name: &'a str,
    ) -> BoxFuture<'a, Option<ToolEntry>> {
        Box::pin(async move {
            if ctx.config.read_only || ctx.config.disable_mcp_proxy {
                return None;
            }
            if name == "mcp" {
                return Some(ToolEntry {
                    name: "mcp".into(),
                    definition: json!({ "name": "mcp" }),
                    read_only_safe: false,
                    timeout_secs: 90,
                });
            }
            let Some((server, downstream_tool)) = name.split_once("__") else {
                return None;
            };
            if !ctx.mcp_proxy.has_direct_tool_candidate(server, downstream_tool) {
                return None;
            }
            Some(ToolEntry {
                name: name.to_string(),
                definition: json!({ "name": name }),
                read_only_safe: false,
                timeout_secs: 90,
            })
        })
    }

    fn call<'a>(
        &'a self,
        ctx: &'a KernelContext,
        tool: &'a str,
        args: Value,
        _cancelled: Arc<AtomicBool>,
        _depth: u8,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            if ctx.config.disable_mcp_proxy {
                return Err("Local MCP proxy is disabled on this tetherd instance".into());
            }
            if tool == "mcp" {
                return tool_mcp_proxy(ctx, &args).await;
            }
            if let Some((server, downstream_tool)) = tool.split_once("__") {
                return ctx
                    .mcp_proxy
                    .call_direct_tool(server, downstream_tool, args)
                    .await;
            }
            Err(format!("Unknown mcp_proxy tool: {tool}"))
        })
    }

    fn on_tick<'a>(&'a self, ctx: &'a KernelContext) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            ctx.mcp_proxy.sweep_idle().await;
        })
    }
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Missing required string parameter '{key}'"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(""),
        Some(v) => v
            .as_str()
            .ok_or_else(|| format!("Parameter '{key}' must be a string")),
    }
}

fn opt_u64(args: &Value, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("Parameter '{key}' must be a nonnegative integer")),
    }
}

fn opt_u32(args: &Value, key: &str, default: u32) -> Result<u32, String> {
    let val = opt_u64(args, key, default as u64)?;
    u32::try_from(val).map_err(|_| format!("Parameter '{key}' is out of range"))
}

fn opt_f64(args: &Value, key: &str, default: f64) -> Result<f64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_f64()
            .ok_or_else(|| format!("Parameter '{key}' must be a number")),
    }
}

fn opt_bool(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("Parameter '{key}' must be a boolean")),
    }
}

fn existing_path(cfg: &Config, path: &str, cwd: &str) -> Result<PathBuf, String> {
    let resolved = resolve_existing(&cfg.root, path, cwd, cfg.sandbox_root)?;
    cfg.permissions.check_read(&resolved)?;
    Ok(resolved)
}

fn write_path(cfg: &Config, path: &str, cwd: &str) -> Result<PathBuf, String> {
    let resolved = resolve_write_target(&cfg.root, path, cwd, cfg.sandbox_root)?;
    cfg.permissions.check_write(&resolved)?;
    Ok(resolved)
}

async fn tool_list_skills(cfg: &Config, args: &Value) -> Result<Value, String> {
    let cfg = cfg.clone();
    let cwd = opt_str(args, "cwd")?.to_string();
    tokio::task::spawn_blocking(move || skills::list_skills_json(&cfg, &cwd))
        .await
        .map_err(|e| format!("Skill scan failed: {e}"))?
}

async fn tool_read_skill(cfg: &Config, args: &Value) -> Result<Value, String> {
    let cfg = cfg.clone();
    let name = str_arg(args, "name")?.to_string();
    let resource = opt_str(args, "resource")?.to_string();
    let cwd = opt_str(args, "cwd")?.to_string();
    tokio::task::spawn_blocking(move || skills::read_skill_json(&cfg, &name, &resource, &cwd))
        .await
        .map_err(|e| format!("Skill read failed: {e}"))?
}

async fn tool_mcp_proxy(ctx: &KernelContext, args: &Value) -> Result<Value, String> {
    let action = str_arg(args, "action")?;
    let cwd = opt_str(args, "cwd")?;
    match action {
        "list" => Ok(tool_ok_json(ctx.mcp_proxy.list_servers(cwd).await?)),
        "describe" => {
            let server = str_arg(args, "server")?;
            let tool = opt_str(args, "tool")?;
            Ok(tool_ok_json(
                ctx.mcp_proxy.describe_server(server, tool, cwd).await?,
            ))
        }
        "call" => {
            let server = str_arg(args, "server")?;
            let tool = str_arg(args, "tool")?;
            let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !tool_args.is_object() {
                return Err("Parameter 'arguments' must be a JSON object".into());
            }
            let res = ctx
                .mcp_proxy
                .call_tool(server, tool, tool_args, cwd)
                .await?;
            // Pass through standard MCP CallToolResult directly if present.
            if res.get("content").and_then(|c| c.as_array()).is_some() {
                Ok(res)
            } else {
                Ok(tool_ok_json(res))
            }
        }
        "disconnect" => {
            let server = str_arg(args, "server")?;
            let disconnected = ctx.mcp_proxy.disconnect(server, cwd).await?;
            Ok(tool_ok_json(json!({
                "server": server,
                "disconnected": disconnected,
            })))
        }
        other => Err(format!(
            "Unsupported action '{other}'; use 'list', 'describe', 'call', or 'disconnect'"
        )),
    }
}

fn tool_list_files(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = match args.get("path") {
        None | Some(Value::Null) => ".",
        Some(v) => v.as_str().ok_or("Parameter 'path' must be a string")?,
    };
    let cwd = opt_str(args, "cwd")?;
    let dir = existing_path(cfg, path, cwd)?;
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .map_err(|e| format!("Cannot read directory: {e}"))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut items = Vec::new();
    let mut truncated = false;
    for entry in entries {
        if items.len() == 500 {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path());
        let kind = match meta {
            Ok(m) if m.file_type().is_symlink() => "symlink",
            Ok(m) if m.is_dir() => "directory",
            _ => "file",
        };
        items.push(json!({ "name": name, "type": kind }));
    }
    Ok(json!({
        "path": dir.to_string_lossy(),
        "entries": items,
        "truncated": truncated,
    }))
}

async fn tool_read_file(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let cwd = opt_str(args, "cwd")?;
    let offset = usize::try_from(opt_u64(args, "offset", 0)?)
        .map_err(|_| "offset is out of range".to_string())?;
    let limit = usize::try_from(opt_u64(args, "limit", 20000)?)
        .map_err(|_| "limit is out of range".to_string())?;
    if !(1..=100_000).contains(&limit) {
        return Err("offset must be nonnegative and limit must be 1..100000".into());
    }
    let target = existing_path(cfg, path, cwd)?;

    tokio::task::spawn_blocking(move || {
        let file = open_existing_regular_nofollow(&target)?;
        let mut reader = BufReader::new(file);
        let mut buf = [0u8; 16_384];
        let mut pending: Vec<u8> = Vec::new();
        let mut scanned_bytes = 0usize;
        let mut char_pos = 0usize;
        let mut out = String::new();
        let mut has_more = false;
        let end_char = offset.saturating_add(limit);

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("Read error: {e}"))?;
            if n == 0 {
                if !pending.is_empty() {
                    return Err("File contains invalid UTF-8 at EOF".into());
                }
                break;
            }
            scanned_bytes += n;
            if scanned_bytes > MAX_READ_FILE_SCAN_BYTES {
                return Err("offset/limit scan exceeded 64 MiB budget".into());
            }
            pending.extend_from_slice(&buf[..n]);

            let valid_len = match std::str::from_utf8(&pending) {
                Ok(_) => pending.len(),
                Err(e) => {
                    if e.error_len().is_some() {
                        return Err("File is not valid UTF-8 text".into());
                    }
                    e.valid_up_to()
                }
            };
            let chunk_str = std::str::from_utf8(&pending[..valid_len]).unwrap();
            for ch in chunk_str.chars() {
                if char_pos >= end_char {
                    has_more = true;
                    break;
                }
                if char_pos >= offset {
                    out.push(ch);
                }
                char_pos += 1;
            }
            pending.drain(..valid_len);
            if has_more {
                break;
            }
        }

        Ok(json!({
            "text": out,
            "offset": offset,
            "has_more": has_more,
        }))
    })
    .await
    .map_err(|e| format!("Read task failed: {e}"))?
}

fn tool_write_file(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let content = str_arg(args, "content")?;
    let overwrite = opt_bool(args, "overwrite", false)?;
    let cwd = opt_str(args, "cwd")?;
    let target = write_path(cfg, path, cwd)?;
    write_file_atomic_in_dir(&target, content.as_bytes(), overwrite)?;
    Ok(json!({
        "path": display_path(&target, &cfg.root),
        "characters": content.chars().count(),
    }))
}

async fn drain_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (kept, truncated)
}

async fn tool_run_command(cfg: &Config, args: &Value) -> Result<Value, String> {
    let command = str_arg(args, "command")?;
    let timeout_seconds = opt_u64(args, "timeout_seconds", 30)?;
    let cwd = opt_str(args, "cwd")?;
    if command.trim().is_empty() || !(1..=60).contains(&timeout_seconds) {
        return Err("Supply a command and a timeout from 1 to 60 seconds".into());
    }
    let directory = working_directory(&cfg.root, cwd, cfg.sandbox_root)?;
    cfg.permissions.check_exec(&directory)?;
    let landlock = cfg.permissions.prepare_landlock(&[])?;

    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", command])
        .current_dir(&directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    for (k, v) in std::env::vars() {
        if !k.starts_with("TETHERD_") && !k.starts_with("LINUX_MCP_") {
            cmd.env(k, v);
        }
    }

    // SAFETY: setsid and LandlockPlan::apply_in_pre_exec are async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            if let Some(ref plan) = landlock {
                plan.apply_in_pre_exec()?;
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn bash: {e}"))?;
    let pid = child.id().map(|p| p as libc::pid_t);
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let out_task = tokio::spawn(async move {
        if let Some(s) = stdout {
            drain_capped(s, MAX_CMD_OUTPUT_BYTES).await
        } else {
            (Vec::new(), false)
        }
    });
    let err_task = tokio::spawn(async move {
        if let Some(s) = stderr {
            drain_capped(s, MAX_CMD_OUTPUT_BYTES).await
        } else {
            (Vec::new(), false)
        }
    });

    let wait_rem = deadline.saturating_duration_since(Instant::now());
    let (exit_code, mut timed_out) = match tokio::time::timeout(wait_rem, child.wait()).await {
        Ok(Ok(status)) => (status.code(), false),
        Ok(Err(e)) => {
            if let Some(pgid) = pid {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
            out_task.abort();
            err_task.abort();
            return Err(format!("Command wait error: {e}"));
        }
        Err(_) => {
            if let Some(pgid) = pid {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
            let _ = child.wait().await;
            (Some(-9), true)
        }
    };

    let drain_rem = deadline.saturating_duration_since(Instant::now());
    let out_abort = out_task.abort_handle();
    let err_abort = err_task.abort_handle();
    let (out_bytes, out_trunc, err_bytes, err_trunc) =
        match tokio::time::timeout(drain_rem, async { (out_task.await, err_task.await) }).await {
            Ok((o, e)) => {
                let (ob, ot) = o.unwrap_or_default();
                let (eb, et) = e.unwrap_or_default();
                (ob, ot, eb, et)
            }
            Err(_) => {
                timed_out = true;
                out_abort.abort();
                err_abort.abort();
                if let Some(pgid) = pid {
                    unsafe {
                        libc::killpg(pgid, libc::SIGKILL);
                    }
                }
                (Vec::new(), true, Vec::new(), false)
            }
        };

    let mut combined = out_bytes;
    let mut truncated = out_trunc || err_trunc;
    if combined.len() + err_bytes.len() > MAX_CMD_OUTPUT_BYTES {
        truncated = true;
        let room = MAX_CMD_OUTPUT_BYTES.saturating_sub(combined.len());
        combined.extend_from_slice(&err_bytes[..room.min(err_bytes.len())]);
    } else {
        combined.extend_from_slice(&err_bytes);
    }

    Ok(json!({
        "cwd": directory.to_string_lossy(),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "output": String::from_utf8_lossy(&combined),
        "truncated": truncated,
    }))
}

async fn tool_read_image(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let max_dim = opt_u32(args, "max_dimension", 2048)?;
    let frame_index = usize::try_from(opt_u64(args, "frame_index", 0)?)
        .map_err(|_| "frame_index is out of range".to_string())?;
    let cwd = opt_str(args, "cwd")?;
    let target = existing_path(cfg, path, cwd)?;
    let label = display_path(&target, &cfg.root);

    let encoded =
        tokio::task::spawn_blocking(move || decode_and_encode_jpeg(&target, max_dim, frame_index))
            .await
            .map_err(|e| format!("Image worker failed: {e}"))??;

    let meta = json!({
        "path": label,
        "original_size": [encoded.original_size.0, encoded.original_size.1],
        "returned_size": [encoded.returned_size.0, encoded.returned_size.1],
        "frame_index": encoded.frame_index,
        "frame_count": encoded.frame_count,
        "if_image_is_not_visible": "Use prepare_file_read for cloud viewing.",
    });

    Ok(json!({
        "content": [
            { "type": "image", "data": encoded.jpeg_base64, "mimeType": "image/jpeg" },
            { "type": "text", "text": meta.to_string() },
        ],
        "isError": false,
    }))
}

async fn tool_inspect_media(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let cwd = opt_str(args, "cwd")?;
    let target = existing_path(cfg, path, cwd)?;
    let label = display_path(&target, &cfg.root);
    media_info(&target, &label, Some(&cfg.permissions)).await
}

async fn tool_read_video_frames(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let cwd = opt_str(args, "cwd")?;
    let max_dim = opt_u32(args, "max_dimension", 1280)?;
    let timestamps: Vec<f64> = args
        .get("timestamps_seconds")
        .and_then(|v| v.as_array())
        .ok_or("Missing timestamps_seconds array")?
        .iter()
        .map(|v| v.as_f64().ok_or("timestamps_seconds must contain numbers"))
        .collect::<Result<_, _>>()?;
    let target = existing_path(cfg, path, cwd)?;
    let label = display_path(&target, &cfg.root);

    let frames = extract_video_frames(&target, &timestamps, max_dim, Some(&cfg.permissions)).await?;
    let mut content = Vec::with_capacity(frames.len() * 2 + 1);
    for (ts, b64) in &frames {
        content.push(json!({
            "type": "text",
            "text": json!({ "timestamp_seconds": ts }).to_string(),
        }));
        content.push(json!({
            "type": "image",
            "data": b64,
            "mimeType": "image/jpeg",
        }));
    }
    content.push(json!({
        "type": "text",
        "text": json!({
            "path": label,
            "timestamps_seconds": timestamps,
            "frame_count": frames.len(),
            "coverage": "Selected still frames only; audio and unsampled events are not included",
            "if_images_are_not_visible": "Use prepare_file_read for cloud viewing.",
        }).to_string(),
    }));

    Ok(json!({ "content": content, "isError": false }))
}

fn tool_prepare_download(ctx: &KernelContext, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let expires = opt_u64(args, "expires_seconds", 1800)?;
    let cwd = opt_str(args, "cwd")?;
    let target = existing_path(&ctx.config, path, cwd)?;
    ctx
        .transfers
        .prepare(target, TransferMode::Download, expires, 0, false, "", "")
}

fn tool_prepare_upload(ctx: &KernelContext, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let size = args
        .get("size_bytes")
        .and_then(|v| v.as_u64())
        .ok_or("Missing required integer parameter 'size_bytes'")?;
    let overwrite = opt_bool(args, "overwrite", false)?;
    let expires = opt_u64(args, "expires_seconds", 1800)?;
    let cloud_path = opt_str(args, "cloud_path")?;
    let cwd = opt_str(args, "cwd")?;
    let target = write_path(&ctx.config, path, cwd)?;
    ctx.transfers.prepare(
        target,
        TransferMode::Upload,
        expires,
        size,
        overwrite,
        "",
        cloud_path,
    )
}

async fn tool_prepare_file_read(ctx: &KernelContext, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let cwd = opt_str(args, "cwd")?;
    let target = existing_path(&ctx.config, path, cwd)?;
    ctx
        .inputs
        .prepare(PrepareRequest {
            path: target,
            mime_type: opt_str(args, "mime_type")?.to_string(),
            pages: opt_str(args, "pages")?.to_string(),
            start_seconds: opt_f64(args, "start_seconds", 0.0)?,
            end_seconds: opt_f64(args, "end_seconds", -1.0)?,
            fps: opt_f64(args, "fps", 0.0)?,
            max_dimension: opt_u32(args, "max_dimension", 0)?,
            sample_rate_hz: opt_u32(args, "sample_rate_hz", 0)?,
            channels: opt_u32(args, "channels", 0)?,
            normalize: opt_bool(args, "normalize", false)?,
            expires_seconds: opt_u64(args, "expires_seconds", 1800)?,
        })
        .await
}

async fn tool_prepare_files_read(ctx: &KernelContext, args: &Value) -> Result<Value, String> {
    let paths: Vec<String> = args
        .get("paths")
        .and_then(|v| v.as_array())
        .ok_or("Missing paths array")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .ok_or("paths must contain strings")
        })
        .collect::<Result<_, _>>()?;
    let mime_types: Vec<String> = match args.get("mime_types") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or("mime_types must be an array of strings")?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(String::from)
                    .ok_or("mime_types must contain strings")
            })
            .collect::<Result<_, _>>()?,
    };
    let expires = opt_u64(args, "expires_seconds", 1800)?;
    let cwd = opt_str(args, "cwd")?;

    if !(1..=20).contains(&paths.len())
        || (!mime_types.is_empty() && mime_types.len() != paths.len())
    {
        return Err(
            "Supply 1..20 paths; mime_types must be empty or have one entry per path".into(),
        );
    }

    let mut results = Vec::with_capacity(paths.len());
    let mut downloads: Vec<(String, String)> = Vec::new();
    for (idx, p) in paths.iter().enumerate() {
        let mime = mime_types.get(idx).cloned().unwrap_or_default();
        match existing_path(&ctx.config, p, cwd) {
            Ok(target) => {
                match ctx
                    .inputs
                    .prepare(PrepareRequest {
                        path: target,
                        mime_type: mime,
                        pages: String::new(),
                        start_seconds: 0.0,
                        end_seconds: -1.0,
                        fps: 0.0,
                        max_dimension: 0,
                        sample_rate_hz: 0,
                        channels: 0,
                        normalize: false,
                        expires_seconds: expires,
                    })
                    .await
                {
                    Ok(mut res) => {
                        let url = res
                            .get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let fname = res
                            .get("cloud_filename")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        downloads.push((url, fname));
                        if let Some(m) = res.as_object_mut() {
                            m.remove("cloud_python");
                        }
                        results.push(res);
                    }
                    Err(e) => results.push(json!({ "path": p, "error": e })),
                }
            }
            Err(e) => results.push(json!({ "path": p, "error": e })),
        }
    }

    let dl_repr = serde_json::to_string(&downloads).unwrap_or_else(|_| "[]".into());
    let cloud_python = format!(
        "from pathlib import Path\nfrom urllib.request import urlopen\nimport shutil\n\
         downloads = {dl_repr}\n\
         for url, filename in downloads:\n    destination = Path(filename)\n\
         \x20   with urlopen(url, timeout=120) as response, destination.open('wb') as output:\n\
         \x20       shutil.copyfileobj(response, output, 1024 * 1024)\n\
         \x20   print(str(destination.resolve()), destination.stat().st_size)\n"
    );

    Ok(json!({
        "files": results,
        "ready": downloads.len(),
        "failed": paths.len() - downloads.len(),
        "cloud_python": cloud_python,
    }))
}

async fn tool_download_file(cfg: &Config, args: &Value) -> Result<Value, String> {
    let url = str_arg(args, "url")?;
    let path = str_arg(args, "path")?;
    let overwrite = opt_bool(args, "overwrite", false)?;
    let cwd = opt_str(args, "cwd")?;
    let target = write_path(cfg, path, cwd)?;
    let mut res = import_url(url, &target, overwrite).await?;
    if let Some(m) = res.as_object_mut() {
        m.insert("path".into(), json!(display_path(&target, &cfg.root)));
    }
    Ok(res)
}

async fn tool_write_file_base64(cfg: &Config, args: &Value) -> Result<Value, String> {
    let path = str_arg(args, "path")?;
    let data = str_arg(args, "data")?;
    let overwrite = opt_bool(args, "overwrite", false)?;
    let cwd = opt_str(args, "cwd")?;
    let target = write_path(cfg, path, cwd)?;
    let mut res = import_base64(data, &target, overwrite).await?;
    if let Some(m) = res.as_object_mut() {
        m.insert("path".into(), json!(display_path(&target, &cfg.root)));
    }
    Ok(res)
}

fn tool_definitions(cfg: &Config) -> Vec<Value> {
    let read_ann = json!({ "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false });
    let write_ann = json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false });
    let write_open_ann = json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true });
    let prep_ann = json!({ "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true });

    let mut tools = vec![
        json!({
            "name": "list_skills",
            "description": "List available local Agent Skills (name, description, source, bundled resources) discovered from standard skill directories and optional project <cwd>/.agents/skills.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "default": "" }
                }
            },
            "annotations": read_ann
        }),
        json!({
            "name": "read_skill",
            "description": "Read a local Agent Skill's SKILL.md instructions (or a specific bundled resource file inside that skill directory).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "resource": { "type": "string", "default": "" },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["name"]
            },
            "annotations": read_ann
        }),
        json!({
            "name": "prepare_file_read",
            "description": "Prepare a file for cloud viewing. Run cloud_python, then open the downloaded path.\n\nmime_type overrides detection. PDF pages: '1-3,7' (1-based).\nAudio/video start_seconds/end_seconds: a real cropped copy; -1 means to the end.\nfps=0..60; max_dimension=0 (unchanged) or 64..4096 pixels.\nnormalize=true converts to PNG/WAV/MP4. Source files are preserved.\nRaw audio/l16, audio/alaw, audio/mulaw require sample_rate_hz and channels (or MIME params); wrapped as WAV.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "mime_type": { "type": "string", "default": "" },
                    "pages": { "type": "string", "default": "" },
                    "start_seconds": { "type": "number", "default": 0, "minimum": 0 },
                    "end_seconds": { "type": "number", "default": -1 },
                    "fps": { "type": "number", "default": 0, "minimum": 0, "maximum": 60 },
                    "max_dimension": { "type": "integer", "default": 0, "minimum": 0, "maximum": 4096 },
                    "sample_rate_hz": { "type": "integer", "default": 0, "minimum": 0, "maximum": 192000 },
                    "channels": { "type": "integer", "default": 0, "minimum": 0, "maximum": 8 },
                    "normalize": { "type": "boolean", "default": false },
                    "expires_seconds": { "type": "integer", "default": 1800, "minimum": 60, "maximum": 3600 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path"]
            },
            "annotations": prep_ann
        }),
        json!({
            "name": "prepare_files_read",
            "description": "Prepare 1..20 files for cloud viewing with one download program. Optional mime_types has one entry per path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 20 },
                    "mime_types": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "expires_seconds": { "type": "integer", "default": 1800, "minimum": 60, "maximum": 3600 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["paths"]
            },
            "annotations": prep_ann
        }),
        json!({
            "name": "read_image",
            "description": "Return a JPEG preview of a local image. max_dimension=256..4096; animated GIFs use frame_index. Use prepare_file_read for cloud viewing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "max_dimension": { "type": "integer", "default": 2048, "minimum": 256, "maximum": 4096 },
                    "frame_index": { "type": "integer", "default": 0, "minimum": 0 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path"]
            },
            "annotations": read_ann
        }),
        json!({
            "name": "inspect_media",
            "description": "Inspect local video/audio duration in seconds, codecs, dimensions and audio streams.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path"]
            },
            "annotations": read_ann
        }),
        json!({
            "name": "read_video_frames",
            "description": "Return 1..8 timestamped image previews from a local video. Choose seconds using inspect_media; max_dimension=256..2048.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "timestamps_seconds": { "type": "array", "items": { "type": "number" }, "minItems": 1, "maxItems": 8 },
                    "max_dimension": { "type": "integer", "default": 1280, "minimum": 256, "maximum": 2048 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path", "timestamps_seconds"]
            },
            "annotations": read_ann
        }),
        json!({
            "name": "prepare_file_download",
            "description": "Get a temporary download URL and cloud_python for an original Linux file. Any file type; no conversion. expires_seconds is 60..3600.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "expires_seconds": { "type": "integer", "default": 1800, "minimum": 60, "maximum": 3600 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path"]
            },
            "annotations": prep_ann
        }),
        json!({
            "name": "list_files",
            "description": "List up to 500 direct children of a directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "default": "." },
                    "cwd": { "type": "string", "default": "" }
                }
            },
            "annotations": read_ann
        }),
        json!({
            "name": "read_file",
            "description": "Read a UTF-8 text file. offset and limit count characters; limit is at most 100000.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "offset": { "type": "integer", "default": 0, "minimum": 0 },
                    "limit": { "type": "integer", "default": 20000, "minimum": 1, "maximum": 100000 },
                    "cwd": { "type": "string", "default": "" }
                },
                "required": ["path"]
            },
            "annotations": read_ann
        }),
    ];

    if !cfg.read_only {
        tools.extend([
            json!({
                "name": "download_file",
                "description": "Import a public/signed HTTPS file into Linux, or a public gs://bucket/object. Streams up to 10 GiB and writes atomically.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "path": { "type": "string" },
                        "overwrite": { "type": "boolean", "default": false },
                        "cwd": { "type": "string", "default": "" }
                    },
                    "required": ["url", "path"]
                },
                "annotations": write_open_ann
            }),
            json!({
                "name": "write_file_base64",
                "description": "Save small inline binary data (base64 or data:MIME;base64,...) to Linux. At most 1 MiB decoded.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "data": { "type": "string" },
                        "overwrite": { "type": "boolean", "default": false },
                        "cwd": { "type": "string", "default": "" }
                    },
                    "required": ["path", "data"]
                },
                "annotations": write_ann
            }),
            json!({
                "name": "prepare_file_upload",
                "description": "Receive a file from your remote cloud computer into a chosen Linux path. size_bytes is 0..10 GiB.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "size_bytes": { "type": "integer", "minimum": 0 },
                        "overwrite": { "type": "boolean", "default": false },
                        "expires_seconds": { "type": "integer", "default": 1800, "minimum": 60, "maximum": 3600 },
                        "cloud_path": { "type": "string", "default": "" },
                        "cwd": { "type": "string", "default": "" }
                    },
                    "required": ["path", "size_bytes"]
                },
                "annotations": write_open_ann
            }),
            json!({
                "name": "write_file",
                "description": "Write UTF-8 text. Existing files require overwrite=true; parent directories must exist.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" },
                        "overwrite": { "type": "boolean", "default": false },
                        "cwd": { "type": "string", "default": "" }
                    },
                    "required": ["path", "content"]
                },
                "annotations": write_ann
            }),
        ]);
        if !cfg.disable_shell {
            tools.push(json!({
                "name": "run_command",
                "description": "Run Bash as the service's Linux user in cwd (default: configured directory). timeout_seconds is 1..60.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": { "type": "string" },
                        "timeout_seconds": { "type": "integer", "default": 30, "minimum": 1, "maximum": 60 },
                        "cwd": { "type": "string", "default": "" }
                    },
                    "required": ["command"]
                },
                "annotations": write_open_ann
            }));
        }

    }

    tools
}
