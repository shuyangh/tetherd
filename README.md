# tetherd

A single-binary Rust MCP (Model Context Protocol) microkernel daemon for connecting a personal Linux machine to remote MCP clients over HTTPS with built-in OAuth 2.1 + Dynamic Client Registration (DCR) and native in-process dynamic plugins (`.so`).

## Architecture

`tetherd` is organized as a Cargo workspace:

- **`tetherd`** (microkernel binary): OAuth 2.1 DCR, JSON-RPC 2.0 router (`/mcp`), streaming transfers (`/transfers/*`), per-path `rwx` + Linux Landlock permissions, `ExtensionRegistry`, built-in core extensions, and `.so` dynamic plugin loader.
- **`crates/tetherd-abi`**: Zero-dependency stable C ABI (`#[repr(C)]`) contract (`HostApi` + `PluginVTable` + `ABI_VERSION`).
- **`crates/tetherd-sdk`**: Safe Rust SDK (`trait Plugin`, `Host` handle, `export_plugin!` macro with automatic `catch_unwind` and allocator-safe buffer management).
- **`examples/hello-plugin`**: Reference `cdylib` plugin demonstrating top-level tools, staging/transfers, HTTP sub-routes, and `doctor` diagnostics.

## Built-in Capabilities

- **Filesystem**: `list_files`, `read_file` (streaming UTF-8), `write_file`
- **Shell**: `run_command` (process-group timeout cleanup; strips `TETHERD_*` / `LINUX_MCP_*` variables)
- **Media & Multimodal Preparation**: `read_image`, `inspect_media`, `read_video_frames`, `prepare_file_read`, `prepare_files_read`
- **Streaming Transfers & Imports**: `prepare_file_download` (`Range` + `ETag`/`If-Range`), `prepare_file_upload` (8 MiB chunked resumable `PUT` up to 10 GiB with atomic publish), `download_file` (HTTPS / public `gs://`), `write_file_base64`
- **Local Skills**: `list_skills`, `read_skill`
- **External MCP Proxy**: `mcp` (`list`, `describe`, `call`, `disconnect` — lazy-loaded proxy for external `mcp.json` / inline `[mcp_servers.*]` servers with tool filtering, optional `<server>__<tool>` promotion, and automatic image bridging)

## Native Dynamic Plugins (`.so`)

Drop compiled `cdylib` `.so` plugins into `~/.config/tetherd/plugins/` and restart `tetherd.service` — no recompilation of `tetherd` required.

- **First-class top-level tools**: Plugin tools register directly into `ExtensionRegistry` alongside built-in tools (`read_file`, `run_command`, etc.) with collision protection, per-tool `timeout_secs`, cooperative cancellation (`CallContext::is_cancelled`), and `read_only` awareness.
- **Tight host integration (`HostApi`)**:
  - `host_info` (including desktop session env `DISPLAY` / `WAYLAND_DISPLAY` / `DBUS_SESSION_BUS_ADDRESS`), `config()`, `state_dir()` (`0700`)
  - `resolve_path()`, `check_permission(r|w|x)`
  - Zero-copy staging & transfers: `stage_file()`, `prepare_download()`, `prepare_upload()`, `prepare_media_read()` (full `ffmpeg`/PDF/image preparation pipeline)
  - `invoke_tool()` (re-entrant tool calls with recursion depth cap)
  - `log()` (unified `tracing` output)
- **Authenticated HTTP sub-routes**: Plugins opting into `has_http_handler` are automatically mounted at `/ext/<plugin>/*` behind OAuth 2.1 Bearer verification, Origin checks, and CORS.
- **Lifecycle & Diagnostics**: `init()`, `doctor()` (integrated into `tetherd doctor`), `on_tick()` (30s background hook), and `shutdown()`.

## Build & Install

```bash
cargo build --release -p tetherd
install -m 755 target/release/tetherd ~/.local/bin/tetherd

# Optional: build the reference plugin
cargo build --release -p hello-plugin
# install -m 755 target/release/libhello_plugin.so ~/.config/tetherd/plugins/
```

## Configuration

Configuration is resolved in order: **environment variables (`TETHERD_*`) > `~/.config/tetherd/config.toml` > defaults**.

1. Store OAuth credentials in `~/.config/tetherd/env` (`0600`) based on `deploy/.env.example`.
2. Copy `deploy/config.toml.example` to `~/.config/tetherd/config.toml`.
3. Verify dependencies, plugins, and configuration:

```bash
set -a && source ~/.config/tetherd/env && set +a && tetherd doctor
```

### Environment Overrides

| Variable | Default | Description |
| --- | --- | --- |
| `TETHERD_CONFIG` | `~/.config/tetherd/config.toml` | Path to TOML config file |
| `TETHERD_BASE_URL` | — | Public HTTPS origin without `/mcp` or trailing slash |
| `TETHERD_OWNER_EMAIL` | — | Verified Google email allowed to access tools |
| `TETHERD_GOOGLE_CLIENT_ID` | — | Upstream Google OAuth Client ID |
| `TETHERD_GOOGLE_CLIENT_SECRET` | — | Upstream Google OAuth Client Secret |
| `TETHERD_ROOT` | `~` | Default working directory when `cwd` is omitted |
| `TETHERD_HOST` / `TETHERD_PORT` | `127.0.0.1` / `8765` | Local HTTP bind address |
| `TETHERD_STAGING_DIR` | `$TMPDIR/tetherd-<uid>` | Temporary directory (`0700`) for staged files |
| `TETHERD_STATE_DIR` | `~/.local/state/tetherd` | Directory (`0700`) for OAuth state and plugin state dirs |
| `TETHERD_DEFAULT_PERM` | `rwx` | Default `rwx` / `-` permission when no path rule matches |
| `TETHERD_ENFORCE_LANDLOCK` | `false` | Enforce Linux Landlock LSM (ABI >= 3) on child processes; requires `default = "-"` |
| `TETHERD_SANDBOX_ROOT` | `false` | Restrict file, skill, and transfer paths strictly inside `root` |
| `TETHERD_DISABLE_SHELL` | `false` | Disable `run_command`, `stdio` MCP servers, and shell-requiring plugins |
| `TETHERD_READ_ONLY` | `false` | Disable all mutating tools and write-requiring plugins |
| `TETHERD_PLUGIN_DIRS` | `~/.config/tetherd/plugins` | Colon-separated `.so` plugin directories (`none` to disable) |
| `TETHERD_PLUGIN_ALLOW` / `TETHERD_PLUGIN_DENY` | — | Comma-separated plugin name allow/deny filters |
| `TETHERD_SKILL_DIRS` | `~/.config/tetherd/skills:~/.agents/skills` | Colon-separated skill directories (`none` to disable) |
| `TETHERD_SKILL_ALLOW` / `TETHERD_SKILL_DENY` | — | Comma-separated skill name allow/deny filters |
| `TETHERD_MCP_CONFIG` | `~/.config/tetherd/mcp.json:~/.config/mcp/mcp.json` | Colon-separated external `mcp.json` paths (`none` to disable) |
| `TETHERD_DISABLE_MCP_PROXY` | `false` | Disable the `mcp` proxy tool |
| `TETHERD_TRUST_PROJECT_MCP` | `false` | Allow executing `<cwd>/.mcp.json` project servers |
| `TETHERD_MCP_IDLE_TIMEOUT` | `600` | Idle seconds before reclaiming downstream `stdio` MCP processes |

## Running with systemd (User Service)

```bash
mkdir -p ~/.config/systemd/user
cp deploy/tetherd.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now tetherd.service
```

Optional Cloudflare Tunnel and `/ready` watchdog units are provided in `deploy/`.

## License

[MIT](LICENSE)
