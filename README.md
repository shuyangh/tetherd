# tetherd

A lightweight, single-binary Rust MCP (Model Context Protocol) daemon that connects a personal Linux machine to remote MCP clients (such as Gemini) over HTTPS with built-in OAuth 2.1 + Dynamic Client Registration (DCR).

## Features

- **Single-binary Rust daemon** (~6 MB stripped binary, ~5 MB resident memory).
- **OAuth 2.1 + DCR + Google OAuth proxy**: Implements `/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server`, `/register`, `/authorize`, `/auth/callback`, and `/token` with PKCE (`S256`), refresh token family replay detection, and verified-owner email enforcement.
- **13 MCP tools** over stateless Streamable HTTP JSON-RPC 2.0 (`/mcp`):
  - **Filesystem**: `list_files`, `read_file` (streaming UTF-8), `write_file`
  - **Shell**: `run_command` (process-group timeout cleanup, strips `TETHERD_*`/`LINUX_MCP_*` secrets)
  - **Media & Multimodal prep**: `read_image`, `inspect_media`, `read_video_frames`, `prepare_file_read`, `prepare_files_read` (PDF page selection, image normalization/EXIF transpose, audio/video clipping & raw PCM wrapping)
  - **Streaming transfers & imports**: `prepare_file_download` (HTTP `Range` + `ETag`/`If-Range`), `prepare_file_upload` (8 MiB chunked resumable `PUT` up to 10 GiB with atomic publish), `download_file` (HTTPS / public `gs://`), `write_file_base64`
- **Configurable guardrails**: Optional `TETHERD_SANDBOX_ROOT`, `TETHERD_DISABLE_SHELL`, `TETHERD_READ_ONLY`, and `TETHERD_MAX_CONVERSIONS`.

## Requirements

- Linux (user-level daemon; do not run as root)
- Rust toolchain (`cargo`, edition 2024 / Rust 1.85+)
- Runtime tools for media features: `ffmpeg`, `ffprobe`, `file`
- A public HTTPS origin (reverse proxy such as Caddy, or Cloudflare Tunnel) forwarding `/mcp`, `/transfers/*`, `/authorize`, `/auth/callback`, `/token`, `/register`, and `/.well-known/*` to `http://127.0.0.1:8765`

## Build & Install

```bash
cargo build --release
install -m 755 target/release/tetherd ~/.local/bin/tetherd
```

## Configuration

1. Create a Google OAuth 2.0 **Web application** client in Google Cloud Console:
   - Authorized JavaScript origin: `https://example.com`
   - Authorized redirect URI: `https://example.com/auth/callback`
2. Create `~/.config/tetherd/env` (mode `0600`) based on `deploy/.env.example`:

```bash
mkdir -p ~/.config/tetherd
install -m 600 deploy/.env.example ~/.config/tetherd/env
# Edit ~/.config/tetherd/env with your domain, owner email, and Google OAuth credentials
```

3. Verify your environment and configuration:

```bash
set -a && source ~/.config/tetherd/env && set +a && tetherd doctor
```

### Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TETHERD_BASE_URL` | Yes | — | Public HTTPS origin without `/mcp` or trailing slash |
| `TETHERD_OWNER_EMAIL` | Yes | — | Verified Google account email allowed to call tools |
| `TETHERD_GOOGLE_CLIENT_ID` | Yes | — | Upstream Google OAuth Client ID |
| `TETHERD_GOOGLE_CLIENT_SECRET` | Yes | — | Upstream Google OAuth Client Secret |
| `TETHERD_ROOT` | No | `~` | Default working directory when `cwd` is omitted |
| `TETHERD_HOST` / `TETHERD_PORT` | No | `127.0.0.1` / `8765` | Local HTTP bind address |
| `TETHERD_STAGING_DIR` | No | `$TMPDIR/tetherd-<uid>` | Temporary directory (`0700`) for prepared media derivatives |
| `TETHERD_STATE_DIR` | No | `~/.local/state/tetherd` | Directory (`0700`) for persisted OAuth state (`0600`) |
| `TETHERD_ALLOWED_REDIRECT_URIS` | No | Google OAuth redirect patterns | Comma-separated allowed DCR `redirect_uri` patterns (`*` suffix supported) |
| `TETHERD_ALLOWED_ORIGINS` | No | `BASE_URL`, `https://gemini.google.com` | Comma-separated additional allowed `Origin` headers |
| `TETHERD_SANDBOX_ROOT` | No | `false` | Restrict all file/transfer paths strictly inside `TETHERD_ROOT` |
| `TETHERD_DISABLE_SHELL` | No | `false` | Disable and hide `run_command` |
| `TETHERD_READ_ONLY` | No | `false` | Disable and hide all mutating/shell tools |
| `TETHERD_MAX_CONVERSIONS` | No | `2` | Maximum concurrent media/PDF preparation jobs |

Legacy `LINUX_MCP_*` variable names are also accepted as fallbacks.

## Running with systemd (User Service)

```bash
mkdir -p ~/.config/systemd/user
cp deploy/tetherd.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now tetherd.service
```

Optional Cloudflare Tunnel + `/ready` watchdog units are included in `deploy/`:

```bash
install -m 755 deploy/tetherd-tunnel-watchdog ~/.local/bin/tetherd-tunnel-watchdog
cp deploy/tetherd-tunnel.service deploy/tetherd-tunnel-watchdog.service deploy/tetherd-tunnel-watchdog.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now tetherd-tunnel.service tetherd-tunnel-watchdog.timer
```

> **Cloudflare note**: If Cloudflare Browser Integrity Check blocks automated MCP clients with `403/1010`, add a Configuration Rule for your hostname disabling Browser Integrity Check.

## License

[MIT](LICENSE)
