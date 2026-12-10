use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};
use tetherd_sdk::{
    export_plugin, CallContext, DoctorCheck, Host, HttpRequest, HttpResponse, Plugin,
    PluginManifest, ToolSpec,
};

pub struct HelloPlugin {
    host: Host,
    ticks: AtomicU64,
}

impl Plugin for HelloPlugin {
    fn static_name() -> &'static str {
        "hello"
    }

    fn init(host: Host) -> Result<Self, String> {
        host.info("hello-plugin initialized");
        Ok(Self {
            host,
            ticks: AtomicU64::new(0),
        })
    }

    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            name: "hello".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Reference native .so plugin demonstrating HostApi, top-level tools, transfers, and HTTP sub-routes.".into(),
            instructions: Some("The hello plugin exposes top-level tool hello_ping.".into()),
            requires_write: false,
            requires_shell: false,
            has_http_handler: true,
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![ToolSpec {
            name: "hello_ping".into(),
            description: "Ping the native hello .so plugin and optionally stage a temporary text file via HostApi.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string", "default": "pong" },
                    "stage_note": { "type": "boolean", "default": false }
                }
            }),
            annotations: Some(json!({
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            })),
            read_only_safe: true,
            timeout_secs: Some(30),
        }]
    }

    fn call(&self, tool: &str, args: Value, ctx: &CallContext) -> Result<Value, String> {
        if ctx.is_cancelled() {
            return Err("Cancelled".into());
        }
        match tool {
            "hello_ping" => {
                let msg = args
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("pong");
                let info = self.host.host_info()?;
                let cfg = self.host.config_value().unwrap_or_else(|_| json!({}));
                let mut out = json!({
                    "reply": msg,
                    "host_version": info.version,
                    "ticks": self.ticks.load(Ordering::Relaxed),
                    "plugin_config": cfg,
                    "has_wayland": info.desktop_env.wayland_display.is_some(),
                    "has_x11": info.desktop_env.display.is_some(),
                });
                if args.get("stage_note").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let staged = self.host.stage_file(".txt")?;
                    fs::write(&staged, format!("hello-plugin: {msg}\n"))
                        .map_err(|e| format!("Failed writing staged file: {e}"))?;
                    let staged_s = staged.to_string_lossy().into_owned();
                    let grant = self.host.prepare_download(&staged_s, "text/plain", 300)?;
                    self.host.set_staged_expiry(&staged_s, 300)?;
                    out.as_object_mut().unwrap().insert("transfer".into(), grant);
                }
                Ok(out)
            }
            other => Err(format!("Unknown tool '{other}' in hello-plugin")),
        }
    }

    fn handle_http(&self, req: HttpRequest) -> HttpResponse {
        HttpResponse::json(
            200,
            &json!({
                "plugin": "hello",
                "method": req.method,
                "subpath": req.subpath,
                "ticks": self.ticks.load(Ordering::Relaxed),
            }),
        )
    }

    fn doctor(&self) -> Vec<DoctorCheck> {
        match self.host.host_info() {
            Ok(info) => vec![DoctorCheck::ok(
                "hello-plugin",
                format!("connected to tetherd {}", info.version),
            )],
            Err(e) => vec![DoctorCheck::fail("hello-plugin", e)],
        }
    }

    fn on_tick(&self) {
        self.ticks.fetch_add(1, Ordering::Relaxed);
    }
}

export_plugin!(HelloPlugin);
