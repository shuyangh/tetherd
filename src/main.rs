mod auth;
mod config;
mod ext_builtin;
mod file_inputs;
mod importers;
mod kernel;
mod mcp;
mod mcp_proxy;
mod media;
mod paths;
mod permissions;
mod plugins;
mod skills;
mod transfers;

use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use clap::Parser;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

use crate::auth::AuthState;
use crate::config::{Cli, Command, Config};
use crate::ext_builtin::{BuiltinCoreExtension, McpProxyExtension};
use crate::file_inputs::FileInputs;
use crate::kernel::{ExtensionRegistry, KernelContext};
use crate::mcp::AppState;
use crate::mcp_proxy::McpProxy;
use crate::transfers::Transfers;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "tetherd=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Doctor => run_doctor().await,
        Command::Serve => {
            if let Err(err) = run_serve().await {
                error!("{err}");
                std::process::exit(1);
            }
        }
    }
}

async fn build_kernel_and_registry(
    config: Config,
) -> Result<(Arc<KernelContext>, Arc<ExtensionRegistry>), String> {
    let transfers = Arc::new(Transfers::new(
        config.root.clone(),
        config.base_url.clone(),
        config.staging_dir.clone(),
    ));
    let inputs = Arc::new(FileInputs::new(
        config.root.clone(),
        Arc::clone(&transfers),
        config.max_concurrent_conversions,
        config.permissions.clone(),
    ));
    let mcp_proxy = Arc::new(McpProxy::new(config.clone(), Arc::clone(&transfers))?);
    let kernel = KernelContext::new(config, transfers, inputs, mcp_proxy);

    let mut registry = ExtensionRegistry::new();
    registry.register(Arc::new(BuiltinCoreExtension));

    let k_for_load = Arc::clone(&kernel);
    let rt_handle = tokio::runtime::Handle::current();
    let loaded = tokio::task::spawn_blocking(move || {
        plugins::load_dynamic_plugins(k_for_load, rt_handle)
    })
    .await
    .map_err(|e| format!("Plugin loader task failed: {e}"))?;

    registry.add_warnings(loaded.warnings);
    for ext in loaded.plugins {
        registry.register(ext);
    }
    registry.register(Arc::new(McpProxyExtension));

    let registry = Arc::new(registry);
    kernel.bind_registry(&registry);
    Ok((kernel, registry))
}

async fn run_doctor() {
    println!("tetherd {} — environment check", env!("CARGO_PKG_VERSION"));
    match permissions::landlock_abi_version() {
        Some(v) => println!("  [OK  ] landlock ABI v{v}"),
        None => println!("  [NONE] landlock (kernel < 5.13 or disabled)"),
    }
    for bin in ["ffmpeg", "ffprobe", "file"] {
        let ok = StdCommand::new("which")
            .arg(bin)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        println!("  [{:4}] {bin}", if ok { "OK" } else { "MISS" });
    }
    match Config::from_env() {
        Ok(cfg) => {
            println!(
                "  [OK  ] config loaded (toml: {}, exists={})",
                cfg.config_file.display(),
                cfg.config_file.exists()
            );
            println!("         base_url    = {}", cfg.base_url);
            println!("         bind        = {}", cfg.bind_addr());
            println!("         root        = {}", cfg.root.display());
            println!("         staging_dir = {}", cfg.staging_dir.display());
            println!("         state_dir   = {}", cfg.state_dir.display());
            println!("         owner_email = {}", cfg.owner_email);
            println!(
                "         permissions = default={} enforce_landlock={} rules={}",
                cfg.permissions.default,
                cfg.permissions.enforce_landlock,
                cfg.permissions.rules.len()
            );
            println!(
                "         guards      = sandbox_root={} disable_shell={} read_only={} disable_mcp_proxy={} trust_project_mcp={}",
                cfg.sandbox_root,
                cfg.disable_shell,
                cfg.read_only,
                cfg.disable_mcp_proxy,
                cfg.trust_project_mcp
            );

            match build_kernel_and_registry(cfg.clone()).await {
                Ok((kernel, registry)) => {
                    let dyn_plugins = registry.dynamic_plugins();
                    if dyn_plugins.is_empty() {
                        println!("         plugins     = 0 loaded ((none))");
                    } else {
                        let mut summary = Vec::new();
                        for p in &dyn_plugins {
                            let tools = p.tools(&kernel).await;
                            let http_tag = if p.has_http_handler() { ", http" } else { "" };
                            summary.push(format!(
                                "{} v{} ({} tools{})",
                                p.name(),
                                p.version(),
                                tools.len(),
                                http_tag
                            ));
                        }
                        println!(
                            "         plugins     = {} loaded ({})",
                            dyn_plugins.len(),
                            summary.join(", ")
                        );
                    }
                    for w in &registry.warnings {
                        println!("  [WARN] {w}");
                    }
                    for (_ext_name, checks) in registry.doctor_report(&kernel) {
                        for c in checks {
                            let tag = match c.status.to_ascii_lowercase().as_str() {
                                "ok" => "OK  ",
                                "warn" => "WARN",
                                _ => "FAIL",
                            };
                            println!("  [{tag}] {}: {}", c.label, c.detail);
                        }
                    }
                    registry.shutdown_all().await;
                }
                Err(e) => {
                    println!("  [WARN] plugin check skipped: {e}");
                }
            }

            let found_skills = skills::discover_skills(&cfg, "").unwrap_or_default();
            println!(
                "         skills      = {} discovered ({})",
                found_skills.len(),
                found_skills
                    .iter()
                    .take(8)
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let active_mcp_cfgs: Vec<String> = cfg
                .mcp_config_paths
                .iter()
                .filter(|p| p.is_file())
                .map(|p| p.display().to_string())
                .collect();
            println!(
                "         mcp_configs = {}",
                if active_mcp_cfgs.is_empty() {
                    "(none)".to_string()
                } else {
                    active_mcp_cfgs.join(", ")
                }
            );
        }
        Err(e) => {
            println!("  [FAIL] config: {e}");
            std::process::exit(1);
        }
    }
}

async fn enforce_origin(
    State(allowed): State<Arc<Vec<String>>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let ok = origin
            .to_str()
            .map(|o| allowed.iter().any(|a| a == o))
            .unwrap_or(false);
        if !ok {
            return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
        }
    }
    next.run(req).await
}

async fn run_serve() -> Result<(), String> {
    let config = Config::from_env()?;
    let bind_addr = config.bind_addr();

    let auth = Arc::new(AuthState::new(config.clone())?);
    let (kernel, registry) = build_kernel_and_registry(config.clone()).await?;
    let transfers = Arc::clone(&kernel.transfers);

    let app_state = Arc::new(AppState {
        auth: Arc::clone(&auth),
        kernel: Arc::clone(&kernel),
        registry: Arc::clone(&registry),
    });

    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::RANGE,
            header::CONTENT_RANGE,
            header::IF_RANGE,
            HeaderName::from_static("mcp-protocol-version"),
        ])
        .expose_headers([
            header::WWW_AUTHENTICATE,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::ETAG,
        ]);

    let oauth_routes = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(auth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(auth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(auth::authorization_server_metadata),
        )
        .route("/register", post(auth::register_client))
        .route("/authorize", get(auth::authorize))
        .route("/auth/callback", get(auth::auth_callback))
        .route("/token", post(auth::token_endpoint))
        .with_state(auth);

    let transfer_routes = Router::new()
        .route("/transfers/{token}", any(Transfers::handle))
        .with_state(Arc::clone(&transfers));

    let mcp_routes = Router::new()
        .route("/mcp", post(mcp::mcp_post).delete(mcp::mcp_delete))
        .route("/ext/{plugin}", any(mcp::ext_http_root))
        .route("/ext/{plugin}/{*subpath}", any(mcp::ext_http_subpath))
        .with_state(app_state);

    let allowed_origins = Arc::new(config.allowed_origins.clone());
    let app = Router::new()
        .merge(oauth_routes)
        .merge(transfer_routes)
        .merge(mcp_routes)
        .layer(middleware::from_fn_with_state(
            allowed_origins,
            enforce_origin,
        ))
        .layer(cors);

    let sweep_transfers = Arc::clone(&transfers);
    let sweep_kernel = Arc::clone(&kernel);
    let sweep_registry = Arc::clone(&registry);
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            sweep_transfers.sweep(false);
            sweep_registry.tick_all(&sweep_kernel).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("Failed to bind {bind_addr}: {e}"))?;
    info!(
        "tetherd {} listening on http://{bind_addr}/mcp (origin={}, staging={}, plugins={})",
        env!("CARGO_PKG_VERSION"),
        config.base_url,
        config.staging_dir.display(),
        registry.dynamic_plugins().len()
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("Server error: {e}"))?;

    sweeper.abort();
    registry.shutdown_all().await;
    kernel.mcp_proxy.shutdown_all().await;
    transfers.sweep(true);
    info!("tetherd shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
