mod auth;
mod config;
mod file_inputs;
mod importers;
mod mcp;
mod media;
mod paths;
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
use crate::file_inputs::FileInputs;
use crate::mcp::AppState;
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
        Command::Doctor => run_doctor(),
        Command::Serve => {
            if let Err(err) = run_serve().await {
                error!("{err}");
                std::process::exit(1);
            }
        }
    }
}

fn run_doctor() {
    println!("tetherd {} — environment check", env!("CARGO_PKG_VERSION"));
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
            println!("  [OK  ] config loaded");
            println!("         base_url    = {}", cfg.base_url);
            println!("         bind        = {}", cfg.bind_addr());
            println!("         root        = {}", cfg.root.display());
            println!("         staging_dir = {}", cfg.staging_dir.display());
            println!("         state_dir   = {}", cfg.state_dir.display());
            println!("         owner_email = {}", cfg.owner_email);
            println!(
                "         guards      = sandbox_root={} disable_shell={} read_only={}",
                cfg.sandbox_root, cfg.disable_shell, cfg.read_only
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
    let transfers = Arc::new(Transfers::new(
        config.root.clone(),
        config.base_url.clone(),
        config.staging_dir.clone(),
    ));
    let inputs = Arc::new(FileInputs::new(
        config.root.clone(),
        Arc::clone(&transfers),
        config.max_concurrent_conversions,
    ));
    let app_state = Arc::new(AppState {
        config: config.clone(),
        auth: Arc::clone(&auth),
        transfers: Arc::clone(&transfers),
        inputs,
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
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            sweep_transfers.sweep(false);
        }
    });

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("Failed to bind {bind_addr}: {e}"))?;
    info!(
        "tetherd {} listening on http://{bind_addr}/mcp (origin={}, staging={})",
        env!("CARGO_PKG_VERSION"),
        config.base_url,
        config.staging_dir.display()
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("Server error: {e}"))?;

    sweeper.abort();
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
