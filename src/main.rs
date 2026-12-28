use axum::Router;
use axum::response::IntoResponse;
use homebody::infra::connect::{self, ClientPollOutcome};
use homebody::infra::db::Database;
use homebody::infra::encryption::Encryption;
use homebody::infra::{api, assets, bytebury, csrf, monitoring, node, origin, scheduler, security};
use homebody::{AppError, AppState};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

enum CliCommand {
    Serve,
    Connect {
        name: Option<String>,
        port: Option<u16>,
        relay: Option<String>,
    },
    Disconnect,
    Status,
    Help,
}

fn parse_cli() -> CliCommand {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => CliCommand::Serve,
        Some("connect") => {
            let mut name = None;
            let mut port = None;
            let mut relay = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" if i + 1 < args.len() => {
                        name = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--port" if i + 1 < args.len() => {
                        port = args[i + 1].parse::<u16>().ok();
                        i += 2;
                    }
                    "--relay" if i + 1 < args.len() => {
                        relay = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "-h" | "--help" => return CliCommand::Help,
                    _ => i += 1,
                }
            }
            CliCommand::Connect { name, port, relay }
        }
        Some("disconnect") => CliCommand::Disconnect,
        Some("status") => CliCommand::Status,
        _ => CliCommand::Help,
    }
}

fn print_help() {
    println!(
        "\
homebody — Self-hosted cloud orchestrator with 1-click *.homebody.nexus HTTPS

USAGE:
    homebody [COMMAND]

COMMANDS:
    serve         Start the Homebody server (default)
    connect       Connect this server to Homebody Cloud for 1-click *.homebody.nexus HTTPS
                    --name <NAME>    Friendly server name (defaults to host name)
                    --port <PORT>    Local Homebody port (defaults to PORT or 8080)
                    --relay <URL>    Override relay URL (defaults to https://homebody.cloud)
    status        Show Homebody Connect URL and tunnel status
    disconnect    Disconnect from Homebody Connect and tear down the tunnel
    help          Print this message"
    );
}

fn main() {
    let command = parse_cli();
    if matches!(command, CliCommand::Help) {
        print_help();
        return;
    }

    if matches!(command, CliCommand::Serve) {
        // stdout, plus the in-memory buffer behind /admin/monitoring
        monitoring::init_tracing();
    }

    // Pull configuration from Bytebury Vault before spawning worker threads so
    // populating process environment variables is single-threaded and sound.
    bytebury::load_vault_env();

    // Fail fast before opening sockets or touching Postgres if ENCRYPTION_KEY
    // is not explicitly configured.
    Encryption::init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to start Tokio runtime");

    match command {
        CliCommand::Serve => runtime.block_on(run_server()),
        CliCommand::Connect { name, port, relay } => {
            if let Err(err) = runtime.block_on(run_connect(name, port, relay)) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        CliCommand::Disconnect => {
            if let Err(err) = runtime.block_on(run_disconnect()) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        CliCommand::Status => {
            if let Err(err) = runtime.block_on(run_status()) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        CliCommand::Help => {}
    }
}

async fn run_connect(
    name: Option<String>,
    port: Option<u16>,
    relay: Option<String>,
) -> Result<(), AppError> {
    let db = Database::init().await;
    if let Some(existing) = connect::load_client(&db).await? {
        println!("Already connected via Homebody Connect:");
        println!("  URL:    {}", existing.dashboard_url);
        println!("  Relay:  {}", existing.relay_url);
        println!("Restarting tunnel container to ensure it is live...");
        connect::restart_client_tunnel(&db).await?;
        println!("Tunnel is running! Open {}", existing.dashboard_url);
        return Ok(());
    }

    let pending =
        connect::start_client_connect(&db, relay.as_deref(), name.as_deref(), port).await?;

    println!("==> Homebody Connect");
    println!("    Code:    {}", pending.user_code);
    println!("    Approve: {}", pending.verification_url);
    println!();
    println!("Open the link above and click 'Approve & Connect'. Waiting...");

    try_open_browser(&pending.verification_url);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = connect::cancel_pending(&db).await;
                println!("\nCancelled.");
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                match connect::poll_client_connect(&db).await? {
                    ClientPollOutcome::Pending(_) => continue,
                    ClientPollOutcome::Connected { config, tunnel_warning } => {
                        println!();
                        println!("Connected!");
                        println!("  Dashboard: {}", config.dashboard_url);
                        println!("  App zone:  *.{}", config.domain);
                        if let Some(warn) = tunnel_warning {
                            eprintln!("  Warning:   {warn}");
                        } else {
                            println!("  Tunnel:    homebody-cloudflared running (zero open router ports)");
                        }
                        return Ok(());
                    }
                    ClientPollOutcome::Expired | ClientPollOutcome::None => {
                        return Err(AppError::BadRequest(
                            "Connect code expired before approval. Run `homebody connect` again."
                                .to_string(),
                        ));
                    }
                }
            }
        }
    }
}

async fn run_disconnect() -> Result<(), AppError> {
    let db = Database::init().await;
    connect::disconnect_client(&db).await?;
    println!("Disconnected from Homebody Connect and stopped homebody-cloudflared.");
    Ok(())
}

async fn run_status() -> Result<(), AppError> {
    let db = Database::init().await;
    let posture = node::inspect_node().await;
    println!("Local bind: http://{}:{}", posture.bind_host, posture.port);
    match connect::load_client(&db).await? {
        Some(cfg) => {
            println!("Homebody Connect: connected");
            println!("  Dashboard:      {}", cfg.dashboard_url);
            println!("  Relay:          {}", cfg.relay_url);
            println!(
                "  Tunnel:         {}",
                if posture.cloudflared.running {
                    "running (homebody-cloudflared)"
                } else {
                    "stopped (run `homebody connect` to restart)"
                }
            );
        }
        None => {
            println!("Homebody Connect: not connected");
            println!("  Run `homebody connect` for 1-click *.homebody.nexus HTTPS.");
        }
    }
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(target_os = "linux")]
    let cmd = "xdg-open";
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let cmd = "";

    if cmd.is_empty() {
        return;
    }
    let _ = std::process::Command::new(cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

async fn run_server() {
    let bind_host = node::configured_bind_host();
    let port = node::configured_port();
    let in_container = std::path::Path::new("/.dockerenv").exists()
        || std::env::var_os("HOMEBODY_CONTAINER").is_some();
    if node::is_wildcard_bind(&bind_host) && !in_container {
        tracing::warn!(
            bind_host = %bind_host,
            "HOMEBODY_BIND is set to a wildcard interface. Keep Homebody bound to 127.0.0.1 and use Homebody Connect or Tailscale Serve for private remote access instead of exposing ports to the internet."
        );
    }
    let address = format!("{bind_host}:{port}");
    let listener = tokio::net::TcpListener::bind(&address).await.unwrap();

    let db = Arc::new(Database::init().await);
    let state = Arc::new(AppState::new(db).await);
    scheduler::start(state.clone());

    let serve_static = Router::new()
        .nest_service("/assets", ServeDir::new("public"))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            assets::cache_control,
        ));

    let pool_for_shutdown = state.db.clone();
    let app = api::routes(state.clone())
        .merge(serve_static)
        .fallback(not_found_handler)
        .layer(axum::middleware::from_fn(csrf::protect))
        .layer(axum::middleware::from_fn(security::headers))
        .layer(axum::middleware::from_fn(origin::capture_request_origin))
        .layer(axum::middleware::from_fn(monitoring::track_requests))
        .with_state(state)
        .layer(CompressionLayer::new())
        .into_make_service_with_connect_info::<SocketAddr>();

    tracing::info!(
        bind_host = %bind_host,
        port = %port,
        "listening on http://{}:{}",
        bind_host,
        port
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Failed to start.");

    tracing::info!("Closing database pool.");
    pool_for_shutdown.close().await;
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received, draining connections.");
}

async fn not_found_handler() -> impl IntoResponse {
    AppError::NotFound("Not Found".to_string()).into_response()
}
