use axum::Router;
use axum::response::IntoResponse;
use homebody_server::infra::connect;
use homebody_server::infra::db::Database;
use homebody_server::infra::encryption::Encryption;
use homebody_server::infra::{
    alerts, api, app_proxy, assets, bytebury, csrf, error_page, monitoring, node, origin,
    scheduler, security, self_update, theme,
};
use homebody_server::{AppError, AppState};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::CompressionLevel;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

enum CliCommand {
    Serve,
    BuilderWorker,
    NodeAgent,
    SelfUpdateContainer {
        old_container_id: String,
        image: String,
    },
    Connect {
        name: Option<String>,
        port: Option<u16>,
        relay: Option<String>,
    },
    Link,
    Disconnect,
    Status,
    Help,
}

fn parse_cli() -> CliCommand {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => CliCommand::Serve,
        Some("builder-worker") => CliCommand::BuilderWorker,
        Some("node-agent") => CliCommand::NodeAgent,
        Some("self-update-container") if args.len() >= 3 => CliCommand::SelfUpdateContainer {
            old_container_id: args[1].clone(),
            image: args[2].clone(),
        },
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
        Some("link") => CliCommand::Link,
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
    serve           Start the Homebody server (default)
    builder-worker  Run this machine as a paired Homebody Builds worker (needs HOMEBODY_SERVER_URL & HOMEBODY_BUILD_TOKEN)
    node-agent      Run this machine as a paired regional Homebody Fleet Node (needs HOMEBODY_SERVER_URL & HOMEBODY_NODE_TOKEN)
    connect         Connect this server to Homebody Cloud for 1-click *.homebody.nexus HTTPS
                    --name <NAME>    Friendly server name (defaults to host name)
                    --port <PORT>    Local Homebody port (defaults to PORT or 8080)
                    --relay <URL>    Override relay URL (defaults to https://homebody.cloud)
    link          Print a fresh 1-click homebody.cloud Link & Sign In URL (for headless servers)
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

    if let CliCommand::SelfUpdateContainer {
        old_container_id,
        image,
    } = command
    {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to start Tokio runtime");
        if let Err(err) = runtime.block_on(
            homebody_server::infra::docker::run_self_update_container(&old_container_id, &image),
        ) {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
        return;
    }

    if matches!(command, CliCommand::BuilderWorker) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to start Tokio runtime");
        if let Err(err) = runtime.block_on(homebody_server::infra::build_worker::run_worker_cli()) {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
        return;
    }

    if matches!(command, CliCommand::NodeAgent) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to start Tokio runtime");
        if let Err(err) = runtime.block_on(homebody_server::infra::fleet::run_node_agent_cli()) {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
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

    // Cap worker threads (default 2..=4, overridable via HOMEBODY_WORKERS) and
    // trim thread stacks to 1 MiB so multi-core hosts don't waste RAM on dozens
    // of idle worker stacks and allocator arenas.
    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    let worker_threads = std::env::var("HOMEBODY_WORKERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_workers);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(16)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
        .expect("Failed to start Tokio runtime");

    match command {
        CliCommand::Serve => runtime.block_on(run_server()),
        CliCommand::BuilderWorker
        | CliCommand::NodeAgent
        | CliCommand::SelfUpdateContainer { .. } => unreachable!(),
        CliCommand::Connect { name, port, relay } => {
            if let Err(err) = runtime.block_on(run_connect(name, port, relay)) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        CliCommand::Link => {
            if let Err(err) = runtime.block_on(run_link()) {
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
    let mut existing = connect::load_client(&db).await?;
    if existing.is_some() {
        let _ = connect::sync_client_link_status(&db).await;
        existing = connect::load_client(&db).await?;
    }

    if let Some(existing) = existing {
        println!("Already connected via Homebody Connect:");
        println!("  Dashboard: {}", existing.dashboard_url);
        let _ = connect::restart_client_tunnel(&db).await;
        if existing.is_linked_to_cloud() {
            println!(
                "  Linked:    yes (open from {}/connect)",
                existing.relay_url
            );
        } else if let Ok(claim) = connect::start_client_link(&db).await {
            println!();
            println!("  Link & Sign In (valid 10m):");
            println!(
                "    Open:  {}/link",
                existing.relay_url.trim_end_matches('/')
            );
            println!("    Code:  {}", claim.claim_code);
            println!("    URL:   {}", claim.claim_url);
        }
        return Ok(());
    }

    println!("==> Connecting to Homebody Connect...");
    let (config, tunnel_warning) =
        connect::instant_client_connect(&db, relay.as_deref(), name.as_deref(), port).await?;

    println!();
    println!("Connected!");
    println!("  Dashboard: {}", config.dashboard_url);
    println!("  App zone:  *.{}", config.domain);
    if let Some(warn) = tunnel_warning {
        eprintln!("  Warning:   {warn}");
    } else {
        println!("  Tunnel:    homebody-cloudflared running (zero open router ports)");
    }

    match connect::start_client_link(&db).await {
        Ok(claim) => {
            println!();
            println!("  Link & Sign In (valid 10m):");
            println!("    Open:  {}/link", config.relay_url.trim_end_matches('/'));
            println!("    Code:  {}", claim.claim_code);
            println!("    URL:   {}", claim.claim_url);
        }
        Err(err) => {
            eprintln!("  Note: could not generate link URL ({err})");
        }
    }
    Ok(())
}

async fn run_link() -> Result<(), AppError> {
    let db = Database::init().await;
    let Some(cfg) = connect::load_client(&db).await? else {
        return Err(AppError::BadRequest(
            "Not connected yet. Run `homebody connect` first.".to_string(),
        ));
    };
    let claim = connect::start_client_link(&db).await?;
    println!("Dashboard: {}", cfg.dashboard_url);
    println!("Link & Sign In (valid 10m):");
    println!("  Open:  {}/link", cfg.relay_url.trim_end_matches('/'));
    println!("  Code:  {}", claim.claim_code);
    println!("  URL:   {}", claim.claim_url);
    Ok(())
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

    let db = Arc::new(Database::init().await);
    homebody_server::infra::capabilities::hydrate_from_db(db.as_ref()).await;
    let boot_caps = homebody_server::infra::capabilities::current();
    tracing::info!(
        cloud_hub = connect::is_relay_enabled(),
        cloud_compute = boot_caps.cloud_compute_enabled,
        "resolved Homebody runtime mode"
    );
    let state = Arc::new(AppState::new(db).await);
    homebody_server::infra::build_worker::cleanup_stale_artifact_dirs();
    homebody_server::infra::backups::recover_interrupted_backups(state.db.as_ref()).await;
    homebody_server::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(
        state.db.as_ref(),
    )
    .await;
    scheduler::start(state.clone());
    homebody_server::infra::edge_tunnel::hydrate_routes_from_db(state.db.as_ref()).await;
    homebody_server::infra::edge_tunnel::start_connect_client_supervisor(state.db.clone());
    app_proxy::start_tunnel_watchdog(state.db.clone());
    connect::spawn_edge_error_worker_sync();
    alerts::start_performance_monitor(state.db.clone());
    homebody_server::infra::status_monitor::start(state.db.clone());
    homebody_server::infra::load_balancer::start_health_prober(state.db.clone());
    homebody_server::infra::cron_runner::start_scheduler(state.db.clone());
    homebody_server::infra::usage_meter::start(state.db.clone());
    homebody_server::infra::failover::start_home_sync_loop(state.db.clone());
    homebody_server::infra::failover::start_cloud_watchdog(state.db.clone());
    self_update::start_checker();
    homebody_server::infra::project_metrics::warm_caches();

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
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            error_page::render,
        ))
        .layer(axum::middleware::from_fn(security::headers))
        .layer(axum::middleware::from_fn(origin::capture_request_origin))
        .layer(axum::middleware::from_fn(theme::capture_request_theme))
        .layer(axum::middleware::from_fn(monitoring::track_requests))
        .with_state(state)
        .layer(CompressionLayer::new().quality(CompressionLevel::Fastest))
        .layer(axum::middleware::from_fn(app_proxy::middleware))
        .into_make_service_with_connect_info::<SocketAddr>();

    // Bind the TCP listener only after Postgres migrations, encryption sweeps,
    // plugin/template seeding, and proxy hydration have finished so health
    // probes and upstream proxies never see an open port before axum is ready.
    let listener = tokio::net::TcpListener::bind(&address).await.unwrap();

    tracing::info!(
        bind_host = %bind_host,
        port = %port,
        "listening on http://{}:{}",
        bind_host,
        port
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(pool_for_shutdown.clone()))
        .await
        .expect("Failed to start.");

    tracing::info!("Closing database pool.");
    pool_for_shutdown.close().await;
}

async fn shutdown_signal(db: Arc<sqlx::PgPool>) {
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

    tracing::info!("Shutdown signal received; marking unready and draining connections.");
    api::core::mark_shutting_down();
    // Flush a final Homebody Insurance standby DB snapshot on self-hosted boxes
    // (bounded to 8s) while load balancers drain connections.
    tokio::join!(
        tokio::time::sleep(std::time::Duration::from_secs(3)),
        homebody_server::infra::failover::flush_failover_snapshots_on_shutdown(db.as_ref()),
    );
}

async fn not_found_handler() -> impl IntoResponse {
    AppError::NotFound("Not Found".to_string()).into_response()
}
