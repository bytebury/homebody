use axum::Router;
use axum::response::IntoResponse;
use homebody::infra::db::Database;
use homebody::infra::encryption::Encryption;
use homebody::infra::{api, assets, bytebury, csrf, monitoring, origin, scheduler, security};
use homebody::{AppError, AppState};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    // stdout, plus the in-memory buffer behind /admin/monitoring
    monitoring::init_tracing();

    // Pull configuration from Bytebury Vault before spawning worker threads so
    // populating process environment variables is single-threaded and sound.
    bytebury::load_vault_env();

    // Fail fast before opening sockets or touching Postgres if ENCRYPTION_KEY
    // is not explicitly configured.
    Encryption::init();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to start Tokio runtime")
        .block_on(run());
}

async fn run() {
    let bind_host = homebody::infra::node::configured_bind_host();
    let port = homebody::infra::node::configured_port();
    if homebody::infra::node::is_wildcard_bind(&bind_host) {
        tracing::warn!(
            bind_host = %bind_host,
            "HOMEBODY_BIND is set to a wildcard interface. Keep Homebody bound to 127.0.0.1 and use Tailscale Serve for private remote access instead of exposing ports to the internet."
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
    let app = api::routes()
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
