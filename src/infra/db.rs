use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

pub type DbPool = PgPool;
pub type SharedDatabase = Arc<DbPool>;
pub type PrimaryKey = i32;

pub struct Database {}

impl Database {
    pub async fn init() -> DbPool {
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");

        // Scale default pool size to host cores (4..=10) so small self-hosted
        // machines (Raspberry Pi / 512MB VPS) don't burn RAM on 25 idle
        // Postgres backends. Operators can still override via env var.
        let default_max = std::thread::available_parallelism()
            .map(|n| (n.get() as u32).clamp(4, 10))
            .unwrap_or(6);
        let max_connections = std::env::var("DATABASE_MAX_CONNECTIONS")
            .ok()
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(default_max);

        let pool_options = sqlx::postgres::PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .idle_timeout(Duration::from_secs(2 * 60))
            .max_lifetime(Duration::from_secs(30 * 60));

        // Retry on startup so cold-boot recovery (when Homebody starts a few
        // seconds before Postgres finishes WAL replay) doesn't crash-loop.
        let mut last_err = None;
        let mut pool = None;
        for attempt in 1..=10u32 {
            match pool_options.clone().connect(&database_url).await {
                Ok(p) => {
                    pool = Some(p);
                    break;
                }
                Err(err) => {
                    let delay_secs = (1u64 << attempt.saturating_sub(1).min(3)).min(5);
                    tracing::warn!(
                        attempt,
                        delay_secs,
                        error = %err,
                        "PostgreSQL not ready yet; retrying connection"
                    );
                    last_err = Some(err);
                    if attempt < 10 {
                        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    }
                }
            }
        }
        let pool = pool.unwrap_or_else(|| {
            panic!(
                "Failed to connect to database after 10 attempts: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".into())
            )
        });

        tracing::info!("PostgreSQL connected successfully.");

        let mut migrator = sqlx::migrate!("./migrations");
        // Allow rolling back to a previous binary without crash-looping on
        // newer additive migrations already recorded in `_sqlx_migrations`.
        migrator.set_ignore_missing(true);
        migrator.run(&pool).await.expect("Failed to run migrations");

        tracing::info!("Database migrations have finished successfully.");

        pool
    }
}
