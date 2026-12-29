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

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .idle_timeout(Duration::from_secs(2 * 60))
            .max_lifetime(Duration::from_secs(30 * 60))
            .connect(&database_url)
            .await
            .expect("Failed to connect to database.");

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
