pub mod audit;
pub mod builtin;
pub mod hooks;
pub mod pixel_logo;

use crate::domain::plugin::Plugin;
use crate::infra::db::DbPool;
use crate::prelude::*;

/// Ensures Homebody's built-in in-house starter plugins are present and up to
/// date in PostgreSQL. Idempotent across restarts.
pub async fn seed_builtin_plugins(db: &DbPool) -> Result<()> {
    for def in builtin::catalog() {
        Plugin::seed_official(db, &def).await?;
    }
    Ok(())
}
