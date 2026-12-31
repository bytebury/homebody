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
    // Homebody Builds is now built directly into every Git service's Settings
    // (and automatic on Homebody Cloud / paired Build Machines), so remove the
    // retired catalog entry to avoid confusion in the Plugin Hub.
    let _ =
        sqlx::query!("DELETE FROM plugins WHERE slug = 'homebody-builds' AND is_official = TRUE")
            .execute(db)
            .await;
    Ok(())
}
