use crate::domain::plugin::Plugin;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct ReviewPluginUseCase {
    db: SharedDatabase,
}

impl ReviewPluginUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn approve(
        &self,
        admin: &User,
        plugin_id: PrimaryKey,
        notes: &str,
    ) -> Result<Plugin> {
        if !admin.is_admin() {
            return Err(AppError::Forbidden(
                "Only administrators can approve plugins.".to_string(),
            ));
        }
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        let updated = Plugin::set_approval(
            self.db.as_ref(),
            plugin.id,
            "approved",
            true,
            admin.id,
            notes,
        )
        .await?;
        crate::infra::api::plugins::invalidate_registry_cache();
        info!(
            plugin_id = updated.id,
            admin_id = admin.id,
            "plugin approved"
        );
        Ok(updated)
    }

    pub async fn reject(&self, admin: &User, plugin_id: PrimaryKey, notes: &str) -> Result<Plugin> {
        if !admin.is_admin() {
            return Err(AppError::Forbidden(
                "Only administrators can reject plugins.".to_string(),
            ));
        }
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        if plugin.is_official {
            return Err(AppError::Forbidden(
                "Official built-in plugins cannot be rejected.".to_string(),
            ));
        }
        let reason = if notes.trim().is_empty() {
            "Rejected during admin audit."
        } else {
            notes.trim()
        };
        let updated = Plugin::set_approval(
            self.db.as_ref(),
            plugin.id,
            "rejected",
            false,
            admin.id,
            reason,
        )
        .await?;
        crate::infra::api::plugins::invalidate_registry_cache();
        info!(
            plugin_id = updated.id,
            admin_id = admin.id,
            "plugin rejected"
        );
        Ok(updated)
    }
}
