use crate::domain::plugin::{Plugin, UpdateOfficialPlugin};
use crate::domain::user::User;
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct UpdateOfficialPluginInput<'a> {
    pub slug: &'a str,
    pub manifest_toml: &'a str,
    pub source_url: &'a str,
    pub is_security_update: bool,
    pub security_advisory: &'a str,
}

pub struct ManagePluginUseCase {
    db: SharedDatabase,
}

impl ManagePluginUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn toggle(&self, user: &User, plugin_id: PrimaryKey) -> Result<Plugin> {
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        user.ensure_can_write(&plugin)?;
        Plugin::set_enabled(self.db.as_ref(), plugin.id, !plugin.enabled).await?;
        crate::infra::api::plugins::invalidate_registry_cache();
        Plugin::find_by_id(self.db.as_ref(), plugin.id).await
    }

    pub async fn delete(&self, user: &User, plugin_id: PrimaryKey) -> Result<()> {
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        if plugin.is_official {
            return Err(AppError::Forbidden(
                "Official built-in plugins cannot be deleted (you may disable them).".to_string(),
            ));
        }
        user.ensure_can_write(&plugin)?;
        Plugin::delete(self.db.as_ref(), plugin.id).await?;
        crate::infra::api::plugins::invalidate_registry_cache();
        Ok(())
    }

    /// Publishes an official plugin update on the hosted `homebody.cloud` hub.
    /// Strictly limited to actual Homebody admins (`connect::is_relay_enabled() && user.is_admin()`).
    pub async fn update_official(
        &self,
        user: &User,
        input: UpdateOfficialPluginInput<'_>,
    ) -> Result<Plugin> {
        crate::infra::api::ensure_cloud_hub_admin(user)?;
        let plugin = Plugin::find_by_slug(self.db.as_ref(), input.slug).await?;
        if !plugin.is_official {
            return Err(AppError::BadRequest(
                "Only official Homebody plugins can be updated through the official release flow."
                    .to_string(),
            ));
        }

        let manifest = PluginManifest::parse(input.manifest_toml)?;
        if manifest.plugin.slug != plugin.slug.as_str() {
            return Err(AppError::BadRequest(format!(
                "Manifest slug '{}' must stay '{}' when releasing an update.",
                manifest.plugin.slug, plugin.slug
            )));
        }
        let advisory = input.security_advisory.trim();
        if advisory.chars().count() > 500 {
            return Err(AppError::BadRequest(
                "Security advisory must be 500 characters or fewer.".to_string(),
            ));
        }

        let updated = Plugin::admin_update(
            self.db.as_ref(),
            plugin.id,
            &UpdateOfficialPlugin {
                name: manifest.plugin.name,
                version: manifest.plugin.version,
                author: manifest.plugin.author,
                description: manifest.plugin.description,
                category: manifest.plugin.category,
                source_url: input.source_url.trim().to_string(),
                icon: manifest.plugin.icon,
                manifest_toml: input.manifest_toml.trim().to_string(),
                is_security_update: input.is_security_update,
                security_advisory: advisory.to_string(),
            },
        )
        .await?;
        crate::infra::api::plugins::invalidate_registry_cache();
        info!(
            plugin_slug = %updated.slug,
            version = %updated.version,
            is_security_update = updated.is_security_update,
            admin_user_id = user.id,
            "official plugin updated"
        );
        Ok(updated)
    }
}
