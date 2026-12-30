use crate::domain::plugin::{Plugin, UpsertPlugin};
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::PluginSourceKind;
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::domain::value_objects::slug::Slug;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::infra::plugins::pixel_logo::LogoResolution;
use crate::prelude::*;

pub struct SubmitPluginInput<'a> {
    pub manifest_toml: &'a str,
    pub source_url: &'a str,
    pub logo_svg: Option<&'a str>,
    pub logo_url: Option<&'a str>,
}

fn validate_plugin_source_url(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("");
    }
    if trimmed.len() > 512 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Plugin source URL must not contain whitespace or control characters.".to_string(),
        ));
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("oci://")) {
        return Err(AppError::BadRequest(
            "Plugin source URL must start with https:// or oci://.".to_string(),
        ));
    }
    Ok(trimmed)
}

pub struct SubmitPluginUseCase {
    db: SharedDatabase,
}

impl SubmitPluginUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        user: &User,
        input: SubmitPluginInput<'_>,
    ) -> Result<(Plugin, LogoResolution)> {
        if !connect::is_relay_enabled() {
            crate::infra::api::ensure_local_host_admin(user)?;
        }
        let require_approval = connect::is_relay_enabled() && !user.is_admin();
        self.submit_internal(user, input, require_approval).await
    }

    pub(crate) async fn submit_internal(
        &self,
        user: &User,
        input: SubmitPluginInput<'_>,
        require_approval: bool,
    ) -> Result<(Plugin, LogoResolution)> {
        let manifest = PluginManifest::parse(input.manifest_toml)?;
        let clean_source_url = validate_plugin_source_url(input.source_url)?;

        if require_approval {
            let pending_count = sqlx::query_scalar!(
                "SELECT COUNT(*) FROM plugins WHERE owner_user_id = $1 AND approval_status = 'pending'",
                user.id
            )
            .fetch_one(self.db.as_ref())
            .await?
            .unwrap_or(0);
            if pending_count >= 10 {
                return Err(AppError::BadRequest(
                    "You already have 10 plugins waiting for review. Wait for review before submitting another."
                        .to_string(),
                ));
            }
        }

        let slug = Slug::parse(&manifest.plugin.slug)?;
        let runtime_image = manifest.runtime.as_ref().map(|r| r.image.as_str());
        if let Some(reason) = Plugin::find_duplicate(
            self.db.as_ref(),
            slug.as_str(),
            &manifest.plugin.name,
            runtime_image,
        )
        .await?
        {
            return Err(AppError::Conflict(reason));
        }

        // Remove any previously rejected row with the same slug so resubmission succeeds cleanly.
        if let Some(prev) = Plugin::find_by_slug_optional(self.db.as_ref(), slug.as_str()).await?
            && prev.is_rejected()
        {
            Plugin::delete(self.db.as_ref(), prev.id).await?;
        }

        let logo = crate::infra::plugins::pixel_logo::resolve_pixel_logo(
            slug.as_str(),
            &manifest.plugin.name,
            &manifest.plugin.description,
            manifest.plugin.category,
            input.logo_svg,
            input.logo_url,
        )
        .await;

        let source_kind = if clean_source_url.starts_with("oci://") {
            PluginSourceKind::Oci
        } else if !clean_source_url.is_empty() {
            PluginSourceKind::Git
        } else {
            PluginSourceKind::Manifest
        };

        let approval_status = if require_approval {
            "pending"
        } else {
            "approved"
        };
        let enabled = !require_approval;

        let plugin = Plugin::create(
            self.db.as_ref(),
            &UpsertPlugin {
                owner_user_id: Some(user.id),
                slug,
                name: manifest.plugin.name,
                version: manifest.plugin.version,
                author: manifest.plugin.author,
                description: manifest.plugin.description,
                category: manifest.plugin.category,
                source_kind,
                source_url: clean_source_url.to_string(),
                icon: manifest.plugin.icon,
                manifest_toml: input.manifest_toml.trim().to_string(),
                is_official: false,
                enabled,
                approval_status: approval_status.to_string(),
                pixel_logo_svg: logo.svg.clone(),
            },
        )
        .await?;

        crate::infra::api::plugins::invalidate_registry_cache();
        info!(
            plugin_id = plugin.id,
            user_id = user.id,
            approval_status,
            logo_source = logo.source,
            "community plugin submitted"
        );
        Ok((plugin, logo))
    }
}
