use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{PluginCategory, PluginSourceKind};
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Plugin {
    pub id: PrimaryKey,
    pub owner_user_id: Option<PrimaryKey>,
    pub slug: Slug,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub category: PluginCategory,
    pub source_kind: PluginSourceKind,
    pub source_url: String,
    pub icon: String,
    pub manifest_toml: String,
    pub is_official: bool,
    pub enabled: bool,
    pub install_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UpsertPlugin {
    pub owner_user_id: Option<PrimaryKey>,
    pub slug: Slug,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub category: PluginCategory,
    pub source_kind: PluginSourceKind,
    pub source_url: String,
    pub icon: String,
    pub manifest_toml: String,
    pub is_official: bool,
}

impl Plugin {
    pub fn parsed_manifest(&self) -> Result<PluginManifest> {
        PluginManifest::parse(&self.manifest_toml)
    }

    pub fn hook_count(&self) -> usize {
        self.parsed_manifest().map(|m| m.hooks.len()).unwrap_or(0)
    }

    pub fn export_count(&self) -> usize {
        self.parsed_manifest().map(|m| m.exports.len()).unwrap_or(0)
    }

    pub fn runtime_image(&self) -> String {
        self.parsed_manifest()
            .ok()
            .and_then(|m| m.runtime.map(|r| r.image))
            .unwrap_or_else(|| "hooks-only".to_string())
    }

    pub async fn list_all<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count, created_at, updated_at
              FROM plugins
             ORDER BY is_official DESC, install_count DESC, name ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn list_enabled<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count, created_at, updated_at
              FROM plugins
             WHERE enabled = TRUE
             ORDER BY is_official DESC, install_count DESC, name ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn find_by_slug<'e, E>(exec: E, slug: &str) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count, created_at, updated_at
              FROM plugins
             WHERE slug = $1
            "#,
            slug
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count, created_at, updated_at
              FROM plugins
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn create<'e, E>(exec: E, req: &UpsertPlugin) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Plugin,
            r#"
            INSERT INTO plugins (
                owner_user_id, slug, name, version, author, description,
                category, source_kind, source_url, icon, manifest_toml, is_official
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id, owner_user_id,
                      slug as "slug: Slug",
                      name, version, author, description,
                      category as "category: PluginCategory",
                      source_kind as "source_kind: PluginSourceKind",
                      source_url, icon, manifest_toml,
                      is_official, enabled, install_count, created_at, updated_at
            "#,
            req.owner_user_id,
            req.slug.as_str(),
            req.name,
            req.version,
            req.author,
            req.description,
            req.category.as_str(),
            req.source_kind.as_str(),
            req.source_url,
            req.icon,
            req.manifest_toml,
            req.is_official,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn seed_official<'e, E>(exec: E, req: &UpsertPlugin) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            r#"
            INSERT INTO plugins (
                owner_user_id, slug, name, version, author, description,
                category, source_kind, source_url, icon, manifest_toml, is_official
            )
            VALUES (NULL, $1, $2, $3, $4, $5, $6, 'builtin', $7, $8, $9, TRUE)
            ON CONFLICT (slug) DO UPDATE SET
                name = EXCLUDED.name,
                version = EXCLUDED.version,
                description = EXCLUDED.description,
                category = EXCLUDED.category,
                icon = EXCLUDED.icon,
                manifest_toml = EXCLUDED.manifest_toml
            WHERE plugins.is_official = TRUE
            "#,
            req.slug.as_str(),
            req.name,
            req.version,
            req.author,
            req.description,
            req.category.as_str(),
            req.source_url,
            req.icon,
            req.manifest_toml,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn increment_installs<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE plugins SET install_count = install_count + 1 WHERE id = $1",
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn set_enabled<'e, E>(exec: E, id: PrimaryKey, enabled: bool) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("UPDATE plugins SET enabled = $1 WHERE id = $2", enabled, id)
            .execute(exec)
            .await?;
        Ok(())
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM plugins WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }
}

impl Access<Plugin> for User {
    fn can_read(&self, _entity: &Plugin) -> bool {
        true
    }

    fn can_write(&self, entity: &Plugin) -> bool {
        if self.is_admin() {
            return true;
        }
        !entity.is_official && entity.owner_user_id == Some(self.id)
    }
}
