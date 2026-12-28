use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{PluginCategory, PluginSourceKind};
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;
use sqlx::PgPool;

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
    pub is_security_update: bool,
    pub security_advisory: String,
    pub registry_updated_at: DateTime<Utc>,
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

#[derive(Debug, Clone)]
pub struct UpdateOfficialPlugin {
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub category: PluginCategory,
    pub source_url: String,
    pub icon: String,
    pub manifest_toml: String,
    pub is_security_update: bool,
    pub security_advisory: String,
}

/// Public JSON entry exposed by `homebody.cloud` at `GET /api/plugins/registry`
/// so self-hosted Homebody instances can pull official updates & CVE advisories
/// without needing an account or API key.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegistryPluginEntry {
    pub slug: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub category: PluginCategory,
    pub source_url: String,
    pub icon: String,
    pub manifest_toml: String,
    pub runtime_image: String,
    pub is_security_update: bool,
    pub security_advisory: String,
    pub updated_at: DateTime<Utc>,
}

/// Compares dotted semantic versions (`17.4.1` > `17.2.0`, `17.10.0` > `17.2.0`).
/// Leading `v`/`V` prefixes and `-prerelease` suffixes are tolerated cleanly.
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    let cand = candidate.trim().trim_start_matches(['v', 'V']);
    let curr = current.trim().trim_start_matches(['v', 'V']);
    if cand.is_empty() || cand == curr {
        return false;
    }
    if curr.is_empty() {
        return true;
    }

    let parse_nums = |s: &str| -> Option<Vec<u64>> {
        let core = s.split(['-', '+']).next().unwrap_or(s);
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() {
            return None;
        }
        parts.into_iter().map(|p| p.parse::<u64>().ok()).collect()
    };

    if let (Some(a), Some(b)) = (parse_nums(cand), parse_nums(curr)) {
        let max_len = a.len().max(b.len());
        for i in 0..max_len {
            let av = a.get(i).copied().unwrap_or(0);
            let bv = b.get(i).copied().unwrap_or(0);
            if av != bv {
                return av > bv;
            }
        }
        // Numeric core equal: stable release (no `-`) is newer than pre-release (`-rc1`)
        let a_pre = cand.contains('-');
        let b_pre = curr.contains('-');
        if a_pre != b_pre {
            return !a_pre;
        }
        return cand > curr;
    }

    cand != curr && cand > curr
}

#[derive(Clone)]
struct CachedManifestSummary {
    runtime_image: String,
    hook_count: usize,
    export_count: usize,
}

static MANIFEST_SUMMARY_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, CachedManifestSummary>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

impl Plugin {
    pub fn parsed_manifest(&self) -> Result<PluginManifest> {
        PluginManifest::parse(&self.manifest_toml)
    }

    fn manifest_summary(&self) -> CachedManifestSummary {
        {
            let guard = MANIFEST_SUMMARY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&self.manifest_toml) {
                return cached.clone();
            }
        }
        let summary = match self.parsed_manifest() {
            Ok(m) => CachedManifestSummary {
                runtime_image: m
                    .runtime
                    .map(|r| r.image)
                    .unwrap_or_else(|| "hooks-only".to_string()),
                hook_count: m.hooks.len(),
                export_count: m.exports.len(),
            },
            Err(_) => CachedManifestSummary {
                runtime_image: "hooks-only".to_string(),
                hook_count: 0,
                export_count: 0,
            },
        };
        let mut guard = MANIFEST_SUMMARY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(self.manifest_toml.clone(), summary.clone());
        summary
    }

    pub fn hook_count(&self) -> usize {
        self.manifest_summary().hook_count
    }

    pub fn export_count(&self) -> usize {
        self.manifest_summary().export_count
    }

    pub fn runtime_image(&self) -> String {
        self.manifest_summary().runtime_image
    }

    pub fn to_registry_entry(&self) -> RegistryPluginEntry {
        RegistryPluginEntry {
            slug: self.slug.to_string(),
            name: self.name.clone(),
            version: self.version.clone(),
            author: self.author.clone(),
            description: self.description.clone(),
            category: self.category,
            source_url: self.source_url.clone(),
            icon: self.icon.clone(),
            manifest_toml: self.manifest_toml.clone(),
            runtime_image: self.runtime_image(),
            is_security_update: self.is_security_update,
            security_advisory: self.security_advisory.clone(),
            updated_at: self.registry_updated_at,
        }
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
              FROM plugins
             WHERE enabled = TRUE
             ORDER BY is_official DESC, install_count DESC, name ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn list_official_enabled<'e, E>(exec: E) -> Result<Vec<Self>>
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
              FROM plugins
             WHERE is_official = TRUE AND enabled = TRUE
             ORDER BY slug ASC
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
              FROM plugins
             WHERE slug = $1
            "#,
            slug
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn find_by_slug_optional<'e, E>(exec: E, slug: &str) -> Result<Option<Self>>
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
              FROM plugins
             WHERE slug = $1
            "#,
            slug
        )
        .fetch_optional(exec)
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
                   is_official, enabled, install_count,
                   is_security_update, security_advisory, registry_updated_at,
                   created_at, updated_at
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
                      is_official, enabled, install_count,
                      is_security_update, security_advisory, registry_updated_at,
                      created_at, updated_at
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

    /// Seeds a built-in official plugin without ever downgrading a newer
    /// version published by `homebody.cloud` admins or synced from the registry.
    pub async fn seed_official(db: &PgPool, req: &UpsertPlugin) -> Result<()> {
        if let Some(existing) = Self::find_by_slug_optional(db, req.slug.as_str()).await? {
            if existing.is_official && is_newer_version(&req.version, &existing.version) {
                sqlx::query!(
                    r#"
                    UPDATE plugins
                       SET name = $1,
                           version = $2,
                           description = $3,
                           category = $4,
                           icon = $5,
                           manifest_toml = $6,
                           registry_updated_at = NOW()
                     WHERE id = $7 AND is_official = TRUE
                    "#,
                    req.name,
                    req.version,
                    req.description,
                    req.category.as_str(),
                    req.icon,
                    req.manifest_toml,
                    existing.id,
                )
                .execute(db)
                .await?;
            }
            return Ok(());
        }

        sqlx::query!(
            r#"
            INSERT INTO plugins (
                owner_user_id, slug, name, version, author, description,
                category, source_kind, source_url, icon, manifest_toml, is_official
            )
            VALUES (NULL, $1, $2, $3, $4, $5, $6, 'builtin', $7, $8, $9, TRUE)
            ON CONFLICT (slug) DO NOTHING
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
        .execute(db)
        .await?;
        Ok(())
    }

    /// Updates an official plugin from the `homebody.cloud` admin release UI.
    pub async fn admin_update<'e, E>(
        exec: E,
        id: PrimaryKey,
        req: &UpdateOfficialPlugin,
    ) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Plugin,
            r#"
            UPDATE plugins
               SET name = $1,
                   version = $2,
                   author = $3,
                   description = $4,
                   category = $5,
                   source_url = $6,
                   icon = $7,
                   manifest_toml = $8,
                   is_security_update = $9,
                   security_advisory = $10,
                   registry_updated_at = NOW()
             WHERE id = $11 AND is_official = TRUE
            RETURNING id, owner_user_id,
                      slug as "slug: Slug",
                      name, version, author, description,
                      category as "category: PluginCategory",
                      source_kind as "source_kind: PluginSourceKind",
                      source_url, icon, manifest_toml,
                      is_official, enabled, install_count,
                      is_security_update, security_advisory, registry_updated_at,
                      created_at, updated_at
            "#,
            req.name,
            req.version,
            req.author,
            req.description,
            req.category.as_str(),
            req.source_url,
            req.icon,
            req.manifest_toml,
            req.is_security_update,
            req.security_advisory,
            id,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    /// Applies an official plugin entry fetched from `homebody.cloud/api/plugins/registry`.
    /// Returns `Ok(true)` if the local catalog was inserted or updated.
    pub async fn sync_from_registry(db: &PgPool, entry: &RegistryPluginEntry) -> Result<bool> {
        let slug = Slug::parse(&entry.slug)?;
        let manifest = PluginManifest::parse(&entry.manifest_toml)?;
        if manifest.plugin.slug != slug.as_str() {
            return Err(AppError::BadRequest(format!(
                "Registry manifest slug '{}' does not match entry slug '{}'.",
                manifest.plugin.slug, slug
            )));
        }

        let advisory = entry.security_advisory.trim();
        let manifest_trimmed = entry.manifest_toml.trim();

        match Self::find_by_slug_optional(db, slug.as_str()).await? {
            None => {
                sqlx::query!(
                    r#"
                    INSERT INTO plugins (
                        owner_user_id, slug, name, version, author, description,
                        category, source_kind, source_url, icon, manifest_toml,
                        is_official, is_security_update, security_advisory, registry_updated_at
                    )
                    VALUES (NULL, $1, $2, $3, $4, $5, $6, 'builtin', $7, $8, $9, TRUE, $10, $11, $12)
                    ON CONFLICT (slug) DO NOTHING
                    "#,
                    slug.as_str(),
                    manifest.plugin.name,
                    manifest.plugin.version,
                    manifest.plugin.author,
                    manifest.plugin.description,
                    manifest.plugin.category.as_str(),
                    entry.source_url.trim(),
                    manifest.plugin.icon,
                    manifest_trimmed,
                    entry.is_security_update,
                    advisory,
                    entry.updated_at,
                )
                .execute(db)
                .await?;
                Ok(true)
            }
            Some(existing) => {
                if !existing.is_official {
                    return Ok(false);
                }
                if is_newer_version(&existing.version, &manifest.plugin.version) {
                    return Ok(false);
                }
                let changed = is_newer_version(&manifest.plugin.version, &existing.version)
                    || existing.manifest_toml.trim() != manifest_trimmed
                    || existing.is_security_update != entry.is_security_update
                    || existing.security_advisory.trim() != advisory
                    || existing.description.trim() != manifest.plugin.description.trim();
                if !changed {
                    return Ok(false);
                }
                sqlx::query!(
                    r#"
                    UPDATE plugins
                       SET name = $1,
                           version = $2,
                           author = $3,
                           description = $4,
                           category = $5,
                           source_url = $6,
                           icon = $7,
                           manifest_toml = $8,
                           is_security_update = $9,
                           security_advisory = $10,
                           registry_updated_at = $11
                     WHERE id = $12 AND is_official = TRUE
                    "#,
                    manifest.plugin.name,
                    manifest.plugin.version,
                    manifest.plugin.author,
                    manifest.plugin.description,
                    manifest.plugin.category.as_str(),
                    entry.source_url.trim(),
                    manifest.plugin.icon,
                    manifest_trimmed,
                    entry.is_security_update,
                    advisory,
                    entry.updated_at,
                    existing.id,
                )
                .execute(db)
                .await?;
                Ok(true)
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("17.4.1", "17.2.0"));
        assert!(is_newer_version("17.10.0", "17.2.0"));
        assert!(is_newer_version("v18.0.0", "17.9.9"));
        assert!(is_newer_version("1.2.3", "1.2.3-rc1"));
        assert!(!is_newer_version("17.2.0", "17.2.0"));
        assert!(!is_newer_version("17.2.0", "17.4.1"));
        assert!(!is_newer_version("", "17.2.0"));
        assert!(is_newer_version("17.2.0", ""));
    }
}
