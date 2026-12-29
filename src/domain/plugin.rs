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
    pub approval_status: String,
    pub review_notes: String,
    pub reviewed_by_user_id: Option<PrimaryKey>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub pixel_logo_svg: String,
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
    pub enabled: bool,
    pub approval_status: String,
    pub pixel_logo_svg: String,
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
    deprecated: bool,
    deprecated_by: String,
}

static MANIFEST_SUMMARY_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(PrimaryKey, i64), CachedManifestSummary>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

impl Plugin {
    pub fn is_approved(&self) -> bool {
        self.approval_status == "approved"
    }

    pub fn is_pending(&self) -> bool {
        self.approval_status == "pending"
    }

    pub fn is_rejected(&self) -> bool {
        self.approval_status == "rejected"
    }

    pub fn has_custom_pixel_logo(&self) -> bool {
        !self.pixel_logo_svg.trim().is_empty()
    }

    pub fn audit_report(&self) -> crate::infra::plugins::audit::PluginAuditReport {
        match self.parsed_manifest() {
            Ok(m) => crate::infra::plugins::audit::audit_plugin_manifest(
                &m,
                &self.source_url,
                self.has_custom_pixel_logo() || self.is_official,
            ),
            Err(err) => crate::infra::plugins::audit::PluginAuditReport {
                passed: 0,
                warnings: 0,
                failures: 1,
                summary: "0 pass, 0 warn, 1 fail".to_string(),
                checks: vec![crate::infra::plugins::audit::AuditCheck {
                    id: "manifest",
                    status: crate::infra::plugins::audit::AuditSeverity::Fail,
                    message: err.to_string(),
                }],
            },
        }
    }

    pub fn parsed_manifest(&self) -> Result<PluginManifest> {
        PluginManifest::parse(&self.manifest_toml)
    }

    fn manifest_summary(&self) -> CachedManifestSummary {
        let cache_key = (self.id, self.updated_at.timestamp_micros());
        {
            let guard = MANIFEST_SUMMARY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&cache_key) {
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
                deprecated: m.plugin.deprecated,
                deprecated_by: m.plugin.deprecated_by,
            },
            Err(_) => CachedManifestSummary {
                runtime_image: "hooks-only".to_string(),
                hook_count: 0,
                export_count: 0,
                deprecated: false,
                deprecated_by: String::new(),
            },
        };
        let mut guard = MANIFEST_SUMMARY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(cache_key, summary.clone());
        summary
    }

    pub async fn find_by_ids<'e, E>(exec: E, ids: &[PrimaryKey]) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at,
                   pixel_logo_svg,
                   registry_updated_at,
                   created_at, updated_at
              FROM plugins
             WHERE id = ANY($1)
            "#,
            ids
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn find_slugs_by_ids<'e, E>(
        exec: E,
        ids: &[PrimaryKey],
    ) -> Result<std::collections::HashMap<PrimaryKey, String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows = sqlx::query!("SELECT id, slug FROM plugins WHERE id = ANY($1)", ids)
            .fetch_all(exec)
            .await?;
        Ok(rows.into_iter().map(|r| (r.id, r.slug)).collect())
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

    pub fn is_deprecated(&self) -> bool {
        self.manifest_summary().deprecated
    }

    pub fn deprecated_by(&self) -> Option<String> {
        let slug = self.manifest_summary().deprecated_by;
        if slug.trim().is_empty() {
            None
        } else {
            Some(slug)
        }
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
        let mut rows = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count,
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
              FROM plugins
             ORDER BY is_official DESC, install_count DESC, name ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        rows.sort_by_key(|p| p.is_deprecated());
        Ok(rows)
    }

    pub async fn list_enabled<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let mut rows = sqlx::query_as!(
            Plugin,
            r#"
            SELECT id, owner_user_id,
                   slug as "slug: Slug",
                   name, version, author, description,
                   category as "category: PluginCategory",
                   source_kind as "source_kind: PluginSourceKind",
                   source_url, icon, manifest_toml,
                   is_official, enabled, install_count,
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
              FROM plugins
             WHERE enabled = TRUE
               AND approval_status = 'approved'
             ORDER BY is_official DESC, install_count DESC, name ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        rows.sort_by_key(|p| p.is_deprecated());
        Ok(rows)
    }

    pub async fn list_pending<'e, E>(exec: E) -> Result<Vec<Self>>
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
              FROM plugins
             WHERE approval_status = 'pending'
             ORDER BY created_at ASC, id ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    /// Checks whether a candidate plugin duplicates an existing approved or
    /// pending plugin by slug, normalized name, or container image repository.
    /// Returns `Some(reason)` explaining why the submission is rejected.
    pub async fn find_duplicate(
        db: &PgPool,
        slug: &str,
        name: &str,
        runtime_image: Option<&str>,
    ) -> Result<Option<String>> {
        let existing = Self::list_all(db).await?;
        let cand_slug = slug.trim().to_ascii_lowercase();
        let cand_name = name.trim().to_ascii_lowercase();
        let cand_repo = runtime_image
            .map(crate::infra::plugins::audit::normalize_image_repo)
            .filter(|r| !r.is_empty());

        for p in existing {
            if p.is_rejected() {
                continue;
            }
            if p.slug.as_str().eq_ignore_ascii_case(&cand_slug) {
                return Ok(Some(format!(
                    "Rejected: a plugin with slug '{}' ({} v{}, status: {}) already exists.",
                    p.slug, p.name, p.version, p.approval_status
                )));
            }
            if p.name.trim().eq_ignore_ascii_case(&cand_name) {
                return Ok(Some(format!(
                    "Rejected: a plugin named '{}' (slug: '{}', status: {}) already exists.",
                    p.name, p.slug, p.approval_status
                )));
            }
            if !p.is_deprecated()
                && let Some(ref repo) = cand_repo
            {
                let existing_img = p.runtime_image();
                if existing_img != "hooks-only"
                    && !existing_img.starts_with("builtin:")
                    && crate::infra::plugins::audit::normalize_image_repo(&existing_img) == *repo
                {
                    return Ok(Some(format!(
                        "Rejected: existing plugin '{}' (slug: '{}', status: {}) already provides container image '{}'.",
                        p.name, p.slug, p.approval_status, repo
                    )));
                }
            }
        }
        Ok(None)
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
              FROM plugins
             WHERE is_official = TRUE AND enabled = TRUE AND approval_status = 'approved'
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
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
                   is_security_update, security_advisory,
                   approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                   registry_updated_at, created_at, updated_at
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
                category, source_kind, source_url, icon, manifest_toml,
                is_official, enabled, approval_status, pixel_logo_svg
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            RETURNING id, owner_user_id,
                      slug as "slug: Slug",
                      name, version, author, description,
                      category as "category: PluginCategory",
                      source_kind as "source_kind: PluginSourceKind",
                      source_url, icon, manifest_toml,
                      is_official, enabled, install_count,
                      is_security_update, security_advisory,
                      approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                      registry_updated_at, created_at, updated_at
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
            req.enabled,
            req.approval_status,
            req.pixel_logo_svg,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn set_approval<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: &str,
        enabled: bool,
        reviewer_user_id: PrimaryKey,
        notes: &str,
    ) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Plugin,
            r#"
            UPDATE plugins
               SET approval_status = $1,
                   enabled = $2,
                   reviewed_by_user_id = $3,
                   review_notes = $4,
                   reviewed_at = NOW(),
                   updated_at = NOW()
             WHERE id = $5
            RETURNING id, owner_user_id,
                      slug as "slug: Slug",
                      name, version, author, description,
                      category as "category: PluginCategory",
                      source_kind as "source_kind: PluginSourceKind",
                      source_url, icon, manifest_toml,
                      is_official, enabled, install_count,
                      is_security_update, security_advisory,
                      approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                      registry_updated_at, created_at, updated_at
            "#,
            status,
            enabled,
            reviewer_user_id,
            notes.trim(),
            id,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    /// Seeds a built-in official plugin without ever downgrading a newer
    /// version published by `homebody.cloud` admins or synced from the registry.
    pub async fn seed_official(db: &PgPool, req: &UpsertPlugin) -> Result<()> {
        if let Some(existing) = Self::find_by_slug_optional(db, req.slug.as_str()).await? {
            let same_version_builtin_changed = existing.source_kind == PluginSourceKind::Builtin
                && existing.version == req.version
                && (existing.manifest_toml != req.manifest_toml
                    || existing.description != req.description
                    || existing.name != req.name);
            if existing.is_official
                && (is_newer_version(&req.version, &existing.version)
                    || same_version_builtin_changed)
            {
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
                      is_security_update, security_advisory,
                      approval_status, review_notes, reviewed_by_user_id, reviewed_at, pixel_logo_svg,
                      registry_updated_at, created_at, updated_at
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
                let newer_version = is_newer_version(&manifest.plugin.version, &existing.version);
                if !newer_version && entry.updated_at <= existing.registry_updated_at {
                    return Ok(false);
                }
                let changed = newer_version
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
