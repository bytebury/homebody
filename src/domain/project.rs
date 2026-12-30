use crate::domain::Access;
use crate::domain::team::Team;
use crate::domain::user::User;
use crate::domain::value_objects::slug::Slug;
use crate::infra::encryption;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// Maximum custom project logo upload size (2 MiB).
pub const MAX_PROJECT_LOGO_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct LogoChoice {
    pub slug: &'static str,
    pub label: &'static str,
}

pub const PROJECT_LOGOS: [LogoChoice; 12] = [
    LogoChoice {
        slug: "rocket",
        label: "Rocket",
    },
    LogoChoice {
        slug: "terminal",
        label: "Terminal",
    },
    LogoChoice {
        slug: "globe",
        label: "Globe",
    },
    LogoChoice {
        slug: "bolt",
        label: "Bolt",
    },
    LogoChoice {
        slug: "cube",
        label: "Cube",
    },
    LogoChoice {
        slug: "database",
        label: "Database",
    },
    LogoChoice {
        slug: "cloud",
        label: "Cloud",
    },
    LogoChoice {
        slug: "shield",
        label: "Shield",
    },
    LogoChoice {
        slug: "gamepad",
        label: "Arcade",
    },
    LogoChoice {
        slug: "heart",
        label: "Heart",
    },
    LogoChoice {
        slug: "spark",
        label: "Spark",
    },
    LogoChoice {
        slug: "coffee",
        label: "Coffee",
    },
];

pub fn normalize_logo(raw: &str, default: &'static str) -> &'static str {
    let trimmed = raw.trim().to_ascii_lowercase();
    PROJECT_LOGOS
        .iter()
        .find(|choice| choice.slug == trimmed)
        .map(|choice| choice.slug)
        .unwrap_or(default)
}

/// Preserves a valid `custom:<hex>` logo marker on project updates; otherwise
/// falls back to the preset icon allowlist.
pub fn normalize_logo_preserving_custom(raw: &str, default: &'static str) -> String {
    let trimmed = raw.trim();
    if let Some(hash) = trimmed.strip_prefix("custom:")
        && !hash.is_empty()
        && hash.len() <= 32
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return format!("custom:{}", hash.to_ascii_lowercase());
    }
    normalize_logo(trimmed, default).to_string()
}

/// Validates raster image magic bytes for custom project logos. Explicitly
/// rejects SVG/HTML/arbitrary files to prevent stored XSS.
pub fn detect_raster_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Project {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub description: String,
    pub logo: String,
    pub team_id: Option<PrimaryKey>,
    pub auto_deploy: bool,
    pub pr_environments: bool,
    pub pr_base_environment_id: Option<PrimaryKey>,
    pub cdn_caching: bool,
    #[serde(skip_serializing)]
    pub webhook_secret: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateProject {
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub description: String,
    pub logo: String,
    pub team_id: Option<PrimaryKey>,
    pub auto_deploy: bool,
    pub pr_environments: bool,
    pub cdn_caching: bool,
}

#[derive(Debug, Clone)]
pub struct UpdateProject {
    pub name: String,
    pub description: String,
    pub logo: String,
    pub team_id: Option<PrimaryKey>,
    pub auto_deploy: bool,
    pub pr_environments: bool,
    pub pr_base_environment_id: Option<PrimaryKey>,
    pub cdn_caching: bool,
}

impl Project {
    pub fn is_custom_logo(&self) -> bool {
        self.logo.starts_with("custom:")
    }

    /// Cache-busted local URL for an uploaded custom logo, or `""` when using
    /// a built-in pixel icon.
    pub fn custom_logo_url(&self) -> String {
        if let Some(hash) = self.logo.strip_prefix("custom:")
            && !hash.is_empty()
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return format!("/projects/{}/logo?v={hash}", self.id);
        }
        String::new()
    }

    pub fn has_team(&self, id: &PrimaryKey) -> bool {
        self.team_id == Some(*id)
    }

    pub fn has_pr_base_env(&self, id: &PrimaryKey) -> bool {
        self.pr_base_environment_id == Some(*id)
    }

    pub fn generate_webhook_secret() -> String {
        let mut bytes = [0u8; 24];
        rand::rng().fill(&mut bytes);
        format!("hbwh_{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn decrypted_webhook_secret(&self) -> String {
        let trimmed = self.webhook_secret.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        match encryption::decrypt(trimmed) {
            Ok(plain) => plain,
            Err(err) => {
                tracing::error!(
                    project_id = self.id,
                    error = %err,
                    "Failed to decrypt project webhook secret; refusing to return raw ciphertext"
                );
                String::new()
            }
        }
    }

    /// Constant-time GitHub `X-Hub-Signature-256: sha256=<hex>` verification.
    pub fn verify_github_signature(secret: &str, body: &[u8], signature_header: &str) -> bool {
        let secret = secret.trim();
        if secret.is_empty() {
            return false;
        }
        let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
            return false;
        };
        if hex_sig.len() != 64 || !hex_sig.is_ascii() {
            return false;
        }
        let mut provided = [0u8; 32];
        for i in 0..32 {
            let Ok(byte) = u8::from_str_radix(&hex_sig[i * 2..i * 2 + 2], 16) else {
                return false;
            };
            provided[i] = byte;
        }
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        mac.update(body);
        mac.verify_slice(&provided).is_ok()
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, logo, team_id,
                   auto_deploy, pr_environments, pr_base_environment_id, cdn_caching, webhook_secret,
                   created_at, updated_at
              FROM projects
             WHERE id = $1
            "#,
            id
        )
        .fetch_optional(exec)
        .await?
        .ok_or_else(|| AppError::NotFound("Project not found.".to_string()))?;
        Ok(row)
    }

    pub async fn list_for_team<'e, E>(exec: E, team_id: PrimaryKey) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, logo, team_id,
                   auto_deploy, pr_environments, pr_base_environment_id, cdn_caching, webhook_secret,
                   created_at, updated_at
              FROM projects
             WHERE team_id = $1
             ORDER BY updated_at DESC, id DESC
            "#,
            team_id
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn list_all<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, logo, team_id,
                   auto_deploy, pr_environments, pr_base_environment_id, cdn_caching, webhook_secret,
                   created_at, updated_at
              FROM projects
             ORDER BY updated_at DESC, id DESC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    /// Lists projects owned directly by `user` or assigned to any team `user`
    /// belongs to. Never includes other users' projects, even for admins.
    pub async fn list_for_member(db: &PgPool, user: &User) -> Result<Vec<Self>> {
        let email_hash = encryption::email_hash(&user.email);
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT DISTINCT p.id, p.user_id, p.name,
                   p.slug as "slug: Slug",
                   p.description, p.logo, p.team_id,
                   p.auto_deploy, p.pr_environments, p.pr_base_environment_id, p.cdn_caching, p.webhook_secret,
                   p.created_at, p.updated_at
              FROM projects p
              LEFT JOIN teams t ON t.id = p.team_id
              LEFT JOIN team_members m ON m.team_id = p.team_id
             WHERE p.user_id = $1
                OR (t.cloud_team_id IS NULL AND t.owner_user_id = $1)
                OR m.user_id = $1
                OR m.email_hash = $2
             ORDER BY p.updated_at DESC, p.id DESC
            "#,
            user.id,
            email_hash,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Lists all projects visible to `user`:
    /// - On single-tenant self-hosted nodes (`!cloud_compute_enabled`), admins
    ///   see all projects on the node.
    /// - On multi-tenant Cloud Compute (`cloud_compute_enabled`) and for all
    ///   non-admins, only returns projects owned by `user` or their teams.
    pub async fn list_visible(db: &PgPool, user: &User) -> Result<Vec<Self>> {
        if user.is_admin() && !crate::infra::capabilities::current().cloud_compute_enabled {
            return Self::list_all(db).await;
        }
        Self::list_for_member(db, user).await
    }

    /// Grants read access to the project owner, site admins, and members of
    /// the project's assigned team.
    pub async fn ensure_user_can_read(db: &PgPool, user: &User, project: &Project) -> Result<()> {
        if user.can_read(project) {
            return Ok(());
        }
        if let Some(team_id) = project.team_id
            && Team::is_member(db, team_id, user).await?
        {
            return Ok(());
        }
        Err(AppError::Forbidden(
            "You do not have access to this project.".to_string(),
        ))
    }

    /// Grants write/admin access to the project owner, site admins, and team
    /// owners/admins of the project's assigned team (read-only team members
    /// cannot mutate project settings, logos, or webhook secrets).
    pub async fn ensure_user_can_write(db: &PgPool, user: &User, project: &Project) -> Result<()> {
        if user.can_write(project) {
            return Ok(());
        }
        if let Some(team_id) = project.team_id
            && let Ok(team) = Team::find_by_id(db, team_id).await
            && Team::can_manage(db, &team, user).await?
        {
            return Ok(());
        }
        Err(AppError::Forbidden(
            "You do not have permission to modify this project.".to_string(),
        ))
    }

    pub async fn ensure_user_access(db: &PgPool, user: &User, project: &Project) -> Result<()> {
        Self::ensure_user_can_read(db, user, project).await
    }

    pub async fn create<'e, E>(exec: E, req: &CreateProject) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let logo = normalize_logo(&req.logo, "rocket");
        let secret = Self::generate_webhook_secret();
        let encrypted_secret = encryption::encrypt(&secret)?;
        let row = sqlx::query_as!(
            Project,
            r#"
            INSERT INTO projects (
                user_id, name, slug, description, logo, team_id,
                auto_deploy, pr_environments, cdn_caching, webhook_secret
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      description, logo, team_id,
                      auto_deploy, pr_environments, pr_base_environment_id, cdn_caching, webhook_secret,
                      created_at, updated_at
            "#,
            req.user_id,
            req.name,
            req.slug.as_str(),
            req.description,
            logo,
            req.team_id,
            req.auto_deploy,
            req.pr_environments,
            req.cdn_caching,
            encrypted_secret,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn update<'e, E>(exec: E, id: PrimaryKey, req: &UpdateProject) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let logo = normalize_logo_preserving_custom(&req.logo, "rocket");
        let row = sqlx::query_as!(
            Project,
            r#"
            UPDATE projects
               SET name = $1,
                   description = $2,
                   logo = $3,
                   team_id = $4,
                   auto_deploy = $5,
                   pr_environments = $6,
                   pr_base_environment_id = $7,
                   cdn_caching = $8,
                   updated_at = NOW()
             WHERE id = $9
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      description, logo, team_id,
                      auto_deploy, pr_environments, pr_base_environment_id, cdn_caching, webhook_secret,
                      created_at, updated_at
            "#,
            req.name,
            req.description,
            logo,
            req.team_id,
            req.auto_deploy,
            req.pr_environments,
            req.pr_base_environment_id,
            req.cdn_caching,
            id,
        )
        .fetch_optional(exec)
        .await?
        .ok_or_else(|| AppError::NotFound("Project not found.".to_string()))?;
        Ok(row)
    }

    /// Ensures the project has an encrypted webhook secret (backfilling older
    /// projects created before this migration) and returns the decrypted secret.
    pub async fn ensure_webhook_secret(db: &PgPool, project: &Project) -> Result<String> {
        let existing = project.decrypted_webhook_secret();
        if !existing.is_empty() {
            return Ok(existing);
        }
        Self::rotate_webhook_secret(db, project.id).await
    }

    pub async fn rotate_webhook_secret(db: &PgPool, id: PrimaryKey) -> Result<String> {
        let secret = Self::generate_webhook_secret();
        let encrypted = encryption::encrypt(&secret)?;
        sqlx::query!(
            "UPDATE projects SET webhook_secret = $1, updated_at = NOW() WHERE id = $2",
            encrypted,
            id,
        )
        .execute(db)
        .await?;
        Ok(secret)
    }

    pub async fn save_custom_logo(
        db: &PgPool,
        project_id: PrimaryKey,
        bytes: &[u8],
    ) -> Result<String> {
        if bytes.is_empty() {
            return Err(AppError::BadRequest(
                "Please select an image file to upload.".to_string(),
            ));
        }
        if bytes.len() > MAX_PROJECT_LOGO_BYTES {
            return Err(AppError::BadRequest(
                "Project logo must be 2 MiB or smaller.".to_string(),
            ));
        }
        let Some(content_type) = detect_raster_image_mime(bytes) else {
            return Err(AppError::BadRequest(
                "Unsupported image format. Upload a PNG, JPEG, WebP, or GIF image.".to_string(),
            ));
        };

        let digest = Sha256::digest(bytes);
        let version_hash: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
        let marker = format!("custom:{version_hash}");

        sqlx::query!(
            r#"
            INSERT INTO project_logos (project_id, content_type, data, version_hash, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (project_id) DO UPDATE SET
                content_type = EXCLUDED.content_type,
                data = EXCLUDED.data,
                version_hash = EXCLUDED.version_hash,
                updated_at = NOW()
            "#,
            project_id,
            content_type,
            bytes,
            version_hash,
        )
        .execute(db)
        .await?;

        sqlx::query!(
            "UPDATE projects SET logo = $1, updated_at = NOW() WHERE id = $2",
            marker,
            project_id,
        )
        .execute(db)
        .await?;

        Ok(version_hash)
    }

    pub async fn load_custom_logo(
        db: &PgPool,
        project_id: PrimaryKey,
    ) -> Result<Option<(String, Vec<u8>, String)>> {
        let row = sqlx::query!(
            "SELECT content_type, data, version_hash FROM project_logos WHERE project_id = $1",
            project_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row.map(|r| (r.content_type, r.data, r.version_hash)))
    }

    pub async fn clear_custom_logo(db: &PgPool, project_id: PrimaryKey) -> Result<()> {
        sqlx::query!(
            "DELETE FROM project_logos WHERE project_id = $1",
            project_id,
        )
        .execute(db)
        .await?;
        sqlx::query!(
            "UPDATE projects SET logo = 'rocket', updated_at = NOW() WHERE id = $1 AND logo LIKE 'custom:%'",
            project_id,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM projects WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }
}

impl Access<Project> for User {
    fn can_read(&self, entity: &Project) -> bool {
        self.id == entity.user_id || self.is_admin()
    }

    fn can_write(&self, entity: &Project) -> bool {
        self.id == entity.user_id || self.is_admin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_project_logos_with_allowlist() {
        assert_eq!(normalize_logo("ROCKET", "bolt"), "rocket");
        assert_eq!(normalize_logo("coffee", "rocket"), "coffee");
        assert_eq!(normalize_logo("unknown-icon", "rocket"), "rocket");
        assert_eq!(
            normalize_logo_preserving_custom("custom:a1b2c3d4e5f6", "rocket"),
            "custom:a1b2c3d4e5f6"
        );
        assert_eq!(
            normalize_logo_preserving_custom("custom:../bad", "rocket"),
            "rocket"
        );
    }

    #[test]
    fn detects_safe_raster_image_magic_bytes_and_rejects_svg() {
        assert_eq!(
            detect_raster_image_mime(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(
            detect_raster_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_raster_image_mime(b"GIF89a\x01\x00"),
            Some("image/gif")
        );
        assert_eq!(
            detect_raster_image_mime(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("image/webp")
        );
        assert_eq!(
            detect_raster_image_mime(b"<svg onload=alert(1)></svg>"),
            None
        );
    }

    #[test]
    fn verifies_github_hmac_sha256_webhook_signatures() {
        let secret = "hbwh_test_secret";
        let payload = br#"{"ref":"refs/heads/main"}"#;
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload);
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let header = format!("sha256={hex}");

        assert!(Project::verify_github_signature(secret, payload, &header));
        assert!(!Project::verify_github_signature("wrong", payload, &header));
        assert!(!Project::verify_github_signature(
            secret,
            b"tampered",
            &header
        ));
        assert!(!Project::verify_github_signature("", payload, &header));
        assert!(!Project::verify_github_signature(secret, payload, "bad"));
    }

    #[sqlx::test]
    async fn list_for_member_excludes_other_users_projects_for_admins(pool: PgPool) {
        let admin = crate::test_support::insert_user(
            &pool,
            "admin-dash@example.com",
            crate::domain::user::Role::Admin,
            "127.0.0.1",
        )
        .await;
        let customer = crate::test_support::insert_user(
            &pool,
            "customer-dash@example.com",
            crate::domain::user::Role::Free,
            "127.0.0.1",
        )
        .await;

        let admin_proj = Project::create(
            &pool,
            &CreateProject {
                user_id: admin.id,
                name: "Admin App".into(),
                slug: Slug::parse("admin-app").unwrap(),
                description: String::new(),
                logo: String::new(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let _customer_proj = Project::create(
            &pool,
            &CreateProject {
                user_id: customer.id,
                name: "Customer Secret App".into(),
                slug: Slug::parse("customer-secret-app").unwrap(),
                description: String::new(),
                logo: String::new(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();

        let admin_home = Project::list_for_member(&pool, &admin).await.unwrap();
        assert_eq!(
            admin_home.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![admin_proj.id]
        );
    }
}
