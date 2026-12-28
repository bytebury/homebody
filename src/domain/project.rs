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
use sha2::Sha256;
use sqlx::PgPool;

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

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Project {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub description: String,
    pub logo: String,
    pub team_id: Option<PrimaryKey>,
    pub default_provider_id: Option<PrimaryKey>,
    pub auto_deploy: bool,
    pub pr_environments: bool,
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
    pub default_provider_id: Option<PrimaryKey>,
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
    pub default_provider_id: Option<PrimaryKey>,
    pub auto_deploy: bool,
    pub pr_environments: bool,
    pub cdn_caching: bool,
}

impl Project {
    pub fn has_default_provider(&self, id: &PrimaryKey) -> bool {
        self.default_provider_id == Some(*id)
    }

    pub fn has_team(&self, id: &PrimaryKey) -> bool {
        self.team_id == Some(*id)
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
        encryption::decrypt(trimmed).unwrap_or_else(|_| trimmed.to_string())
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
                   description, logo, team_id, default_provider_id,
                   auto_deploy, pr_environments, cdn_caching, webhook_secret,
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

    pub async fn list_for_user<'e, E>(exec: E, user_id: PrimaryKey) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, logo, team_id, default_provider_id,
                   auto_deploy, pr_environments, cdn_caching, webhook_secret,
                   created_at, updated_at
              FROM projects
             WHERE user_id = $1
             ORDER BY updated_at DESC, id DESC
            "#,
            user_id
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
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
                   description, logo, team_id, default_provider_id,
                   auto_deploy, pr_environments, cdn_caching, webhook_secret,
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
                   description, logo, team_id, default_provider_id,
                   auto_deploy, pr_environments, cdn_caching, webhook_secret,
                   created_at, updated_at
              FROM projects
             ORDER BY updated_at DESC, id DESC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    /// Lists all projects visible to `user`:
    /// - Local/site admins see all projects on the node.
    /// - Other users see their own projects plus projects assigned to any team
    ///   they belong to.
    pub async fn list_visible(db: &PgPool, user: &User) -> Result<Vec<Self>> {
        if user.is_admin() {
            return Self::list_all(db).await;
        }
        let email = user.email.trim().to_ascii_lowercase();
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT DISTINCT p.id, p.user_id, p.name,
                   p.slug as "slug: Slug",
                   p.description, p.logo, p.team_id, p.default_provider_id,
                   p.auto_deploy, p.pr_environments, p.cdn_caching, p.webhook_secret,
                   p.created_at, p.updated_at
              FROM projects p
              LEFT JOIN teams t ON t.id = p.team_id
              LEFT JOIN team_members m ON m.team_id = p.team_id
             WHERE p.user_id = $1
                OR t.owner_user_id = $1
                OR m.user_id = $1
                OR LOWER(m.email) = $2
             ORDER BY p.updated_at DESC, p.id DESC
            "#,
            user.id,
            email,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn ensure_user_access(db: &PgPool, user: &User, project: &Project) -> Result<()> {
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
                default_provider_id, auto_deploy, pr_environments, cdn_caching, webhook_secret
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      description, logo, team_id, default_provider_id,
                      auto_deploy, pr_environments, cdn_caching, webhook_secret,
                      created_at, updated_at
            "#,
            req.user_id,
            req.name,
            req.slug.as_str(),
            req.description,
            logo,
            req.team_id,
            req.default_provider_id,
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
        let logo = normalize_logo(&req.logo, "rocket");
        let row = sqlx::query_as!(
            Project,
            r#"
            UPDATE projects
               SET name = $1,
                   description = $2,
                   logo = $3,
                   team_id = $4,
                   default_provider_id = $5,
                   auto_deploy = $6,
                   pr_environments = $7,
                   cdn_caching = $8,
                   updated_at = NOW()
             WHERE id = $9
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      description, logo, team_id, default_provider_id,
                      auto_deploy, pr_environments, cdn_caching, webhook_secret,
                      created_at, updated_at
            "#,
            req.name,
            req.description,
            logo,
            req.team_id,
            req.default_provider_id,
            req.auto_deploy,
            req.pr_environments,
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
}
