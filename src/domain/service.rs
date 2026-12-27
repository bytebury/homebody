use crate::domain::value_objects::orchestrator::{ServiceSourceKind, ServiceStatus};
use crate::domain::value_objects::slug::Slug;
use crate::infra::encryption;
use crate::prelude::*;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Service {
    pub id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub provider_id: Option<PrimaryKey>,
    pub plugin_id: Option<PrimaryKey>,
    pub name: String,
    pub slug: Slug,
    pub source_kind: ServiceSourceKind,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub replicas: i32,
    pub status: ServiceStatus,
    pub runtime_id: String,
    pub env_vars: BTreeMap<String, String>,
    pub plugin_config_json: String,
    pub canvas_x: i32,
    pub canvas_y: i32,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

struct ServiceRow {
    id: PrimaryKey,
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    provider_id: Option<PrimaryKey>,
    plugin_id: Option<PrimaryKey>,
    name: String,
    slug: Slug,
    source_kind: ServiceSourceKind,
    image: String,
    git_repo: String,
    git_branch: String,
    start_command: String,
    internal_port: i32,
    public_domain: String,
    replicas: i32,
    status: ServiceStatus,
    runtime_id: String,
    env_vars_encrypted: String,
    plugin_config_json: String,
    canvas_x: i32,
    canvas_y: i32,
    last_deployed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ServiceRow {
    fn decrypt(self) -> Result<Service> {
        let env_vars: BTreeMap<String, String> = if self.env_vars_encrypted.is_empty() {
            BTreeMap::new()
        } else {
            let plain = encryption::decrypt(&self.env_vars_encrypted)?;
            serde_json::from_str(&plain).unwrap_or_default()
        };
        Ok(Service {
            id: self.id,
            project_id: self.project_id,
            environment_id: self.environment_id,
            provider_id: self.provider_id,
            plugin_id: self.plugin_id,
            name: self.name,
            slug: self.slug,
            source_kind: self.source_kind,
            image: self.image,
            git_repo: self.git_repo,
            git_branch: self.git_branch,
            start_command: self.start_command,
            internal_port: self.internal_port,
            public_domain: self.public_domain,
            replicas: self.replicas,
            status: self.status,
            runtime_id: self.runtime_id,
            env_vars,
            plugin_config_json: self.plugin_config_json,
            canvas_x: self.canvas_x,
            canvas_y: self.canvas_y,
            last_deployed_at: self.last_deployed_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateService {
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub provider_id: Option<PrimaryKey>,
    pub plugin_id: Option<PrimaryKey>,
    pub name: String,
    pub slug: Slug,
    pub source_kind: ServiceSourceKind,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub env_vars: BTreeMap<String, String>,
    pub plugin_config_json: String,
}

impl Service {
    pub fn internal_hostname(&self) -> String {
        format!("{}.homebody.internal", self.slug)
    }

    pub fn source_summary(&self) -> String {
        match self.source_kind {
            ServiceSourceKind::Image => self.image.clone(),
            ServiceSourceKind::Git => format!("{}@{}", self.git_repo, self.git_branch),
            ServiceSourceKind::Plugin => {
                if self.image.is_empty() {
                    "plugin-hook".to_string()
                } else {
                    self.image.clone()
                }
            }
        }
    }

    pub fn env_vars_text(&self) -> String {
        self.env_vars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn parse_env_text(raw: &str) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(AppError::BadRequest(format!(
                    "Invalid env line '{trimmed}': expected KEY=VALUE."
                )));
            };
            let key = k.trim();
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(AppError::BadRequest(format!(
                    "Invalid env var name '{key}': use letters, digits, and underscores."
                )));
            }
            map.insert(key.to_string(), v.trim().to_string());
        }
        Ok(map)
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, provider_id, plugin_id,
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, created_at, updated_at
              FROM services
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn list_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, provider_id, plugin_id,
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, created_at, updated_at
              FROM services
             WHERE environment_id = $1
             ORDER BY created_at ASC, id ASC
            "#,
            environment_id
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    pub async fn count_for_project<'e, E>(exec: E, project_id: PrimaryKey) -> Result<i64>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_scalar!(
            r#"SELECT COUNT(*) as "count!" FROM services WHERE project_id = $1"#,
            project_id
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn create<'e, E>(exec: E, req: &CreateService) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let env_json = serde_json::to_string(&req.env_vars)
            .map_err(|e| AppError::Internal(format!("Failed to serialize env vars: {e}")))?;
        let encrypted_env = encryption::encrypt(&env_json)?;

        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            INSERT INTO services (
                project_id, environment_id, provider_id, plugin_id,
                name, slug, source_kind, image, git_repo, git_branch,
                start_command, internal_port, public_domain,
                env_vars_encrypted, plugin_config_json
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            RETURNING id, project_id, environment_id, provider_id, plugin_id,
                      name, slug as "slug: Slug",
                      source_kind as "source_kind: ServiceSourceKind",
                      image, git_repo, git_branch, start_command,
                      internal_port, public_domain, replicas,
                      status as "status: ServiceStatus",
                      runtime_id, env_vars_encrypted, plugin_config_json,
                      canvas_x, canvas_y, last_deployed_at, created_at, updated_at
            "#,
            req.project_id,
            req.environment_id,
            req.provider_id,
            req.plugin_id,
            req.name,
            req.slug.as_str(),
            req.source_kind.as_str(),
            req.image,
            req.git_repo,
            req.git_branch,
            req.start_command,
            req.internal_port,
            req.public_domain,
            encrypted_env,
            req.plugin_config_json,
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn update_env_vars<'e, E>(
        exec: E,
        id: PrimaryKey,
        env_vars: &BTreeMap<String, String>,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let env_json = serde_json::to_string(env_vars)
            .map_err(|e| AppError::Internal(format!("Failed to serialize env vars: {e}")))?;
        let encrypted = encryption::encrypt(&env_json)?;
        sqlx::query!(
            "UPDATE services SET env_vars_encrypted = $1 WHERE id = $2",
            encrypted,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_runtime_state<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: ServiceStatus,
        runtime_id: &str,
        deployed: bool,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if deployed {
            sqlx::query!(
                r#"
                UPDATE services
                   SET status = $1,
                       runtime_id = $2,
                       last_deployed_at = NOW()
                 WHERE id = $3
                "#,
                status.as_str(),
                runtime_id,
                id
            )
            .execute(exec)
            .await?;
        } else {
            sqlx::query!(
                r#"
                UPDATE services
                   SET status = $1,
                       runtime_id = $2
                 WHERE id = $3
                "#,
                status.as_str(),
                runtime_id,
                id
            )
            .execute(exec)
            .await?;
        }
        Ok(())
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM services WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }
}
