use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::domain::value_objects::slug::Slug;
use crate::infra::encryption;
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ComputeProvider {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub kind: ProviderKind,
    pub region: String,
    pub endpoint: String,
    /// Decrypted JSON credentials map (encrypted at rest via AES-256-GCM).
    pub credentials_json: String,
    pub status: ProviderStatus,
    pub status_message: String,
    pub is_default: bool,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

struct ComputeProviderRow {
    id: PrimaryKey,
    user_id: PrimaryKey,
    name: String,
    slug: Slug,
    kind: ProviderKind,
    region: String,
    endpoint: String,
    credentials_encrypted: String,
    status: ProviderStatus,
    status_message: String,
    is_default: bool,
    last_checked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ComputeProviderRow {
    fn decrypt(self) -> Result<ComputeProvider> {
        let credentials_json = if self.credentials_encrypted.is_empty() {
            "{}".to_string()
        } else {
            encryption::decrypt(&self.credentials_encrypted)?
        };
        Ok(ComputeProvider {
            id: self.id,
            user_id: self.user_id,
            name: self.name,
            slug: self.slug,
            kind: self.kind,
            region: self.region,
            endpoint: self.endpoint,
            credentials_json,
            status: self.status,
            status_message: self.status_message,
            is_default: self.is_default,
            last_checked_at: self.last_checked_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateComputeProvider {
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub kind: ProviderKind,
    pub region: String,
    pub endpoint: String,
    pub credentials_json: String,
    pub is_default: bool,
}

impl ComputeProvider {
    pub fn has_credentials(&self) -> bool {
        let trimmed = self.credentials_json.trim();
        !trimmed.is_empty() && trimmed != "{}"
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ComputeProviderRow,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   kind as "kind: ProviderKind",
                   region, endpoint, credentials_encrypted,
                   status as "status: ProviderStatus",
                   status_message, is_default, last_checked_at, created_at, updated_at
              FROM compute_providers
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn list_for_user<'e, E>(exec: E, user_id: PrimaryKey) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ComputeProviderRow,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   kind as "kind: ProviderKind",
                   region, endpoint, credentials_encrypted,
                   status as "status: ProviderStatus",
                   status_message, is_default, last_checked_at, created_at, updated_at
              FROM compute_providers
             WHERE user_id = $1
             ORDER BY is_default DESC, created_at ASC
            "#,
            user_id
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ComputeProviderRow::decrypt).collect()
    }

    pub async fn list_all<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ComputeProviderRow,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   kind as "kind: ProviderKind",
                   region, endpoint, credentials_encrypted,
                   status as "status: ProviderStatus",
                   status_message, is_default, last_checked_at, created_at, updated_at
              FROM compute_providers
             ORDER BY is_default DESC, created_at ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ComputeProviderRow::decrypt).collect()
    }

    pub async fn list_visible<'e, E>(exec: E, user: &User) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if user.is_admin() {
            Self::list_all(exec).await
        } else {
            Self::list_for_user(exec, user.id).await
        }
    }

    pub async fn create<'e, E>(exec: E, req: &CreateComputeProvider) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted = if req.credentials_json.trim().is_empty() {
            String::new()
        } else {
            encryption::encrypt(&req.credentials_json)?
        };
        let row = sqlx::query_as!(
            ComputeProviderRow,
            r#"
            INSERT INTO compute_providers (
                user_id, name, slug, kind, region, endpoint, credentials_encrypted, is_default
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      kind as "kind: ProviderKind",
                      region, endpoint, credentials_encrypted,
                      status as "status: ProviderStatus",
                      status_message, is_default, last_checked_at, created_at, updated_at
            "#,
            req.user_id,
            req.name,
            req.slug.as_str(),
            req.kind.as_str(),
            req.region,
            req.endpoint,
            encrypted,
            req.is_default,
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn update_status<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: ProviderStatus,
        message: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            r#"
            UPDATE compute_providers
               SET status = $1,
                   status_message = $2,
                   last_checked_at = NOW()
             WHERE id = $3
            "#,
            status.as_str(),
            message,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM compute_providers WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }
}

impl Access<ComputeProvider> for User {
    fn can_read(&self, entity: &ComputeProvider) -> bool {
        self.id == entity.user_id || self.is_admin()
    }

    fn can_write(&self, entity: &ComputeProvider) -> bool {
        self.id == entity.user_id || self.is_admin()
    }
}
