use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Project {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub description: String,
    pub default_provider_id: Option<PrimaryKey>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateProject {
    pub user_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub description: String,
    pub default_provider_id: Option<PrimaryKey>,
}

impl Project {
    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, default_provider_id, created_at, updated_at
              FROM projects
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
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
                   description, default_provider_id, created_at, updated_at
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

    pub async fn list_all<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Project,
            r#"
            SELECT id, user_id, name,
                   slug as "slug: Slug",
                   description, default_provider_id, created_at, updated_at
              FROM projects
             ORDER BY updated_at DESC, id DESC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    /// Lists all projects visible to `user`. On a self-hosted Homebody node,
    /// any local admin (whether signed in locally, via QR pair, or via
    /// `homebody.cloud` SSO with a different email) sees all projects on the node.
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

    pub async fn create<'e, E>(exec: E, req: &CreateProject) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Project,
            r#"
            INSERT INTO projects (user_id, name, slug, description, default_provider_id)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, user_id, name,
                      slug as "slug: Slug",
                      description, default_provider_id, created_at, updated_at
            "#,
            req.user_id,
            req.name,
            req.slug.as_str(),
            req.description,
            req.default_provider_id,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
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
