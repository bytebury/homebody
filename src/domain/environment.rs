use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Environment {
    pub id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub base_environment_id: Option<PrimaryKey>,
    pub name: String,
    pub slug: Slug,
    pub is_production: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Environment {
    pub fn is_pr_preview(&self) -> bool {
        self.slug.as_str().starts_with("pr-")
    }

    pub async fn list_for_project<'e, E>(exec: E, project_id: PrimaryKey) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Environment,
            r#"
            SELECT id, project_id, base_environment_id, name,
                   slug as "slug: Slug",
                   is_production, created_at, updated_at
              FROM environments
             WHERE project_id = $1
             ORDER BY is_production DESC, id ASC
            "#,
            project_id
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn list_for_projects(
        db: &sqlx::PgPool,
        project_ids: &[PrimaryKey],
    ) -> Result<Vec<Self>> {
        if project_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as!(
            Environment,
            r#"
            SELECT id, project_id, base_environment_id, name,
                   slug as "slug: Slug",
                   is_production, created_at, updated_at
              FROM environments
             WHERE project_id = ANY($1)
             ORDER BY project_id ASC, is_production DESC, id ASC
            "#,
            project_ids
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Environment,
            r#"
            SELECT id, project_id, base_environment_id, name,
                   slug as "slug: Slug",
                   is_production, created_at, updated_at
              FROM environments
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn create<'e, E>(
        exec: E,
        project_id: PrimaryKey,
        name: &str,
        slug: &Slug,
        is_production: bool,
    ) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        Self::create_with_base(exec, project_id, name, slug, is_production, None).await
    }

    pub async fn create_with_base<'e, E>(
        exec: E,
        project_id: PrimaryKey,
        name: &str,
        slug: &Slug,
        is_production: bool,
        base_environment_id: Option<PrimaryKey>,
    ) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Environment,
            r#"
            INSERT INTO environments (project_id, base_environment_id, name, slug, is_production)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, project_id, base_environment_id, name,
                      slug as "slug: Slug",
                      is_production, created_at, updated_at
            "#,
            project_id,
            base_environment_id,
            name,
            slug.as_str(),
            is_production,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM environments WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }
}
