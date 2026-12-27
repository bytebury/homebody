use crate::domain::value_objects::orchestrator::{DeploymentStatus, ProviderKind};
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Deployment {
    pub id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub triggered_by_user_id: Option<PrimaryKey>,
    pub provider_kind: ProviderKind,
    pub status: DeploymentStatus,
    pub summary: String,
    pub logs: String,
    pub runtime_ref: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl Deployment {
    pub async fn list_for_service<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            Deployment,
            r#"
            SELECT id, service_id, triggered_by_user_id,
                   provider_kind as "provider_kind: ProviderKind",
                   status as "status: DeploymentStatus",
                   summary, logs, runtime_ref, started_at, finished_at, created_at
              FROM deployments
             WHERE service_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT $2
            "#,
            service_id,
            limit
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn create<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        triggered_by_user_id: Option<PrimaryKey>,
        provider_kind: ProviderKind,
        status: DeploymentStatus,
        summary: &str,
        logs: &str,
        runtime_ref: &str,
    ) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let finished = matches!(
            status,
            DeploymentStatus::Succeeded | DeploymentStatus::Failed
        );
        let row = sqlx::query_as!(
            Deployment,
            r#"
            INSERT INTO deployments (
                service_id, triggered_by_user_id, provider_kind, status,
                summary, logs, runtime_ref, finished_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8 THEN NOW() ELSE NULL END)
            RETURNING id, service_id, triggered_by_user_id,
                      provider_kind as "provider_kind: ProviderKind",
                      status as "status: DeploymentStatus",
                      summary, logs, runtime_ref, started_at, finished_at, created_at
            "#,
            service_id,
            triggered_by_user_id,
            provider_kind.as_str(),
            status.as_str(),
            summary,
            logs,
            runtime_ref,
            finished,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }
}
