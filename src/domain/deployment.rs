use crate::domain::value_objects::orchestrator::DeploymentStatus;
use crate::prelude::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Deployment {
    pub id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub triggered_by_user_id: Option<PrimaryKey>,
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

    pub async fn list_for_services<'e, E>(
        exec: E,
        service_ids: &[PrimaryKey],
        limit: i64,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if service_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as!(
            Deployment,
            r#"
            SELECT id, service_id, triggered_by_user_id,
                   status as "status: DeploymentStatus",
                   summary, logs, runtime_ref, started_at, finished_at, created_at
              FROM deployments
             WHERE service_id = ANY($1)
             ORDER BY created_at DESC, id DESC
             LIMIT $2
            "#,
            service_ids,
            limit
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        triggered_by_user_id: Option<PrimaryKey>,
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
        let stamped_logs = crate::infra::log_format::stamp_log_lines(logs);
        let row = sqlx::query_as!(
            Deployment,
            r#"
            INSERT INTO deployments (
                service_id, triggered_by_user_id, status,
                summary, logs, runtime_ref, finished_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7 THEN NOW() ELSE NULL END)
            RETURNING id, service_id, triggered_by_user_id,
                      status as "status: DeploymentStatus",
                      summary, logs, runtime_ref, started_at, finished_at, created_at
            "#,
            service_id,
            triggered_by_user_id,
            status.as_str(),
            summary,
            stamped_logs,
            runtime_ref,
            finished,
        )
        .fetch_one(exec)
        .await?;
        Ok(row)
    }

    /// Appends live streamed build/deploy log lines to an in-progress deployment.
    pub async fn append_log<'e, E>(exec: E, id: PrimaryKey, chunk: &str) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if chunk.is_empty() {
            return Ok(());
        }
        let stamped = crate::infra::log_format::stamp_log_lines(chunk);
        sqlx::query!(
            "UPDATE deployments SET logs = logs || $1 WHERE id = $2",
            stamped,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Marks an in-progress deployment finished with its final status, summary,
    /// full logs, and runtime reference.
    pub async fn finish<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: DeploymentStatus,
        summary: &str,
        logs: &str,
        runtime_ref: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let stamped_logs = crate::infra::log_format::stamp_log_lines(logs);
        sqlx::query!(
            r#"
            UPDATE deployments
               SET status = $1,
                   summary = $2,
                   logs = $3,
                   runtime_ref = $4,
                   finished_at = NOW()
             WHERE id = $5
            "#,
            status.as_str(),
            summary,
            stamped_logs,
            runtime_ref,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Marks an in-progress deployment finished while preserving any logs
    /// already streamed into `deployments.logs` (such as Build Machine or
    /// remote build output) and appending final rollout logs.
    pub async fn finish_appending_logs<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: DeploymentStatus,
        summary: &str,
        append_logs: &str,
        runtime_ref: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let stamped_logs = if append_logs.trim().is_empty() {
            String::new()
        } else {
            crate::infra::log_format::stamp_log_lines(append_logs)
        };
        sqlx::query!(
            r#"
            UPDATE deployments
               SET status = $1,
                   summary = $2,
                   logs = CASE
                       WHEN $3 = '' THEN logs
                       WHEN logs = '' THEN $3
                       ELSE RIGHT(RTRIM(logs, E'\n') || E'\n' || $3, 131072)
                   END,
                   runtime_ref = CASE WHEN $4 = '' THEN runtime_ref ELSE $4 END,
                   finished_at = NOW()
             WHERE id = $5
            "#,
            status.as_str(),
            summary,
            stamped_logs,
            runtime_ref,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Marks any unfinished deployments for a single service as failed (used
    /// when a user explicitly stops/cancels an in-progress deployment).
    pub async fn cancel_active_for_service<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        summary: &str,
    ) -> Result<u64>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let res = sqlx::query!(
            r#"
            UPDATE deployments
               SET status = 'failed',
                   summary = $2,
                   logs = logs || E'\n[homebody] deployment stopped by user\n',
                   finished_at = NOW()
             WHERE service_id = $1
               AND status IN ('queued', 'building', 'deploying')
            "#,
            service_id,
            summary
        )
        .execute(exec)
        .await?;
        Ok(res.rows_affected())
    }

    /// Marks any unfinished deployments left over from a previous server restart
    /// as failed so they never appear stuck in `deploying`.
    pub async fn fail_interrupted_on_startup<'e, E>(exec: E) -> Result<u64>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let res = sqlx::query!(
            r#"
            UPDATE deployments
               SET status = 'failed',
                   summary = 'Interrupted by server restart',
                   logs = logs || E'\n[homebody] deployment interrupted by server restart\n',
                   finished_at = NOW()
             WHERE status IN ('queued', 'building', 'deploying')
            "#
        )
        .execute(exec)
        .await?;
        Ok(res.rows_affected())
    }
}
