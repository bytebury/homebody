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

    pub async fn list_for_service_page(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        page: i64,
        page_size: i64,
    ) -> Result<(Vec<Self>, i64, usize)> {
        let page = page.max(1);
        let page_size = page_size.clamp(1, 50);
        let offset = (page - 1) * page_size;
        let (rows_res, counts_res) = tokio::join!(
            sqlx::query_as!(
                Deployment,
                r#"
                SELECT id, service_id, triggered_by_user_id,
                       status as "status: DeploymentStatus",
                       summary, logs, runtime_ref, started_at, finished_at, created_at
                  FROM deployments
                 WHERE service_id = $1
                 ORDER BY created_at DESC, id DESC
                 LIMIT $2 OFFSET $3
                "#,
                service_id,
                page_size,
                offset,
            )
            .fetch_all(db),
            sqlx::query!(
                r#"
                SELECT COUNT(*)::BIGINT AS "total!",
                       COUNT(*) FILTER (
                           WHERE status IN ('queued', 'building', 'deploying')
                       )::BIGINT AS "active!"
                  FROM deployments
                 WHERE service_id = $1
                "#,
                service_id,
            )
            .fetch_one(db),
        );
        let counts = counts_res?;
        Ok((rows_res?, counts.total, counts.active.max(0) as usize))
    }

    pub async fn list_for_services_page(
        db: &sqlx::PgPool,
        service_ids: &[PrimaryKey],
        page: i64,
        page_size: i64,
    ) -> Result<(Vec<Self>, i64, usize)> {
        if service_ids.is_empty() {
            return Ok((Vec::new(), 0, 0));
        }
        let page = page.max(1);
        let page_size = page_size.clamp(1, 50);
        let offset = (page - 1) * page_size;
        let (rows_res, counts_res) = tokio::join!(
            sqlx::query_as!(
                Deployment,
                r#"
                SELECT id, service_id, triggered_by_user_id,
                       status as "status: DeploymentStatus",
                       summary, logs, runtime_ref, started_at, finished_at, created_at
                  FROM deployments
                 WHERE service_id = ANY($1)
                 ORDER BY created_at DESC, id DESC
                 LIMIT $2 OFFSET $3
                "#,
                service_ids,
                page_size,
                offset,
            )
            .fetch_all(db),
            sqlx::query!(
                r#"
                SELECT COUNT(*)::BIGINT AS "total!",
                       COUNT(*) FILTER (
                           WHERE status IN ('queued', 'building', 'deploying')
                       )::BIGINT AS "active!"
                  FROM deployments
                 WHERE service_id = ANY($1)
                "#,
                service_ids,
            )
            .fetch_one(db),
        );
        let counts = counts_res?;
        Ok((rows_res?, counts.total, counts.active.max(0) as usize))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::environment::Environment;
    use crate::domain::project::{CreateProject, Project};
    use crate::domain::service::{CreateService, Service};
    use crate::domain::user::Role;
    use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
    use crate::domain::value_objects::slug::Slug;
    use std::collections::BTreeMap;

    #[sqlx::test]
    async fn paginates_service_deployments_and_tracks_active_count_across_pages(db: sqlx::PgPool) {
        let user = crate::test_support::insert_user(
            &db,
            "deploy-pager@example.com",
            Role::Free,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            &db,
            &CreateProject {
                user_id: user.id,
                name: "Pager Proj".to_string(),
                slug: Slug::parse("pager-proj").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: true,
            },
        )
        .await
        .unwrap();
        let prod_slug = Slug::parse("prod").unwrap();
        let env = Environment::create(&db, project.id, "Production", &prod_slug, true)
            .await
            .unwrap();
        let svc = Service::create(
            &db,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "Web".to_string(),
                slug: Slug::parse("web").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".to_string(),
                git_repo: String::new(),
                git_branch: "main".to_string(),
                start_command: String::new(),
                internal_port: 80,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();

        for i in 1..=7 {
            let status = if i == 7 {
                DeploymentStatus::Deploying
            } else {
                DeploymentStatus::Succeeded
            };
            Deployment::create(
                &db,
                svc.id,
                Some(user.id),
                status,
                &format!("Deploy #{i}"),
                "ok",
                "",
            )
            .await
            .unwrap();
        }

        let (page1, total1, active1) = Deployment::list_for_service_page(&db, svc.id, 1, 5)
            .await
            .unwrap();
        assert_eq!(total1, 7);
        assert_eq!(active1, 1);
        assert_eq!(page1.len(), 5);
        assert_eq!(page1[0].summary, "Deploy #7");

        let (page2, total2, active2) = Deployment::list_for_service_page(&db, svc.id, 2, 5)
            .await
            .unwrap();
        assert_eq!(total2, 7);
        assert_eq!(active2, 1);
        assert_eq!(page2.len(), 2);
        assert_eq!(page2[0].summary, "Deploy #2");
        assert_eq!(page2[1].summary, "Deploy #1");
    }
}
