use super::*;

impl OrchestratorUseCases {
    pub async fn create_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        req: CreateCronJobRequest<'_>,
    ) -> Result<crate::domain::cron_job::CronJob> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }

        let mut resolved_target_name = String::new();
        if let Some(tid) = req.target_service_id {
            let target = Service::find_by_id(self.db.as_ref(), tid).await?;
            if target.project_id != project.id || target.environment_id != cron_svc.environment_id {
                return Err(AppError::BadRequest(
                    "Target service must belong to the same project and environment.".into(),
                ));
            }
            if target.is_native_builtin_plugin() {
                return Err(AppError::BadRequest(
                    "Select an application, database, or container service as the cron target."
                        .into(),
                ));
            }
            resolved_target_name = target.name;
        }

        let auto_name = if !req.name.trim().is_empty() {
            req.name.trim().to_string()
        } else if crate::domain::cron_job::normalize_job_kind(req.job_kind) == "service_command" {
            if resolved_target_name.is_empty() {
                "Run Service".to_string()
            } else {
                format!("Run {resolved_target_name}")
            }
        } else {
            let method = crate::domain::cron_job::normalize_http_method(req.http_method);
            if !resolved_target_name.is_empty() {
                let path = if req.http_url.trim().is_empty() {
                    "/"
                } else {
                    req.http_url.trim()
                };
                format!("{method} {resolved_target_name}{path}")
            } else if let Ok(parsed) = url::Url::parse(req.http_url.trim()) {
                let host = parsed.host_str().unwrap_or("endpoint");
                let path = parsed.path();
                if path == "/" {
                    format!("{method} {host}")
                } else {
                    format!("{method} {host}{path}")
                }
            } else {
                format!("{method} HTTP Job")
            }
        };

        crate::domain::cron_job::CronJob::create(
            self.db.as_ref(),
            crate::domain::cron_job::CreateCronJobInput {
                cron_service_id: cron_svc.id,
                project_id: project.id,
                environment_id: cron_svc.environment_id,
                name: &auto_name,
                schedule: req.schedule,
                job_kind: req.job_kind,
                target_service_id: req.target_service_id,
                command_override: req.command_override,
                http_method: req.http_method,
                http_url: req.http_url,
                http_headers: req.http_headers,
                http_body: req.http_body,
                timeout_secs: req.timeout_secs,
            },
        )
        .await
    }

    pub async fn toggle_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<bool> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        let next = !job.enabled;
        crate::domain::cron_job::CronJob::set_enabled(self.db.as_ref(), job.id, cron_svc.id, next)
            .await?;
        Ok(next)
    }

    pub async fn delete_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        if !crate::domain::cron_job::CronJob::delete_for_service(
            self.db.as_ref(),
            job_id,
            cron_svc.id,
        )
        .await?
        {
            return Err(AppError::NotFound("Cron job not found.".into()));
        }
        Ok(())
    }

    pub async fn start_cron_job_now(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<(String, crate::domain::cron_job::CronRun)> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        if job.job_kind == "service_command"
            && !crate::infra::capabilities::current().local_docker_workloads_enabled()
        {
            return Err(AppError::Forbidden(
                "One-shot container command cron jobs are disabled on Cloud Compute control planes. Use an HTTP Endpoint cron job instead."
                    .into(),
            ));
        }
        let job_name = job.name.clone();
        let run = crate::infra::cron_runner::trigger_job_background(self.db.clone(), job, "manual")
            .await?;
        Ok((job_name, run))
    }

    pub async fn run_cron_job_now(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<crate::domain::cron_job::CronRun> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        if job.job_kind == "service_command"
            && !crate::infra::capabilities::current().local_docker_workloads_enabled()
        {
            return Err(AppError::Forbidden(
                "One-shot container command cron jobs are disabled on Cloud Compute control planes. Use an HTTP Endpoint cron job instead."
                    .into(),
            ));
        }
        crate::infra::cron_runner::execute_job(self.db.as_ref(), &job, "manual").await
    }
}
