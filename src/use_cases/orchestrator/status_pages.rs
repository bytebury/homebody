use super::*;

impl OrchestratorUseCases {
    /// Attaches or detaches a sibling service to/from a Status Page plugin and
    /// syncs its monitor row immediately.
    pub async fn set_status_page_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        status_service_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let status_svc = Service::find_by_id(self.db.as_ref(), status_service_id).await?;
        if status_svc.project_id != project.id || !status_svc.is_status_page_plugin() {
            return Err(AppError::NotFound("Status Page plugin not found.".into()));
        }
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id || target.environment_id != status_svc.environment_id {
            return Err(AppError::NotFound("Target service not found.".into()));
        }
        if attach && !target.is_status_page_eligible() {
            return Err(AppError::BadRequest(
                "Status Page only monitors application services (databases and infrastructure plugins are excluded)."
                    .into(),
            ));
        }

        let _ = crate::domain::status_page::StatusPage::ensure_for_service(
            self.db.as_ref(),
            &status_svc,
            &project,
        )
        .await?;

        let mut ids = status_svc.status_page_attached_ids();
        if attach {
            if !ids.contains(&target.id) {
                ids.push(target.id);
            }
            if status_svc.status != ServiceStatus::Running {
                Service::update_runtime_state(
                    self.db.as_ref(),
                    status_svc.id,
                    ServiceStatus::Running,
                    "builtin:status-page",
                    true,
                )
                .await?;
            }
        } else {
            ids.retain(|&id| id != target.id);
        }

        let json = Service::encode_status_page_attached_ids(&ids);
        Service::update_plugin_config_json(self.db.as_ref(), status_svc.id, &json).await?;

        let env_services =
            Service::list_for_environment(self.db.as_ref(), status_svc.environment_id).await?;
        crate::domain::status_page::StatusMonitor::sync_attached_services(
            self.db.as_ref(),
            status_svc.id,
            &env_services,
            &ids,
        )
        .await?;

        if attach {
            let db_bg = self.db.clone();
            let sid = status_svc.id;
            tokio::spawn(async move {
                let _ =
                    crate::infra::status_monitor::probe_status_page_now(db_bg.as_ref(), sid).await;
            });
        }
        Ok(())
    }
}
