use super::*;

impl OrchestratorUseCases {
    async fn set_native_plugin_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
        plugin_slug: &str,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id || target.environment_id != environment_id {
            return Err(AppError::NotFound("Target service not found.".into()));
        }
        if target.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(format!(
                "{plugin_slug} cannot attach to a built-in host plugin."
            )));
        }

        let (existing, builtin_runtime_id) = match plugin_slug {
            "telemetry" => (
                Service::find_telemetry_for_environment(self.db.as_ref(), environment_id).await?,
                "builtin:telemetry",
            ),
            "homebody-builds" => (
                Service::find_builds_for_environment(self.db.as_ref(), environment_id).await?,
                "builtin:builds",
            ),
            "homebody-backups" => (
                Service::find_backups_for_environment(self.db.as_ref(), environment_id).await?,
                "builtin:backups",
            ),
            _ => (None, ""),
        };

        let plugin_svc = match existing {
            Some(svc) => svc,
            None => {
                if !attach {
                    return Ok(());
                }
                let mut overrides = BTreeMap::new();
                overrides.insert("attach_service_id".to_string(), target.id.to_string());
                return self
                    .install_plugin(
                        user,
                        plugin_slug,
                        project.id,
                        Some(environment_id),
                        None,
                        &overrides,
                    )
                    .await
                    .map(|_| ());
            }
        };

        let mut ids = plugin_svc.attached_service_ids();
        if attach {
            if !ids.contains(&target.id) {
                ids.push(target.id);
            }
            if plugin_svc.status != ServiceStatus::Running {
                Service::update_runtime_state(
                    self.db.as_ref(),
                    plugin_svc.id,
                    ServiceStatus::Running,
                    builtin_runtime_id,
                    true,
                )
                .await?;
            }
        } else {
            ids.retain(|&id| id != target.id);
        }

        let json = Service::encode_attached_service_ids(&ids);
        Service::update_plugin_config_json(self.db.as_ref(), plugin_svc.id, &json).await?;
        if plugin_slug == "telemetry" {
            crate::infra::app_proxy::sync_environment_telemetry(self.db.as_ref(), environment_id)
                .await;
        }
        Ok(())
    }

    /// Attaches or detaches a specific service to/from the environment's
    /// Telemetry plugin, immediately updating proxy routing & tunnel ingress.
    pub async fn set_telemetry_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
    ) -> Result<()> {
        self.set_native_plugin_attachment(
            user,
            project_id,
            environment_id,
            target_service_id,
            attach,
            "telemetry",
        )
        .await
    }

    /// Enables or disables off-box Homebody Builds for a specific service
    /// directly in its settings (without installing a separate canvas plugin).
    pub async fn set_builds_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id || target.environment_id != environment_id {
            return Err(AppError::NotFound("Target service not found.".into()));
        }
        if target.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(
                "Homebody Builds cannot attach to a built-in host plugin.".into(),
            ));
        }
        Service::set_offload_builds(self.db.as_ref(), target.id, attach).await?;
        // Keep any legacy `builtin:builds` plugin service in sync if present.
        if let Some(legacy) =
            Service::find_builds_for_environment(self.db.as_ref(), environment_id).await?
        {
            let mut ids = legacy.attached_service_ids();
            if attach {
                if !ids.contains(&target.id) {
                    ids.push(target.id);
                }
            } else {
                ids.retain(|&id| id != target.id);
            }
            let json = Service::encode_attached_service_ids(&ids);
            let _ = Service::update_plugin_config_json(self.db.as_ref(), legacy.id, &json).await;
        }
        Ok(())
    }

    /// Attaches or detaches a specific service to/from the environment's
    /// Homebody Backups plugin (auto-installing the plugin on first attach).
    pub async fn set_backups_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
    ) -> Result<()> {
        self.set_native_plugin_attachment(
            user,
            project_id,
            environment_id,
            target_service_id,
            attach,
            "homebody-backups",
        )
        .await
    }

    pub async fn trigger_service_backup(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        target_service_id: PrimaryKey,
    ) -> Result<crate::infra::backups::ServiceBackup> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if service.is_backups_plugin() {
            if target.environment_id != service.environment_id {
                return Err(AppError::NotFound("Service not found.".into()));
            }
        } else if target.id != service.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        let env = Environment::find_by_id(self.db.as_ref(), target.environment_id).await?;
        let backup = crate::infra::backups::run_service_backup(
            self.db.as_ref(),
            &project,
            &env,
            &target,
            "manual",
        )
        .await?;
        crate::domain::worm_audit::WormEvent::record_platform_event_bg(
            self.db.clone(),
            env.id,
            crate::domain::worm_audit::AppendWormEvent {
                source: "platform".to_string(),
                event_type: "backup.created".to_string(),
                severity: "info".to_string(),
                actor: format!("user:{}", user.id),
                resource: format!("backup:{}", backup.id),
                service_id: Some(target.id),
                service_name: target.name.clone(),
                idempotency_key: Some(format!("backup-created-{}", backup.id)),
                payload: serde_json::json!({
                    "backup_id": backup.id,
                    "engine": backup.engine,
                    "size_bytes": backup.size_bytes,
                    "storage_backend": backup.storage_backend,
                }),
            },
        );
        Ok(backup)
    }

    async fn load_verified_backup_for_service(
        &self,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        backup_id: PrimaryKey,
    ) -> Result<crate::infra::backups::ServiceBackup> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project_id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        let backup =
            crate::infra::backups::ServiceBackup::find_by_id(self.db.as_ref(), backup_id).await?;
        if backup.project_id != Some(project_id) {
            return Err(AppError::NotFound("Backup not found.".into()));
        }
        if service.is_backups_plugin() {
            if backup.environment_id.is_some()
                && backup.environment_id != Some(service.environment_id)
            {
                return Err(AppError::NotFound("Backup not found.".into()));
            }
        } else if backup.service_id != Some(service.id) {
            return Err(AppError::NotFound("Backup not found.".into()));
        }
        Ok(backup)
    }

    pub async fn restore_service_backup(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        backup_id: PrimaryKey,
    ) -> Result<String> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }

        let (target, backup) = if service.is_backups_plugin() {
            let backup = self
                .load_verified_backup_for_service(project.id, service_id, backup_id)
                .await?;
            let target_id = backup.service_id.ok_or_else(|| {
                AppError::BadRequest(
                    "The original service was deleted. Open your target database's Database tab to restore this snapshot directly into it."
                        .into(),
                )
            })?;
            let target = Service::find_by_id(self.db.as_ref(), target_id).await?;
            if target.project_id != project.id {
                return Err(AppError::NotFound("Backup not found.".into()));
            }
            (target, backup)
        } else {
            let backup =
                crate::infra::backups::ServiceBackup::find_by_id(self.db.as_ref(), backup_id)
                    .await?;
            if backup.project_id != Some(project.id) {
                return Err(AppError::NotFound("Backup not found.".into()));
            }
            let backup_engine = crate::infra::backups::BackupEngine::parse(&backup.engine);
            let target_engine = crate::infra::backups::BackupEngine::detect(&service);
            if backup.service_id != Some(service.id) && backup_engine != target_engine {
                return Err(AppError::BadRequest(format!(
                    "Snapshot #{} is a {} backup and cannot be restored into a {} service.",
                    backup.id,
                    backup_engine.label(),
                    target_engine.label()
                )));
            }
            (service, backup)
        };

        let env = Environment::find_by_id(self.db.as_ref(), target.environment_id).await?;
        crate::infra::backups::restore_service_backup(
            self.db.as_ref(),
            &project,
            &env,
            &target,
            &backup,
        )
        .await
    }

    pub async fn delete_service_backup(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        backup_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let backup = self
            .load_verified_backup_for_service(project.id, service_id, backup_id)
            .await?;
        crate::infra::backups::delete_backup(self.db.as_ref(), &backup).await
    }

    pub async fn download_service_backup(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        backup_id: PrimaryKey,
    ) -> Result<(String, Vec<u8>)> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_read(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        let backup =
            crate::infra::backups::ServiceBackup::find_by_id(self.db.as_ref(), backup_id).await?;
        if backup.project_id != Some(project.id) {
            return Err(AppError::NotFound("Backup not found.".into()));
        }
        if service.is_backups_plugin() {
            if backup.environment_id.is_some()
                && backup.environment_id != Some(service.environment_id)
            {
                return Err(AppError::NotFound("Backup not found.".into()));
            }
        } else if backup.service_id != Some(service.id) {
            let backup_engine = crate::infra::backups::BackupEngine::parse(&backup.engine);
            let target_engine = crate::infra::backups::BackupEngine::detect(&service);
            if backup_engine != target_engine {
                return Err(AppError::NotFound("Backup not found.".into()));
            }
        }
        crate::infra::backups::download_backup_bytes(self.db.as_ref(), &backup).await
    }
}
