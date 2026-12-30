use super::*;

impl OrchestratorUseCases {
    /// Attaches or detaches a sibling service to/from a WORM Audit Log plugin
    /// (controls HTTP mutation capture scope and canvas arrows).
    pub async fn set_worm_audit_attachment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        worm_service_id: PrimaryKey,
        target_service_id: PrimaryKey,
        attach: bool,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let worm_svc = Service::find_by_id(self.db.as_ref(), worm_service_id).await?;
        if worm_svc.project_id != project.id || !worm_svc.is_worm_audit_plugin() {
            return Err(AppError::NotFound(
                "WORM Audit Log plugin not found.".into(),
            ));
        }
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id || target.environment_id != worm_svc.environment_id {
            return Err(AppError::NotFound("Target service not found.".into()));
        }
        if attach && target.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(
                "Cannot attach a native plugin to Audit Log (WORM).".into(),
            ));
        }

        let env = Environment::find_by_id(self.db.as_ref(), worm_svc.environment_id).await?;
        let _ = crate::domain::worm_audit::WormVault::ensure_for_service(
            self.db.as_ref(),
            &worm_svc,
            &project,
            &env,
        )
        .await?;

        let mut ids = worm_svc.worm_audit_attached_ids();
        if attach {
            if !ids.contains(&target.id) {
                ids.push(target.id);
            }
            if worm_svc.status != ServiceStatus::Running {
                Service::update_runtime_state(
                    self.db.as_ref(),
                    worm_svc.id,
                    ServiceStatus::Running,
                    "builtin:worm-audit",
                    true,
                )
                .await?;
            }
        } else {
            ids.retain(|&id| id != target.id);
        }
        let encoded = Service::encode_worm_audit_attached_ids(&ids);
        Service::update_plugin_config_json(self.db.as_ref(), worm_svc.id, &encoded).await?;
        crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        Ok(())
    }

    /// Wires `WORM_INGEST_URL` and `WORM_WRITE_TOKEN` into an attached sibling
    /// service's encrypted env vars in one click (and redeploys if running).
    pub async fn inject_worm_env_into_service(
        &self,
        user: &User,
        project_id: PrimaryKey,
        worm_service_id: PrimaryKey,
        target_service_id: PrimaryKey,
        base_origin: &str,
    ) -> Result<bool> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let worm_svc = Service::find_by_id(self.db.as_ref(), worm_service_id).await?;
        if worm_svc.project_id != project.id || !worm_svc.is_worm_audit_plugin() {
            return Err(AppError::NotFound(
                "WORM Audit Log plugin not found.".into(),
            ));
        }
        let target = Service::find_by_id(self.db.as_ref(), target_service_id).await?;
        if target.project_id != project.id || target.environment_id != worm_svc.environment_id {
            return Err(AppError::NotFound("Target service not found.".into()));
        }
        if target.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(
                "Cannot inject WORM environment variables into a native plugin.".into(),
            ));
        }

        let env = Environment::find_by_id(self.db.as_ref(), worm_svc.environment_id).await?;
        let vault = crate::domain::worm_audit::WormVault::ensure_for_service(
            self.db.as_ref(),
            &worm_svc,
            &project,
            &env,
        )
        .await?;
        let write_token = vault.decrypted_write_token()?;
        if write_token.is_empty() {
            return Err(AppError::BadRequest(
                "Rotate the write token first to generate a new ingest credential.".into(),
            ));
        }

        let mut env_vars = target.env_vars.clone();
        env_vars.insert("WORM_INGEST_URL".to_string(), vault.ingest_url(base_origin));
        env_vars.insert("WORM_WRITE_TOKEN".to_string(), write_token);
        Service::update_env_vars(self.db.as_ref(), target.id, &env_vars).await?;

        let _ = crate::domain::worm_audit::WormEvent::append(
            self.db.as_ref(),
            vault.id,
            crate::domain::worm_audit::AppendWormEvent {
                source: "vault".to_string(),
                event_type: "vault.credentials_wired".to_string(),
                severity: "notice".to_string(),
                actor: format!("user:{}", user.id),
                resource: format!("service:{}", target.slug),
                service_id: Some(target.id),
                service_name: target.name.clone(),
                idempotency_key: None,
                payload: serde_json::json!({
                    "injected_keys": ["WORM_INGEST_URL", "WORM_WRITE_TOKEN"],
                }),
            },
        )
        .await;

        let should_redeploy = !target.build_only
            && !target.status.is_in_progress()
            && (target.last_deployed_at.is_some()
                || target.status == ServiceStatus::Running
                || !target.runtime_id.is_empty());
        if should_redeploy {
            self.deploy_service_with_options(user, target.id, true)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn update_worm_capture_settings(
        &self,
        user: &User,
        project_id: PrimaryKey,
        worm_service_id: PrimaryKey,
        capture_platform_events: bool,
        capture_http_mutations: bool,
        http_path_prefixes: &str,
    ) -> Result<crate::domain::worm_audit::WormVault> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let worm_svc = Service::find_by_id(self.db.as_ref(), worm_service_id).await?;
        if worm_svc.project_id != project.id || !worm_svc.is_worm_audit_plugin() {
            return Err(AppError::NotFound(
                "WORM Audit Log plugin not found.".into(),
            ));
        }
        let env = Environment::find_by_id(self.db.as_ref(), worm_svc.environment_id).await?;
        let vault = crate::domain::worm_audit::WormVault::ensure_for_service(
            self.db.as_ref(),
            &worm_svc,
            &project,
            &env,
        )
        .await?;
        let updated = crate::domain::worm_audit::WormVault::update_capture_settings(
            self.db.as_ref(),
            vault.id,
            capture_platform_events,
            capture_http_mutations,
            http_path_prefixes,
            &format!("user:{}", user.id),
        )
        .await?;
        crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        Ok(updated)
    }

    pub async fn rotate_worm_write_token(
        &self,
        user: &User,
        project_id: PrimaryKey,
        worm_service_id: PrimaryKey,
    ) -> Result<(crate::domain::worm_audit::WormVault, String)> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let worm_svc = Service::find_by_id(self.db.as_ref(), worm_service_id).await?;
        if worm_svc.project_id != project.id || !worm_svc.is_worm_audit_plugin() {
            return Err(AppError::NotFound(
                "WORM Audit Log plugin not found.".into(),
            ));
        }
        let env = Environment::find_by_id(self.db.as_ref(), worm_svc.environment_id).await?;
        let vault = crate::domain::worm_audit::WormVault::ensure_for_service(
            self.db.as_ref(),
            &worm_svc,
            &project,
            &env,
        )
        .await?;
        crate::domain::worm_audit::WormVault::rotate_write_token(
            self.db.as_ref(),
            vault.id,
            &format!("user:{}", user.id),
        )
        .await
    }
}
