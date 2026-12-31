use super::*;

impl OrchestratorUseCases {
    /// Updates encrypted env vars from raw `.env` text. Returns `true` if
    /// values changed AND an automatic redeploy was triggered.
    pub async fn update_service_env(
        &self,
        user: &User,
        service_id: PrimaryKey,
        raw_env: &str,
    ) -> Result<bool> {
        let parsed = Service::parse_env_text(raw_env)?;
        self.update_service_env_map(user, service_id, parsed).await
    }

    /// Updates encrypted env vars directly from a typed map without lossy
    /// `.env` round-tripping. Returns `true` if values changed AND an automatic
    /// redeploy was triggered.
    pub async fn update_service_env_map(
        &self,
        user: &User,
        service_id: PrimaryKey,
        parsed: BTreeMap<String, String>,
    ) -> Result<bool> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        for k in parsed.keys() {
            if !crate::domain::service::is_valid_env_key(k) {
                return Err(AppError::BadRequest(format!(
                    "Invalid environment variable key '{k}'."
                )));
            }
        }
        if parsed == service.env_vars {
            return Ok(false);
        }
        let added_keys: Vec<&String> = parsed
            .keys()
            .filter(|k| !service.env_vars.contains_key(*k))
            .collect();
        let removed_keys: Vec<&String> = service
            .env_vars
            .keys()
            .filter(|k| !parsed.contains_key(*k))
            .collect();
        let updated_keys: Vec<&String> = parsed
            .iter()
            .filter_map(|(k, v)| service.env_vars.get(k).filter(|old| *old != v).map(|_| k))
            .collect();
        Service::update_env_vars(self.db.as_ref(), service.id, &parsed).await?;
        crate::domain::worm_audit::WormEvent::record_platform_event_bg(
            self.db.clone(),
            service.environment_id,
            crate::domain::worm_audit::AppendWormEvent {
                source: "platform".to_string(),
                event_type: "env.updated".to_string(),
                severity: "notice".to_string(),
                actor: format!("user:{}", user.id),
                resource: format!("service:{}", service.slug),
                service_id: Some(service.id),
                service_name: service.name.clone(),
                idempotency_key: None,
                payload: serde_json::json!({
                    "added_keys": added_keys,
                    "updated_keys": updated_keys,
                    "removed_keys": removed_keys,
                }),
            },
        );

        let should_redeploy = !service.build_only
            && !service.status.is_in_progress()
            && (service.last_deployed_at.is_some()
                || service.status == ServiceStatus::Running
                || !service.runtime_id.is_empty());
        if should_redeploy {
            self.deploy_service_with_options(user, service.id, true)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn rename_service(
        &self,
        user: &User,
        service_id: PrimaryKey,
        new_name: &str,
    ) -> Result<()> {
        let mut service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        let trimmed = new_name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Service name must be between 1 and 80 characters.".to_string(),
            ));
        }

        let new_slug = Slug::from_name(trimmed)?;
        // Check ALL rows in the environment (including soft-deleted services in
        // trash) because Postgres enforces `UNIQUE(environment_id, slug)`.
        let slug_taken = new_slug != service.slug
            && sqlx::query_scalar!(
                "SELECT EXISTS(SELECT 1 FROM services WHERE environment_id = $1 AND id <> $2 AND slug = $3)",
                service.environment_id,
                service.id,
                new_slug.as_str(),
            )
            .fetch_one(self.db.as_ref())
            .await?
            .unwrap_or(false);
        if slug_taken {
            return Err(AppError::BadRequest(format!(
                "Another service in this environment already uses '{}'.",
                new_slug
            )));
        }

        let old_slug = service.slug.clone();
        let mut tx = self.db.begin().await?;
        Service::rename(&mut *tx, service.id, trimmed, &new_slug).await?;

        if new_slug != old_slug {
            // Keep self-referenced internal hostnames (e.g. DATABASE_URL / PGHOST) in sync.
            let old_host = format!("{old_slug}.homebody.internal");
            let new_host = format!("{new_slug}.homebody.internal");
            let mut self_changed = false;
            for v in service.env_vars.values_mut() {
                if v.contains(&old_host) {
                    *v = v.replace(&old_host, &new_host);
                    self_changed = true;
                }
            }
            if self_changed {
                Service::update_env_vars(&mut *tx, service.id, &service.env_vars).await?;
            }

            // Rewrite `${{old_slug.VAR}}` references on ALL sibling services
            // (including soft-deleted ones so restoring them keeps working links).
            let siblings = Service::list_all_for_environment_including_scheduled(
                &mut *tx,
                service.environment_id,
            )
            .await?;
            let old_prefix = format!("${{{{{old_slug}.");
            let new_prefix = format!("${{{{{new_slug}.");
            for mut sib in siblings {
                if sib.id == service.id {
                    continue;
                }
                let mut sib_changed = false;
                for v in sib.env_vars.values_mut() {
                    if v.contains(&old_prefix) {
                        *v = v.replace(&old_prefix, &new_prefix);
                        sib_changed = true;
                    }
                }
                if sib_changed {
                    Service::update_env_vars(&mut *tx, sib.id, &sib.env_vars).await?;
                }
            }
        }
        tx.commit().await?;

        if new_slug != old_slug
            && !service.is_native_builtin_plugin()
            && let Ok(env) = Environment::find_by_id(self.db.as_ref(), service.environment_id).await
        {
            if crate::infra::capabilities::current().local_docker_workloads_enabled()
                && !service.runtime_id.trim().is_empty()
            {
                // Update the live container's private Docker DNS alias immediately so sibling
                // services can resolve `<new_slug>.homebody.internal` without restarting it.
                self.docker
                    .update_network_aliases_for_service(
                        project.slug.as_str(),
                        env.slug.as_str(),
                        old_slug.as_str(),
                        new_slug.as_str(),
                        &service.runtime_id,
                    )
                    .await;
            } else if !crate::infra::capabilities::current().local_docker_workloads_enabled()
                && service.status == ServiceStatus::Running
            {
                // Stop the old container (by old slug + runtime_ref) on Fleet and
                // redeploy under the new slug so `.homebody.internal` DNS updates cleanly.
                crate::infra::fleet::enqueue_service_stop(
                    self.db.as_ref(),
                    &project,
                    &env,
                    &service,
                    None,
                )
                .await;
                let _ = self
                    .deploy_service_with_options(user, service.id, true)
                    .await;
            }
        }

        Ok(())
    }

    pub async fn update_service_source(
        &self,
        user: &User,
        service_id: PrimaryKey,
        image: &str,
        git_repo: &str,
        git_branch: &str,
        internal_port: i32,
    ) -> Result<()> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        if service.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(
                "Built-in zero-container plugins do not have a configurable source.".into(),
            ));
        }
        let port = if (1..=65535).contains(&internal_port) {
            internal_port
        } else {
            service.internal_port
        };
        let branch = if git_branch.trim().is_empty() {
            "main"
        } else {
            git_branch.trim()
        };
        let image = image.trim();
        let git_repo = git_repo.trim();
        if image.is_empty() && git_repo.is_empty() {
            return Err(AppError::BadRequest(
                "Enter either a Git URL / local folder path or a container image.".into(),
            ));
        }
        if !image.is_empty() {
            crate::infra::docker::validate_container_image(image).map_err(AppError::BadRequest)?;
            if !user.is_admin()
                && crate::infra::docker::parse_aws_ecr_host_and_region(image).is_some()
            {
                return Err(AppError::Forbidden(
                    "Private AWS ECR image references require administrator privileges.".into(),
                ));
            }
        }
        if !git_repo.is_empty() {
            if git_repo.starts_with('/')
                && (!user.is_admin()
                    || !crate::infra::capabilities::current().local_docker_workloads_enabled())
            {
                return Err(AppError::Forbidden(
                    "Local host directory builds are only available to administrators on self-hosted servers."
                        .into(),
                ));
            }
            crate::infra::docker::validate_git_source(git_repo, branch)
                .map_err(AppError::BadRequest)?;
        }
        let source_kind = if !git_repo.is_empty() {
            ServiceSourceKind::Git
        } else if service.source_kind == ServiceSourceKind::Plugin {
            ServiceSourceKind::Plugin
        } else {
            ServiceSourceKind::Image
        };
        Service::update_source(
            self.db.as_ref(),
            service.id,
            source_kind,
            image,
            git_repo,
            branch,
            port,
        )
        .await
    }

    pub async fn update_service_build_runner(
        &self,
        user: &User,
        project_id: PrimaryKey,
        inspected_service_id: PrimaryKey,
        target_service_id: Option<PrimaryKey>,
        build_compute_type: &str,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let inspected_service = Service::find_by_id(self.db.as_ref(), inspected_service_id).await?;
        if inspected_service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }

        let target_id = target_service_id
            .filter(|&id| id > 0)
            .unwrap_or(inspected_service_id);
        let target_service = Service::find_by_id(self.db.as_ref(), target_id).await?;
        if target_service.project_id != project.id
            || target_service.environment_id != inspected_service.environment_id
        {
            return Err(AppError::NotFound("Target service not found.".into()));
        }

        let parsed = crate::infra::builds::AwsBuildComputeType::parse(build_compute_type)?;
        if parsed.is_high_tier()
            && crate::infra::capabilities::current().cloud_compute_enabled
            && !user.is_admin()
        {
            return Err(AppError::Forbidden(
                "XL and 2XL build runners require administrator approval.".into(),
            ));
        }

        Service::update_build_compute_type(self.db.as_ref(), target_service.id, parsed.as_str())
            .await
    }

    pub async fn update_service_serverless(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        serverless: bool,
        idle_timeout_minutes: Option<i32>,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if !service.supports_serverless() {
            return Err(AppError::BadRequest(
                "Built-in native plugins do not run a separate container.".into(),
            ));
        }
        let clamped_timeout = idle_timeout_minutes
            .unwrap_or(service.idle_timeout_minutes)
            .clamp(1, 1440);
        if !serverless && service.is_sleeping() {
            crate::domain::billing::check_cloud_compute_deploy_allowed(
                self.db.as_ref(),
                user,
                project.user_id,
                &service,
            )
            .await?;
        }
        let was_multi_replica = service.replicas > 1;
        Service::update_serverless(self.db.as_ref(), service.id, serverless, clamped_timeout)
            .await?;
        if serverless {
            crate::infra::app_proxy::record_service_activity(service.id);
            if was_multi_replica && service.status == ServiceStatus::Running {
                let _ = self
                    .deploy_service_with_options(user, service.id, true)
                    .await;
            }
        } else if service.is_sleeping() {
            let _ = crate::infra::app_proxy::wake_service(self.db.as_ref(), service.id).await;
        }
        Ok(())
    }

    pub async fn update_service_build_only(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        build_only: bool,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if !service.supports_build_only() {
            return Err(AppError::BadRequest(
                "Build-only job mode is only available for Git and Docker image services.".into(),
            ));
        }
        Service::update_build_only(self.db.as_ref(), service.id, build_only).await?;
        if build_only && (service.status == ServiceStatus::Running || service.is_sleeping()) {
            let _ = self.stop_service(user, service.id).await;
        }
        Ok(())
    }

    pub async fn update_service_start_command(
        &self,
        user: &User,
        service_id: PrimaryKey,
        start_command: &str,
    ) -> Result<()> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        if service.is_native_builtin_plugin() {
            return Err(AppError::BadRequest(
                "Built-in zero-container plugins do not support a container start command.".into(),
            ));
        }
        let cleaned = validate_start_command(start_command)?;
        Service::update_start_command(self.db.as_ref(), service.id, cleaned).await?;
        crate::domain::worm_audit::WormEvent::record_platform_event_bg(
            self.db.clone(),
            service.environment_id,
            crate::domain::worm_audit::AppendWormEvent {
                source: "platform".to_string(),
                event_type: "service.start_command_updated".to_string(),
                severity: "notice".to_string(),
                actor: format!("user:{}", user.id),
                resource: format!("service:{}", service.slug),
                service_id: Some(service.id),
                service_name: service.name.clone(),
                idempotency_key: None,
                payload: serde_json::json!({
                    "service_id": service.id,
                    "custom": !cleaned.is_empty(),
                }),
            },
        );
        Ok(())
    }

    /// Links a single variable from a sibling service in the same environment
    /// using a live `${{source_slug.SOURCE_KEY}}` reference.
    pub async fn link_service_env(
        &self,
        user: &User,
        service_id: PrimaryKey,
        source_service_id: PrimaryKey,
        source_key: &str,
        target_key: Option<&str>,
    ) -> Result<()> {
        let mut service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        if service.id == source_service_id {
            return Err(AppError::BadRequest(
                "A service cannot link an environment variable to itself.".to_string(),
            ));
        }

        let source = Service::find_by_id(self.db.as_ref(), source_service_id).await?;
        if source.project_id != service.project_id
            || source.environment_id != service.environment_id
        {
            return Err(AppError::BadRequest(
                "Variables can only be linked between services in the same environment."
                    .to_string(),
            ));
        }

        let source_key = source_key.trim();
        let explicit_target = target_key.map(str::trim).filter(|k| !k.is_empty());

        if !crate::domain::service::is_valid_env_key(source_key) {
            return Err(AppError::BadRequest(
                "Environment variable names must use letters, digits, and underscores.".to_string(),
            ));
        }

        let is_virtual = matches!(
            source_key,
            "HOMEBODY_PRIVATE_HOST" | "HOMEBODY_PRIVATE_PORT"
        );
        if !is_virtual && !source.env_vars.contains_key(source_key) {
            return Err(AppError::BadRequest(format!(
                "{} does not define '{}'.",
                source.name, source_key
            )));
        }

        let expr = Service::reference_expr(source.slug.as_str(), source_key);
        let final_target_key = match explicit_target {
            Some(k) => {
                if !crate::domain::service::is_valid_env_key(k) {
                    return Err(AppError::BadRequest(
                        "Environment variable names must use letters, digits, and underscores."
                            .to_string(),
                    ));
                }
                k.to_string()
            }
            None => resolve_non_colliding_target_key(
                &service.env_vars,
                source.slug.as_str(),
                source_key,
                &expr,
            ),
        };
        service.env_vars.insert(final_target_key, expr);
        Service::update_env_vars(self.db.as_ref(), service.id, &service.env_vars).await
    }

    /// Links all primary exported variables (e.g. `DATABASE_URL`, `PGHOST`,
    /// `REDIS_URL`, `S3_*`) from a sibling service in one click.
    pub async fn link_all_primary_from_sibling(
        &self,
        user: &User,
        service_id: PrimaryKey,
        source_service_id: PrimaryKey,
    ) -> Result<usize> {
        let mut service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        if service.id == source_service_id {
            return Err(AppError::BadRequest(
                "A service cannot link to itself.".to_string(),
            ));
        }
        let source = Service::find_by_id(self.db.as_ref(), source_service_id).await?;
        if source.project_id != service.project_id
            || source.environment_id != service.environment_id
        {
            return Err(AppError::BadRequest(
                "Variables can only be linked between services in the same environment."
                    .to_string(),
            ));
        }

        let groups = service.sibling_var_groups(std::slice::from_ref(&source));
        let mut linked = 0usize;
        if let Some(group) = groups.first() {
            for var in &group.vars {
                if var.is_primary {
                    let expr = Service::reference_expr(source.slug.as_str(), &var.key);
                    let target_key = resolve_non_colliding_target_key(
                        &service.env_vars,
                        source.slug.as_str(),
                        &var.key,
                        &expr,
                    );
                    service.env_vars.insert(target_key, expr);
                    linked += 1;
                }
            }
            if linked == 0 {
                let expr = Service::reference_expr(source.slug.as_str(), "HOMEBODY_PRIVATE_HOST");
                service.env_vars.insert(
                    format!(
                        "{}_HOST",
                        source.slug.as_str().to_ascii_uppercase().replace('-', "_")
                    ),
                    expr,
                );
                linked = 1;
            }
        }
        Service::update_env_vars(self.db.as_ref(), service.id, &service.env_vars).await?;
        Ok(linked)
    }

    /// Removes a linked environment variable key from a service.
    pub async fn unlink_service_env(
        &self,
        user: &User,
        service_id: PrimaryKey,
        target_key: &str,
    ) -> Result<()> {
        let mut service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        service.env_vars.remove(target_key.trim());
        Service::update_env_vars(self.db.as_ref(), service.id, &service.env_vars).await
    }

    /// Updates the replica count (`1..=8`) for a stateless application service
    /// and triggers a fast cached-image blue/green rollout if it is currently running.
    pub async fn scale_service_replicas(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        replicas: i32,
    ) -> Result<Option<Deployment>> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if !service.supports_replicas() {
            return Err(AppError::BadRequest(
                "Only stateless application services support multiple replicas (databases and built-in plugins stay at 1).".into(),
            ));
        }
        let caps = crate::infra::capabilities::current();
        let owner_is_pro = if caps.cloud_compute_enabled && !user.is_admin() {
            if project.user_id == user.id {
                user.is_pro()
            } else {
                User::find_by_id(self.db.as_ref(), project.user_id)
                    .await
                    .map(|owner| owner.is_pro() || owner.is_admin())
                    .unwrap_or(false)
            }
        } else {
            true
        };
        let max_replicas = if caps.cloud_compute_enabled && !user.is_admin() {
            if owner_is_pro { 4 } else { 1 }
        } else {
            crate::domain::service::MAX_SERVICE_REPLICAS
        };
        if caps.cloud_compute_enabled && !user.is_admin() && replicas > max_replicas {
            return Err(AppError::Forbidden(format!(
                "Your plan supports up to {max_replicas} replica(s) per service. Upgrade on /upgrade for higher replica limits."
            )));
        }
        let clamped = replicas.clamp(1, max_replicas);
        let changed = service.replicas != clamped || (clamped > 1 && service.serverless);
        Service::update_replicas(self.db.as_ref(), service.id, clamped).await?;
        if changed {
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                self.db.clone(),
                service.environment_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: "service.scaled".to_string(),
                    severity: "notice".to_string(),
                    actor: format!("user:{}", user.id),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "previous_replicas": service.replicas,
                        "new_replicas": clamped,
                    }),
                },
            );
        }
        let _ = crate::domain::fleet::ServiceFleetTarget::update_replicas_for_service(
            self.db.as_ref(),
            service.id,
            clamped,
        )
        .await;
        let should_rollout = changed
            && (service.status == ServiceStatus::Running
                || (clamped > 1 && service.status == ServiceStatus::Sleeping));
        if should_rollout {
            let deployment = self
                .deploy_service_with_options(user, service.id, true)
                .await?;
            return Ok(Some(deployment));
        }
        Ok(None)
    }

    /// Updates optional container CPU, memory, and PIDs caps for a service and
    /// triggers a cached-image rollout when the service is currently running.
    pub async fn update_service_resource_limits(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        limits: crate::domain::service::ServiceLimits,
    ) -> Result<Option<Deployment>> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if !service.supports_resource_limits() {
            return Err(AppError::BadRequest(
                "Built-in native plugins run inside Homebody and do not use container resource limits.".into(),
            ));
        }
        limits.validate()?;
        let caps = crate::infra::capabilities::current();
        let limits = if caps.cloud_compute_enabled && !user.is_admin() {
            let owner_is_pro = if user.id == project.user_id {
                user.is_pro() || user.is_admin()
            } else {
                User::find_by_id(self.db.as_ref(), project.user_id)
                    .await
                    .map(|owner| owner.is_pro() || owner.is_admin())
                    .unwrap_or(false)
            };
            let ceilings = caps.cloud_ceilings_for_plan(owner_is_pro);
            let max_cpu = ceilings.cpu_limit_millicores.unwrap_or(500);
            let max_mem = ceilings.memory_limit_mb.unwrap_or(512);
            let max_pids = ceilings.pids_limit.unwrap_or(256);
            if limits.cpu_limit_millicores.is_some_and(|v| v > max_cpu)
                || limits.memory_limit_mb.is_some_and(|v| v > max_mem)
                || limits.pids_limit.is_some_and(|v| v > max_pids)
            {
                let cpu_label = format!("{:.2}", f64::from(max_cpu) / 1000.0)
                    .trim_end_matches('0')
                    .trim_end_matches('.')
                    .to_string();
                let hint = if owner_is_pro {
                    format!(
                        "Pro plan supports up to {cpu_label} vCPU, {max_mem} MiB RAM, and {max_pids} PIDs per container."
                    )
                } else {
                    format!(
                        "Free plan supports up to {cpu_label} vCPU, {max_mem} MiB RAM, and {max_pids} PIDs per container. Upgrade on /upgrade for up to 4 vCPU and 4096 MiB RAM."
                    )
                };
                return Err(AppError::Forbidden(hint));
            }
            caps.effective_limits_for_plan(limits, owner_is_pro)
        } else {
            limits
        };
        let previous = service.resource_limits();
        let changed = previous != limits;
        Service::update_resource_limits(self.db.as_ref(), service.id, limits).await?;
        if changed {
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                self.db.clone(),
                service.environment_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: "service.limits_updated".to_string(),
                    severity: "notice".to_string(),
                    actor: format!("user:{}", user.id),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "cpu_limit_millicores": limits.cpu_limit_millicores,
                        "memory_limit_mb": limits.memory_limit_mb,
                        "pids_limit": limits.pids_limit,
                    }),
                },
            );
        }
        if changed && service.status == ServiceStatus::Running {
            let deployment = self
                .deploy_service_with_options(user, service.id, true)
                .await?;
            return Ok(Some(deployment));
        }
        Ok(None)
    }

    /// Assigns regional Fleet Servers to a stateless application service, stops
    /// containers on any removed regions, removes stale regional LB backends,
    /// and queues immediate rollouts on assigned regions if currently running.
    pub async fn set_service_fleet_targets(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        node_ids: &[PrimaryKey],
        replicas_per_region: Option<i32>,
    ) -> Result<(Vec<PrimaryKey>, usize)> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        if !service.supports_replicas() {
            return Err(AppError::BadRequest(
                "Only stateless application services can deploy across multi-region fleet servers."
                    .into(),
            ));
        }

        let caps = crate::infra::capabilities::current();
        if caps.cloud_compute_enabled && !user.is_admin() {
            return Err(AppError::Forbidden(
                "Workloads are scheduled automatically on hosted projects.".into(),
            ));
        }

        let valid_nodes = crate::domain::fleet::FleetNode::list_all(self.db.as_ref()).await?;
        let valid_set: HashSet<PrimaryKey> = valid_nodes
            .iter()
            .filter(|n| {
                n.accepts_workloads && (!caps.require_strict_compute_nodes || n.strict_isolation)
            })
            .map(|n| n.id)
            .collect();
        let mut clean_ids: Vec<PrimaryKey> = node_ids
            .iter()
            .copied()
            .filter(|id| valid_set.contains(id))
            .collect();
        clean_ids.sort_unstable();
        clean_ids.dedup();

        let replicas = replicas_per_region
            .unwrap_or(service.effective_replicas())
            .clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS);
        let prev_targets = crate::domain::fleet::ServiceFleetTarget::list_for_service(
            self.db.as_ref(),
            service.id,
        )
        .await
        .unwrap_or_default();
        let removed_ids = crate::domain::fleet::ServiceFleetTarget::replace_for_service(
            self.db.as_ref(),
            service.id,
            &clean_ids,
            replicas,
        )
        .await?;

        let env = Environment::find_by_id(self.db.as_ref(), service.environment_id).await?;
        if !removed_ids.is_empty() {
            crate::infra::fleet::enqueue_service_stop(
                self.db.as_ref(),
                &project,
                &env,
                &service,
                Some(&removed_ids),
            )
            .await;
            for node in valid_nodes.iter().filter(|n| removed_ids.contains(&n.id)) {
                let target_url = prev_targets
                    .iter()
                    .find(|t| t.fleet_node_id == node.id)
                    .map(|t| t.public_url.as_str())
                    .filter(|u| !u.is_empty())
                    .unwrap_or(node.public_url.as_str());
                if !target_url.is_empty() {
                    crate::infra::fleet::cleanup_fleet_target_route(
                        self.db.as_ref(),
                        node,
                        target_url,
                    )
                    .await;
                }
            }
        }

        if service.status == ServiceStatus::Running && !clean_ids.is_empty() {
            let siblings =
                Service::list_for_environment(self.db.as_ref(), service.environment_id).await?;
            let resolved = service.resolve_env_vars(&siblings);
            let needs_gh_token = (service.source_kind == ServiceSourceKind::Git
                && service.git_repo.starts_with("https://github.com/"))
                || service.image.trim().starts_with("ghcr.io/");
            let gh_token = if needs_gh_token {
                let explicit = resolved
                    .resolved
                    .get("GITHUB_TOKEN")
                    .or_else(|| resolved.resolved.get("GH_TOKEN"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                match explicit {
                    Some(tok) => Some(tok),
                    None => {
                        crate::infra::source_picker::resolve_github_token_for_project(
                            self.db.as_ref(),
                            Some(user.id),
                            project.user_id,
                            user.is_admin() || !caps.cloud_compute_enabled,
                        )
                        .await
                    }
                }
            } else {
                None
            };
            let queued = crate::infra::fleet::enqueue_service_deploy(
                self.db.as_ref(),
                &project,
                &env,
                &service,
                None,
                &resolved.resolved,
                gh_token,
            )
            .await;
            return Ok((clean_ids, queued));
        }
        Ok((clean_ids, 0))
    }
}

/// Picks `source_key` when unused or already pointing at `expected_expr`, or
/// prefixes it with `{SOURCE_SLUG_UPPER}_` when `source_key` is already bound
/// to another service/value so linking a second sibling database never silently
/// clobbers the first one's `DATABASE_URL` / `PGHOST` / `REDIS_URL`.
fn resolve_non_colliding_target_key(
    existing: &std::collections::BTreeMap<String, String>,
    source_slug: &str,
    source_key: &str,
    expected_expr: &str,
) -> String {
    match existing.get(source_key) {
        None => source_key.to_string(),
        Some(val) if val.trim().is_empty() || val.trim() == expected_expr => source_key.to_string(),
        Some(_) => {
            let prefix = source_slug
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            let candidate = format!("{prefix}_{source_key}");
            if crate::domain::service::is_valid_env_key(&candidate) {
                candidate
            } else {
                source_key.to_string()
            }
        }
    }
}
