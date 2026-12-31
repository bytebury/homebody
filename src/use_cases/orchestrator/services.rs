use super::*;

impl OrchestratorUseCases {
    #[allow(clippy::too_many_arguments)]
    pub async fn create_service(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        name: &str,
        source_kind: ServiceSourceKind,
        image: &str,
        git_repo: &str,
        git_branch: &str,
        start_command: &str,
        internal_port: i32,
        _public_domain: &str,
        raw_env: &str,
    ) -> Result<Service> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let env = Environment::find_by_id(self.db.as_ref(), environment_id).await?;
        if env.project_id != project.id {
            return Err(AppError::Forbidden(
                "Environment does not belong to this project.".to_string(),
            ));
        }

        let name = name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Service name must be between 1 and 80 characters.".to_string(),
            ));
        }
        if !(1..=65535).contains(&internal_port) {
            return Err(AppError::BadRequest(
                "Internal port must be between 1 and 65535.".to_string(),
            ));
        }
        let image = image.trim();
        let git_repo = git_repo.trim();
        let clean_branch = if git_branch.trim().is_empty() {
            "main"
        } else {
            git_branch.trim()
        };

        // Smart default: auto-infer source kind when the user fills in a Git URL /
        // local path without changing the dropdown (or vice versa).
        let source_kind = if image.is_empty() && !git_repo.is_empty() {
            ServiceSourceKind::Git
        } else if git_repo.is_empty() && !image.is_empty() {
            ServiceSourceKind::Image
        } else {
            source_kind
        };

        if image.is_empty() && git_repo.is_empty() {
            return Err(AppError::BadRequest(
                "Enter either a Git URL / local folder path or a container image (e.g. nginx:alpine)."
                    .to_string(),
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
            crate::infra::docker::validate_git_source(git_repo, clean_branch)
                .map_err(AppError::BadRequest)?;
        }

        let slug = Slug::from_name(name)?;
        let clean_start_command = validate_start_command(start_command)?;
        let env_vars = Service::parse_env_text(raw_env)?;
        let service = Service::create(
            self.db.as_ref(),
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: name.to_string(),
                slug,
                source_kind,
                image: image.to_string(),
                git_repo: git_repo.to_string(),
                git_branch: clean_branch.to_string(),
                start_command: clean_start_command.to_string(),
                internal_port,
                // Domains must always go through the validated domain-publishing
                // workflow to prevent cross-tenant hostname hijacking or unsafe URLs.
                public_domain: String::new(),
                env_vars,
                plugin_config_json: "{}".to_string(),
            },
        )
        .await?;

        info!(
            project_id = project.id,
            service_id = service.id,
            "service created"
        );
        Ok(service)
    }

    /// Best-effort full teardown of a service's external/runtime footprint:
    /// 1. Removes published `*.homebody.nexus` / Cloudflare Tunnel DNS & ingress routes
    /// 2. Dispatches plugin `on_teardown` lifecycle hooks
    /// 3. Removes the Docker container (by both `runtime_id` and deterministic name)
    ///    plus any locally built `hb-build/...` images
    pub(super) async fn teardown_service_runtime(
        &self,
        project: &Project,
        env: &Environment,
        service: &Service,
    ) {
        let mut all_urls: Vec<String> = Service::list_domains(self.db.as_ref(), service.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.url)
            .collect();
        if service.public_domain.starts_with("https://")
            && !all_urls.contains(&service.public_domain)
        {
            all_urls.push(service.public_domain.clone());
        }
        for domain_url in all_urls {
            if let Some(hostname) = crate::infra::cloudflare::hostname_from_url(&domain_url) {
                crate::infra::app_proxy::remove_route(&domain_url);
                if let Ok(Some(hc)) = connect::load_client(self.db.as_ref()).await
                    && hc.owns_zone_hostname(&hostname)
                {
                    let _ = connect::remove_app_route(self.db.as_ref(), &hostname).await;
                } else if let Ok(Some(cf)) =
                    crate::infra::cloudflare::load_config(self.db.as_ref()).await
                {
                    let _ = crate::infra::cloudflare::remove_hostname(&cf, &hostname).await;
                }
            }
        }

        if let Some(pid) = service.plugin_id
            && let Ok(plugin) = Plugin::find_by_id(self.db.as_ref(), pid).await
            && let Ok(manifest) = plugin.parsed_manifest()
        {
            let _ = self
                .hooks
                .dispatch(
                    &manifest,
                    &HookPayload {
                        event: HookEvent::OnTeardown,
                        plugin_slug: plugin.slug.to_string(),
                        project_id: project.id,
                        environment_id: env.id,
                        service_id: service.id,
                        service_slug: service.slug.to_string(),
                    },
                )
                .await;
        }

        if crate::infra::capabilities::current().local_docker_workloads_enabled() {
            let _ = self
                .docker
                .cleanup_service_artifacts(
                    project.slug.as_str(),
                    env.slug.as_str(),
                    service.slug.as_str(),
                    &service.runtime_id,
                )
                .await;
            crate::infra::docker::remove_service_volumes(service.id).await;
        }
    }

    /// Schedules a service for permanent deletion in 7 days while keeping its
    /// container, routes, and data running during the grace period. Users can
    /// restore it or delete it immediately from Scheduled for Deletion anytime.
    pub async fn delete_service(&self, user: &User, service_id: PrimaryKey) -> Result<PrimaryKey> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let due_at = Service::schedule_deletion(self.db.as_ref(), service.id).await?;
        if service.is_telemetry_plugin() {
            crate::infra::app_proxy::sync_environment_telemetry(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if service.is_status_page_plugin() {
            crate::domain::status_page::StatusPage::invalidate_cache(service.id);
        } else if service.is_load_balancer_plugin() {
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if service.is_worm_audit_plugin() {
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        }
        if !service.is_worm_audit_plugin() {
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                self.db.clone(),
                service.environment_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: "service.scheduled_delete".to_string(),
                    severity: "warning".to_string(),
                    actor: format!("user:{}", user.id),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "due_at": due_at.to_rfc3339(),
                    }),
                },
            );
        }
        info!(
            project_id = project.id,
            service_id = service.id,
            %due_at,
            "service scheduled for deletion in 7 days"
        );
        crate::infra::alerts::emit_for_user(
            self.db.clone(),
            project.user_id,
            crate::domain::notification_event::AlertEvent::ServiceScheduledDelete,
            format!("Scheduled deletion: {}", service.name),
            format!(
                "{} moved to Scheduled for Deletion (still running for 7 days before permanent teardown).",
                service.name
            ),
            format!("/projects/{}?env={}", project.id, service.environment_id),
            format!("scheduled-delete-{}", service.id),
        );
        Ok(project.id)
    }

    /// Cancels a pending scheduled deletion and moves the service straight back
    /// onto the active project canvas with zero downtime.
    pub async fn restore_service(&self, user: &User, service_id: PrimaryKey) -> Result<PrimaryKey> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        Service::cancel_deletion(self.db.as_ref(), service.id).await?;
        if service.is_telemetry_plugin() {
            crate::infra::app_proxy::sync_environment_telemetry(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if service.is_status_page_plugin() {
            crate::domain::status_page::StatusPage::invalidate_cache(service.id);
        } else if service.is_load_balancer_plugin() {
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if service.is_worm_audit_plugin() {
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        }
        if !service.is_worm_audit_plugin() {
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                self.db.clone(),
                service.environment_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: "service.restored".to_string(),
                    severity: "notice".to_string(),
                    actor: format!("user:{}", user.id),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "project_id": project.id,
                    }),
                },
            );
        }
        info!(
            project_id = project.id,
            service_id = service.id,
            "service restored from scheduled deletion"
        );
        Ok(project.id)
    }

    /// Immediately tears down a service (stops & removes container, built
    /// images, published domains, proxy routes, plugin hooks, and DB record).
    pub async fn purge_service_now(
        &self,
        user: &User,
        service_id: PrimaryKey,
    ) -> Result<PrimaryKey> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        self.purge_service_internal(&project, &service).await?;
        Ok(project.id)
    }

    /// Permanently tears down every service whose 7-day scheduled deletion
    /// grace period has elapsed. Called periodically by the background scheduler.
    pub async fn purge_expired_scheduled_deletions(&self) -> Result<usize> {
        let expired = Service::list_due_for_deletion(self.db.as_ref()).await?;
        let mut purged = 0usize;
        for service in expired {
            match Project::find_by_id(self.db.as_ref(), service.project_id).await {
                Ok(project) => {
                    if let Err(err) = self.purge_service_internal(&project, &service).await {
                        error!(
                            service_id = service.id,
                            project_id = service.project_id,
                            %err,
                            "failed to purge expired scheduled-deletion service"
                        );
                        continue;
                    }
                    purged += 1;
                }
                Err(_) => {
                    if Service::delete(self.db.as_ref(), service.id).await.is_ok() {
                        purged += 1;
                    }
                }
            }
        }
        Ok(purged)
    }

    async fn purge_service_internal(&self, project: &Project, service: &Service) -> Result<()> {
        let was_telemetry = service.is_telemetry_plugin();
        let was_builds = service.is_builds_plugin();
        let was_backups = service.is_backups_plugin();
        let was_status_page = service.is_status_page_plugin();
        let was_load_balancer = service.is_load_balancer_plugin();
        let was_cron = service.is_cron_plugin();
        let was_worm_audit = service.is_worm_audit_plugin();
        if was_load_balancer {
            let _ = crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), service).await;
            if let Ok(env) = Environment::find_by_id(self.db.as_ref(), service.environment_id).await
            {
                self.teardown_service_runtime(project, &env, service).await;
            }
        } else if !was_telemetry
            && !was_builds
            && !was_backups
            && !was_status_page
            && !was_cron
            && !was_worm_audit
            && let Ok(env) = Environment::find_by_id(self.db.as_ref(), service.environment_id).await
        {
            crate::infra::backups::maybe_run_pre_delete_snapshot(
                self.db.as_ref(),
                project,
                &env,
                service,
            )
            .await;
            crate::infra::fleet::cleanup_service_fleet_routes(self.db.as_ref(), service.id).await;
            crate::infra::fleet::enqueue_service_stop(
                self.db.as_ref(),
                project,
                &env,
                service,
                None,
            )
            .await;
            self.teardown_service_runtime(project, &env, service).await;
        }
        Service::delete(self.db.as_ref(), service.id).await?;
        crate::infra::project_metrics::evict_service(service.id);
        crate::infra::app_proxy::evict_service(service.id);
        if was_telemetry {
            crate::infra::app_proxy::sync_environment_telemetry(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if was_load_balancer {
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if was_worm_audit {
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        } else if !was_builds
            && !was_backups
            && !was_status_page
            && let Ok(siblings) =
                Service::list_for_environment(self.db.as_ref(), service.environment_id).await
        {
            for native in siblings.iter().filter(|s| s.is_native_builtin_plugin()) {
                let mut ids = native.attached_service_ids();
                let before = ids.len();
                ids.retain(|&id| id != service.id);
                if ids.len() != before {
                    let json = Service::encode_attached_service_ids(&ids);
                    let _ = Service::update_plugin_config_json(self.db.as_ref(), native.id, &json)
                        .await;
                }
            }
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
            for lb in siblings.iter().filter(|s| s.is_load_balancer_plugin()) {
                crate::infra::fleet::sync_edge_geo_router_if_enabled(self.db.as_ref(), lb).await;
            }
        }
        info!(
            project_id = project.id,
            service_id = service.id,
            "service permanently torn down and deleted"
        );
        Ok(())
    }
}

/// Picks a unique `(display_name, slug)` inside an environment when the user
/// installs multiple instances of the same plugin (e.g. two Cron Schedulers or
/// two Postgres databases): `"Cron Scheduler"` -> `"Cron Scheduler 2"` -> `"Cron Scheduler 3"`.
pub(super) fn dedupe_service_name_and_slug(
    base_name: &str,
    existing_slugs: &std::collections::HashSet<String>,
) -> Result<(String, Slug)> {
    let trimmed = base_name.trim();
    let base_slug = Slug::from_name(trimmed)?;
    if !existing_slugs.contains(base_slug.as_str()) {
        return Ok((trimmed.to_string(), base_slug));
    }
    for n in 2..=999 {
        let candidate_name = format!("{trimmed} {n}");
        let candidate_slug = Slug::from_name(&candidate_name)?;
        if !existing_slugs.contains(candidate_slug.as_str()) {
            return Ok((candidate_name, candidate_slug));
        }
    }
    Err(AppError::Conflict(
        "Too many services with this name already exist in this environment.".to_string(),
    ))
}
