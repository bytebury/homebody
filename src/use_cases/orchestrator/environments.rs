use super::*;

impl OrchestratorUseCases {
    pub(super) async fn teardown_environment_runtime(&self, project: &Project, env: &Environment) {
        let services =
            Service::list_all_for_environment_including_scheduled(self.db.as_ref(), env.id)
                .await
                .unwrap_or_default();
        for svc in &services {
            if svc.is_load_balancer_plugin() {
                let _ = crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), svc).await;
            }
            if !svc.is_native_builtin_plugin() {
                crate::infra::backups::maybe_run_pre_delete_snapshot(
                    self.db.as_ref(),
                    project,
                    env,
                    svc,
                )
                .await;
                crate::infra::fleet::cleanup_service_fleet_routes(self.db.as_ref(), svc.id).await;
                crate::infra::fleet::enqueue_service_stop(
                    self.db.as_ref(),
                    project,
                    env,
                    svc,
                    None,
                )
                .await;
            }
            self.teardown_service_runtime(project, env, svc).await;
            crate::infra::project_metrics::evict_service(svc.id);
            crate::infra::app_proxy::evict_service(svc.id);
        }
        crate::infra::project_metrics::evict_environment(project.id, env.id);
        if crate::infra::capabilities::current().local_docker_workloads_enabled() {
            let _ = self
                .docker
                .remove_network(project.slug.as_str(), env.slug.as_str())
                .await;
        }
    }

    pub async fn create_environment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        name: &str,
        base_environment_id: Option<PrimaryKey>,
    ) -> Result<Environment> {
        self.create_environment_with_options(user, project_id, name, base_environment_id, false)
            .await
    }

    pub async fn create_environment_with_options(
        &self,
        user: &User,
        project_id: PrimaryKey,
        name: &str,
        base_environment_id: Option<PrimaryKey>,
        blank_secrets: bool,
    ) -> Result<Environment> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 40 {
            return Err(AppError::BadRequest(
                "Environment name must be between 1 and 40 characters.".to_string(),
            ));
        }

        let slug = Slug::from_name(name)?;
        if slug.as_str().starts_with("pr-") {
            return Err(AppError::BadRequest(
                "Environment names starting with 'pr-' are reserved for GitHub PR previews."
                    .to_string(),
            ));
        }

        let existing_envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        if existing_envs.iter().any(|e| e.slug == slug) {
            return Err(AppError::BadRequest(format!(
                "An environment named '{name}' already exists in this project."
            )));
        }

        if let Some(src_env_id) = base_environment_id {
            let src_env = Environment::find_by_id(self.db.as_ref(), src_env_id).await?;
            if src_env.project_id != project.id {
                return Err(AppError::Forbidden(
                    "Base environment must belong to this project.".to_string(),
                ));
            }
        }

        let env = Environment::create_with_base(
            self.db.as_ref(),
            project.id,
            name,
            &slug,
            false,
            base_environment_id,
        )
        .await?;

        if let Some(src_env_id) = base_environment_id
            && let Err(err) = self
                .clone_environment_services(
                    user,
                    &project,
                    src_env_id,
                    &env,
                    CloneEnvOptions {
                        pr_branch_override: None,
                        skip_ephemeral_plugins: false,
                        blank_secrets,
                    },
                )
                .await
        {
            let _ = Environment::delete(self.db.as_ref(), env.id).await;
            return Err(err);
        }

        Ok(env)
    }

    /// Clones services, plugins, env vars, serverless settings, and native
    /// plugin attachments (including full `StatusPage` metadata & monitors) from
    /// `src_env_id` into `target_env`, stripping `public_domain` so hostnames
    /// never collide across environments.
    pub(super) async fn clone_environment_services(
        &self,
        _user: &User,
        project: &Project,
        src_env_id: PrimaryKey,
        target_env: &Environment,
        opts: CloneEnvOptions<'_>,
    ) -> Result<Vec<Service>> {
        let src_services = Service::list_for_environment(self.db.as_ref(), src_env_id).await?;
        let mut id_map = std::collections::HashMap::<PrimaryKey, PrimaryKey>::new();
        let mut created_all = Vec::with_capacity(src_services.len());

        // Pass 1: clone non-native services first so native plugins can remap attached IDs.
        for src in src_services
            .iter()
            .filter(|s| !s.is_native_builtin_plugin())
        {
            let git_branch = if let Some((repos, head_branch)) = opts.pr_branch_override
                && src.source_kind == ServiceSourceKind::Git
                && git_repo_matches(&src.git_repo, repos)
            {
                head_branch.to_string()
            } else {
                src.git_branch.clone()
            };
            let env_vars = if opts.blank_secrets {
                src.env_vars
                    .iter()
                    .map(|(k, v)| {
                        if !crate::domain::project_template::is_pure_sibling_ref_expression(v)
                            && crate::domain::project_template::is_sensitive_env_key(k)
                        {
                            (k.clone(), String::new())
                        } else {
                            (k.clone(), v.clone())
                        }
                    })
                    .collect()
            } else {
                src.env_vars.clone()
            };
            let created = Service::create(
                self.db.as_ref(),
                &CreateService {
                    project_id: project.id,
                    environment_id: target_env.id,
                    plugin_id: src.plugin_id,
                    plugin_version: src.plugin_version.clone(),
                    auto_upgrade: src.auto_upgrade,
                    name: src.name.clone(),
                    slug: src.slug.clone(),
                    source_kind: src.source_kind,
                    image: src.image.clone(),
                    git_repo: src.git_repo.clone(),
                    git_branch,
                    start_command: src.start_command.clone(),
                    internal_port: src.internal_port,
                    public_domain: String::new(),
                    env_vars,
                    plugin_config_json: src.plugin_config_json.clone(),
                },
            )
            .await?;
            if src.serverless || src.idle_timeout_minutes != 15 {
                let _ = Service::update_serverless(
                    self.db.as_ref(),
                    created.id,
                    src.serverless,
                    src.idle_timeout_minutes,
                )
                .await;
            }
            if src.build_only {
                let _ = Service::update_build_only(self.db.as_ref(), created.id, true).await;
            } else if !src.serverless && src.replicas > 1 {
                let _ = Service::update_replicas(self.db.as_ref(), created.id, src.replicas).await;
            }
            if src.cpu_limit_millicores.is_some()
                || src.memory_limit_mb.is_some()
                || src.pids_limit.is_some()
            {
                let _ = Service::update_resource_limits(
                    self.db.as_ref(),
                    created.id,
                    src.resource_limits(),
                )
                .await;
            }
            id_map.insert(src.id, created.id);
            created_all.push(created);
        }

        // Pass 2: clone native built-in plugins with remapped `attached_service_ids`.
        for src in src_services.iter().filter(|s| s.is_native_builtin_plugin()) {
            if opts.skip_ephemeral_plugins
                && (src.is_status_page_plugin()
                    || src.is_backups_plugin()
                    || src.is_worm_audit_plugin())
            {
                continue;
            }
            let remapped_ids: Vec<PrimaryKey> = if src.is_telemetry_plugin() {
                src.telemetry_attached_ids()
            } else if src.is_builds_plugin() {
                src.builds_attached_ids()
            } else if src.is_backups_plugin() {
                src.backups_attached_ids()
            } else if src.is_load_balancer_plugin() {
                src.load_balancer_attached_ids()
            } else if src.is_cron_plugin() {
                Vec::new()
            } else if src.is_worm_audit_plugin() {
                src.worm_audit_attached_ids()
            } else {
                src.status_page_attached_ids()
            }
            .into_iter()
            .filter_map(|old_id| id_map.get(&old_id).copied())
            .collect();

            let plugin_config_json = Service::encode_attached_service_ids(&remapped_ids);
            let created = Service::create(
                self.db.as_ref(),
                &CreateService {
                    project_id: project.id,
                    environment_id: target_env.id,
                    plugin_id: src.plugin_id,
                    plugin_version: src.plugin_version.clone(),
                    auto_upgrade: src.auto_upgrade,
                    name: src.name.clone(),
                    slug: src.slug.clone(),
                    source_kind: src.source_kind,
                    image: String::new(),
                    git_repo: String::new(),
                    git_branch: "main".to_string(),
                    start_command: String::new(),
                    internal_port: src.internal_port,
                    public_domain: String::new(),
                    env_vars: src.env_vars.clone(),
                    plugin_config_json,
                },
            )
            .await?;

            let runtime_tag = if src.is_telemetry_plugin() {
                "builtin:telemetry"
            } else if src.is_builds_plugin() {
                "builtin:builds"
            } else if src.is_backups_plugin() {
                "builtin:backups"
            } else if src.is_load_balancer_plugin() {
                "builtin:load-balancer"
            } else if src.is_cron_plugin() {
                "builtin:cron"
            } else if src.is_worm_audit_plugin() {
                "builtin:worm-audit"
            } else {
                "builtin:status-page"
            };
            let _ = Service::update_runtime_state(
                self.db.as_ref(),
                created.id,
                ServiceStatus::Running,
                runtime_tag,
                true,
            )
            .await;
            if src.is_telemetry_plugin() {
                crate::infra::app_proxy::sync_environment_telemetry(
                    self.db.as_ref(),
                    target_env.id,
                )
                .await;
            } else if src.is_worm_audit_plugin() {
                let _ = crate::domain::worm_audit::WormVault::ensure_for_service(
                    self.db.as_ref(),
                    &created,
                    project,
                    target_env,
                )
                .await;
                crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
            } else if src.is_load_balancer_plugin() {
                if let Ok(new_cfg) =
                    crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
                        self.db.as_ref(),
                        created.id,
                        project.id,
                        target_env.id,
                    )
                    .await
                {
                    if let Ok(Some(src_cfg)) =
                        crate::domain::load_balancer::LoadBalancerConfig::find_by_service_id(
                            self.db.as_ref(),
                            src.id,
                        )
                        .await
                    {
                        let _ = crate::domain::load_balancer::LoadBalancerConfig::update(
                            self.db.as_ref(),
                            created.id,
                            src_cfg.parsed_algorithm(),
                            &src_cfg.health_path,
                            src_cfg.health_interval_secs,
                            src_cfg.unhealthy_threshold,
                            src_cfg.sticky_sessions,
                        )
                        .await;
                        if let Ok(src_backends) =
                            crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
                                self.db.as_ref(),
                                src_cfg.id,
                            )
                            .await
                        {
                            for b in src_backends {
                                if opts.skip_ephemeral_plugins && b.target_service_id.is_none() {
                                    // Never copy production external/fleet backends into ephemeral PR previews.
                                    continue;
                                }
                                let remapped_target = b
                                    .target_service_id
                                    .and_then(|old| id_map.get(&old).copied());
                                if b.target_service_id.is_some() && remapped_target.is_none() {
                                    continue;
                                }
                                if let Ok(created_backend) =
                                    crate::domain::load_balancer::LoadBalancerBackend::create(
                                        self.db.as_ref(),
                                        crate::domain::load_balancer::CreateLoadBalancerBackend {
                                            config_id: new_cfg.id,
                                            target_service_id: remapped_target,
                                            external_url: &b.external_url,
                                            label: &b.label,
                                            region: &b.region,
                                            path_prefix: &b.path_prefix,
                                            weight: b.weight,
                                            is_backup: b.is_backup,
                                        },
                                    )
                                    .await
                                    && !b.enabled
                                {
                                    let _ =
                                        crate::domain::load_balancer::LoadBalancerBackend::set_enabled(
                                            self.db.as_ref(),
                                            created_backend.id,
                                            new_cfg.id,
                                            false,
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                    crate::infra::load_balancer::sync_environment_routes(
                        self.db.as_ref(),
                        target_env.id,
                    )
                    .await;
                }
            } else if src.is_status_page_plugin() {
                if let Ok(Some(src_page)) =
                    crate::domain::status_page::StatusPage::find_by_service_id(
                        self.db.as_ref(),
                        src.id,
                    )
                    .await
                {
                    let _ = crate::domain::status_page::StatusPage::clone_from_source(
                        self.db.as_ref(),
                        &src_page,
                        &created,
                        project,
                        target_env,
                    )
                    .await;
                    let _ = crate::domain::status_page::StatusMonitor::clone_for_page(
                        self.db.as_ref(),
                        src.id,
                        created.id,
                        &id_map,
                        &created_all,
                    )
                    .await;
                } else {
                    let _ = crate::domain::status_page::StatusPage::ensure_for_service(
                        self.db.as_ref(),
                        &created,
                        project,
                    )
                    .await;
                    let _ = crate::domain::status_page::StatusMonitor::sync_attached_services(
                        self.db.as_ref(),
                        created.id,
                        &created_all,
                        &remapped_ids,
                    )
                    .await;
                }
            } else if src.is_cron_plugin()
                && !opts.skip_ephemeral_plugins
                && let Ok(src_jobs) = crate::domain::cron_job::CronJob::list_for_cron_service(
                    self.db.as_ref(),
                    src.id,
                )
                .await
            {
                for job in src_jobs {
                    let remapped_target = job
                        .target_service_id
                        .and_then(|old| id_map.get(&old).copied());
                    if job.target_service_id.is_some() && remapped_target.is_none() {
                        continue;
                    }
                    let raw_headers = if opts.blank_secrets || job.http_headers_encrypted.is_empty()
                    {
                        String::new()
                    } else {
                        crate::infra::encryption::decrypt(&job.http_headers_encrypted)
                            .unwrap_or_default()
                    };
                    if let Ok(cloned_job) = crate::domain::cron_job::CronJob::create(
                        self.db.as_ref(),
                        crate::domain::cron_job::CreateCronJobInput {
                            cron_service_id: created.id,
                            project_id: project.id,
                            environment_id: target_env.id,
                            name: &job.name,
                            schedule: &job.schedule,
                            job_kind: &job.job_kind,
                            target_service_id: remapped_target,
                            command_override: &job.command_override,
                            http_method: &job.http_method,
                            http_url: &job.http_url,
                            http_headers: &raw_headers,
                            http_body: &job.http_body,
                            timeout_secs: job.timeout_secs,
                        },
                    )
                    .await
                        && !job.enabled
                    {
                        let _ = crate::domain::cron_job::CronJob::set_enabled(
                            self.db.as_ref(),
                            cloned_job.id,
                            created.id,
                            false,
                        )
                        .await;
                    }
                }
            }
            created_all.push(created);
        }

        Ok(created_all)
    }

    /// Deploys every stopped/pending/failed non-native service in `environment_id`,
    /// starting backing databases/plugins/images first before Git app services.
    pub async fn deploy_environment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
    ) -> Result<usize> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let env = Environment::find_by_id(self.db.as_ref(), environment_id).await?;
        if env.project_id != project.id {
            return Err(AppError::Forbidden(
                "Environment does not belong to this project.".to_string(),
            ));
        }
        let services = Service::list_for_environment(self.db.as_ref(), env.id).await?;
        let eligible: Vec<Service> = services
            .into_iter()
            .filter(|s| {
                !s.is_native_builtin_plugin()
                    && !s.status.is_in_progress()
                    && s.status != ServiceStatus::Running
            })
            .collect();

        let mut started = 0usize;
        let mut first_error: Option<AppError> = None;

        // Phase 1: backing databases and container plugins first so private
        // `.homebody.internal` DNS is live before apps try to connect.
        let mut phase1_ids = Vec::new();
        let mut phase2_ids = Vec::new();
        for svc in eligible {
            if svc.is_database_service() || svc.plugin_id.is_some() {
                phase1_ids.push(svc.id);
            } else {
                phase2_ids.push(svc.id);
            }
        }

        let mut started_phase1_ids = Vec::new();
        for svc_id in phase1_ids {
            match self.deploy_service(user, svc_id).await {
                Ok(_) => {
                    started += 1;
                    started_phase1_ids.push(svc_id);
                }
                Err(err) if first_error.is_none() => first_error = Some(err),
                Err(_) => {}
            }
        }

        // Phase 2: Image & Git app services. If Phase 1 started backing
        // databases/plugins, wait up to 45s in the background for them to
        // settle before kicking off Phase 2 apps so they don't race DB DNS.
        if !phase2_ids.is_empty() {
            if started_phase1_ids.is_empty() {
                for svc_id in phase2_ids {
                    match self.deploy_service(user, svc_id).await {
                        Ok(_) => started += 1,
                        Err(err) if first_error.is_none() => first_error = Some(err),
                        Err(_) => {}
                    }
                }
            } else {
                let db = self.db.clone();
                let u = user.clone();
                let phase2_count = phase2_ids.len();
                tokio::spawn(async move {
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
                    loop {
                        let mut all_settled = true;
                        for &dep_id in &started_phase1_ids {
                            if let Ok(svc) = Service::find_by_id(db.as_ref(), dep_id).await
                                && svc.status.is_in_progress()
                            {
                                all_settled = false;
                                break;
                            }
                        }
                        if all_settled || tokio::time::Instant::now() >= deadline {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    let orchestrator = OrchestratorUseCases::new(db);
                    for svc_id in phase2_ids {
                        if let Err(err) = orchestrator.deploy_service(&u, svc_id).await {
                            warn!(
                                service_id = svc_id,
                                %err,
                                "phase-2 app deploy after backing services failed"
                            );
                        }
                    }
                });
                started += phase2_count;
            }
        }

        if started == 0
            && let Some(err) = first_error
        {
            return Err(err);
        }
        Ok(started)
    }

    /// Deletes a non-production environment after tearing down all of its
    /// service containers, published DNS/tunnel routes, locally built images,
    /// and isolated Docker bridge network.
    pub async fn delete_environment(
        &self,
        user: &User,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        let env = Environment::find_by_id(self.db.as_ref(), environment_id).await?;
        if env.project_id != project.id {
            return Err(AppError::NotFound("Environment not found.".to_string()));
        }
        if env.is_production {
            return Err(AppError::BadRequest(
                "The default Production environment cannot be deleted.".to_string(),
            ));
        }

        let envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        if envs.len() <= 1 {
            return Err(AppError::BadRequest(
                "A project must keep at least one environment.".to_string(),
            ));
        }

        self.teardown_environment_runtime(&project, &env).await;

        Environment::delete(self.db.as_ref(), env.id).await?;
        info!(
            project_id = project.id,
            environment_id = env.id,
            "environment deleted"
        );
        Ok(())
    }
}
