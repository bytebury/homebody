use super::*;

impl OrchestratorUseCases {
    pub async fn deploy_service(&self, user: &User, service_id: PrimaryKey) -> Result<Deployment> {
        self.deploy_service_with_options(user, service_id, false)
            .await
    }

    pub async fn deploy_service_with_prebuilt_image(
        &self,
        user: &User,
        service_id: PrimaryKey,
        prebuilt_image: String,
    ) -> Result<Deployment> {
        self.deploy_service_inner(user, service_id, false, Some(prebuilt_image))
            .await
    }

    pub async fn deploy_service_with_options(
        &self,
        user: &User,
        service_id: PrimaryKey,
        reuse_cached_image: bool,
    ) -> Result<Deployment> {
        self.deploy_service_inner(user, service_id, reuse_cached_image, None)
            .await
    }

    async fn deploy_service_inner(
        &self,
        user: &User,
        service_id: PrimaryKey,
        reuse_cached_image: bool,
        prebuilt_image_override: Option<String>,
    ) -> Result<Deployment> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        if service.is_scheduled_for_deletion() {
            return Err(AppError::BadRequest(
                "This service is scheduled for deletion. Restore it before deploying.".to_string(),
            ));
        }
        if service.status.is_in_progress() {
            return Err(AppError::BadRequest(
                "This service is already deploying. Wait for the current build to finish."
                    .to_string(),
            ));
        }
        let env = Environment::find_by_id(self.db.as_ref(), service.environment_id).await?;

        // Built-in telemetry plugin activates natively inside Homebody's proxy.
        if service.is_telemetry_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:telemetry",
                true,
            )
            .await?;
            crate::infra::app_proxy::sync_environment_telemetry(self.db.as_ref(), env.id).await;
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Telemetry proxy active",
                "[homebody:telemetry] built-in HTTP request telemetry proxy attached to published services in this environment\n",
                "builtin:telemetry",
            )
            .await;
        }

        // Built-in Homebody Builds plugin runs natively inside Homebody.
        if service.is_builds_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:builds",
                true,
            )
            .await?;
            let platform = crate::infra::builds::detect_target_platform().await;
            let cfg = crate::infra::builds::load_config(self.db.as_ref())
                .await
                .unwrap_or_default();
            let log_line = format!(
                "[homebody:builds] serverless Docker builder active (backend={}, target_platform={}, attached_services={})\n",
                cfg.backend.as_str(),
                platform,
                service.builds_attached_ids().len()
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Homebody Builds active",
                &log_line,
                "builtin:builds",
            )
            .await;
        }

        // Built-in Homebody Backups plugin runs natively inside Homebody.
        if service.is_backups_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:backups",
                true,
            )
            .await?;
            let cfg = crate::infra::backups::load_config(self.db.as_ref())
                .await
                .unwrap_or_default();
            let log_line = format!(
                "[homebody:backups] encrypted backup vault active (backend={}, schedule={}, retention={}, attached_services={})\n",
                cfg.backend.as_str(),
                cfg.schedule.as_str(),
                cfg.retention_count,
                service.backups_attached_ids().len()
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Homebody Backups active",
                &log_line,
                "builtin:backups",
            )
            .await;
        }

        // Built-in Status Page plugin runs natively inside Homebody.
        if service.is_status_page_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:status-page",
                true,
            )
            .await?;
            let page = crate::domain::status_page::StatusPage::ensure_for_service(
                self.db.as_ref(),
                &service,
                &project,
            )
            .await?;
            let env_services = Service::list_for_environment(self.db.as_ref(), env.id).await?;
            let attached = service.status_page_attached_ids();
            let _ = crate::domain::status_page::StatusMonitor::sync_attached_services(
                self.db.as_ref(),
                service.id,
                &env_services,
                &attached,
            )
            .await;
            let _ =
                crate::infra::status_monitor::probe_status_page_now(self.db.as_ref(), service.id)
                    .await;
            let log_line = format!(
                "[homebody:status-page] uptime monitor active at /status/{} (attached_services={}, interval={}s)\n",
                page.public_slug,
                attached.len(),
                page.check_interval_secs
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Status Page active",
                &log_line,
                "builtin:status-page",
            )
            .await;
        }

        // Built-in Cron Scheduler plugin runs natively inside Homebody (zero container).
        if service.is_cron_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:cron",
                true,
            )
            .await?;
            let jobs = crate::domain::cron_job::CronJob::list_for_cron_service(
                self.db.as_ref(),
                service.id,
            )
            .await
            .unwrap_or_default();
            let active_count = jobs.iter().filter(|j| j.enabled).count();
            let log_line = format!(
                "[homebody:cron] native zero-container Cron Scheduler active ({active_count}/{} job(s) enabled)\n",
                jobs.len()
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Cron Scheduler active",
                &log_line,
                "builtin:cron",
            )
            .await;
        }

        // Built-in Load Balancer plugin runs natively inside Homebody's proxy.
        if service.is_load_balancer_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:load-balancer",
                true,
            )
            .await?;
            let cfg = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
                self.db.as_ref(),
                service.id,
                project.id,
                env.id,
            )
            .await?;
            let existing_backends =
                crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
                    self.db.as_ref(),
                    cfg.id,
                )
                .await
                .unwrap_or_default();
            if existing_backends.is_empty() {
                let env_services = Service::list_for_environment(self.db.as_ref(), env.id).await?;
                let attached = service.load_balancer_attached_ids();
                for target_id in attached {
                    if let Some(target_svc) = env_services
                        .iter()
                        .find(|s| s.id == target_id && s.is_status_page_eligible())
                    {
                        let _ = crate::domain::load_balancer::LoadBalancerBackend::create(
                            self.db.as_ref(),
                            crate::domain::load_balancer::CreateLoadBalancerBackend {
                                config_id: cfg.id,
                                target_service_id: Some(target_svc.id),
                                external_url: "",
                                label: &target_svc.name,
                                region: "",
                                path_prefix: "/",
                                weight: 100,
                                is_backup: false,
                            },
                        )
                        .await;
                    }
                }
            }
            let backends = crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
                self.db.as_ref(),
                cfg.id,
            )
            .await
            .unwrap_or_default();
            crate::infra::load_balancer::sync_environment_routes(self.db.as_ref(), env.id).await;
            let log_line = format!(
                "[homebody:load-balancer] L7 balancer active (algorithm={}, backends={}, health_path={}, interval={}s)\n",
                cfg.algorithm,
                backends.len(),
                cfg.health_path,
                cfg.health_interval_secs
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Load Balancer active",
                &log_line,
                "builtin:load-balancer",
            )
            .await;
        }

        // Built-in WORM Audit Log plugin runs natively inside Homebody.
        if service.is_worm_audit_plugin() {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:worm-audit",
                true,
            )
            .await?;
            let vault = crate::domain::worm_audit::WormVault::ensure_for_service(
                self.db.as_ref(),
                &service,
                &project,
                &env,
            )
            .await?;
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
            let log_line = format!(
                "[homebody:worm-audit] permanent WORM audit vault active (vault_slug={}, entries={}, platform_capture={}, http_capture={})\n",
                vault.vault_slug,
                vault.last_sequence,
                vault.capture_platform_events,
                vault.capture_http_mutations,
            );
            return Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Audit Log (WORM) active",
                &log_line,
                "builtin:worm-audit",
            )
            .await;
        }

        let plugin_manifest = match service.plugin_id {
            Some(pid) => Plugin::find_by_id(self.db.as_ref(), pid)
                .await
                .ok()
                .and_then(|p| p.parsed_manifest().ok()),
            None => None,
        };

        // Resolve ${{sibling_slug.VAR_KEY}} references against sibling services in the same environment.
        let siblings =
            Service::list_for_environment(self.db.as_ref(), service.environment_id).await?;
        let resolved_env = service.resolve_env_vars(&siblings);
        let mut initial_logs = String::new();
        if resolved_env.linked_count > 0 {
            initial_logs.push_str(&format!(
                "[homebody] resolved {} linked env reference(s) from sibling services\n",
                resolved_env.linked_count
            ));
        }
        if !resolved_env.unresolved.is_empty() {
            initial_logs.push_str(&format!(
                "[homebody] warning: unresolved linked variable(s): {} (open the Variables tab to relink to an active service)\n",
                resolved_env.unresolved.join(", ")
            ));
        }

        let initial_summary = if service.build_only {
            if prebuilt_image_override.is_some() {
                "Pulling prebuilt job image from Homebody Builds..."
            } else {
                "Building job image..."
            }
        } else if prebuilt_image_override.is_some() {
            "Pulling prebuilt image from Homebody Builds..."
        } else if reuse_cached_image {
            "Restarting with updated env vars..."
        } else {
            "Building & deploying..."
        };

        // Atomically check Phase 3 & 4 Cloud Compute quotas under a per-owner
        // advisory lock, claim the in-progress deploy lock, and insert the
        // deployment row in the same transaction so concurrent deploys can
        // never race past service/build caps and failures roll back cleanly.
        let mut tx = self.db.begin().await?;
        crate::domain::billing::check_cloud_compute_deploy_allowed_tx(
            &mut tx,
            user,
            project.user_id,
            &service,
        )
        .await?;
        let claimed = sqlx::query_scalar!(
            r#"
            UPDATE services
               SET status = 'deploying',
                   updated_at = NOW()
             WHERE id = $1
               AND status NOT IN ('building', 'deploying')
            RETURNING id
            "#,
            service.id,
        )
        .fetch_optional(&mut *tx)
        .await?;
        if claimed.is_none() {
            return Err(AppError::Conflict(
                "This service is already deploying. Wait for the current build to finish."
                    .to_string(),
            ));
        }

        let deployment = Deployment::create(
            &mut *tx,
            service.id,
            Some(user.id),
            DeploymentStatus::Deploying,
            initial_summary,
            &initial_logs,
            "",
        )
        .await?;
        tx.commit().await?;

        // Cloud Compute control-plane path: never execute untrusted tenant
        // containers on the control plane host. Automatically assign the best
        // healthy compute node if none is assigned yet and enqueue on the Fleet.
        let caps = crate::infra::capabilities::current();
        if !caps.local_docker_workloads_enabled() {
            let mut cloud_service = service.clone();
            if let Some(prebuilt_img) = prebuilt_image_override.as_deref()
                && !prebuilt_img.trim().is_empty()
            {
                cloud_service.source_kind = ServiceSourceKind::Image;
                cloud_service.image = prebuilt_img.trim().to_string();
            }

            let owner_is_pro = if !caps.cloud_compute_enabled {
                true
            } else if user.id == project.user_id {
                user.is_pro() || user.is_admin()
            } else {
                User::find_by_id(self.db.as_ref(), project.user_id)
                    .await
                    .map(|owner| owner.is_pro() || owner.is_admin())
                    .unwrap_or(false)
            };
            let effective_replicas = if caps.cloud_compute_enabled && !owner_is_pro {
                1
            } else if caps.cloud_compute_enabled {
                cloud_service.effective_replicas().clamp(1, 4)
            } else {
                cloud_service.effective_replicas()
            };

            let mut was_reassigned_node = false;
            if !cloud_service.build_only {
                let (existing_targets, all_nodes) = tokio::join!(
                    async {
                        crate::domain::fleet::ServiceFleetTarget::list_for_service(
                            self.db.as_ref(),
                            cloud_service.id,
                        )
                        .await
                        .unwrap_or_default()
                    },
                    async {
                        crate::domain::fleet::FleetNode::list_all(self.db.as_ref())
                            .await
                            .unwrap_or_default()
                    },
                );
                let live_target_node = existing_targets.iter().find_map(|t| {
                    all_nodes
                        .iter()
                        .find(|n| n.id == t.fleet_node_id && n.is_online() && n.accepts_workloads)
                });
                if existing_targets.is_empty() || live_target_node.is_none() {
                    let was_reassigned = !existing_targets.is_empty();
                    let effective = caps
                        .effective_limits_for_plan(cloud_service.resource_limits(), owner_is_pro);
                    let required_ram = i64::from(effective.memory_limit_mb.unwrap_or(512))
                        * i64::from(effective_replicas);
                    match crate::domain::fleet::FleetNode::select_best_node_for_environment(
                        self.db.as_ref(),
                        env.id,
                        None,
                        required_ram,
                        caps.require_strict_compute_nodes,
                    )
                    .await?
                    {
                        Some(node) => {
                            was_reassigned_node = was_reassigned;
                            let removed_targets: Vec<_> = existing_targets
                                .iter()
                                .filter(|t| t.fleet_node_id != node.id)
                                .cloned()
                                .collect();
                            let _ = crate::domain::fleet::ServiceFleetTarget::replace_for_service(
                                self.db.as_ref(),
                                cloud_service.id,
                                &[node.id],
                                effective_replicas,
                            )
                            .await;
                            if !removed_targets.is_empty() {
                                let removed_node_ids: Vec<PrimaryKey> = removed_targets
                                    .iter()
                                    .filter(|t| {
                                        all_nodes
                                            .iter()
                                            .any(|n| n.id == t.fleet_node_id && n.is_online())
                                    })
                                    .map(|t| t.fleet_node_id)
                                    .collect();
                                if !removed_node_ids.is_empty() {
                                    crate::infra::fleet::enqueue_service_stop(
                                        self.db.as_ref(),
                                        &project,
                                        &env,
                                        &cloud_service,
                                        Some(&removed_node_ids),
                                    )
                                    .await;
                                }
                                let old_urls: Vec<String> = removed_targets
                                    .iter()
                                    .map(|t| t.public_url.trim().to_string())
                                    .filter(|u| !u.is_empty())
                                    .collect();
                                if !old_urls.is_empty() {
                                    crate::infra::fleet::cleanup_removed_service_targets(
                                        self.db.as_ref(),
                                        &removed_targets,
                                        &all_nodes,
                                    )
                                    .await;
                                    let _ = Service::clear_fleet_domains_by_urls(
                                        self.db.as_ref(),
                                        &old_urls,
                                    )
                                    .await;
                                }
                            }
                            let line = if was_reassigned {
                                format!("[homebody] rescheduling deployment ({})...\n", node.region)
                            } else {
                                format!("[homebody] scheduling deployment ({})...\n", node.region)
                            };
                            let _ = Deployment::append_log(self.db.as_ref(), deployment.id, &line)
                                .await;
                        }
                        None => {
                            let msg = if user.is_admin() {
                                "No compute servers are online yet. Check your server capacity or retry in a minute."
                            } else {
                                "Compute capacity is scaling up. Please retry your deploy in about a minute."
                            };
                            let _ = Deployment::finish(
                                self.db.as_ref(),
                                deployment.id,
                                DeploymentStatus::Failed,
                                msg,
                                &format!("[homebody] {msg}\n"),
                                "",
                            )
                            .await;
                            let _ = Service::update_runtime_state(
                                self.db.as_ref(),
                                cloud_service.id,
                                ServiceStatus::Failed,
                                &cloud_service.runtime_id,
                                false,
                            )
                            .await;
                            return Err(AppError::Conflict(msg.to_string()));
                        }
                    }
                } else if let Some(node) = live_target_node {
                    let _ = Deployment::append_log(
                        self.db.as_ref(),
                        deployment.id,
                        &format!("[homebody] starting deployment ({})...\n", node.region),
                    )
                    .await;
                }
            }

            let needs_gh_token = (cloud_service.source_kind == ServiceSourceKind::Git
                && cloud_service.git_repo.starts_with("https://github.com/"))
                || cloud_service.image.trim().starts_with("ghcr.io/");
            let fleet_gh_token = if needs_gh_token {
                let explicit = resolved_env
                    .resolved
                    .get("GITHUB_TOKEN")
                    .or_else(|| resolved_env.resolved.get("GH_TOKEN"))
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

            // If AWS CodeBuild (or another serverless build backend) is ready for
            // this Git service on Cloud Compute, build the image in an isolated
            // ephemeral build VM first and then hand the finished image to the
            // Fleet compute node so untrusted Dockerfiles never build on shared
            // runtime hosts.
            let builds_cfg = crate::infra::builds::load_config(self.db.as_ref())
                .await
                .unwrap_or_default();
            let (has_user_builder, has_platform_builder) = if cloud_service.source_kind
                == ServiceSourceKind::Git
                && !cloud_service.git_repo.trim().is_empty()
            {
                let (ub, pb) = tokio::join!(
                    crate::infra::build_worker::has_online_worker_for_user(
                        self.db.as_ref(),
                        project.user_id,
                    ),
                    async {
                        if builds_cfg.remote_registry_prefix.trim().is_empty() {
                            false
                        } else {
                            crate::infra::build_worker::has_online_worker(self.db.as_ref()).await
                        }
                    }
                );
                (ub, pb)
            } else {
                (false, false)
            };
            // If this is an env/scale/rename cached-image update and the service
            // already has a live running Fleet target, skip the full Git build
            // and let the Fleet node perform an instant cached-image restart.
            let can_reuse_live_fleet_image = if reuse_cached_image
                && !was_reassigned_node
                && cloud_service.source_kind == ServiceSourceKind::Git
                && !cloud_service.build_only
            {
                let targets = crate::domain::fleet::ServiceFleetTarget::list_for_service(
                    self.db.as_ref(),
                    cloud_service.id,
                )
                .await
                .unwrap_or_default();
                let nodes = crate::domain::fleet::FleetNode::list_all(self.db.as_ref())
                    .await
                    .unwrap_or_default();
                targets.iter().any(|t| {
                    t.status == "running"
                        && !t.runtime_ref.trim().is_empty()
                        && nodes
                            .iter()
                            .any(|n| n.id == t.fleet_node_id && n.is_online())
                })
            } else {
                false
            };

            if !can_reuse_live_fleet_image
                && cloud_service.source_kind == ServiceSourceKind::Git
                && !cloud_service.git_repo.trim().is_empty()
                && (has_user_builder
                    || has_platform_builder
                    || (builds_cfg.backend == crate::infra::builds::BuildsBackend::AwsCodeBuild
                        && builds_cfg.is_aws_configured()))
            {
                let bg_db = self.db.clone();
                let bg_project = project.clone();
                let bg_env = env.clone();
                let mut bg_service = cloud_service.clone();
                let dep_id = deployment.id;
                let resolved_env_map = resolved_env.resolved.clone();
                let effective =
                    caps.effective_limits_for_plan(cloud_service.resource_limits(), owner_is_pro);
                let build_spec = DeploySpec {
                    service_id: cloud_service.id,
                    project_slug: project.slug.to_string(),
                    environment_slug: env.slug.to_string(),
                    service_slug: cloud_service.slug.to_string(),
                    image: String::new(),
                    git_repo: cloud_service.git_repo.clone(),
                    git_branch: cloud_service.git_branch.clone(),
                    git_auth_token: fleet_gh_token.clone(),
                    registry_auth: None,
                    start_command: cloud_service.start_command.clone(),
                    internal_port: cloud_service.internal_port,
                    public_domain: cloud_service.public_domain.clone(),
                    expose_loopback: true,
                    reuse_cached_image: false,
                    build_only: cloud_service.build_only,
                    cdn_caching: project.cdn_caching,
                    replicas: cloud_service.effective_replicas(),
                    cpu_limit_millicores: effective.cpu_limit_millicores,
                    memory_limit_mb: effective.memory_limit_mb,
                    pids_limit: effective.pids_limit,
                    env_vars: resolved_env_map.clone(),
                    volumes: Vec::new(),
                };
                tokio::spawn(async move {
                    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                    let log_db = bg_db.clone();
                    let flusher = tokio::spawn(async move {
                        while let Some(line) = log_rx.recv().await {
                            let _ = Deployment::append_log(log_db.as_ref(), dep_id, &line).await;
                        }
                    });
                    let build_started = std::time::Instant::now();
                    let res = crate::infra::builds::run_offloaded_build(
                        bg_db.as_ref(),
                        &builds_cfg,
                        &bg_service,
                        &build_spec,
                        bg_project.user_id,
                        &Some(log_tx),
                    )
                    .await;
                    let _ = flusher.await;
                    let elapsed = build_started.elapsed().as_secs() as i64;
                    let used_personal_builder = res
                        .as_ref()
                        .map(|o| o.used_personal_builder)
                        .unwrap_or(false);
                    if elapsed > 0 && !used_personal_builder {
                        let _ = crate::domain::usage::UsageBucket::record_build_seconds(
                            bg_db.as_ref(),
                            &bg_project,
                            &bg_service,
                            elapsed,
                        )
                        .await;
                    }
                    match res {
                        Ok(outcome) => {
                            // Re-check service state so a stop or deletion issued mid-build
                            // is never overwritten by a stale rollout.
                            let latest = Service::find_by_id(bg_db.as_ref(), bg_service.id).await;
                            let Ok(latest) = latest else {
                                let _ = Deployment::finish(
                                    bg_db.as_ref(),
                                    dep_id,
                                    DeploymentStatus::Failed,
                                    "Service was removed while building.",
                                    "[homebody] build finished, but service was deleted.\n",
                                    "",
                                )
                                .await;
                                return;
                            };
                            if latest.is_scheduled_for_deletion()
                                || latest.status == ServiceStatus::Stopped
                            {
                                let _ = Deployment::finish(
                                    bg_db.as_ref(),
                                    dep_id,
                                    DeploymentStatus::Failed,
                                    "Deployment cancelled because service was stopped or deleted.",
                                    "[homebody] cancelled rollout: service was stopped or deleted mid-build.\n",
                                    "",
                                )
                                .await;
                                return;
                            }
                            if latest.build_only {
                                let msg = "Image built and ready";
                                let _ = Deployment::finish_appending_logs(
                                    bg_db.as_ref(),
                                    dep_id,
                                    DeploymentStatus::Succeeded,
                                    msg,
                                    "[homebody] image built and ready.\n",
                                    &outcome.image,
                                )
                                .await;
                                let _ = Service::update_runtime_state(
                                    bg_db.as_ref(),
                                    bg_service.id,
                                    ServiceStatus::Stopped,
                                    &outcome.image,
                                    true,
                                )
                                .await;
                                return;
                            }
                            bg_service.source_kind = ServiceSourceKind::Image;
                            bg_service.image = outcome.image;
                            let queued = crate::infra::fleet::enqueue_service_deploy(
                                bg_db.as_ref(),
                                &bg_project,
                                &bg_env,
                                &bg_service,
                                Some(dep_id),
                                &resolved_env_map,
                                fleet_gh_token,
                            )
                            .await;
                            if queued == 0 {
                                let msg = "Built image cleanly, but could not start deployment. Please retry.";
                                let _ = Deployment::finish_appending_logs(
                                    bg_db.as_ref(),
                                    dep_id,
                                    DeploymentStatus::Failed,
                                    msg,
                                    &format!("[homebody] {msg}\n"),
                                    "",
                                )
                                .await;
                                let _ = Service::update_runtime_state(
                                    bg_db.as_ref(),
                                    bg_service.id,
                                    ServiceStatus::Failed,
                                    &bg_service.runtime_id,
                                    false,
                                )
                                .await;
                            }
                        }
                        Err(err_msg) => {
                            let _ = Deployment::finish_appending_logs(
                                bg_db.as_ref(),
                                dep_id,
                                DeploymentStatus::Failed,
                                &err_msg,
                                &format!("[homebody] {err_msg}\n"),
                                "",
                            )
                            .await;
                            let _ = Service::update_runtime_state(
                                bg_db.as_ref(),
                                bg_service.id,
                                ServiceStatus::Failed,
                                &bg_service.runtime_id,
                                false,
                            )
                            .await;
                        }
                    }
                });
                return Ok(deployment);
            }

            if cloud_service.build_only {
                let msg = "Image ready";
                let _ = Deployment::finish_appending_logs(
                    self.db.as_ref(),
                    deployment.id,
                    DeploymentStatus::Succeeded,
                    msg,
                    "[homebody] image ready.\n",
                    &cloud_service.image,
                )
                .await;
                let _ = Service::update_runtime_state(
                    self.db.as_ref(),
                    cloud_service.id,
                    ServiceStatus::Stopped,
                    &cloud_service.image,
                    true,
                )
                .await;
                return Ok(deployment);
            }

            let queued = crate::infra::fleet::enqueue_service_deploy_with_options(
                self.db.as_ref(),
                &project,
                &env,
                &cloud_service,
                Some(deployment.id),
                &resolved_env.resolved,
                crate::infra::fleet::FleetDeployOptions {
                    github_token: fleet_gh_token,
                    reuse_cached_image: can_reuse_live_fleet_image,
                },
            )
            .await;
            if queued == 0 {
                let msg = "Could not start deployment. Please retry shortly.";
                let _ = Deployment::finish(
                    self.db.as_ref(),
                    deployment.id,
                    DeploymentStatus::Failed,
                    msg,
                    &format!("[homebody] {msg}\n"),
                    "",
                )
                .await;
                let _ = Service::update_runtime_state(
                    self.db.as_ref(),
                    service.id,
                    ServiceStatus::Failed,
                    &service.runtime_id,
                    false,
                )
                .await;
                return Err(AppError::Internal(msg.to_string()));
            }
            return Ok(deployment);
        }

        let expose_loopback = service.source_kind != ServiceSourceKind::Plugin;
        let volumes = plugin_manifest
            .as_ref()
            .and_then(|m| m.runtime.as_ref())
            .map(|rt| rt.volumes.clone())
            .unwrap_or_default();
        let mut spec = DeploySpec {
            service_id: service.id,
            project_slug: project.slug.to_string(),
            environment_slug: env.slug.to_string(),
            service_slug: service.slug.to_string(),
            image: service.image.clone(),
            git_repo: service.git_repo.clone(),
            git_branch: service.git_branch.clone(),
            git_auth_token: None,
            registry_auth: None,
            start_command: service.start_command.clone(),
            internal_port: service.internal_port,
            public_domain: service.public_domain.clone(),
            expose_loopback,
            reuse_cached_image,
            build_only: service.build_only,
            cdn_caching: project.cdn_caching,
            replicas: service.replicas,
            cpu_limit_millicores: service.cpu_limit_millicores,
            memory_limit_mb: service.memory_limit_mb,
            pids_limit: service.pids_limit,
            env_vars: resolved_env.resolved,
            volumes,
        };

        let db = self.db.clone();
        let docker = self.docker;
        let hooks = self.hooks.clone();
        let user_id = user.id;
        let deployment_id = deployment.id;

        tokio::spawn(async move {
            let deploy_started_at = std::time::Instant::now();
            let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

            // Periodic flusher streams live build lines to Postgres every 400ms.
            let flush_db = db.clone();
            let flusher = tokio::spawn(async move {
                let mut buf = String::new();
                let mut ticker = tokio::time::interval(std::time::Duration::from_millis(400));
                loop {
                    tokio::select! {
                        maybe_line = log_rx.recv() => {
                            match maybe_line {
                                Some(line) => {
                                    buf.push_str(&line);
                                    if buf.len() >= 2048 {
                                        let _ = Deployment::append_log(flush_db.as_ref(), deployment_id, &buf).await;
                                        buf.clear();
                                    }
                                }
                                None => {
                                    if !buf.is_empty() {
                                        let _ = Deployment::append_log(flush_db.as_ref(), deployment_id, &buf).await;
                                    }
                                    break;
                                }
                            }
                        }
                        _ = ticker.tick() => {
                            if !buf.is_empty() {
                                let _ = Deployment::append_log(flush_db.as_ref(), deployment_id, &buf).await;
                                buf.clear();
                            }
                        }
                    }
                }
            });

            let mut full_logs = initial_logs;
            if let Some(manifest) = &plugin_manifest {
                let pre = hooks
                    .dispatch(
                        manifest,
                        &HookPayload {
                            event: HookEvent::PreDeploy,
                            plugin_slug: manifest.plugin.slug.clone(),
                            project_id: project.id,
                            environment_id: env.id,
                            service_id: service.id,
                            service_slug: service.slug.to_string(),
                        },
                    )
                    .await;
                if !pre.is_empty() {
                    let _ = log_tx.send(pre.clone());
                    full_logs.push_str(&pre);
                }
            }

            // Optional Homebody Builds serverless / remote build offloading:
            // builds the Docker image off-box (GitHub Actions or Remote BuildKit)
            // and swaps `spec.image` so `DockerDriver` only pulls the tiny runtime
            // image and performs a zero-downtime blue/green rollout.
            let mut offloaded_build_error: Option<String> = None;
            if let Some(prebuilt_image) = prebuilt_image_override {
                let msg =
                    "[homebody:builds] deploying prebuilt image (zero-downtime pull & swap)\n"
                        .to_string();
                let _ = log_tx.send(msg.clone());
                full_logs.push_str(&msg);
                spec.image = prebuilt_image;
            } else if !reuse_cached_image
                && spec.image.trim().is_empty()
                && !spec.git_repo.trim().is_empty()
            {
                let plugin_attached =
                    Service::is_service_builds_attached(db.as_ref(), env.id, service.id)
                        .await
                        .unwrap_or(false);
                let builds_cfg = crate::infra::builds::load_config(db.as_ref())
                    .await
                    .unwrap_or_default();
                if crate::infra::builds::should_offload_build(
                    db.as_ref(),
                    &service,
                    project.user_id,
                    plugin_attached,
                    &builds_cfg,
                )
                .await
                {
                    match crate::infra::builds::run_offloaded_build(
                        db.as_ref(),
                        &builds_cfg,
                        &service,
                        &spec,
                        project.user_id,
                        &Some(log_tx.clone()),
                    )
                    .await
                    {
                        Ok(outcome) => {
                            full_logs.push_str(&outcome.logs);
                            spec.image = outcome.image;
                        }
                        Err(err_summary) => {
                            full_logs.push_str(&format!("[homebody:builds] {err_summary}\n"));
                            offloaded_build_error = Some(err_summary);
                        }
                    }
                }
            }

            let driver_res = if let Some(err_summary) = offloaded_build_error {
                Ok(crate::infra::docker::DeployOutcome {
                    succeeded: false,
                    runtime_ref: String::new(),
                    summary: err_summary,
                    logs: String::new(),
                    access_url: None,
                    access_urls: Vec::new(),
                    retiring_runtime_ids: Vec::new(),
                    preserve_existing_on_failure: service.status == ServiceStatus::Running
                        && !service.runtime_id.is_empty(),
                })
            } else {
                // Only mint platform AWS ECR pull auth when the image is an
                // offloaded build artifact scoped to this service (or already
                // verified as `service.last_built_image`), preventing cross-tenant
                // ECR pulls via arbitrary user-supplied `service.image` URIs.
                let owns_ecr_image = !spec.image.trim().is_empty()
                    && (spec.image.contains(&format!("-s{}-", service.id))
                        || spec.image.contains(&format!("-s{}:", service.id)));
                if spec.registry_auth.is_none() && owns_ecr_image {
                    spec.registry_auth = crate::infra::aws::resolve_ecr_pull_auth_for_image(
                        db.as_ref(),
                        &spec.image,
                    )
                    .await;
                }
                docker.deploy_with_logs(&spec, Some(log_tx.clone())).await
            };

            let (
                succeeded,
                runtime_ref,
                summary,
                access_url,
                access_urls,
                retiring_runtime_ids,
                preserve_existing_on_failure,
            ) = match driver_res {
                Ok(mut outcome) => {
                    full_logs.push_str(&outcome.logs);
                    if outcome.succeeded
                        && let Some(manifest) = &plugin_manifest
                    {
                        let post = hooks
                            .dispatch(
                                manifest,
                                &HookPayload {
                                    event: HookEvent::PostDeploy,
                                    plugin_slug: manifest.plugin.slug.clone(),
                                    project_id: project.id,
                                    environment_id: env.id,
                                    service_id: service.id,
                                    service_slug: service.slug.to_string(),
                                },
                            )
                            .await;
                        if !post.is_empty() {
                            let _ = log_tx.send(post.clone());
                            full_logs.push_str(&post);
                        }
                    }
                    let url = outcome.access_url.take();
                    let urls = std::mem::take(&mut outcome.access_urls);
                    let retiring = std::mem::take(&mut outcome.retiring_runtime_ids);
                    (
                        outcome.succeeded,
                        outcome.runtime_ref,
                        outcome.summary,
                        url,
                        urls,
                        retiring,
                        outcome.preserve_existing_on_failure,
                    )
                }
                Err(err) => {
                    let msg = format!("[homebody] deployment error: {err}\n");
                    let _ = log_tx.send(msg.clone());
                    full_logs.push_str(&msg);
                    (
                        false,
                        String::new(),
                        "Deployment execution failed".to_string(),
                        None,
                        Vec::new(),
                        Vec::new(),
                        false,
                    )
                }
            };

            drop(log_tx);
            let _ = flusher.await;

            // Record build/deploy wall-clock seconds into the persistent Usage Ledger
            // (non-critical write: ignore errors so deployments are never disrupted).
            let build_secs = deploy_started_at.elapsed().as_secs() as i64;
            if build_secs > 0 {
                let _ = crate::domain::usage::UsageBucket::record_build_seconds(
                    db.as_ref(),
                    &project,
                    &service,
                    build_secs,
                )
                .await;
            }

            // Re-read the live service row so we respect mid-deploy stops/deletes
            // and never re-register stale domains or resurrect a stopped service.
            let latest_service = Service::find_by_id(db.as_ref(), service.id).await.ok();
            let stopped_mid_deploy = match &latest_service {
                None => true,
                Some(curr) => {
                    curr.scheduled_delete_at.is_some() || curr.status == ServiceStatus::Stopped
                }
            };

            if stopped_mid_deploy {
                if succeeded {
                    let _ = docker
                        .stop_all_slots(
                            project.slug.as_str(),
                            env.slug.as_str(),
                            service.slug.as_str(),
                            &runtime_ref,
                        )
                        .await;
                }
                let _ = Deployment::finish(
                    db.as_ref(),
                    deployment_id,
                    DeploymentStatus::Failed,
                    "Cancelled because service was stopped or deleted during deploy",
                    &full_logs,
                    "",
                )
                .await;
                return;
            }

            let deploy_status = if succeeded {
                DeploymentStatus::Succeeded
            } else {
                DeploymentStatus::Failed
            };

            // If a blue/green rollout failed its health check and rolled back
            // automatically, keep the previous container's Running status and
            // runtime_ref untouched so the live app stays green.
            if succeeded && service.build_only {
                let _ = Service::update_runtime_state(
                    db.as_ref(),
                    service.id,
                    ServiceStatus::Stopped,
                    &runtime_ref,
                    true,
                )
                .await;
                let _ = Service::update_local_url(db.as_ref(), service.id, "").await;
            } else if succeeded {
                let _ = Service::update_runtime_state(
                    db.as_ref(),
                    service.id,
                    ServiceStatus::Running,
                    &runtime_ref,
                    true,
                )
                .await;
            } else if preserve_existing_on_failure {
                let _ = Service::update_runtime_state(
                    db.as_ref(),
                    service.id,
                    ServiceStatus::Running,
                    &service.runtime_id,
                    false,
                )
                .await;
            } else {
                let _ = Service::update_runtime_state(
                    db.as_ref(),
                    service.id,
                    ServiceStatus::Failed,
                    &runtime_ref,
                    true,
                )
                .await;
            }

            if succeeded && !service.build_only {
                crate::infra::app_proxy::record_service_activity(service.id);
            }
            if succeeded && let Some(ref url) = access_url {
                let _ = Service::update_local_url(db.as_ref(), service.id, url).await;
                let fresh_public_domain = latest_service
                    .as_ref()
                    .map(|s| s.public_domain.as_str())
                    .unwrap_or(service.public_domain.as_str());
                let mut domain_entries: Vec<(String, bool)> =
                    Service::list_domains(db.as_ref(), service.id)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .map(|d| {
                            (
                                d.url,
                                matches!(
                                    d.provider.as_str(),
                                    "cloudflare" | "connect" | "connect_custom"
                                ),
                            )
                        })
                        .collect();
                if fresh_public_domain.starts_with("https://")
                    && !domain_entries.iter().any(|(u, _)| u == fresh_public_domain)
                {
                    domain_entries.push((fresh_public_domain.to_string(), true));
                }
                if !domain_entries.is_empty() {
                    let telemetry_active =
                        Service::is_service_telemetry_attached(db.as_ref(), env.id, service.id)
                            .await
                            .unwrap_or(false);
                    let upstreams = if crate::infra::node::is_container_mode() {
                        crate::infra::app_proxy::resolve_upstreams_for_service(
                            db.as_ref(),
                            service.id,
                            url,
                        )
                        .await
                    } else if !access_urls.is_empty() {
                        access_urls.clone()
                    } else {
                        vec![url.clone()]
                    };
                    let tunnel_target = crate::infra::app_proxy::proxy_target_url();
                    for (domain_url, sync_tunnel) in domain_entries {
                        // Atomic <1ms cutover in Homebody's built-in proxy BEFORE
                        // draining the old container slot(s).
                        crate::infra::app_proxy::register_replica_route(
                            &domain_url,
                            service.id,
                            project.id,
                            env.id,
                            &upstreams,
                            telemetry_active,
                        );
                        if sync_tunnel
                            && let Ok(true) = crate::infra::cloudflare::sync_hostname_target(
                                db.as_ref(),
                                &domain_url,
                                &tunnel_target,
                            )
                            .await
                        {
                            full_logs.push_str(&format!(
                                "[cloudflare] synced {domain_url} -> {tunnel_target} (zero-downtime proxy -> {} replica(s))\n",
                                upstreams.len()
                            ));
                        }
                    }
                }
                // Re-sync any Load Balancer plugin in this environment so it
                // immediately points at the fresh replica slots.
                crate::infra::load_balancer::sync_environment_routes(db.as_ref(), env.id).await;
            }

            // Gracefully drain and remove all superseded blue/green replica
            // containers concurrently (single 5s drain window).
            if succeeded && !retiring_runtime_ids.is_empty() {
                tokio::spawn(async move {
                    docker
                        .retire_containers_parallel(retiring_runtime_ids)
                        .await;
                });
            }

            // Fan out encrypted multi-region fleet deploy jobs to any paired
            // regional servers assigned to this service.
            if succeeded && !service.build_only {
                let needs_gh_token = (service.source_kind == ServiceSourceKind::Git
                    && service.git_repo.starts_with("https://github.com/"))
                    || service.image.trim().starts_with("ghcr.io/");
                let allow_host_gh = !crate::infra::capabilities::current().cloud_compute_enabled;
                let gh_token = if needs_gh_token {
                    let explicit = spec
                        .env_vars
                        .get("GITHUB_TOKEN")
                        .or_else(|| spec.env_vars.get("GH_TOKEN"))
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    match explicit {
                        Some(tok) => Some(tok),
                        None => {
                            crate::infra::source_picker::resolve_github_token_for_project(
                                db.as_ref(),
                                None,
                                project.user_id,
                                allow_host_gh,
                            )
                            .await
                        }
                    }
                } else {
                    None
                };
                let fleet_queued = crate::infra::fleet::enqueue_service_deploy(
                    db.as_ref(),
                    &project,
                    &env,
                    &service,
                    Some(deployment_id),
                    &spec.env_vars,
                    gh_token,
                )
                .await;
                if fleet_queued > 0 {
                    full_logs.push_str(&format!(
                        "[homebody] queued rolling deploy to {fleet_queued} regional server(s)\n"
                    ));
                }
            }

            let _ = Deployment::finish(
                db.as_ref(),
                deployment_id,
                deploy_status,
                &summary,
                &full_logs,
                &runtime_ref,
            )
            .await;

            info!(
                service_id = service.id,
                deployment_id, succeeded, "service deployment finished"
            );

            let deep_link = format!("/projects/{}?env={}", project.id, env.id);
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                db.clone(),
                env.id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: if succeeded {
                        "deploy.succeeded".to_string()
                    } else {
                        "deploy.failed".to_string()
                    },
                    severity: if succeeded {
                        "info".to_string()
                    } else {
                        "warning".to_string()
                    },
                    actor: format!("user:{user_id}"),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: Some(format!("deploy-{deployment_id}")),
                    payload: serde_json::json!({
                        "deployment_id": deployment_id,
                        "succeeded": succeeded,
                        "summary": summary,
                        "project_id": project.id,
                        "environment_id": env.id,
                    }),
                },
            );
            if succeeded {
                let (alert_title, alert_body) = if service.build_only {
                    (
                        format!("Built {}", service.name),
                        format!("{} ({}) image is ready", project.name, env.name),
                    )
                } else {
                    (
                        format!("Deployed {}", service.name),
                        format!("{} ({}) is up", project.name, env.name),
                    )
                };
                crate::infra::alerts::emit_for_user(
                    db,
                    user_id,
                    crate::domain::notification_event::AlertEvent::DeploySucceeded,
                    alert_title,
                    alert_body,
                    deep_link,
                    format!("deploy-{}", service.id),
                );
            } else {
                crate::infra::alerts::emit_for_user(
                    db,
                    user_id,
                    crate::domain::notification_event::AlertEvent::DeployFailed,
                    format!("Deploy failed: {}", service.name),
                    format!("{} ({}): {}", project.name, env.name, summary),
                    deep_link,
                    format!("deploy-{}", service.id),
                );
            }
        });

        Ok(deployment)
    }

    /// Fetches the most recent runtime logs from a running or restarting service container.
    pub async fn runtime_logs(
        &self,
        user: &User,
        service_id: PrimaryKey,
    ) -> Result<Option<String>> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_read(self.db.as_ref(), user, &project).await?;
        Ok(self.runtime_logs_for_authorized_service(&service).await)
    }

    /// Fetches container logs for a service whose project read access has
    /// already been verified by the caller (avoids duplicate DB lookups).
    pub async fn runtime_logs_for_authorized_service(&self, service: &Service) -> Option<String> {
        if service.build_only || crate::infra::docker::is_sentinel_runtime_id(&service.runtime_id) {
            if service.build_only
                && let Ok(Some(run)) =
                    crate::domain::cron_job::CronRun::find_latest_running_for_target_service(
                        self.db.as_ref(),
                        service.id,
                    )
                    .await
            {
                let cname = format!("hb-cron-j{}-r{}", run.job_id, run.id);
                if let Some(live) = self.docker.container_logs(&cname).await {
                    return Some(live);
                }
                if !run.output.trim().is_empty() {
                    return Some(run.output);
                }
            }
            return None;
        }
        if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
            let db = self.db.as_ref();
            if let Ok(project) = Project::find_by_id(db, service.project_id).await
                && let Ok(env) = Environment::find_by_id(db, service.environment_id).await
            {
                return crate::infra::fleet::run_remote_service_logs(
                    db, &project, &env, service, 200,
                )
                .await
                .ok();
            }
            return None;
        }
        self.docker.container_logs(&service.runtime_id).await
    }

    pub async fn stop_service(&self, user: &User, service_id: PrimaryKey) -> Result<()> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        let is_telemetry = service.is_telemetry_plugin();
        let is_builds = service.is_builds_plugin();
        let is_backups = service.is_backups_plugin();
        let is_status_page = service.is_status_page_plugin();
        let is_load_balancer = service.is_load_balancer_plugin();
        let is_cron = service.is_cron_plugin();
        let is_worm_audit = service.is_worm_audit_plugin();
        let is_native = is_telemetry
            || is_builds
            || is_backups
            || is_status_page
            || is_load_balancer
            || is_cron
            || is_worm_audit;
        if !is_native {
            let local_docker =
                crate::infra::capabilities::current().local_docker_workloads_enabled();
            if let Ok(env) = Environment::find_by_id(self.db.as_ref(), service.environment_id).await
            {
                if local_docker {
                    let _ = self
                        .docker
                        .stop_all_slots(
                            project.slug.as_str(),
                            env.slug.as_str(),
                            service.slug.as_str(),
                            &service.runtime_id,
                        )
                        .await;
                }
                crate::infra::fleet::enqueue_service_stop(
                    self.db.as_ref(),
                    &project,
                    &env,
                    &service,
                    None,
                )
                .await;
            } else if local_docker {
                let _ = self.docker.stop(&service.runtime_id).await;
            }
            let _ = Deployment::cancel_active_for_service(
                self.db.as_ref(),
                service.id,
                "Stopped by user",
            )
            .await;
        }

        Service::update_runtime_state(
            self.db.as_ref(),
            service.id,
            ServiceStatus::Stopped,
            if is_telemetry {
                "builtin:telemetry"
            } else if is_builds {
                "builtin:builds"
            } else if is_backups {
                "builtin:backups"
            } else if is_status_page {
                "builtin:status-page"
            } else if is_load_balancer {
                "builtin:load-balancer"
            } else if is_cron {
                "builtin:cron"
            } else if is_worm_audit {
                "builtin:worm-audit"
            } else {
                ""
            },
            false,
        )
        .await?;
        Service::update_local_url(self.db.as_ref(), service.id, "").await?;
        if is_telemetry {
            crate::infra::app_proxy::sync_environment_telemetry(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if is_status_page {
            crate::domain::status_page::StatusPage::invalidate_cache(service.id);
        } else if is_load_balancer {
            let _ = crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), &service).await;
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        } else if is_worm_audit {
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        } else if !is_builds && !is_backups {
            crate::infra::app_proxy::remove_route(&service.public_domain);
            if let Ok(extra_domains) = Service::list_domains(self.db.as_ref(), service.id).await {
                for dom in extra_domains {
                    crate::infra::app_proxy::remove_route(&dom.url);
                }
            }
            crate::infra::load_balancer::sync_environment_routes(
                self.db.as_ref(),
                service.environment_id,
            )
            .await;
        }
        if !is_worm_audit {
            crate::domain::worm_audit::WormEvent::record_platform_event_bg(
                self.db.clone(),
                service.environment_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "platform".to_string(),
                    event_type: "service.stopped".to_string(),
                    severity: "notice".to_string(),
                    actor: format!("user:{}", user.id),
                    resource: format!("service:{}", service.slug),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "project_id": project.id,
                        "environment_id": service.environment_id,
                    }),
                },
            );
        }
        Ok(())
    }

    /// Wakes a sleeping serverless service after enforcing project ownership
    /// and Cloud Compute billing/suspension quotas.
    pub async fn wake_service(
        &self,
        user: &User,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        if service.project_id != project.id {
            return Err(AppError::NotFound("Service not found.".into()));
        }
        crate::domain::billing::check_cloud_compute_deploy_allowed(
            self.db.as_ref(),
            user,
            project.user_id,
            &service,
        )
        .await?;
        if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
            self.deploy_service_with_options(user, service.id, true)
                .await?;
            return Ok(());
        }
        crate::infra::app_proxy::wake_service(self.db.as_ref(), service.id).await?;
        Ok(())
    }
}
