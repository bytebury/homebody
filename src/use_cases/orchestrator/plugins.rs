use super::*;

impl OrchestratorUseCases {
    pub async fn install_plugin(
        &self,
        user: &User,
        plugin_slug: &str,
        project_id: PrimaryKey,
        environment_id: Option<PrimaryKey>,
        service_name: Option<&str>,
        config_overrides: &BTreeMap<String, String>,
    ) -> Result<Service> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        let plugin = Plugin::find_by_slug(self.db.as_ref(), plugin_slug).await?;
        if !plugin.is_approved() {
            return Err(AppError::Forbidden(
                "This plugin is awaiting admin approval and cannot be installed yet.".to_string(),
            ));
        }
        if !plugin.enabled {
            return Err(AppError::BadRequest(
                "This plugin is currently disabled.".to_string(),
            ));
        }
        let manifest = plugin.parsed_manifest()?;

        let envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        let target_env = match environment_id {
            Some(eid) => envs
                .into_iter()
                .find(|e| e.id == eid)
                .ok_or_else(|| AppError::NotFound("Environment not found.".to_string()))?,
            None => envs
                .into_iter()
                .next()
                .ok_or_else(|| AppError::NotFound("Project has no environments.".to_string()))?,
        };

        let base_name = service_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&plugin.name);
        let existing_slugs: std::collections::HashSet<String> = sqlx::query_scalar!(
            "SELECT slug FROM services WHERE environment_id = $1",
            target_env.id
        )
        .fetch_all(self.db.as_ref())
        .await?
        .into_iter()
        .collect();
        let (display_name, slug) = dedupe_service_name_and_slug(base_name, &existing_slugs)?;
        for (k, v) in config_overrides {
            if v.contains('\0') {
                return Err(AppError::BadRequest(format!(
                    "Plugin config value for '{k}' cannot contain NUL bytes."
                )));
            }
        }
        let env_vars = manifest.render_initial_env(slug.as_str(), config_overrides);
        let (image, port, start_command) = match &manifest.runtime {
            Some(rt) => (
                rt.image.clone(),
                rt.internal_port,
                crate::infra::docker::join_command_args(&rt.command),
            ),
            None => (String::new(), 8080, String::new()),
        };

        // Validate any caller-supplied `attach_service_id` against this exact
        // project & environment to prevent cross-project IDOR.
        let validated_attach_target = if let Some(target_id) = config_overrides
            .get("attach_service_id")
            .and_then(|v| v.trim().parse::<PrimaryKey>().ok())
        {
            let target = Service::find_by_id(self.db.as_ref(), target_id).await?;
            if target.project_id != project.id || target.environment_id != target_env.id {
                return Err(AppError::Forbidden(
                    "Attached target service must belong to this project environment.".to_string(),
                ));
            }
            if target.is_native_builtin_plugin() {
                return Err(AppError::BadRequest(
                    "Cannot attach a native plugin to another native plugin.".to_string(),
                ));
            }
            Some(target)
        } else {
            None
        };

        let config_json = if plugin.slug.as_str() == "telemetry" {
            if let Some(ref target) = validated_attach_target {
                Service::encode_telemetry_attached_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| {
                        s.public_domain.starts_with("https://") && !s.is_native_builtin_plugin()
                    })
                    .map(|s| s.id)
                    .collect();
                Service::encode_telemetry_attached_ids(&initial_ids)
            }
        } else if plugin.slug.as_str() == "homebody-builds" {
            if let Some(ref target) = validated_attach_target {
                Service::encode_builds_attached_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| !s.git_repo.trim().is_empty() && !s.is_native_builtin_plugin())
                    .map(|s| s.id)
                    .collect();
                Service::encode_builds_attached_ids(&initial_ids)
            }
        } else if plugin.slug.as_str() == "homebody-backups" {
            if let Some(ref target) = validated_attach_target {
                Service::encode_backups_attached_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| {
                        !s.is_native_builtin_plugin()
                            && crate::infra::backups::BackupEngine::is_stateful_default(s)
                    })
                    .map(|s| s.id)
                    .collect();
                Service::encode_backups_attached_ids(&initial_ids)
            }
        } else if plugin.slug.as_str() == "status-page" {
            if let Some(ref target) = validated_attach_target {
                if !target.is_status_page_eligible() {
                    return Err(AppError::BadRequest(
                        "Only application services are eligible for Status Page monitoring."
                            .to_string(),
                    ));
                }
                Service::encode_status_page_attached_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| s.is_status_page_eligible())
                    .map(|s| s.id)
                    .collect();
                Service::encode_status_page_attached_ids(&initial_ids)
            }
        } else if plugin.slug.as_str() == "load-balancer" {
            if let Some(ref target) = validated_attach_target {
                if !target.is_status_page_eligible() {
                    return Err(AppError::BadRequest(
                        "Only application services can be added as Load Balancer backends."
                            .to_string(),
                    ));
                }
                Service::encode_attached_service_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| s.is_status_page_eligible())
                    .map(|s| s.id)
                    .collect();
                Service::encode_attached_service_ids(&initial_ids)
            }
        } else if plugin.slug.as_str() == "cron-runner" {
            "{}".to_string()
        } else if plugin.slug.as_str() == "worm-audit" {
            if let Some(ref target) = validated_attach_target {
                Service::encode_worm_audit_attached_ids(&[target.id])
            } else {
                let existing =
                    Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                let initial_ids: Vec<PrimaryKey> = existing
                    .into_iter()
                    .filter(|s| !s.is_native_builtin_plugin())
                    .map(|s| s.id)
                    .collect();
                Service::encode_worm_audit_attached_ids(&initial_ids)
            }
        } else {
            serde_json::to_string(config_overrides).unwrap_or_else(|_| "{}".into())
        };

        let service = Service::create(
            self.db.as_ref(),
            &CreateService {
                project_id: project.id,
                environment_id: target_env.id,
                plugin_id: Some(plugin.id),
                plugin_version: plugin.version.clone(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: display_name,
                slug,
                source_kind: ServiceSourceKind::Plugin,
                image,
                git_repo: String::new(),
                git_branch: "main".to_string(),
                start_command,
                internal_port: port,
                public_domain: String::new(),
                env_vars,
                plugin_config_json: config_json,
            },
        )
        .await?;

        Plugin::increment_installs(self.db.as_ref(), plugin.id).await?;

        // Built-in host plugins run natively inside Homebody (zero Docker
        // container needed) — activate immediately for this environment.
        if plugin.slug.as_str() == "telemetry" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:telemetry",
                true,
            )
            .await?;
            crate::infra::app_proxy::sync_environment_telemetry(self.db.as_ref(), target_env.id)
                .await;
        } else if plugin.slug.as_str() == "homebody-builds" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:builds",
                true,
            )
            .await?;
        } else if plugin.slug.as_str() == "homebody-backups" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:backups",
                true,
            )
            .await?;
        } else if plugin.slug.as_str() == "status-page" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:status-page",
                true,
            )
            .await?;
            let _ = crate::domain::status_page::StatusPage::ensure_for_service(
                self.db.as_ref(),
                &service,
                &project,
            )
            .await?;
            let env_services =
                Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
            let attached = service.status_page_attached_ids();
            let _ = crate::domain::status_page::StatusMonitor::sync_attached_services(
                self.db.as_ref(),
                service.id,
                &env_services,
                &attached,
            )
            .await;
            let db_bg = self.db.clone();
            let sid = service.id;
            tokio::spawn(async move {
                let _ =
                    crate::infra::status_monitor::probe_status_page_now(db_bg.as_ref(), sid).await;
            });
        } else if plugin.slug.as_str() == "cron-runner" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:cron",
                true,
            )
            .await?;
            // If dropped onto a specific service on the canvas, pre-seed a daily
            // one-shot job for that service so it's immediately ready to tweak or test!
            if let Some(target) = validated_attach_target
                && !target.is_native_builtin_plugin()
            {
                let local_docker =
                    crate::infra::capabilities::current().local_docker_workloads_enabled();
                let (job_kind, http_url) = if local_docker {
                    ("service_command", "")
                } else {
                    ("http_request", "/")
                };
                let _ = crate::domain::cron_job::CronJob::create(
                    self.db.as_ref(),
                    crate::domain::cron_job::CreateCronJobInput {
                        cron_service_id: service.id,
                        project_id: project.id,
                        environment_id: target_env.id,
                        name: &format!("Run {}", target.name),
                        schedule: "0 0 * * *",
                        job_kind,
                        target_service_id: Some(target.id),
                        command_override: "",
                        http_method: "POST",
                        http_url,
                        http_headers: "",
                        http_body: "",
                        timeout_secs: 300,
                    },
                )
                .await;
            }
        } else if plugin.slug.as_str() == "load-balancer" {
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
                target_env.id,
            )
            .await?;
            let env_services =
                Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
            for tid in service.load_balancer_attached_ids() {
                if let Some(target_svc) = env_services
                    .iter()
                    .find(|s| s.id == tid && s.is_status_page_eligible())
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
            crate::infra::load_balancer::sync_environment_routes(self.db.as_ref(), target_env.id)
                .await;
        } else if plugin.slug.as_str() == "worm-audit" {
            Service::update_runtime_state(
                self.db.as_ref(),
                service.id,
                ServiceStatus::Running,
                "builtin:worm-audit",
                true,
            )
            .await?;
            let _ = crate::domain::worm_audit::WormVault::ensure_for_service(
                self.db.as_ref(),
                &service,
                &project,
                &target_env,
            )
            .await?;
            crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
        }

        let provision_logs = self
            .hooks
            .dispatch(
                &manifest,
                &HookPayload {
                    event: HookEvent::OnProvision,
                    plugin_slug: plugin.slug.to_string(),
                    project_id: project.id,
                    environment_id: target_env.id,
                    service_id: service.id,
                    service_slug: service.slug.to_string(),
                },
            )
            .await;

        if !provision_logs.is_empty() {
            let _ = Deployment::create(
                self.db.as_ref(),
                service.id,
                Some(user.id),
                DeploymentStatus::Succeeded,
                "Plugin provisioned",
                &provision_logs,
                "",
            )
            .await;
        }

        info!(
            project_id = project.id,
            service_id = service.id,
            plugin_id = plugin.id,
            "plugin installed into project"
        );
        Ok(service)
    }

    pub async fn register_community_plugin(
        &self,
        user: &User,
        manifest_toml: &str,
        source_url: &str,
    ) -> Result<Plugin> {
        let (plugin, _logo) = self
            .submit_plugin_for_review(
                user,
                manifest_toml,
                source_url,
                None,
                None,
                !user.is_admin(),
            )
            .await?;
        Ok(plugin)
    }

    /// Validates a community/MCP plugin manifest, rejects duplicates with a
    /// clear explanation, guarantees a crisp 16x16 pixelated SVG logo, and
    /// places it into the admin approval bucket (`pending`) when required.
    pub async fn submit_plugin_for_review(
        &self,
        user: &User,
        manifest_toml: &str,
        source_url: &str,
        logo_svg: Option<&str>,
        logo_url: Option<&str>,
        require_approval: bool,
    ) -> Result<(Plugin, crate::infra::plugins::pixel_logo::LogoResolution)> {
        crate::use_cases::plugin::submit_plugin_use_case::SubmitPluginUseCase::new(self.db.clone())
            .submit_internal(
                user,
                crate::use_cases::plugin::submit_plugin_use_case::SubmitPluginInput {
                    manifest_toml,
                    source_url,
                    logo_svg,
                    logo_url,
                },
                require_approval,
            )
            .await
    }

    pub async fn approve_plugin(
        &self,
        admin: &User,
        plugin_id: PrimaryKey,
        notes: &str,
    ) -> Result<Plugin> {
        crate::use_cases::plugin::review_plugin_use_case::ReviewPluginUseCase::new(self.db.clone())
            .approve(admin, plugin_id, notes)
            .await
    }

    pub async fn reject_plugin(
        &self,
        admin: &User,
        plugin_id: PrimaryKey,
        notes: &str,
    ) -> Result<Plugin> {
        crate::use_cases::plugin::review_plugin_use_case::ReviewPluginUseCase::new(self.db.clone())
            .reject(admin, plugin_id, notes)
            .await
    }

    pub async fn toggle_plugin(&self, user: &User, plugin_id: PrimaryKey) -> Result<Plugin> {
        crate::use_cases::plugin::manage_plugin_use_case::ManagePluginUseCase::new(self.db.clone())
            .toggle(user, plugin_id)
            .await
    }

    pub async fn delete_plugin(&self, user: &User, plugin_id: PrimaryKey) -> Result<()> {
        crate::use_cases::plugin::manage_plugin_use_case::ManagePluginUseCase::new(self.db.clone())
            .delete(user, plugin_id)
            .await
    }

    /// Publishes an official plugin update on the hosted `homebody.cloud` hub.
    /// Strictly limited to actual Homebody admins (`connect::is_relay_enabled() && user.is_admin()`).
    pub async fn admin_update_official_plugin(
        &self,
        user: &User,
        slug: &str,
        manifest_toml: &str,
        source_url: &str,
        is_security_update: bool,
        security_advisory: &str,
    ) -> Result<Plugin> {
        crate::use_cases::plugin::manage_plugin_use_case::ManagePluginUseCase::new(self.db.clone())
            .update_official(
                user,
                crate::use_cases::plugin::manage_plugin_use_case::UpdateOfficialPluginInput {
                    slug,
                    manifest_toml,
                    source_url,
                    is_security_update,
                    security_advisory,
                },
            )
            .await
    }

    pub async fn set_service_auto_upgrade(
        &self,
        user: &User,
        service_id: PrimaryKey,
        policy: AutoUpgradePolicy,
    ) -> Result<()> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        Service::update_auto_upgrade(self.db.as_ref(), service.id, policy).await
    }

    /// Upgrades a plugin-backed service to its catalog plugin's latest image &
    /// version and triggers a fresh deployment (pulling the new image).
    pub async fn upgrade_plugin_service(
        &self,
        user: &User,
        service_id: PrimaryKey,
    ) -> Result<Deployment> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        if service.status.is_in_progress() {
            return Err(AppError::Conflict(
                "This service is already deploying. Wait for the current build to finish before upgrading."
                    .to_string(),
            ));
        }

        let plugin_id = service.plugin_id.ok_or_else(|| {
            AppError::BadRequest("This service is not backed by a plugin.".to_string())
        })?;
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        let manifest = plugin.parsed_manifest()?;

        let (image, port, start_command) = match &manifest.runtime {
            Some(rt) => (
                rt.image.clone(),
                rt.internal_port,
                crate::infra::docker::join_command_args(&rt.command),
            ),
            None => (
                service.image.clone(),
                service.internal_port,
                service.start_command.clone(),
            ),
        };

        Service::apply_plugin_upgrade(
            self.db.as_ref(),
            service.id,
            &image,
            &start_command,
            port,
            &plugin.version,
        )
        .await?;

        info!(
            service_id = service.id,
            plugin_slug = %plugin.slug,
            new_version = %plugin.version,
            new_image = %image,
            "upgrading plugin service"
        );
        self.deploy_service_with_options(user, service.id, false)
            .await
    }

    /// Syncs official plugin definitions from `homebody.cloud/api/plugins/registry`
    /// and applies any eligible automatic upgrades (e.g. CVE security patches).
    pub async fn sync_plugin_registry_and_auto_upgrade(&self) -> Result<PluginSyncReport> {
        if connect::is_relay_enabled() {
            return Ok(PluginSyncReport::default());
        }

        let base = connect::relay_url();
        if !cfg!(debug_assertions) && !base.starts_with("https://") {
            return Err(AppError::Internal(
                "Plugin registry URL must use https://.".into(),
            ));
        }
        let feed_url = format!("{}/api/plugins/registry", base.trim_end_matches('/'));
        let resp = crate::infra::plugins::hooks::trusted_http_client()
            .get(&feed_url)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| {
                AppError::Internal(format!("Could not reach plugin registry ({feed_url}): {e}"))
            })?;
        if !resp.status().is_success() {
            return Err(AppError::Internal(format!(
                "Plugin registry returned HTTP {}",
                resp.status()
            )));
        }

        let body = crate::infra::plugins::hooks::read_response_capped(resp, 4 * 1024 * 1024)
            .await
            .map_err(AppError::Internal)?;
        let feed: RegistryFeedResponse = serde_json::from_slice(&body)
            .map_err(|e| AppError::Internal(format!("Invalid plugin registry JSON: {e}")))?;

        let capped = &feed.plugins[..feed.plugins.len().min(250)];
        self.apply_registry_entries(capped).await
    }

    /// Applies fetched registry entries to the local catalog and triggers
    /// automatic upgrades / CVE alerts for installed plugin services.
    pub async fn apply_registry_entries(
        &self,
        entries: &[RegistryPluginEntry],
    ) -> Result<PluginSyncReport> {
        let mut report = PluginSyncReport {
            plugins_checked: entries.len(),
            ..Default::default()
        };

        let mut changed_slugs: HashSet<String> = HashSet::new();
        for entry in entries {
            match Plugin::sync_from_registry(self.db.as_ref(), entry).await {
                Ok(true) => {
                    report.plugins_updated += 1;
                    changed_slugs.insert(entry.slug.clone());
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(plugin_slug = %entry.slug, %err, "skipping invalid registry entry");
                }
            }
        }

        let plugins = Plugin::list_all(self.db.as_ref()).await?;
        let plugin_by_id: BTreeMap<PrimaryKey, Plugin> =
            plugins.into_iter().map(|p| (p.id, p)).collect();

        let plugin_services = Service::list_plugin_services(self.db.as_ref()).await?;
        let mut project_cache: HashMap<PrimaryKey, Option<Project>> = HashMap::new();
        let mut user_cache: HashMap<PrimaryKey, Option<User>> = HashMap::new();

        for svc in plugin_services {
            let Some(pid) = svc.plugin_id else {
                continue;
            };
            let Some(plugin) = plugin_by_id.get(&pid) else {
                continue;
            };
            let Some(notice) = svc.update_notice(plugin) else {
                continue;
            };
            if svc.status.is_in_progress() {
                continue;
            }

            if let std::collections::hash_map::Entry::Vacant(e) =
                project_cache.entry(svc.project_id)
            {
                let p = Project::find_by_id(self.db.as_ref(), svc.project_id)
                    .await
                    .ok();
                e.insert(p);
            }
            let Some(project) = project_cache.get(&svc.project_id).and_then(|p| p.as_ref()) else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(e) = user_cache.entry(project.user_id)
            {
                let u = User::find_by_id(self.db.as_ref(), project.user_id)
                    .await
                    .ok();
                e.insert(u);
            }
            let Some(owner) = user_cache.get(&project.user_id).and_then(|u| u.as_ref()) else {
                continue;
            };

            let should_auto_upgrade = match svc.auto_upgrade {
                AutoUpgradePolicy::All => true,
                AutoUpgradePolicy::Security => notice.is_security_update,
                AutoUpgradePolicy::Manual => false,
            };

            let deep_link = format!("/projects/{}?env={}", project.id, svc.environment_id);

            if should_auto_upgrade {
                let was_deployed = svc.status == ServiceStatus::Running
                    || svc.last_deployed_at.is_some()
                    || !svc.runtime_id.is_empty();

                if was_deployed {
                    match self.upgrade_plugin_service(owner, svc.id).await {
                        Ok(_) => {
                            report.services_auto_upgraded += 1;
                            let title = if notice.is_security_update {
                                format!("Security patch applied: {}", svc.name)
                            } else {
                                format!("Auto-upgraded {}", svc.name)
                            };
                            let detail = if notice.security_advisory.is_empty() {
                                format!(
                                    "{} upgraded to v{} ({})",
                                    plugin.name, plugin.version, notice.latest_image
                                )
                            } else {
                                format!(
                                    "{} v{}: {}",
                                    plugin.name, plugin.version, notice.security_advisory
                                )
                            };
                            crate::infra::alerts::emit_for_user(
                                self.db.clone(),
                                owner.id,
                                crate::domain::notification_event::AlertEvent::PluginSecurityUpdate,
                                title,
                                detail,
                                deep_link,
                                format!("plugin-upgrade-{}", svc.id),
                            );
                        }
                        Err(err) => {
                            error!(
                                service_id = svc.id,
                                plugin_slug = %plugin.slug,
                                %err,
                                "auto-upgrade failed"
                            );
                        }
                    }
                } else if let Ok(manifest) = plugin.parsed_manifest() {
                    // Never deployed yet: bump the image & version in DB quietly without starting it.
                    let (image, port, cmd) = match &manifest.runtime {
                        Some(rt) => (
                            rt.image.clone(),
                            rt.internal_port,
                            crate::infra::docker::join_command_args(&rt.command),
                        ),
                        None => (
                            svc.image.clone(),
                            svc.internal_port,
                            svc.start_command.clone(),
                        ),
                    };
                    if Service::apply_plugin_upgrade(
                        self.db.as_ref(),
                        svc.id,
                        &image,
                        &cmd,
                        port,
                        &plugin.version,
                    )
                    .await
                    .is_ok()
                    {
                        report.services_auto_upgraded += 1;
                    }
                }
            } else if notice.is_security_update && changed_slugs.contains(plugin.slug.as_str()) {
                report.cve_alerts_sent += 1;
                let detail = if notice.security_advisory.is_empty() {
                    format!(
                        "{} v{} security patch is ready. Open Homebody to upgrade.",
                        plugin.name, plugin.version
                    )
                } else {
                    format!(
                        "{} v{}: {}",
                        plugin.name, plugin.version, notice.security_advisory
                    )
                };
                crate::infra::alerts::emit_for_user(
                    self.db.clone(),
                    owner.id,
                    crate::domain::notification_event::AlertEvent::PluginSecurityUpdate,
                    format!("Security update available: {}", svc.name),
                    detail,
                    deep_link,
                    format!("plugin-cve-{}", svc.id),
                );
            }
        }

        Ok(report)
    }
}
