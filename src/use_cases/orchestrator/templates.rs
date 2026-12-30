use super::*;

impl OrchestratorUseCases {
    async fn load_and_preflight_template(
        &self,
        template_slug: &str,
    ) -> Result<(
        crate::domain::project_template::ProjectTemplate,
        crate::domain::project_template::TemplateManifest,
    )> {
        let template = crate::domain::project_template::ProjectTemplate::find_by_slug(
            self.db.as_ref(),
            template_slug,
        )
        .await?;
        if !template.is_approved() || !template.enabled {
            return Err(AppError::NotFound("Template not found.".into()));
        }
        let manifest = template.parsed_manifest()?;

        // Pre-flight verify all referenced plugins exist, are approved, and enabled.
        for spec in &manifest.services {
            if !spec.plugin.is_empty() {
                let plugin = Plugin::find_by_slug(self.db.as_ref(), &spec.plugin)
                    .await
                    .map_err(|_| {
                        AppError::BadRequest(format!(
                            "Template requires plugin '{}' which is not installed in your Plugin Hub.",
                            spec.plugin
                        ))
                    })?;
                if !plugin.enabled || !plugin.is_approved() {
                    return Err(AppError::Forbidden(format!(
                        "Template plugin '{}' is disabled or not yet approved.",
                        plugin.name
                    )));
                }
            }
        }
        Ok((template, manifest))
    }

    /// Applies an approved `ProjectTemplate` onto an existing project environment.
    /// Pre-flights every referenced plugin before mutating the environment.
    pub async fn apply_template_to_environment(
        &self,
        user: &User,
        template_slug: &str,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        env_overrides: &BTreeMap<(String, String), String>,
    ) -> Result<usize> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let env = Environment::find_by_id(self.db.as_ref(), environment_id).await?;
        if env.project_id != project.id {
            return Err(AppError::Forbidden(
                "Environment does not belong to this project.".to_string(),
            ));
        }

        let (template, manifest) = self.load_and_preflight_template(template_slug).await?;

        let provisioned = self
            .provision_template_manifest(user, &project, &env, &manifest, env_overrides)
            .await?;

        let _ = crate::domain::project_template::ProjectTemplate::increment_uses(
            self.db.as_ref(),
            template.id,
        )
        .await;

        Ok(provisioned)
    }

    async fn provision_template_manifest(
        &self,
        user: &User,
        project: &Project,
        target_env: &Environment,
        manifest: &crate::domain::project_template::TemplateManifest,
        env_overrides: &BTreeMap<(String, String), String>,
    ) -> Result<usize> {
        let mut name_to_id = std::collections::HashMap::<String, PrimaryKey>::new();
        let mut provisioned = 0usize;

        let is_native_slug = |slug: &str| {
            matches!(
                slug,
                "telemetry"
                    | "homebody-builds"
                    | "homebody-backups"
                    | "status-page"
                    | "load-balancer"
                    | "cron-runner"
                    | "worm-audit"
            )
        };

        let mut existing_slugs: std::collections::HashSet<String> = sqlx::query_scalar!(
            "SELECT slug FROM services WHERE environment_id = $1",
            target_env.id
        )
        .fetch_all(self.db.as_ref())
        .await?
        .into_iter()
        .collect();

        // Pass 1: non-native plugins, Docker images, and public Git repos.
        for spec in manifest
            .services
            .iter()
            .filter(|s| !is_native_slug(s.plugin.as_str()))
        {
            let created = if !spec.plugin.is_empty() {
                let svc = self
                    .install_plugin(
                        user,
                        &spec.plugin,
                        project.id,
                        Some(target_env.id),
                        Some(&spec.name),
                        &spec.config,
                    )
                    .await?;
                existing_slugs.insert(svc.slug.to_string());
                if !spec.env.is_empty() {
                    let mut merged = svc.env_vars.clone();
                    for (k, v) in &spec.env {
                        let resolved = env_overrides
                            .get(&(spec.name.clone(), k.clone()))
                            .filter(|ov| !ov.is_empty())
                            .unwrap_or(v);
                        // Never wipe freshly generated plugin secrets/URIs with an empty value.
                        if resolved.is_empty()
                            && merged.get(k).is_some_and(|existing| !existing.is_empty())
                        {
                            continue;
                        }
                        merged.insert(k.clone(), resolved.clone());
                    }
                    let _ = Service::update_env_vars(self.db.as_ref(), svc.id, &merged).await;
                }
                if spec.serverless {
                    let _ = Service::update_serverless(self.db.as_ref(), svc.id, true, 15).await;
                }
                svc
            } else {
                let source_kind = if !spec.git_repo.is_empty() {
                    ServiceSourceKind::Git
                } else {
                    ServiceSourceKind::Image
                };
                let (display_name, slug) =
                    dedupe_service_name_and_slug(&spec.name, &existing_slugs)?;
                existing_slugs.insert(slug.to_string());
                let mut resolved_env = spec.env.clone();
                for (k, v) in resolved_env.iter_mut() {
                    if let Some(ov) = env_overrides.get(&(spec.name.clone(), k.clone()))
                        && !ov.is_empty()
                    {
                        *v = ov.clone();
                    }
                }
                let svc = Service::create(
                    self.db.as_ref(),
                    &CreateService {
                        project_id: project.id,
                        environment_id: target_env.id,
                        plugin_id: None,
                        plugin_version: String::new(),
                        auto_upgrade: AutoUpgradePolicy::Security,
                        name: display_name,
                        slug,
                        source_kind,
                        image: spec.image.clone(),
                        git_repo: spec.git_repo.clone(),
                        git_branch: spec.git_branch.clone(),
                        start_command: spec.start_command.clone(),
                        internal_port: spec.internal_port,
                        public_domain: String::new(),
                        env_vars: resolved_env,
                        plugin_config_json: "{}".to_string(),
                    },
                )
                .await?;
                if spec.serverless {
                    let _ = Service::update_serverless(self.db.as_ref(), svc.id, true, 15).await;
                }
                if spec.build_only {
                    let _ = Service::update_build_only(self.db.as_ref(), svc.id, true).await;
                }
                svc
            };
            name_to_id.insert(spec.name.to_ascii_lowercase(), created.id);
            provisioned += 1;
        }

        // Pass 2: native built-in plugins (with explicit `attach_to` wiring).
        for spec in manifest
            .services
            .iter()
            .filter(|s| is_native_slug(s.plugin.as_str()))
        {
            let svc = self
                .install_plugin(
                    user,
                    &spec.plugin,
                    project.id,
                    Some(target_env.id),
                    Some(&spec.name),
                    &spec.config,
                )
                .await?;

            if !spec.attach_to.is_empty() {
                let mut attached_ids: Vec<PrimaryKey> = spec
                    .attach_to
                    .iter()
                    .filter_map(|target_name| {
                        name_to_id.get(&target_name.to_ascii_lowercase()).copied()
                    })
                    .collect();
                if svc.is_status_page_plugin() {
                    let env_svcs =
                        Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                    // Filter to eligible application services BEFORE encoding config_json
                    // so ineligible databases never draw phantom monitor arrows on Canvas.
                    attached_ids.retain(|id| {
                        env_svcs
                            .iter()
                            .any(|s| s.id == *id && s.is_status_page_eligible())
                    });
                    let encoded = Service::encode_attached_service_ids(&attached_ids);
                    let _ = Service::update_plugin_config_json(self.db.as_ref(), svc.id, &encoded)
                        .await;
                    let _ = crate::domain::status_page::StatusMonitor::sync_attached_services(
                        self.db.as_ref(),
                        svc.id,
                        &env_svcs,
                        &attached_ids,
                    )
                    .await;
                } else if svc.is_load_balancer_plugin() {
                    let env_svcs =
                        Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
                    attached_ids.retain(|id| {
                        env_svcs
                            .iter()
                            .any(|s| s.id == *id && s.is_status_page_eligible())
                    });
                    let encoded = Service::encode_attached_service_ids(&attached_ids);
                    let _ = Service::update_plugin_config_json(self.db.as_ref(), svc.id, &encoded)
                        .await;
                    if let Ok(cfg) =
                        crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
                            self.db.as_ref(),
                            svc.id,
                            project.id,
                            target_env.id,
                        )
                        .await
                    {
                        let existing =
                            crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
                                self.db.as_ref(),
                                cfg.id,
                            )
                            .await
                            .unwrap_or_default();
                        for b in existing {
                            let _ = crate::domain::load_balancer::LoadBalancerBackend::delete(
                                self.db.as_ref(),
                                b.id,
                                cfg.id,
                            )
                            .await;
                        }
                        for tid in &attached_ids {
                            if let Some(target_svc) = env_svcs.iter().find(|s| s.id == *tid) {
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
                        crate::infra::load_balancer::sync_environment_routes(
                            self.db.as_ref(),
                            target_env.id,
                        )
                        .await;
                    }
                } else {
                    let encoded = Service::encode_attached_service_ids(&attached_ids);
                    let _ = Service::update_plugin_config_json(self.db.as_ref(), svc.id, &encoded)
                        .await;
                    if svc.is_telemetry_plugin() {
                        crate::infra::app_proxy::sync_environment_telemetry(
                            self.db.as_ref(),
                            target_env.id,
                        )
                        .await;
                    } else if svc.is_worm_audit_plugin() {
                        crate::infra::app_proxy::sync_worm_http_configs(self.db.as_ref()).await;
                    }
                }
            }
            provisioned += 1;
        }

        Ok(provisioned)
    }

    /// Creates a new project and immediately provisions every plugin, database,
    /// monitor, image, or public Git starter service declared in an approved
    /// `ProjectTemplate`. Rolls back the project on any mid-way error.
    pub async fn create_project_from_template(
        &self,
        user: &User,
        template_slug: &str,
        project_name: &str,
        description: &str,
        logo: &str,
        team_id: Option<PrimaryKey>,
    ) -> Result<(Project, usize)> {
        self.create_project_from_template_with_env(
            user,
            template_slug,
            TemplateProjectRequest {
                name: project_name,
                description,
                logo,
                team_id,
                env_overrides: &BTreeMap::new(),
            },
        )
        .await
    }

    pub async fn create_project_from_template_with_env(
        &self,
        user: &User,
        template_slug: &str,
        req: TemplateProjectRequest<'_>,
    ) -> Result<(Project, usize)> {
        let project_name = req.name;
        let description = req.description;
        let logo = req.logo;
        let team_id = req.team_id;
        let env_overrides = req.env_overrides;
        let (template, manifest) = self.load_and_preflight_template(template_slug).await?;

        let resolved_desc = if description.trim().is_empty() {
            template.description.as_str()
        } else {
            description.trim()
        };
        let resolved_logo = if logo.trim().is_empty() {
            template.logo.as_str()
        } else {
            logo.trim()
        };

        let project = self
            .create_project_with_options(user, project_name, resolved_desc, resolved_logo, team_id)
            .await?;
        let envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        let prod_env = match envs.into_iter().find(|e| e.is_production) {
            Some(e) => e,
            None => {
                let _ = Project::delete(self.db.as_ref(), project.id).await;
                return Err(AppError::Internal("Production environment missing.".into()));
            }
        };

        let provisioned = match self
            .provision_template_manifest(user, &project, &prod_env, &manifest, env_overrides)
            .await
        {
            Ok(n) => n,
            Err(err) => {
                let _ = Project::delete(self.db.as_ref(), project.id).await;
                return Err(err);
            }
        };

        let _ = crate::domain::project_template::ProjectTemplate::increment_uses(
            self.db.as_ref(),
            template.id,
        )
        .await;

        Ok((project, provisioned))
    }

    /// Syncs approved official and community templates from `homebody.cloud`.
    pub async fn sync_template_registry(&self) -> Result<usize> {
        if crate::infra::connect::is_relay_enabled() {
            return Ok(0);
        }
        let base = crate::infra::connect::relay_url();
        if !cfg!(debug_assertions) && !base.starts_with("https://") {
            return Err(AppError::BadRequest(
                "Template registry URL must use https://.".into(),
            ));
        }
        let url = format!("{}/api/templates/registry", base.trim_end_matches('/'));
        let resp = crate::infra::plugins::hooks::trusted_http_client()
            .get(&url)
            .timeout(std::time::Duration::from_secs(6))
            .send()
            .await
            .map_err(|e| AppError::BadRequest(format!("Could not reach template registry: {e}")))?;
        if !resp.status().is_success() {
            return Err(AppError::BadRequest(format!(
                "Template registry returned HTTP {}.",
                resp.status().as_u16()
            )));
        }

        let body = crate::infra::plugins::hooks::read_response_capped(resp, 4 * 1024 * 1024)
            .await
            .map_err(AppError::BadRequest)?;

        #[derive(Deserialize)]
        struct Feed {
            templates: Vec<crate::domain::project_template::RegistryTemplateEntry>,
        }
        let feed: Feed = serde_json::from_slice(&body)
            .map_err(|e| AppError::BadRequest(format!("Invalid template registry feed: {e}")))?;

        let mut synced = 0usize;
        for entry in feed.templates.iter().take(250) {
            if matches!(
                crate::domain::project_template::ProjectTemplate::upsert_from_registry(
                    self.db.as_ref(),
                    entry,
                )
                .await,
                Ok(true)
            ) {
                synced += 1;
            }
        }
        if synced > 0 {
            crate::infra::api::templates::invalidate_registry_cache();
        }
        Ok(synced)
    }
}
