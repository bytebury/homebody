use super::*;

impl OrchestratorUseCases {
    async fn sync_load_balancer_attached_ids(
        &self,
        lb_service_id: PrimaryKey,
        config_id: PrimaryKey,
    ) -> Result<()> {
        let backends = crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
            self.db.as_ref(),
            config_id,
        )
        .await?;
        let ids: Vec<PrimaryKey> = backends
            .iter()
            .filter_map(|b| b.target_service_id)
            .collect();
        let encoded = Service::encode_attached_service_ids(&ids);
        Service::update_plugin_config_json(self.db.as_ref(), lb_service_id, &encoded).await?;
        Ok(())
    }

    pub async fn update_load_balancer_config(
        &self,
        user: &User,
        project_id: PrimaryKey,
        lb_service_id: PrimaryKey,
        input: UpdateLoadBalancerConfigInput<'_>,
    ) -> Result<crate::domain::load_balancer::LoadBalancerConfig> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let lb_svc = Service::find_by_id(self.db.as_ref(), lb_service_id).await?;
        if lb_svc.project_id != project.id || !lb_svc.is_load_balancer_plugin() {
            return Err(AppError::NotFound("Load Balancer plugin not found.".into()));
        }
        let _ = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
            self.db.as_ref(),
            lb_svc.id,
            project.id,
            lb_svc.environment_id,
        )
        .await?;
        let updated = crate::domain::load_balancer::LoadBalancerConfig::update(
            self.db.as_ref(),
            lb_svc.id,
            input.algorithm,
            input.health_path,
            input.health_interval_secs,
            input.unhealthy_threshold,
            input.sticky_sessions,
        )
        .await?;
        crate::infra::load_balancer::sync_environment_routes(
            self.db.as_ref(),
            lb_svc.environment_id,
        )
        .await;
        crate::infra::fleet::sync_edge_geo_router_if_enabled(self.db.as_ref(), &lb_svc).await;
        Ok(updated)
    }

    pub async fn add_load_balancer_backend(
        &self,
        user: &User,
        project_id: PrimaryKey,
        lb_service_id: PrimaryKey,
        input: AddLoadBalancerBackendInput<'_>,
    ) -> Result<crate::domain::load_balancer::LoadBalancerBackend> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let lb_svc = Service::find_by_id(self.db.as_ref(), lb_service_id).await?;
        if lb_svc.project_id != project.id || !lb_svc.is_load_balancer_plugin() {
            return Err(AppError::NotFound("Load Balancer plugin not found.".into()));
        }
        let cfg = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
            self.db.as_ref(),
            lb_svc.id,
            project.id,
            lb_svc.environment_id,
        )
        .await?;

        let mut clean_label = input.label.trim().to_string();
        if let Some(tid) = input.target_service_id {
            let target = Service::find_by_id(self.db.as_ref(), tid).await?;
            if target.project_id != project.id || target.environment_id != lb_svc.environment_id {
                return Err(AppError::Forbidden(
                    "Target backend service must belong to this project environment.".into(),
                ));
            }
            if !target.is_status_page_eligible() {
                return Err(AppError::BadRequest(
                    "Only application services can be Load Balancer backends (databases and built-in plugins are excluded).".into(),
                ));
            }
            if clean_label.is_empty() {
                clean_label = target.name.clone();
            }
        } else if input.external_url.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Choose a service in this environment or enter an external HTTPS backend URL."
                    .into(),
            ));
        }

        let created = crate::domain::load_balancer::LoadBalancerBackend::create(
            self.db.as_ref(),
            crate::domain::load_balancer::CreateLoadBalancerBackend {
                config_id: cfg.id,
                target_service_id: input.target_service_id,
                external_url: input.external_url.trim(),
                label: &clean_label,
                region: input.region.trim(),
                path_prefix: input.path_prefix.trim(),
                weight: input.weight,
                is_backup: input.is_backup,
            },
        )
        .await?;
        let _ = self
            .sync_load_balancer_attached_ids(lb_svc.id, cfg.id)
            .await;
        crate::infra::load_balancer::sync_environment_routes(
            self.db.as_ref(),
            lb_svc.environment_id,
        )
        .await;
        crate::infra::fleet::sync_edge_geo_router_if_enabled(self.db.as_ref(), &lb_svc).await;
        Ok(created)
    }

    pub async fn update_load_balancer_backend(
        &self,
        user: &User,
        project_id: PrimaryKey,
        lb_service_id: PrimaryKey,
        backend_id: PrimaryKey,
        input: UpdateLoadBalancerBackendInput<'_>,
    ) -> Result<crate::domain::load_balancer::LoadBalancerBackend> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let lb_svc = Service::find_by_id(self.db.as_ref(), lb_service_id).await?;
        if lb_svc.project_id != project.id || !lb_svc.is_load_balancer_plugin() {
            return Err(AppError::NotFound("Load Balancer plugin not found.".into()));
        }
        let cfg = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
            self.db.as_ref(),
            lb_svc.id,
            project.id,
            lb_svc.environment_id,
        )
        .await?;
        let updated = crate::domain::load_balancer::LoadBalancerBackend::update_rule(
            self.db.as_ref(),
            crate::domain::load_balancer::UpdateLoadBalancerBackend {
                id: backend_id,
                config_id: cfg.id,
                label: input.label,
                region: input.region,
                path_prefix: input.path_prefix,
                weight: input.weight,
                is_backup: input.is_backup,
                enabled: input.enabled,
            },
        )
        .await?;
        crate::infra::load_balancer::sync_environment_routes(
            self.db.as_ref(),
            lb_svc.environment_id,
        )
        .await;
        crate::infra::fleet::sync_edge_geo_router_if_enabled(self.db.as_ref(), &lb_svc).await;
        Ok(updated)
    }

    pub async fn remove_load_balancer_backend(
        &self,
        user: &User,
        project_id: PrimaryKey,
        lb_service_id: PrimaryKey,
        backend_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let lb_svc = Service::find_by_id(self.db.as_ref(), lb_service_id).await?;
        if lb_svc.project_id != project.id || !lb_svc.is_load_balancer_plugin() {
            return Err(AppError::NotFound("Load Balancer plugin not found.".into()));
        }
        let cfg = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
            self.db.as_ref(),
            lb_svc.id,
            project.id,
            lb_svc.environment_id,
        )
        .await?;
        crate::domain::load_balancer::LoadBalancerBackend::delete(
            self.db.as_ref(),
            backend_id,
            cfg.id,
        )
        .await?;
        let _ = self
            .sync_load_balancer_attached_ids(lb_svc.id, cfg.id)
            .await;
        crate::infra::load_balancer::sync_environment_routes(
            self.db.as_ref(),
            lb_svc.environment_id,
        )
        .await;
        crate::infra::fleet::sync_edge_geo_router_if_enabled(self.db.as_ref(), &lb_svc).await;
        Ok(())
    }

    /// Enables or disables the $0 Cloudflare Edge Geo-Router Worker on a Load
    /// Balancer plugin service (admin-only because it uses the host's
    /// Cloudflare Workers API credentials).
    pub async fn toggle_load_balancer_edge_geo(
        &self,
        user: &User,
        project_id: PrimaryKey,
        lb_service_id: PrimaryKey,
        enable: bool,
    ) -> Result<Option<String>> {
        if !user.is_admin() {
            return Err(AppError::Forbidden(
                "Admin privileges are required to deploy Cloudflare Edge Geo-Routing.".into(),
            ));
        }
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let lb_svc = Service::find_by_id(self.db.as_ref(), lb_service_id).await?;
        if lb_svc.project_id != project.id || !lb_svc.is_load_balancer_plugin() {
            return Err(AppError::NotFound("Load Balancer plugin not found.".into()));
        }
        if enable {
            let pattern =
                crate::infra::fleet::deploy_edge_geo_router(self.db.as_ref(), &lb_svc).await?;
            Ok(Some(pattern))
        } else {
            crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), &lb_svc).await?;
            Ok(None)
        }
    }
}
