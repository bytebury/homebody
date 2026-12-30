use crate::domain::deployment::Deployment;
use crate::domain::environment::Environment;
use crate::domain::plugin::{Plugin, RegistryPluginEntry, UpdateOfficialPlugin, UpsertPlugin};
use crate::domain::project::{
    CreateProject, Project, UpdateProject, normalize_logo, normalize_logo_preserving_custom,
};
use crate::domain::service::{CreateService, Service};
use crate::domain::team::Team;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{
    AutoUpgradePolicy, DeploymentStatus, PluginSourceKind, ServiceSourceKind, ServiceStatus,
};
use crate::domain::value_objects::plugin_manifest::{HookEvent, PluginManifest};
use crate::domain::value_objects::slug::Slug;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::infra::docker::{DeploySpec, DockerDriver};
use crate::infra::plugins::hooks::{HookDispatcher, HookPayload};
use crate::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};

struct CloneEnvOptions<'a> {
    pr_branch_override: Option<(&'a [String], &'a str)>,
    skip_ephemeral_plugins: bool,
    blank_secrets: bool,
}

pub struct TemplateProjectRequest<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub logo: &'a str,
    pub team_id: Option<PrimaryKey>,
    pub env_overrides: &'a BTreeMap<(String, String), String>,
}

pub struct UpdateLoadBalancerConfigInput<'a> {
    pub algorithm: crate::domain::load_balancer::LbAlgorithm,
    pub health_path: &'a str,
    pub health_interval_secs: i32,
    pub unhealthy_threshold: i32,
    pub sticky_sessions: bool,
}

pub struct AddLoadBalancerBackendInput<'a> {
    pub target_service_id: Option<PrimaryKey>,
    pub external_url: &'a str,
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub is_backup: bool,
}

pub struct UpdateLoadBalancerBackendInput<'a> {
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub enabled: bool,
    pub is_backup: bool,
}

pub struct CreateCronJobRequest<'a> {
    pub name: &'a str,
    pub schedule: &'a str,
    pub job_kind: &'a str,
    pub target_service_id: Option<PrimaryKey>,
    pub command_override: &'a str,
    pub http_method: &'a str,
    pub http_url: &'a str,
    pub http_headers: &'a str,
    pub http_body: &'a str,
    pub timeout_secs: i32,
}

pub fn validate_start_command(raw: &str) -> Result<&str> {
    let cleaned = raw.trim();
    if cleaned.len() > 1024 || cleaned.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(AppError::BadRequest(
            "Start command must be a single line under 1024 characters.".into(),
        ));
    }
    Ok(cleaned)
}

#[derive(Debug, Clone, Default)]
pub struct PluginSyncReport {
    pub plugins_checked: usize,
    pub plugins_updated: usize,
    pub services_auto_upgraded: usize,
    pub cve_alerts_sent: usize,
}

#[derive(Debug, Deserialize)]
struct RegistryFeedResponse {
    plugins: Vec<RegistryPluginEntry>,
}

pub struct OrchestratorUseCases {
    db: SharedDatabase,
    docker: DockerDriver,
    hooks: HookDispatcher,
}

impl OrchestratorUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            db,
            docker: DockerDriver,
            hooks: HookDispatcher::new(),
        }
    }

    pub async fn create_project(
        &self,
        user: &User,
        name: &str,
        description: &str,
    ) -> Result<Project> {
        self.create_project_with_options(user, name, description, "rocket", None)
            .await
    }

    pub async fn create_project_with_options(
        &self,
        user: &User,
        name: &str,
        description: &str,
        logo: &str,
        team_id: Option<PrimaryKey>,
    ) -> Result<Project> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Project name must be between 1 and 80 characters.".to_string(),
            ));
        }

        if let Some(tid) = team_id
            && !Team::is_member(self.db.as_ref(), tid, user).await?
        {
            return Err(AppError::Forbidden(
                "You do not belong to the selected team.".to_string(),
            ));
        }

        let slug = Slug::from_name(name)?;
        let mut tx = self.db.begin().await?;
        let project = Project::create(
            &mut *tx,
            &CreateProject {
                user_id: user.id,
                name: name.to_string(),
                slug,
                description: description.trim().to_string(),
                logo: normalize_logo(logo, "rocket").to_string(),
                team_id,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: true,
            },
        )
        .await?;

        let prod_slug = Slug::parse("production")?;
        Environment::create(&mut *tx, project.id, "Production", &prod_slug, true).await?;
        tx.commit().await?;

        crate::infra::app_proxy::set_project_cdn_caching(project.id, project.cdn_caching);

        info!(
            project_id = project.id,
            user_id = user.id,
            "project created"
        );
        Ok(project)
    }

    pub async fn update_project(
        &self,
        user: &User,
        project_id: PrimaryKey,
        req: UpdateProject,
    ) -> Result<Project> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;

        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Project name must be between 1 and 80 characters.".to_string(),
            ));
        }

        if req.team_id != project.team_id && project.user_id != user.id && !user.is_admin() {
            return Err(AppError::Forbidden(
                "Only the project owner or an admin can change the assigned team.".to_string(),
            ));
        }

        if let Some(tid) = req.team_id
            && !Team::is_member(self.db.as_ref(), tid, user).await?
        {
            return Err(AppError::Forbidden(
                "You do not belong to the selected team.".to_string(),
            ));
        }

        if let Some(base_env_id) = req.pr_base_environment_id {
            let base_env = Environment::find_by_id(self.db.as_ref(), base_env_id).await?;
            if base_env.project_id != project.id {
                return Err(AppError::Forbidden(
                    "PR base environment must belong to this project.".to_string(),
                ));
            }
            if base_env.is_pr_preview() {
                return Err(AppError::BadRequest(
                    "Cannot use a PR preview environment as the PR base environment.".to_string(),
                ));
            }
        }

        let updated = Project::update(
            self.db.as_ref(),
            project.id,
            &UpdateProject {
                name: name.to_string(),
                description: req.description.trim().to_string(),
                logo: normalize_logo_preserving_custom(&req.logo, "rocket"),
                team_id: req.team_id,
                auto_deploy: req.auto_deploy,
                pr_environments: req.pr_environments,
                pr_base_environment_id: req.pr_base_environment_id,
                cdn_caching: req.cdn_caching,
            },
        )
        .await?;

        crate::infra::app_proxy::set_project_cdn_caching(updated.id, updated.cdn_caching);
        Ok(updated)
    }

    /// Triggers automatic deployments for Git services in `project_id` whose
    /// repo and branch match an incoming verified GitHub `push` webhook.
    pub async fn handle_github_push_webhook(
        &self,
        project: &Project,
        repo_urls: &[String],
        branch: &str,
    ) -> Result<usize> {
        if !project.auto_deploy || branch.trim().is_empty() {
            return Ok(0);
        }
        let owner = User::find_by_id(self.db.as_ref(), project.user_id).await?;
        let envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        let mut triggered = 0usize;

        for env in envs {
            let services = Service::list_for_environment(self.db.as_ref(), env.id).await?;
            for svc in services {
                if svc.source_kind != ServiceSourceKind::Git {
                    continue;
                }
                let svc_branch = if svc.git_branch.trim().is_empty() {
                    "main"
                } else {
                    svc.git_branch.trim()
                };
                if svc_branch != branch.trim() {
                    continue;
                }
                if !git_repo_matches(&svc.git_repo, repo_urls) {
                    continue;
                }
                if let Err(err) = self.deploy_service(&owner, svc.id).await {
                    warn!(
                        project_id = project.id,
                        service_id = svc.id,
                        error = %err,
                        "webhook auto-deploy failed for service"
                    );
                } else {
                    triggered += 1;
                }
            }
        }
        Ok(triggered)
    }

    /// Creates, updates, or tears down an ephemeral `pr-<number>` preview
    /// environment in response to a verified GitHub `pull_request` webhook.
    pub async fn handle_github_pr_webhook(
        &self,
        project: &Project,
        action: &str,
        pr_number: u64,
        repo_urls: &[String],
        head_branch: &str,
    ) -> Result<String> {
        if !project.pr_environments {
            return Ok("PR preview environments are disabled for this project.".to_string());
        }
        let owner = User::find_by_id(self.db.as_ref(), project.user_id).await?;
        let env_slug = Slug::parse(&format!("pr-{pr_number}"))?;
        let all_envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        let existing_env = all_envs.iter().find(|e| e.slug == env_slug).cloned();

        if action == "closed" {
            if let Some(env) = existing_env {
                self.delete_environment(&owner, project.id, env.id).await?;
                return Ok(format!("Tore down PR #{pr_number} preview environment."));
            }
            return Ok(format!(
                "No active preview environment for PR #{pr_number}."
            ));
        }

        if !matches!(action, "opened" | "reopened" | "synchronize") {
            return Ok(format!("Ignored pull_request action '{action}'."));
        }

        let clean_branch = head_branch.trim();
        crate::infra::docker::validate_git_branch(clean_branch).map_err(AppError::BadRequest)?;

        // Serialize concurrent `opened` + `synchronize` webhook deliveries for
        // the same `(project_id, pr_number)` so we never double-create or double-clone.
        type PrLockMap =
            std::collections::HashMap<(PrimaryKey, u64), std::sync::Arc<tokio::sync::Mutex<()>>>;
        static PR_WEBHOOK_LOCKS: std::sync::LazyLock<std::sync::Mutex<PrLockMap>> =
            std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        let pr_lock = {
            let mut map = PR_WEBHOOK_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 256 {
                map.retain(|_, v| std::sync::Arc::strong_count(v) > 1);
            }
            map.entry((project.id, pr_number))
                .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _pr_guard = pr_lock.lock().await;

        let all_envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        let existing_env = all_envs.iter().find(|e| e.slug == env_slug).cloned();

        let base_env = project
            .pr_base_environment_id
            .and_then(|bid| all_envs.iter().find(|e| e.id == bid && !e.is_pr_preview()))
            .or_else(|| all_envs.iter().find(|e| e.is_production))
            .or_else(|| all_envs.iter().find(|e| !e.is_pr_preview()));

        let target_env = match existing_env {
            Some(e) => e,
            None => {
                Environment::create_with_base(
                    self.db.as_ref(),
                    project.id,
                    &format!("PR #{pr_number}"),
                    &env_slug,
                    false,
                    base_env.map(|e| e.id),
                )
                .await?
            }
        };

        let existing_services =
            Service::list_for_environment(self.db.as_ref(), target_env.id).await?;
        let mut deployed = 0usize;

        if existing_services.is_empty() {
            // Clone services & plugins from the configured PR base environment
            // (excluding status-page and backups so ephemeral PRs never leak
            // status publicly or back up temporary DBs), then start backing
            // services before deploying PR Git services.
            if let Some(base_env) = base_env {
                let cloned = self
                    .clone_environment_services(
                        &owner,
                        project,
                        base_env.id,
                        &target_env,
                        CloneEnvOptions {
                            pr_branch_override: Some((repo_urls, clean_branch)),
                            skip_ephemeral_plugins: true,
                            blank_secrets: false,
                        },
                    )
                    .await?;
                // Start non-native backing plugins/images first so DBs/caches are up.
                for svc in cloned.iter().filter(|s| {
                    !s.is_native_builtin_plugin() && s.source_kind != ServiceSourceKind::Git
                }) {
                    if self.deploy_service(&owner, svc.id).await.is_ok() {
                        deployed += 1;
                    }
                }
                for svc in cloned.iter().filter(|s| {
                    s.source_kind == ServiceSourceKind::Git
                        && git_repo_matches(&s.git_repo, repo_urls)
                }) {
                    if self.deploy_service(&owner, svc.id).await.is_ok() {
                        deployed += 1;
                    }
                }
            }
        } else {
            for svc in existing_services {
                if svc.source_kind != ServiceSourceKind::Git
                    || !git_repo_matches(&svc.git_repo, repo_urls)
                {
                    continue;
                }
                let _ = Service::update_source(
                    self.db.as_ref(),
                    svc.id,
                    &svc.image,
                    &svc.git_repo,
                    clean_branch,
                    svc.internal_port,
                )
                .await;
                if self.deploy_service(&owner, svc.id).await.is_ok() {
                    deployed += 1;
                }
            }
        }

        Ok(format!(
            "PR #{pr_number} preview environment synced ({deployed} service(s) deployed)."
        ))
    }

    async fn teardown_environment_runtime(&self, project: &Project, env: &Environment) {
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

    pub async fn delete_project(&self, user: &User, project_id: PrimaryKey) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        // Irreversible whole-project deletion stays restricted to the project owner or site admin.
        user.ensure_can_write(&project)?;

        // Tear down every service container, published domain, build image, and
        // isolated Docker bridge network BEFORE removing the DB records.
        let envs = Environment::list_for_project(self.db.as_ref(), project.id).await?;
        for env in &envs {
            self.teardown_environment_runtime(&project, env).await;
        }
        crate::infra::app_proxy::evict_project(project.id);

        Project::delete(self.db.as_ref(), project.id).await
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
    async fn clone_environment_services(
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
        // Phase 1: plugins & Docker images (backing databases, caches, storage).
        for svc in eligible
            .iter()
            .filter(|s| s.plugin_id.is_some() || s.source_kind != ServiceSourceKind::Git)
        {
            if self.deploy_service(user, svc.id).await.is_ok() {
                started += 1;
            }
        }
        // Phase 2: Git app services.
        for svc in eligible
            .iter()
            .filter(|s| s.plugin_id.is_none() && s.source_kind == ServiceSourceKind::Git)
        {
            if self.deploy_service(user, svc.id).await.is_ok() {
                started += 1;
            }
        }
        Ok(started)
    }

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
            return Err(AppError::Forbidden(
                "This template is pending review or disabled and cannot be used yet.".into(),
            ));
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
        Ok(synced)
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
        public_domain: &str,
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
        }
        if !git_repo.is_empty() {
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
                public_domain: public_domain.trim().to_string(),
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
                let _ = crate::domain::cron_job::CronJob::create(
                    self.db.as_ref(),
                    crate::domain::cron_job::CreateCronJobInput {
                        cron_service_id: service.id,
                        project_id: project.id,
                        environment_id: target_env.id,
                        name: &format!("Run {}", target.name),
                        schedule: "0 0 * * *",
                        job_kind: "service_command",
                        target_service_id: Some(target.id),
                        command_override: "",
                        http_method: "POST",
                        http_url: "",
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
                "[homebody] warning: unresolved env reference(s): {}\n",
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
            let existing_targets = crate::domain::fleet::ServiceFleetTarget::list_for_service(
                self.db.as_ref(),
                service.id,
            )
            .await
            .unwrap_or_default();
            if existing_targets.is_empty() {
                let effective = caps.effective_limits(service.resource_limits());
                let required_ram = i64::from(effective.memory_limit_mb.unwrap_or(512));
                match crate::domain::fleet::FleetNode::select_best_node(
                    self.db.as_ref(),
                    None,
                    required_ram,
                    caps.require_strict_compute_nodes,
                )
                .await?
                {
                    Some(node) => {
                        let _ = crate::domain::fleet::ServiceFleetTarget::replace_for_service(
                            self.db.as_ref(),
                            service.id,
                            &[node.id],
                            service.effective_replicas(),
                        )
                        .await;
                        let _ = Deployment::append_log(
                            self.db.as_ref(),
                            deployment.id,
                            &format!(
                                "[cloud] auto-scheduled onto compute node '{}' ({}, runtime={})\n",
                                node.name, node.region, node.container_runtime
                            ),
                        )
                        .await;
                    }
                    None => {
                        let msg = if user.is_admin() {
                            "No healthy hardened Fleet compute nodes have enough capacity. Scale or resume compute servers on /admin/cloud or /node."
                        } else {
                            "Cloud Compute capacity is currently scaling up. Please retry your deploy in about 60 seconds."
                        };
                        let _ = Deployment::finish(
                            self.db.as_ref(),
                            deployment.id,
                            DeploymentStatus::Failed,
                            msg,
                            &format!("[cloud] {msg}\n"),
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
                        return Err(AppError::Conflict(msg.to_string()));
                    }
                }
            }

            let needs_gh_token = (service.source_kind == ServiceSourceKind::Git
                && service.git_repo.starts_with("https://github.com/"))
                || service.image.trim().starts_with("ghcr.io/");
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
            let (has_user_builder, has_platform_builder) = if service.source_kind
                == ServiceSourceKind::Git
                && !service.git_repo.trim().is_empty()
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
            if service.source_kind == ServiceSourceKind::Git
                && !service.git_repo.trim().is_empty()
                && (has_user_builder
                    || has_platform_builder
                    || (builds_cfg.backend == crate::infra::builds::BuildsBackend::AwsCodeBuild
                        && builds_cfg.is_aws_configured()))
            {
                let bg_db = self.db.clone();
                let bg_project = project.clone();
                let bg_env = env.clone();
                let mut bg_service = service.clone();
                let dep_id = deployment.id;
                let resolved_env_map = resolved_env.resolved.clone();
                let effective = caps.effective_limits(service.resource_limits());
                let build_spec = DeploySpec {
                    service_id: service.id,
                    project_slug: project.slug.to_string(),
                    environment_slug: env.slug.to_string(),
                    service_slug: service.slug.to_string(),
                    image: String::new(),
                    git_repo: service.git_repo.clone(),
                    git_branch: service.git_branch.clone(),
                    git_auth_token: fleet_gh_token.clone(),
                    registry_auth: None,
                    start_command: service.start_command.clone(),
                    internal_port: service.internal_port,
                    public_domain: service.public_domain.clone(),
                    expose_loopback: true,
                    reuse_cached_image: false,
                    build_only: service.build_only,
                    cdn_caching: project.cdn_caching,
                    replicas: service.effective_replicas(),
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
                                let msg = "Built image cleanly, but failed to enqueue on Fleet compute nodes.";
                                let _ = Deployment::finish(
                                    bg_db.as_ref(),
                                    dep_id,
                                    DeploymentStatus::Failed,
                                    msg,
                                    msg,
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
                            let _ = Deployment::finish(
                                bg_db.as_ref(),
                                dep_id,
                                DeploymentStatus::Failed,
                                &err_msg,
                                &err_msg,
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

            let queued = crate::infra::fleet::enqueue_service_deploy(
                self.db.as_ref(),
                &project,
                &env,
                &service,
                Some(deployment.id),
                &resolved_env.resolved,
                fleet_gh_token,
            )
            .await;
            if queued == 0 {
                let msg = "Failed to enqueue deployment onto Fleet compute nodes.";
                let _ = Deployment::finish(
                    self.db.as_ref(),
                    deployment.id,
                    DeploymentStatus::Failed,
                    msg,
                    &format!("[cloud] {msg}\n"),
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
                let msg = format!(
                    "[homebody:builds] deploying prebuilt image '{prebuilt_image}' (zero-downtime pull & swap)\n"
                );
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
                if spec.registry_auth.is_none() && !spec.image.trim().is_empty() {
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
                let mut domain_urls: Vec<String> = Service::list_domains(db.as_ref(), service.id)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|d| d.url)
                    .collect();
                if fresh_public_domain.starts_with("https://")
                    && !domain_urls.iter().any(|u| u == fresh_public_domain)
                {
                    domain_urls.push(fresh_public_domain.to_string());
                }
                if !domain_urls.is_empty() {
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
                    for domain_url in domain_urls {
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
                        if let Ok(true) = crate::infra::cloudflare::sync_hostname_target(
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
                        "[fleet] queued rolling deploy to {fleet_queued} regional fleet server(s)\n"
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

    /// Updates encrypted env vars. Returns `true` if values changed AND an
    /// automatic redeploy was triggered.
    pub async fn update_service_env(
        &self,
        user: &User,
        service_id: PrimaryKey,
        raw_env: &str,
    ) -> Result<bool> {
        let service = Service::find_by_id(self.db.as_ref(), service_id).await?;
        let project = Project::find_by_id(self.db.as_ref(), service.project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let parsed = Service::parse_env_text(raw_env)?;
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
        Service::rename(self.db.as_ref(), service.id, trimmed, &new_slug).await?;

        if new_slug != old_slug {
            // Update the live container's private Docker DNS alias immediately so sibling
            // services can resolve `<new_slug>.homebody.internal` without restarting it.
            if !service.runtime_id.trim().is_empty()
                && let Ok(env) =
                    Environment::find_by_id(self.db.as_ref(), service.environment_id).await
            {
                self.docker
                    .update_network_aliases_for_service(
                        project.slug.as_str(),
                        env.slug.as_str(),
                        old_slug.as_str(),
                        new_slug.as_str(),
                        &service.runtime_id,
                    )
                    .await;
            }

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
                Service::update_env_vars(self.db.as_ref(), service.id, &service.env_vars).await?;
            }

            // Automatically rewrite `${{old_slug.VAR}}` references on sibling services so links never break.
            let siblings =
                Service::list_for_environment(self.db.as_ref(), service.environment_id).await?;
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
                    Service::update_env_vars(self.db.as_ref(), sib.id, &sib.env_vars).await?;
                }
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
        if !image.is_empty() {
            crate::infra::docker::validate_container_image(image).map_err(AppError::BadRequest)?;
        }
        if !git_repo.is_empty() {
            crate::infra::docker::validate_git_source(git_repo, branch)
                .map_err(AppError::BadRequest)?;
        }
        Service::update_source(self.db.as_ref(), service.id, image, git_repo, branch, port).await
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
        let target_key = target_key
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .unwrap_or(source_key);

        if !crate::domain::service::is_valid_env_key(source_key)
            || !crate::domain::service::is_valid_env_key(target_key)
        {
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
        service.env_vars.insert(target_key.to_string(), expr);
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
                    service.env_vars.insert(var.key.clone(), expr);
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

    /// Best-effort full teardown of a service's external/runtime footprint:
    /// 1. Removes published `*.homebody.nexus` / Cloudflare Tunnel DNS & ingress routes
    /// 2. Dispatches plugin `on_teardown` lifecycle hooks
    /// 3. Removes the Docker container (by both `runtime_id` and deterministic name)
    ///    plus any locally built `hb-build/...` images
    async fn teardown_service_runtime(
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
            let _ = crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), &service).await;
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
            let _ = crate::infra::fleet::disable_edge_geo_router(self.db.as_ref(), &service).await;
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

        let should_redeploy = !target.status.is_in_progress()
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
        let max_replicas = if caps.cloud_compute_enabled && !user.is_admin() {
            if user.is_pro() { 4 } else { 1 }
        } else {
            crate::domain::service::MAX_SERVICE_REPLICAS
        };
        if caps.cloud_compute_enabled && !user.is_admin() && replicas > max_replicas {
            return Err(AppError::Forbidden(format!(
                "Your plan supports up to {max_replicas} replica(s) per Cloud Compute service. Upgrade on /upgrade for higher replica limits."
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
            caps.effective_limits(limits)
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
    ) -> Result<usize> {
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
                "Cloud Compute automatically schedules workloads onto isolated Fleet nodes.".into(),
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
            return Ok(queued);
        }
        Ok(0)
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

    pub async fn create_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        req: CreateCronJobRequest<'_>,
    ) -> Result<crate::domain::cron_job::CronJob> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }

        let mut resolved_target_name = String::new();
        if let Some(tid) = req.target_service_id {
            let target = Service::find_by_id(self.db.as_ref(), tid).await?;
            if target.project_id != project.id || target.environment_id != cron_svc.environment_id {
                return Err(AppError::BadRequest(
                    "Target service must belong to the same project and environment.".into(),
                ));
            }
            if target.is_native_builtin_plugin() {
                return Err(AppError::BadRequest(
                    "Select an application, database, or container service as the cron target."
                        .into(),
                ));
            }
            resolved_target_name = target.name;
        }

        let auto_name = if !req.name.trim().is_empty() {
            req.name.trim().to_string()
        } else if crate::domain::cron_job::normalize_job_kind(req.job_kind) == "service_command" {
            if resolved_target_name.is_empty() {
                "Run Service".to_string()
            } else {
                format!("Run {resolved_target_name}")
            }
        } else {
            let method = crate::domain::cron_job::normalize_http_method(req.http_method);
            if !resolved_target_name.is_empty() {
                let path = if req.http_url.trim().is_empty() {
                    "/"
                } else {
                    req.http_url.trim()
                };
                format!("{method} {resolved_target_name}{path}")
            } else if let Ok(parsed) = url::Url::parse(req.http_url.trim()) {
                let host = parsed.host_str().unwrap_or("endpoint");
                let path = parsed.path();
                if path == "/" {
                    format!("{method} {host}")
                } else {
                    format!("{method} {host}{path}")
                }
            } else {
                format!("{method} HTTP Job")
            }
        };

        crate::domain::cron_job::CronJob::create(
            self.db.as_ref(),
            crate::domain::cron_job::CreateCronJobInput {
                cron_service_id: cron_svc.id,
                project_id: project.id,
                environment_id: cron_svc.environment_id,
                name: &auto_name,
                schedule: req.schedule,
                job_kind: req.job_kind,
                target_service_id: req.target_service_id,
                command_override: req.command_override,
                http_method: req.http_method,
                http_url: req.http_url,
                http_headers: req.http_headers,
                http_body: req.http_body,
                timeout_secs: req.timeout_secs,
            },
        )
        .await
    }

    pub async fn toggle_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<bool> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        let next = !job.enabled;
        crate::domain::cron_job::CronJob::set_enabled(self.db.as_ref(), job.id, cron_svc.id, next)
            .await?;
        Ok(next)
    }

    pub async fn delete_cron_job(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<()> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        if !crate::domain::cron_job::CronJob::delete_for_service(
            self.db.as_ref(),
            job_id,
            cron_svc.id,
        )
        .await?
        {
            return Err(AppError::NotFound("Cron job not found.".into()));
        }
        Ok(())
    }

    pub async fn start_cron_job_now(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<(String, crate::domain::cron_job::CronRun)> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        if job.job_kind == "service_command"
            && !crate::infra::capabilities::current().local_docker_workloads_enabled()
        {
            return Err(AppError::Forbidden(
                "One-shot container command cron jobs are disabled on Cloud Compute control planes. Use an HTTP Endpoint cron job instead."
                    .into(),
            ));
        }
        let job_name = job.name.clone();
        let run = crate::infra::cron_runner::trigger_job_background(self.db.clone(), job, "manual")
            .await?;
        Ok((job_name, run))
    }

    pub async fn run_cron_job_now(
        &self,
        user: &User,
        project_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        job_id: PrimaryKey,
    ) -> Result<crate::domain::cron_job::CronRun> {
        let project = Project::find_by_id(self.db.as_ref(), project_id).await?;
        Project::ensure_user_can_write(self.db.as_ref(), user, &project).await?;
        let cron_svc = Service::find_by_id(self.db.as_ref(), cron_service_id).await?;
        if cron_svc.project_id != project.id || !cron_svc.is_cron_plugin() {
            return Err(AppError::NotFound(
                "Cron Scheduler plugin not found.".into(),
            ));
        }
        let job = crate::domain::cron_job::CronJob::find_by_id(self.db.as_ref(), job_id)
            .await?
            .filter(|j| j.cron_service_id == cron_svc.id)
            .ok_or_else(|| AppError::NotFound("Cron job not found.".into()))?;
        if job.job_kind == "service_command"
            && !crate::infra::capabilities::current().local_docker_workloads_enabled()
        {
            return Err(AppError::Forbidden(
                "One-shot container command cron jobs are disabled on Cloud Compute control planes. Use an HTTP Endpoint cron job instead."
                    .into(),
            ));
        }
        crate::infra::cron_runner::execute_job(self.db.as_ref(), &job, "manual").await
    }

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

    /// Attaches or detaches a specific service to/from the environment's
    /// Homebody Builds plugin so its Docker images build serverlessly off-box.
    pub async fn set_builds_attachment(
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
            "homebody-builds",
        )
        .await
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
        let backup = self
            .load_verified_backup_for_service(project.id, service_id, backup_id)
            .await?;
        let target_id = backup.service_id.ok_or_else(|| {
            AppError::BadRequest(
                "The original service was deleted. Download this backup file and import it into a new database instead.".into(),
            )
        })?;
        let target = Service::find_by_id(self.db.as_ref(), target_id).await?;
        if target.project_id != project.id {
            return Err(AppError::NotFound("Backup not found.".into()));
        }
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
        let backup = self
            .load_verified_backup_for_service(project.id, service_id, backup_id)
            .await?;
        crate::infra::backups::download_backup_bytes(self.db.as_ref(), &backup).await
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
        let manifest = PluginManifest::parse(manifest_toml)?;
        if require_approval {
            let pending_count = sqlx::query_scalar!(
                "SELECT COUNT(*) FROM plugins WHERE owner_user_id = $1 AND approval_status = 'pending'",
                user.id
            )
            .fetch_one(self.db.as_ref())
            .await?
            .unwrap_or(0);
            if pending_count >= 10 {
                return Err(AppError::BadRequest(
                    "You already have 10 plugins waiting for review. Wait for review before submitting another."
                        .to_string(),
                ));
            }
        }
        let slug = Slug::parse(&manifest.plugin.slug)?;
        let runtime_image = manifest.runtime.as_ref().map(|r| r.image.as_str());

        if let Some(reason) = Plugin::find_duplicate(
            self.db.as_ref(),
            slug.as_str(),
            &manifest.plugin.name,
            runtime_image,
        )
        .await?
        {
            return Err(AppError::Conflict(reason));
        }

        // Remove any previously rejected row with the same slug so resubmission succeeds cleanly.
        if let Some(prev) = Plugin::find_by_slug_optional(self.db.as_ref(), slug.as_str()).await?
            && prev.is_rejected()
        {
            Plugin::delete(self.db.as_ref(), prev.id).await?;
        }

        let logo = crate::infra::plugins::pixel_logo::resolve_pixel_logo(
            slug.as_str(),
            &manifest.plugin.name,
            &manifest.plugin.description,
            manifest.plugin.category,
            logo_svg,
            logo_url,
        )
        .await;

        let source_kind = if source_url.trim().starts_with("oci://") {
            PluginSourceKind::Oci
        } else if !source_url.trim().is_empty() {
            PluginSourceKind::Git
        } else {
            PluginSourceKind::Manifest
        };

        let approval_status = if require_approval {
            "pending"
        } else {
            "approved"
        };
        let enabled = !require_approval;

        let plugin = Plugin::create(
            self.db.as_ref(),
            &UpsertPlugin {
                owner_user_id: Some(user.id),
                slug,
                name: manifest.plugin.name,
                version: manifest.plugin.version,
                author: manifest.plugin.author,
                description: manifest.plugin.description,
                category: manifest.plugin.category,
                source_kind,
                source_url: source_url.trim().to_string(),
                icon: manifest.plugin.icon,
                manifest_toml: manifest_toml.trim().to_string(),
                is_official: false,
                enabled,
                approval_status: approval_status.to_string(),
                pixel_logo_svg: logo.svg.clone(),
            },
        )
        .await?;

        info!(
            plugin_id = plugin.id,
            user_id = user.id,
            approval_status,
            logo_source = logo.source,
            "community plugin submitted"
        );
        Ok((plugin, logo))
    }

    pub async fn approve_plugin(
        &self,
        admin: &User,
        plugin_id: PrimaryKey,
        notes: &str,
    ) -> Result<Plugin> {
        if !admin.is_admin() {
            return Err(AppError::Forbidden(
                "Only administrators can approve plugins.".to_string(),
            ));
        }
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        let updated = Plugin::set_approval(
            self.db.as_ref(),
            plugin.id,
            "approved",
            true,
            admin.id,
            notes,
        )
        .await?;
        info!(
            plugin_id = updated.id,
            admin_id = admin.id,
            "plugin approved"
        );
        Ok(updated)
    }

    pub async fn reject_plugin(
        &self,
        admin: &User,
        plugin_id: PrimaryKey,
        notes: &str,
    ) -> Result<Plugin> {
        if !admin.is_admin() {
            return Err(AppError::Forbidden(
                "Only administrators can reject plugins.".to_string(),
            ));
        }
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        if plugin.is_official {
            return Err(AppError::Forbidden(
                "Official built-in plugins cannot be rejected.".to_string(),
            ));
        }
        let reason = if notes.trim().is_empty() {
            "Rejected during admin audit."
        } else {
            notes.trim()
        };
        let updated = Plugin::set_approval(
            self.db.as_ref(),
            plugin.id,
            "rejected",
            false,
            admin.id,
            reason,
        )
        .await?;
        info!(
            plugin_id = updated.id,
            admin_id = admin.id,
            "plugin rejected"
        );
        Ok(updated)
    }

    pub async fn toggle_plugin(&self, user: &User, plugin_id: PrimaryKey) -> Result<Plugin> {
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        user.ensure_can_write(&plugin)?;
        Plugin::set_enabled(self.db.as_ref(), plugin.id, !plugin.enabled).await?;
        Plugin::find_by_id(self.db.as_ref(), plugin.id).await
    }

    pub async fn delete_plugin(&self, user: &User, plugin_id: PrimaryKey) -> Result<()> {
        let plugin = Plugin::find_by_id(self.db.as_ref(), plugin_id).await?;
        if plugin.is_official {
            return Err(AppError::Forbidden(
                "Official built-in plugins cannot be deleted (you may disable them).".to_string(),
            ));
        }
        user.ensure_can_write(&plugin)?;
        Plugin::delete(self.db.as_ref(), plugin.id).await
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
        crate::infra::api::ensure_cloud_hub_admin(user)?;
        let plugin = Plugin::find_by_slug(self.db.as_ref(), slug).await?;
        if !plugin.is_official {
            return Err(AppError::BadRequest(
                "Only official Homebody plugins can be updated through the official release flow."
                    .to_string(),
            ));
        }

        let manifest = PluginManifest::parse(manifest_toml)?;
        if manifest.plugin.slug != plugin.slug.as_str() {
            return Err(AppError::BadRequest(format!(
                "Manifest slug '{}' must stay '{}' when releasing an update.",
                manifest.plugin.slug, plugin.slug
            )));
        }
        let advisory = security_advisory.trim();
        if advisory.chars().count() > 500 {
            return Err(AppError::BadRequest(
                "Security advisory must be 500 characters or fewer.".to_string(),
            ));
        }

        let updated = Plugin::admin_update(
            self.db.as_ref(),
            plugin.id,
            &UpdateOfficialPlugin {
                name: manifest.plugin.name,
                version: manifest.plugin.version,
                author: manifest.plugin.author,
                description: manifest.plugin.description,
                category: manifest.plugin.category,
                source_url: source_url.trim().to_string(),
                icon: manifest.plugin.icon,
                manifest_toml: manifest_toml.trim().to_string(),
                is_security_update,
                security_advisory: advisory.to_string(),
            },
        )
        .await?;

        info!(
            plugin_slug = %updated.slug,
            version = %updated.version,
            is_security_update = updated.is_security_update,
            admin_user_id = user.id,
            "official plugin updated"
        );
        Ok(updated)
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
                        Some(rt) => (rt.image.clone(), rt.internal_port, rt.command.join(" ")),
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

fn normalize_git_repo_key(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("git@github.com:") {
        s = format!("github.com/{rest}");
    } else if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        // Strip optional embedded credentials (e.g. token@github.com/org/repo)
        let after_auth = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
        s = after_auth.to_string();
    }
    s = s.trim_end_matches('/').to_string();
    if let Some(stripped) = s.strip_suffix(".git") {
        s = stripped.to_string();
    }
    s
}

fn git_repo_matches(service_repo: &str, candidates: &[String]) -> bool {
    let target = normalize_git_repo_key(service_repo);
    if target.is_empty() {
        return false;
    }
    candidates
        .iter()
        .any(|c| normalize_git_repo_key(c) == target)
}

/// Picks a unique `(display_name, slug)` inside an environment when the user
/// installs multiple instances of the same plugin (e.g. two Cron Schedulers or
/// two Postgres databases): `"Cron Scheduler"` -> `"Cron Scheduler 2"` -> `"Cron Scheduler 3"`.
fn dedupe_service_name_and_slug(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupes_multiple_plugin_installs_with_sequential_suffixes() {
        let mut existing = std::collections::HashSet::new();
        let (n1, s1) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
        assert_eq!(n1, "Cron Scheduler");
        assert_eq!(s1.as_str(), "cron-scheduler");
        existing.insert(s1.to_string());

        let (n2, s2) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
        assert_eq!(n2, "Cron Scheduler 2");
        assert_eq!(s2.as_str(), "cron-scheduler-2");
        existing.insert(s2.to_string());

        let (n3, s3) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
        assert_eq!(n3, "Cron Scheduler 3");
        assert_eq!(s3.as_str(), "cron-scheduler-3");
    }
    use crate::domain::user::Role;
    use crate::infra::plugins;
    use crate::test_support::insert_user;
    use std::sync::Arc;

    #[test]
    fn matches_github_repo_urls_across_https_ssh_and_token_formats() {
        let candidates = vec![
            "https://github.com/bytebury/homebody.git".to_string(),
            "https://github.com/bytebury/homebody".to_string(),
        ];
        assert!(git_repo_matches(
            "https://github.com/Bytebury/Homebody",
            &candidates
        ));
        assert!(git_repo_matches(
            "git@github.com:bytebury/homebody.git",
            &candidates
        ));
        assert!(git_repo_matches(
            "https://ghp_token@github.com/bytebury/homebody.git",
            &candidates
        ));
        assert!(!git_repo_matches(
            "https://github.com/bytebury/other",
            &candidates
        ));
    }

    #[sqlx::test]
    async fn project_settings_and_pro_team_gating(pool: sqlx::PgPool) {
        let free_user = insert_user(&pool, "free@example.com", Role::Free, "127.0.0.1").await;
        let pro_user = insert_user(&pool, "pro@example.com", Role::Professional, "127.0.0.1").await;
        let teammate = insert_user(&pool, "teammate@example.com", Role::Free, "127.0.0.1").await;

        // Free accounts cannot create teams; Professional accounts can.
        assert!(
            Team::create(&pool, &free_user, "Blocked Team", "bolt")
                .await
                .is_err()
        );
        let team = Team::create(&pool, &pro_user, "Core Infra", "shield")
            .await
            .unwrap();
        assert_eq!(team.logo, "shield");
        Team::add_member(&pool, team.id, &teammate.email, "member")
            .await
            .unwrap();

        let orch = OrchestratorUseCases::new(Arc::new(pool.clone()));
        let project = orch
            .create_project_with_options(&pro_user, "My App", "Initial", "coffee", Some(team.id))
            .await
            .unwrap();
        assert_eq!(project.logo, "coffee");
        assert_eq!(project.team_id, Some(team.id));
        assert!(project.auto_deploy);
        assert!(!project.pr_environments);
        assert!(project.cdn_caching);

        // Team member sees the team's project; unrelated free user does not.
        let teammate_visible = Project::list_visible(&pool, &teammate).await.unwrap();
        assert_eq!(teammate_visible.len(), 1);
        assert_eq!(teammate_visible[0].id, project.id);
        assert!(
            Project::list_visible(&pool, &free_user)
                .await
                .unwrap()
                .is_empty()
        );

        // Edit project settings (name, description, logo, PR envs, auto_deploy, CDN caching).
        let updated = orch
            .update_project(
                &pro_user,
                project.id,
                UpdateProject {
                    name: "My Renamed App".to_string(),
                    description: "Updated desc".to_string(),
                    logo: "gamepad".to_string(),
                    team_id: Some(team.id),
                    auto_deploy: false,
                    pr_environments: true,
                    pr_base_environment_id: None,
                    cdn_caching: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.name, "My Renamed App");
        assert_eq!(updated.description, "Updated desc");
        assert_eq!(updated.logo, "gamepad");
        assert!(!updated.auto_deploy);
        assert!(updated.pr_environments);
        assert!(!updated.cdn_caching);
    }

    #[sqlx::test]
    async fn project_plugin_install_and_idor_protection(pool: sqlx::PgPool) {
        plugins::seed_builtin_plugins(&pool).await.unwrap();
        // Seeding is idempotent across restarts.
        plugins::seed_builtin_plugins(&pool).await.unwrap();

        let owner = insert_user(&pool, "owner@example.com", Role::Free, "127.0.0.1").await;
        let intruder = insert_user(&pool, "intruder@example.com", Role::Free, "127.0.0.2").await;

        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));
        let project = uc
            .create_project(&owner, "Cozy Stack", "In-house homelab")
            .await
            .unwrap();
        assert_eq!(project.slug.as_str(), "cozy-stack");

        // Production environment is created automatically.
        let envs = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].slug.as_str(), "production");

        // Installing official postgres plugin wires DATABASE_URL and bumps install_count.
        let pg_service = uc
            .install_plugin(
                &owner,
                "postgres",
                project.id,
                None,
                Some("Primary DB"),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(pg_service.slug.as_str(), "primary-db");
        assert!(pg_service.env_vars.contains_key("DATABASE_URL"));
        assert!(pg_service.env_vars.contains_key("POSTGRES_PASSWORD"));
        let pg_plugin = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
        assert_eq!(pg_plugin.install_count, 1);

        // Create an app service and link DATABASE_URL from Primary DB in one click.
        let app_service = uc
            .create_service(
                &owner,
                project.id,
                envs[0].id,
                "Web API",
                ServiceSourceKind::Image,
                "nginx:alpine",
                "",
                "main",
                "",
                8080,
                "",
                "",
            )
            .await
            .unwrap();
        uc.link_service_env(&owner, app_service.id, pg_service.id, "DATABASE_URL", None)
            .await
            .unwrap();
        let reloaded_app = Service::find_by_id(&pool, app_service.id).await.unwrap();
        assert_eq!(
            reloaded_app
                .env_vars
                .get("DATABASE_URL")
                .map(String::as_str),
            Some("${{primary-db.DATABASE_URL}}")
        );
        let resolved = reloaded_app.resolve_env_vars(&[pg_service.clone(), reloaded_app.clone()]);
        assert_eq!(resolved.linked_count, 1);
        assert_eq!(
            resolved.resolved.get("DATABASE_URL"),
            pg_service.env_vars.get("DATABASE_URL")
        );

        // Unlinking removes the reference cleanly.
        uc.unlink_service_env(&owner, app_service.id, "DATABASE_URL")
            .await
            .unwrap();
        let unlinked = Service::find_by_id(&pool, app_service.id).await.unwrap();
        assert!(!unlinked.env_vars.contains_key("DATABASE_URL"));

        // Link-all wires all primary exported vars (DATABASE_URL + PGHOST) at once.
        let linked_n = uc
            .link_all_primary_from_sibling(&owner, app_service.id, pg_service.id)
            .await
            .unwrap();
        assert!(linked_n >= 2);

        // Renaming Primary DB -> Postgres Main automatically migrates sibling ${{...}} references.
        uc.rename_service(&owner, pg_service.id, "Postgres Main")
            .await
            .unwrap();
        let renamed_pg = Service::find_by_id(&pool, pg_service.id).await.unwrap();
        assert_eq!(renamed_pg.name, "Postgres Main");
        assert_eq!(renamed_pg.slug.as_str(), "postgres-main");
        let migrated_app = Service::find_by_id(&pool, app_service.id).await.unwrap();
        assert_eq!(
            migrated_app
                .env_vars
                .get("DATABASE_URL")
                .map(String::as_str),
            Some("${{postgres-main.DATABASE_URL}}")
        );

        // Intruder cannot link vars on owner's service.
        assert!(matches!(
            uc.link_service_env(
                &intruder,
                app_service.id,
                pg_service.id,
                "DATABASE_URL",
                None
            )
            .await,
            Err(AppError::Forbidden(_))
        ));

        // Publishing a community plugin works end-to-end.
        let community_toml = r#"
[plugin]
slug = "nats-jetstream"
name = "NATS JetStream"
version = "2.10.0"
author = "community"
description = "Cloud-native messaging system."
category = "runtime"

[runtime]
image = "nats:2.10-alpine"
internal_port = 4222

[[exports]]
key = "NATS_URL"
template = "nats://{{INTERNAL_HOST}}:{{PORT}}"
"#;
        let community = uc
            .register_community_plugin(&owner, community_toml, "https://github.com/example/nats")
            .await
            .unwrap();
        assert!(!community.is_official);
        assert_eq!(community.slug.as_str(), "nats-jetstream");

        // IDOR checks: intruder cannot mutate owner's project, service, or community plugin.
        assert!(matches!(
            uc.delete_project(&intruder, project.id).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            uc.update_service_env(&intruder, pg_service.id, "FOO=bar")
                .await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            uc.delete_plugin(&intruder, community.id).await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[sqlx::test]
    async fn plugin_registry_sync_respects_auto_upgrade_policies_and_never_downgrades(
        pool: sqlx::PgPool,
    ) {
        plugins::seed_builtin_plugins(&pool).await.unwrap();
        let owner = insert_user(&pool, "ops@example.com", Role::Admin, "127.0.0.1").await;
        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

        let project = uc.create_project(&owner, "Ops Stack", "").await.unwrap();
        let pg_auto = uc
            .install_plugin(
                &owner,
                "postgres",
                project.id,
                None,
                Some("PG Auto"),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        let pg_manual = uc
            .install_plugin(
                &owner,
                "postgres",
                project.id,
                None,
                Some("PG Manual"),
                &BTreeMap::new(),
            )
            .await
            .unwrap();

        // Default is Security; switch pg_manual to Manual.
        assert_eq!(pg_auto.auto_upgrade, AutoUpgradePolicy::Security);
        uc.set_service_auto_upgrade(&owner, pg_manual.id, AutoUpgradePolicy::Manual)
            .await
            .unwrap();

        // Simulate a CVE security patch published on homebody.cloud for postgres.
        let pg_before = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
        let patched_toml = pg_before
            .manifest_toml
            .replace(
                &format!("version = \"{}\"", pg_before.version),
                "version = \"17.99.1\"",
            )
            .replace("postgres:17-alpine", "postgres:17.99-alpine");
        let entry = RegistryPluginEntry {
            slug: "postgres".to_string(),
            name: pg_before.name.clone(),
            version: "17.99.1".to_string(),
            author: pg_before.author.clone(),
            description: pg_before.description.clone(),
            category: pg_before.category,
            source_url: pg_before.source_url.clone(),
            icon: pg_before.icon.clone(),
            manifest_toml: patched_toml,
            runtime_image: "postgres:17.99-alpine".to_string(),
            is_security_update: true,
            security_advisory: "CVE-2026-9999: Patched memory bug".to_string(),
            updated_at: Utc::now(),
        };

        let report = uc.apply_registry_entries(&[entry]).await.unwrap();
        assert_eq!(report.plugins_updated, 1);
        assert_eq!(report.services_auto_upgraded, 1);
        assert_eq!(report.cve_alerts_sent, 1);

        // Restarting / re-seeding built-ins MUST NOT downgrade 17.99.1 back to builtin.
        plugins::seed_builtin_plugins(&pool).await.unwrap();
        let pg_after = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
        assert_eq!(pg_after.version, "17.99.1");
        assert!(pg_after.is_security_update);

        // pg_auto was upgraded quietly; pg_manual still shows a pending CVE update notice.
        let pg_auto_after = Service::find_by_id(&pool, pg_auto.id).await.unwrap();
        assert_eq!(pg_auto_after.plugin_version, "17.99.1");
        assert_eq!(pg_auto_after.image, "postgres:17.99-alpine");
        assert!(pg_auto_after.update_notice(&pg_after).is_none());

        let pg_manual_after = Service::find_by_id(&pool, pg_manual.id).await.unwrap();
        let notice = pg_manual_after
            .update_notice(&pg_after)
            .expect("manual service should have pending CVE notice");
        assert!(notice.is_security_update);
        assert_eq!(notice.latest_version, "17.99.1");
    }

    #[sqlx::test]
    async fn scheduled_service_deletion_keeps_running_and_supports_restore_and_purge(
        pool: sqlx::PgPool,
    ) {
        let owner = insert_user(&pool, "del-owner@example.com", Role::Free, "127.0.0.1").await;
        let intruder =
            insert_user(&pool, "del-intruder@example.com", Role::Free, "127.0.0.2").await;
        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

        let project = uc.create_project(&owner, "Grace Stack", "").await.unwrap();
        let envs = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap();
        let env_id = envs[0].id;

        let svc = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Web App",
                ServiceSourceKind::Image,
                "nginx:alpine",
                "",
                "main",
                "",
                8080,
                "",
                "",
            )
            .await
            .unwrap();
        Service::update_runtime_state(&pool, svc.id, ServiceStatus::Running, "cid-123", true)
            .await
            .unwrap();

        // Deleting schedules teardown 7 days out and keeps the service running.
        uc.delete_service(&owner, svc.id).await.unwrap();
        let scheduled = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert!(scheduled.is_scheduled_for_deletion());
        assert_eq!(scheduled.status, ServiceStatus::Running);
        assert!(
            Service::list_for_environment(&pool, env_id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Service::list_scheduled_for_deletion(&pool, env_id)
                .await
                .unwrap()
                .len(),
            1
        );

        // Intruder cannot restore or immediately purge.
        assert!(matches!(
            uc.restore_service(&intruder, svc.id).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            uc.purge_service_now(&intruder, svc.id).await,
            Err(AppError::Forbidden(_))
        ));

        // Restoring returns the service to the active canvas cleanly.
        uc.restore_service(&owner, svc.id).await.unwrap();
        let restored = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert!(!restored.is_scheduled_for_deletion());
        assert_eq!(
            Service::list_for_environment(&pool, env_id)
                .await
                .unwrap()
                .len(),
            1
        );

        // Background auto-purge removes expired scheduled deletions automatically.
        uc.delete_service(&owner, svc.id).await.unwrap();
        sqlx::query!(
            "UPDATE services SET scheduled_delete_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
            svc.id
        )
        .execute(&pool)
        .await
        .unwrap();
        let purged = uc.purge_expired_scheduled_deletions().await.unwrap();
        assert_eq!(purged, 1);
        assert!(Service::find_by_id(&pool, svc.id).await.is_err());

        // Immediate purge deletes right away without waiting 7 days.
        let svc2 = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Temp Worker",
                ServiceSourceKind::Image,
                "alpine:latest",
                "",
                "main",
                "",
                8080,
                "",
                "",
            )
            .await
            .unwrap();
        uc.delete_service(&owner, svc2.id).await.unwrap();
        uc.purge_service_now(&owner, svc2.id).await.unwrap();
        assert!(Service::find_by_id(&pool, svc2.id).await.is_err());
    }

    #[sqlx::test]
    async fn idor_regression_team_roles_domains_and_backups(pool: sqlx::PgPool) {
        let owner = insert_user(
            &pool,
            "idor-owner@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let team_admin =
            insert_user(&pool, "idor-admin@example.com", Role::Free, "127.0.0.2").await;
        let team_member =
            insert_user(&pool, "idor-member@example.com", Role::Free, "127.0.0.3").await;
        let outsider =
            insert_user(&pool, "idor-outsider@example.com", Role::Free, "127.0.0.4").await;

        let team = Team::create(&pool, &owner, "Security Team", "shield")
            .await
            .unwrap();
        Team::add_member(&pool, team.id, &team_admin.email, "admin")
            .await
            .unwrap();
        Team::add_member(&pool, team.id, &team_member.email, "member")
            .await
            .unwrap();

        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));
        let project = uc
            .create_project_with_options(&owner, "Team App", "Desc", "rocket", Some(team.id))
            .await
            .unwrap();

        // Read vs Write RBAC for team roles:
        Project::ensure_user_can_read(&pool, &team_member, &project)
            .await
            .expect("team member can read team project");
        assert!(matches!(
            Project::ensure_user_can_write(&pool, &team_member, &project).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            Project::ensure_user_can_read(&pool, &outsider, &project).await,
            Err(AppError::Forbidden(_))
        ));

        // Read-only member cannot mutate project settings; team admin can edit name/desc
        // but cannot reassign team_id.
        let base_update = UpdateProject {
            name: "Renamed".to_string(),
            description: "Updated".to_string(),
            logo: "rocket".to_string(),
            team_id: Some(team.id),
            auto_deploy: true,
            pr_environments: false,
            pr_base_environment_id: None,
            cdn_caching: true,
        };
        assert!(matches!(
            uc.update_project(&team_member, project.id, base_update.clone())
                .await,
            Err(AppError::Forbidden(_))
        ));
        let admin_updated = uc
            .update_project(&team_admin, project.id, base_update.clone())
            .await
            .expect("team admin can edit project settings");
        assert_eq!(admin_updated.name, "Renamed");

        let mut steal_team = base_update;
        steal_team.team_id = None;
        assert!(matches!(
            uc.update_project(&team_admin, project.id, steal_team).await,
            Err(AppError::Forbidden(_))
        ));

        // Cross-service domain hijacking is blocked with Conflict.
        let envs = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap();
        let env_id = envs[0].id;
        let svc_a = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Service A",
                ServiceSourceKind::Image,
                "nginx:alpine",
                "",
                "main",
                "",
                8080,
                "",
                "",
            )
            .await
            .unwrap();
        let svc_b = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Service B",
                ServiceSourceKind::Image,
                "nginx:alpine",
                "",
                "main",
                "",
                8080,
                "",
                "",
            )
            .await
            .unwrap();

        Service::upsert_domain(
            &pool,
            svc_a.id,
            "app.example.com",
            "https://app.example.com",
            "cloudflare",
            "zone-1",
        )
        .await
        .unwrap();
        assert!(matches!(
            Service::upsert_domain(
                &pool,
                svc_b.id,
                "app.example.com",
                "https://app.example.com",
                "cloudflare",
                "zone-1",
            )
            .await,
            Err(AppError::Conflict(_))
        ));

        // Backup parent-child IDOR: triggering or deleting a backup for svc_a via svc_b's path is rejected.
        assert!(matches!(
            uc.trigger_service_backup(&owner, project.id, svc_b.id, svc_a.id)
                .await,
            Err(AppError::NotFound(_))
        ));
        let backup_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO service_backups (
                project_id, environment_id, service_id, service_name, engine,
                trigger_kind, status, storage_backend, storage_key, size_bytes, encrypted, summary, logs
            )
            VALUES ($1, $2, $3, 'Service A', 'volume', 'manual', 'succeeded', 'local', 'missing.hbbk', 0, TRUE, 'ok', '')
            RETURNING id
            "#,
            project.id,
            env_id,
            svc_a.id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(matches!(
            uc.delete_service_backup(&owner, project.id, svc_b.id, backup_id)
                .await,
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            uc.download_service_backup(&outsider, project.id, svc_a.id, backup_id)
                .await,
            Err(AppError::Forbidden(_))
        ));

        // Backups must outlast deleted services/databases and deleted projects.
        sqlx::query!(
            "UPDATE service_backups SET project_name = $1, environment_name = 'Production' WHERE id = $2",
            project.name,
            backup_id
        )
        .execute(&pool)
        .await
        .unwrap();
        Service::delete(&pool, svc_a.id).await.unwrap();
        let after_svc_delete = crate::infra::backups::ServiceBackup::find_by_id(&pool, backup_id)
            .await
            .expect("backup must survive service deletion");
        assert_eq!(after_svc_delete.service_id, None);
        assert_eq!(after_svc_delete.project_id, Some(project.id));
        assert_eq!(after_svc_delete.environment_id, Some(env_id));
        assert!(after_svc_delete.is_service_deleted());

        let env_backups = crate::infra::backups::ServiceBackup::list_for_environment(
            &pool, project.id, env_id, 20,
        )
        .await
        .unwrap();
        assert!(env_backups.iter().any(|b| b.id == backup_id));

        Project::delete(&pool, project.id).await.unwrap();
        let after_proj_delete = crate::infra::backups::ServiceBackup::find_by_id(&pool, backup_id)
            .await
            .expect("backup must survive project deletion");
        assert_eq!(after_proj_delete.project_id, None);
        assert_eq!(after_proj_delete.environment_id, None);
        assert_eq!(after_proj_delete.service_id, None);
        assert_eq!(after_proj_delete.service_name, "Service A");
        assert_eq!(after_proj_delete.environment_name, "Production");
    }

    #[sqlx::test]
    async fn project_templates_and_base_environment_cloning(pool: sqlx::PgPool) {
        use crate::domain::project_template::ProjectTemplate;

        plugins::seed_builtin_plugins(&pool).await.unwrap();
        ProjectTemplate::seed_builtin_templates(&pool)
            .await
            .unwrap();

        let owner = insert_user(&pool, "tpl-owner@example.com", Role::Admin, "127.0.0.1").await;

        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

        // 1. Official template deploys services + remaps native plugin attachments.
        let (project, created_count) = uc
            .create_project_from_template(
                &owner,
                "cozy-postgres-stack",
                "Starter App",
                "",
                "",
                None,
            )
            .await
            .expect("official template should deploy cleanly");
        assert_eq!(created_count, 4);

        let envs = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap();
        let prod = &envs[0];
        let prod_svcs = Service::list_for_environment(&pool, prod.id).await.unwrap();
        assert_eq!(prod_svcs.len(), 4);
        let prod_pg = prod_svcs
            .iter()
            .find(|s| s.name == "PostgreSQL 18")
            .expect("postgres installed");
        let prod_backups = prod_svcs
            .iter()
            .find(|s| s.is_backups_plugin())
            .expect("backups installed");
        assert!(
            prod_backups.backups_attached_ids().contains(&prod_pg.id),
            "backups plugin should auto-attach to PostgreSQL 18"
        );

        let tpl = ProjectTemplate::find_by_slug(&pool, "cozy-postgres-stack")
            .await
            .unwrap();
        assert_eq!(tpl.use_count, 1);

        // 2. Unapproved pending community templates cannot be deployed.
        let pending_toml = r#"
[template]
slug = "pending-community-stack"
name = "Pending Community Stack"
author = "someone"
description = "Waiting for review"

[[services]]
name = "Cache"
plugin = "redis"
"#;
        ProjectTemplate::submit(&pool, pending_toml, owner.id, false)
            .await
            .unwrap();
        assert!(matches!(
            uc.create_project_from_template(
                &owner,
                "pending-community-stack",
                "Blocked App",
                "",
                "",
                None,
            )
            .await,
            Err(AppError::Forbidden(_))
        ));

        // 2b. Export-then-redeploy preserves generated plugin secrets (never wiped to "")
        //     and strips/blanks literal secrets safely.
        let plugins_all = Plugin::list_all(&pool).await.unwrap();
        let plugins_by_id: HashMap<PrimaryKey, Plugin> =
            plugins_all.into_iter().map(|p| (p.id, p)).collect();
        let exported_toml =
            crate::domain::project_template::TemplateManifest::export_from_environment(
                crate::domain::project_template::TemplateMetadata {
                    slug: "exported-starter-stack".into(),
                    name: "Exported Starter Stack".into(),
                    version: "1.0.0".into(),
                    author: "owner".into(),
                    description: "Round-trip export test".into(),
                    category: "fullstack".into(),
                    logo: "bolt".into(),
                },
                &prod_svcs,
                &plugins_by_id,
            )
            .unwrap();
        ProjectTemplate::submit(&pool, &exported_toml, owner.id, true)
            .await
            .unwrap();
        let (redeployed_proj, redeployed_cnt) = uc
            .create_project_from_template(
                &owner,
                "exported-starter-stack",
                "Redeployed App",
                "",
                "",
                None,
            )
            .await
            .expect("round-trip exported template should deploy cleanly");
        assert_eq!(redeployed_cnt, 4);
        let redeployed_env = Environment::list_for_project(&pool, redeployed_proj.id)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let redeployed_svcs = Service::list_for_environment(&pool, redeployed_env.id)
            .await
            .unwrap();
        let redeployed_pg = redeployed_svcs
            .iter()
            .find(|s| s.name == "PostgreSQL 18")
            .unwrap();
        assert!(
            redeployed_pg
                .env_vars
                .get("POSTGRES_PASSWORD")
                .is_some_and(|p| !p.is_empty()),
            "redeployed postgres must retain freshly generated POSTGRES_PASSWORD"
        );
        assert!(
            redeployed_pg
                .env_vars
                .get("DATABASE_URL")
                .is_some_and(|u| u.starts_with("postgres://") || u.starts_with("postgresql://")),
            "redeployed postgres must retain generated DATABASE_URL"
        );

        // 2c. Template referencing missing plugin fails pre-flight without leaving orphaned project.
        let broken_toml = r#"
[template]
slug = "missing-plugin-stack"
name = "Missing Plugin Stack"

[[services]]
name = "Mystery"
plugin = "does-not-exist-plugin"
"#;
        ProjectTemplate::submit(&pool, broken_toml, owner.id, true)
            .await
            .unwrap();
        let before_count = Project::list_visible(&pool, &owner).await.unwrap().len();
        assert!(
            uc.create_project_from_template(
                &owner,
                "missing-plugin-stack",
                "Never Created",
                "",
                "",
                None,
            )
            .await
            .is_err()
        );
        assert_eq!(
            Project::list_visible(&pool, &owner).await.unwrap().len(),
            before_count,
            "failed template deploy must not leave behind an orphaned project"
        );

        // 2d. Apply template onto an existing environment works cleanly.
        let added = uc
            .apply_template_to_environment(
                &owner,
                "sqlite-edge-stack",
                redeployed_proj.id,
                redeployed_env.id,
                &BTreeMap::new(),
            )
            .await
            .expect("apply_template_to_environment should succeed");
        assert_eq!(added, 3);

        // 3. Creating a new environment from a base environment clones services,
        //    preserves serverless + private status-page privacy, and remaps attachments.
        Service::update_serverless(&pool, prod_pg.id, true, 30)
            .await
            .unwrap();
        let prod_status = prod_svcs
            .iter()
            .find(|s| s.is_status_page_plugin())
            .expect("status page installed");
        let prod_sp =
            crate::domain::status_page::StatusPage::find_by_service_id(&pool, prod_status.id)
                .await
                .unwrap()
                .unwrap();
        crate::domain::status_page::StatusPage::update_settings(
            &pool,
            prod_status.id,
            &prod_sp.public_slug,
            "Private Prod Status",
            "Internal only",
            false,
            120,
        )
        .await
        .unwrap();

        let staging = uc
            .create_environment_with_options(&owner, project.id, "Staging", Some(prod.id), true)
            .await
            .expect("staging cloned from prod");
        assert_eq!(staging.base_environment_id, Some(prod.id));
        let staging_svcs = Service::list_for_environment(&pool, staging.id)
            .await
            .unwrap();
        assert_eq!(staging_svcs.len(), 4);
        let staging_pg = staging_svcs
            .iter()
            .find(|s| s.name == "PostgreSQL 18")
            .expect("cloned postgres");
        assert_ne!(staging_pg.id, prod_pg.id);
        assert!(
            staging_pg.serverless,
            "serverless must be preserved on clone"
        );
        assert_eq!(staging_pg.idle_timeout_minutes, 30);
        assert_eq!(
            staging_pg
                .env_vars
                .get("POSTGRES_PASSWORD")
                .map(String::as_str),
            Some(""),
            "blank_secrets=true must clear sensitive literal env vars"
        );
        let staging_status = staging_svcs
            .iter()
            .find(|s| s.is_status_page_plugin())
            .expect("cloned status page");
        let staging_sp =
            crate::domain::status_page::StatusPage::find_by_service_id(&pool, staging_status.id)
                .await
                .unwrap()
                .unwrap();
        assert!(
            !staging_sp.is_public,
            "cloning a private status page must preserve is_public = false"
        );
        assert_eq!(staging_sp.check_interval_secs, 120);
        let staging_backups = staging_svcs
            .iter()
            .find(|s| s.is_backups_plugin())
            .expect("cloned backups");
        assert!(
            staging_backups
                .backups_attached_ids()
                .contains(&staging_pg.id),
            "cloned backups must point to cloned postgres ID"
        );
        assert!(
            !staging_backups.backups_attached_ids().contains(&prod_pg.id),
            "cloned backups must never point to production postgres ID"
        );

        // 3b. Manual `pr-*` environment names are reserved.
        assert!(matches!(
            uc.create_environment(&owner, project.id, "PR 99", None)
                .await,
            Err(AppError::BadRequest(_))
        ));

        // 3c. Cross-project `attach_service_id` IDOR in `install_plugin` is blocked.
        let mut evil_cfg = BTreeMap::new();
        evil_cfg.insert("attach_service_id".to_string(), prod_pg.id.to_string());
        assert!(matches!(
            uc.install_plugin(
                &owner,
                "homebody-backups",
                redeployed_proj.id,
                Some(redeployed_env.id),
                Some("Evil Backups"),
                &evil_cfg,
            )
            .await,
            Err(AppError::Forbidden(_))
        ));

        // 4. Setting pr_base_environment_id works for same-project env and rejects cross-project env.
        let updated = uc
            .update_project(
                &owner,
                project.id,
                UpdateProject {
                    name: project.name.clone(),
                    description: project.description.clone(),
                    logo: project.logo.clone(),
                    team_id: project.team_id,
                    auto_deploy: project.auto_deploy,
                    pr_environments: true,
                    pr_base_environment_id: Some(staging.id),
                    cdn_caching: project.cdn_caching,
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.pr_base_environment_id, Some(staging.id));

        let other_project = uc
            .create_project(&owner, "Other Project", "")
            .await
            .unwrap();
        let other_env = Environment::list_for_project(&pool, other_project.id)
            .await
            .unwrap()
            .pop()
            .unwrap();

        assert!(matches!(
            uc.create_environment(&owner, project.id, "Cross Env", Some(other_env.id))
                .await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            uc.update_project(
                &owner,
                project.id,
                UpdateProject {
                    name: project.name.clone(),
                    description: project.description.clone(),
                    logo: project.logo.clone(),
                    team_id: project.team_id,
                    auto_deploy: project.auto_deploy,
                    pr_environments: true,
                    pr_base_environment_id: Some(other_env.id),
                    cdn_caching: project.cdn_caching,
                },
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[sqlx::test]
    async fn update_service_start_command_validation_and_idor(pool: sqlx::PgPool) {
        let owner = insert_user(&pool, "cmd-owner@example.com", Role::Free, "127.0.0.1").await;
        let intruder =
            insert_user(&pool, "cmd-intruder@example.com", Role::Free, "127.0.0.2").await;
        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

        let project = uc.create_project(&owner, "Worker Stack", "").await.unwrap();
        let env_id = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap()[0]
            .id;

        let svc = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Database Refresh",
                ServiceSourceKind::Image,
                "alpine:3.20",
                "",
                "main",
                "npm run refresh",
                8080,
                "",
                "",
            )
            .await
            .unwrap();
        assert_eq!(svc.start_command, "npm run refresh");

        // Intruder cannot modify another user's start command.
        assert!(matches!(
            uc.update_service_start_command(&intruder, svc.id, "id")
                .await,
            Err(AppError::Forbidden(_))
        ));

        // Multiline start commands are rejected at both creation and update time.
        assert!(matches!(
            uc.create_service(
                &owner,
                project.id,
                env_id,
                "Bad Worker",
                ServiceSourceKind::Image,
                "alpine:3.20",
                "",
                "main",
                "echo hi\nid",
                8080,
                "",
                "",
            )
            .await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            uc.update_service_start_command(&owner, svc.id, "echo hi\nrm -rf /")
                .await,
            Err(AppError::BadRequest(_))
        ));

        // Owner can update and later clear back to image default.
        uc.update_service_start_command(&owner, svc.id, "  node scripts/refresh.js --force  ")
            .await
            .unwrap();
        let updated = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert_eq!(updated.start_command, "node scripts/refresh.js --force");

        uc.update_service_start_command(&owner, svc.id, "   ")
            .await
            .unwrap();
        let cleared = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert_eq!(cleared.start_command, "");
    }

    #[sqlx::test]
    async fn update_service_resource_limits_enforces_idor_and_persists(pool: sqlx::PgPool) {
        let owner = insert_user(&pool, "limits-owner@example.com", Role::Free, "127.0.0.1").await;
        let intruder = insert_user(
            &pool,
            "limits-intruder@example.com",
            Role::Free,
            "127.0.0.2",
        )
        .await;
        let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

        let project = uc.create_project(&owner, "Capped App", "").await.unwrap();
        let env_id = Environment::list_for_project(&pool, project.id)
            .await
            .unwrap()[0]
            .id;

        let svc = uc
            .create_service(
                &owner,
                project.id,
                env_id,
                "Web",
                ServiceSourceKind::Image,
                "nginx:alpine",
                "",
                "main",
                "",
                80,
                "",
                "",
            )
            .await
            .unwrap();

        let limits = crate::domain::service::ServiceLimits {
            cpu_limit_millicores: Some(500),
            memory_limit_mb: Some(512),
            pids_limit: Some(256),
        };

        // Intruder cannot change another user's container limits.
        assert!(matches!(
            uc.update_service_resource_limits(&intruder, project.id, svc.id, limits)
                .await,
            Err(AppError::Forbidden(_))
        ));

        // Owner can set and later clear limits.
        let rolled = uc
            .update_service_resource_limits(&owner, project.id, svc.id, limits)
            .await
            .unwrap();
        assert!(rolled.is_none());
        let saved = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert_eq!(saved.resource_limits(), limits);

        uc.update_service_resource_limits(
            &owner,
            project.id,
            svc.id,
            crate::domain::service::ServiceLimits::default(),
        )
        .await
        .unwrap();
        let cleared = Service::find_by_id(&pool, svc.id).await.unwrap();
        assert!(!cleared.has_resource_limits());
    }
}
