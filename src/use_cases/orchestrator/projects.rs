use super::*;

impl OrchestratorUseCases {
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
                    ServiceSourceKind::Git,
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
}

pub(super) fn normalize_git_repo_key(raw: &str) -> String {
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

pub(super) fn git_repo_matches(service_repo: &str, candidates: &[String]) -> bool {
    let target = normalize_git_repo_key(service_repo);
    if target.is_empty() {
        return false;
    }
    candidates
        .iter()
        .any(|c| normalize_git_repo_key(c) == target)
}
