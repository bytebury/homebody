use crate::domain::deployment::Deployment;
use crate::domain::environment::Environment;
use crate::domain::plugin::Plugin;
use crate::domain::project::{LogoChoice, PROJECT_LOGOS, Project, UpdateProject};
use crate::domain::project_template::{
    ProjectTemplate, TEMPLATE_CATEGORIES, TemplateManifest, TemplateMetadata,
};
use crate::domain::service::{ActiveEnvLink, PluginUpdateNotice, Service, SiblingVarGroup};
use crate::domain::team::Team;
use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::cloudflare::{self, CloudflareConfig};
use crate::infra::connect::{self, ConnectClientConfig};
use crate::infra::log_format::{self, FormattedLogLine};
use crate::infra::origin;
use crate::infra::project_metrics::{self, HostDiskStats, ProjectUsageSnapshot, ServiceUsageRow};
use crate::infra::seo::PageMeta;
use crate::infra::source_picker::{
    self, DirListing, GitHubLoginChallenge, GitHubReposState, ProjectWebhookSyncReport,
};
use crate::prelude::*;
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use serde_json::json;

pub fn webhook_routes() -> Router<SharedState> {
    Router::new()
        .route("/api/webhooks/github/{id}", post(github_webhook))
        .route(
            "/api/webhooks/builds/{service_id}",
            post(homebody_builds_webhook),
        )
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route(
            "/projects",
            get(list_projects)
                .post(create_project)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route("/projects/new", get(new_project_modal))
        .route("/projects/browse-dir", get(browse_dir_partial))
        .route("/projects/pick-local-folder", post(pick_local_folder))
        .route("/projects/github/repos", get(github_repos_partial))
        .route("/projects/github/token", post(github_token_partial))
        .route("/projects/github/login", post(github_login_partial))
        .route("/projects/github/logout", post(github_logout_partial))
        .route("/projects/{id}", get(show_project).delete(delete_project))
        .route(
            "/projects/{id}/logo",
            get(serve_project_logo)
                .post(upload_project_logo)
                .delete(delete_project_logo)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/projects/{id}/settings",
            get(project_settings_modal).post(update_project_settings),
        )
        .route(
            "/projects/{id}/save-template",
            get(save_template_modal).post(save_project_as_template),
        )
        .route(
            "/projects/{id}/webhook/rotate",
            post(rotate_project_webhook),
        )
        .route("/projects/{id}/webhook/sync", post(sync_project_webhook))
        .route("/projects/{id}/usage", get(project_usage_partial))
        .route("/usage", get(account_usage_page))
        .route("/usage/spend-limits", post(update_spend_limits_handler))
        .route("/usage/projects/{id}", get(account_usage_project_detail))
        .route(
            "/projects/{id}/environments/new",
            get(new_environment_modal),
        )
        .route("/projects/{id}/environments", post(create_environment))
        .route(
            "/projects/{id}/environments/{env_id}/deploy",
            post(deploy_environment_handler),
        )
        .route(
            "/projects/{id}/environments/{env_id}",
            axum::routing::delete(delete_environment),
        )
        .route("/projects/{id}/services/new", get(new_service_modal))
        .route("/projects/{id}/services", post(create_service))
        .route(
            "/projects/{id}/services/{service_id}",
            get(inspect_service_modal).delete(delete_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/restore",
            post(restore_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/purge",
            axum::routing::delete(purge_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/usage",
            get(service_usage_partial),
        )
        .route(
            "/projects/{id}/services/{service_id}/database",
            get(service_database_partial),
        )
        .route(
            "/projects/{id}/services/{service_id}/database/query",
            post(run_service_database_query),
        )
        .route(
            "/projects/{id}/services/{service_id}/database/dump",
            get(dump_service_database),
        )
        .route(
            "/projects/{id}/services/{service_id}/database/import",
            post(import_service_database).layer(DefaultBodyLimit::max(
                crate::infra::db_viewer::MAX_IMPORT_BYTES + (2 * 1024 * 1024),
            )),
        )
        .route(
            "/projects/{id}/services/{service_id}/database/backup",
            post(backup_service_database),
        )
        .route(
            "/projects/{id}/services/{service_id}/database/restore/{backup_id}",
            post(restore_service_database_backup),
        )
        .route(
            "/projects/{id}/services/{service_id}/deployments",
            get(service_deployments_partial),
        )
        .route(
            "/projects/{id}/services/{service_id}/deploy",
            post(deploy_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/upgrade",
            post(upgrade_service_plugin),
        )
        .route(
            "/projects/{id}/services/{service_id}/auto-upgrade",
            post(update_service_auto_upgrade),
        )
        .route(
            "/projects/{id}/services/{service_id}/telemetry",
            post(toggle_service_telemetry),
        )
        .route(
            "/projects/{id}/services/{service_id}/builds",
            post(toggle_service_builds),
        )
        .route(
            "/projects/{id}/services/{service_id}/build-runner",
            post(update_service_build_runner),
        )
        .route(
            "/projects/{id}/services/{service_id}/backups",
            post(toggle_service_backups),
        )
        .route(
            "/projects/{id}/services/{service_id}/backups/run",
            post(run_service_backup_now),
        )
        .route(
            "/projects/{id}/services/{service_id}/backups/{backup_id}/restore",
            post(restore_service_backup_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/backups/{backup_id}/download",
            get(download_service_backup_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/backups/{backup_id}",
            axum::routing::delete(delete_service_backup_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/attach",
            post(toggle_service_status_page),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/settings",
            post(update_status_page_settings),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/check",
            post(check_status_page_now),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/monitors",
            post(add_status_custom_monitor),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/monitors/{monitor_id}/path",
            post(update_status_monitor_path),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/targets/{target_service_id}/paths",
            post(add_status_service_path),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/paths/{monitor_id}",
            axum::routing::delete(delete_status_service_path),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/monitors/{monitor_id}",
            axum::routing::delete(delete_status_custom_monitor),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/incidents",
            post(create_status_incident),
        )
        .route(
            "/projects/{id}/services/{service_id}/status-page/incidents/{incident_id}",
            post(update_status_incident).delete(delete_status_incident),
        )
        .route(
            "/projects/{id}/services/{service_id}/stop",
            post(stop_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/wake",
            post(wake_service_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/serverless",
            post(update_service_serverless),
        )
        .route(
            "/projects/{id}/services/{service_id}/build-only",
            post(update_service_build_only),
        )
        .route(
            "/projects/{id}/services/{service_id}/replicas",
            post(update_service_replicas),
        )
        .route(
            "/projects/{id}/services/{service_id}/limits",
            post(update_service_resource_limits),
        )
        .route(
            "/projects/{id}/services/{service_id}/fleet",
            post(update_service_fleet_targets),
        )
        .route(
            "/projects/{id}/services/{service_id}/load-balancer/config",
            post(update_load_balancer_config_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/load-balancer/geo-router",
            post(toggle_load_balancer_geo_router_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/events",
            get(worm_events_partial),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/export",
            get(export_worm_events_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/verify",
            post(verify_worm_chain_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/test-event",
            post(send_worm_test_event_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/attach",
            post(toggle_worm_attachment_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/wire-env",
            post(wire_worm_env_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/settings",
            post(update_worm_settings_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/worm/rotate-token",
            post(rotate_worm_token_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/load-balancer/backends",
            post(add_load_balancer_backend_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/load-balancer/backends/{backend_id}",
            post(update_load_balancer_backend_handler).delete(delete_load_balancer_backend_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/cron/jobs",
            post(add_cron_job_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/cron/runs",
            get(cron_runs_partial_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/cron/jobs/{job_id}/toggle",
            post(toggle_cron_job_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/cron/jobs/{job_id}/run",
            post(run_cron_job_now_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/cron/jobs/{job_id}",
            axum::routing::delete(delete_cron_job_handler),
        )
        .route(
            "/projects/{id}/services/{service_id}/rename",
            post(rename_service),
        )
        .route(
            "/projects/{id}/services/{service_id}/start-command",
            post(update_service_start_command),
        )
        .route(
            "/projects/{id}/services/{service_id}/source",
            post(update_service_source),
        )
        .route(
            "/projects/{id}/services/{service_id}/env",
            post(update_service_env),
        )
        .route(
            "/projects/{id}/services/{service_id}/env/link",
            post(link_service_env),
        )
        .route(
            "/projects/{id}/services/{service_id}/env/unlink",
            post(unlink_service_env),
        )
        .route(
            "/projects/{id}/services/{service_id}/connect/start",
            post(start_service_connect),
        )
        .route(
            "/projects/{id}/services/{service_id}/cloudflare/connect",
            post(connect_service_cloudflare),
        )
        .route(
            "/projects/{id}/services/{service_id}/cloudflare/disconnect",
            post(disconnect_service_cloudflare),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain",
            post(publish_service_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/custom",
            post(publish_cloud_custom_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/cloudflare-token",
            post(connect_user_cloudflare_dns_token),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/cloudflare-token/disconnect",
            post(disconnect_user_cloudflare_dns_token),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/cloudflare-cname",
            post(apply_user_cloudflare_cname),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/verify",
            post(verify_service_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/custom-domain",
            post(publish_custom_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/connect-custom-domain",
            post(publish_connect_custom_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/direct-domain",
            post(publish_direct_domain),
        )
        .route(
            "/projects/{id}/services/{service_id}/domain/remove",
            post(remove_service_domain),
        )
}

pub struct ProjectCard {
    pub project: Project,
    pub service_count: i64,
    pub team_name: Option<String>,
    pub usage: crate::infra::project_metrics::ProjectCardUsage,
}

async fn hydrate_project_cards(
    db: &sqlx::PgPool,
    teams: Vec<Team>,
    raw_projects: Vec<Project>,
) -> Result<Vec<ProjectCard>> {
    let team_names: std::collections::HashMap<PrimaryKey, String> =
        teams.into_iter().map(|t| (t.id, t.name)).collect();
    let project_ids: Vec<PrimaryKey> = raw_projects.iter().map(|p| p.id).collect();
    let summaries = Service::list_runtime_summaries_for_projects(db, &project_ids).await?;
    let mut usage_map = project_metrics::collect_project_card_usages(&summaries).await;

    let mut projects = Vec::with_capacity(raw_projects.len());
    for project in raw_projects {
        let usage = usage_map.remove(&project.id).unwrap_or_default();
        let service_count = usage.total_services as i64;
        let team_name = project
            .team_id
            .and_then(|tid| team_names.get(&tid).cloned());
        projects.push(ProjectCard {
            project,
            service_count,
            team_name,
            usage,
        });
    }
    Ok(projects)
}

/// Loads all projects visible to `user` along with their team labels and
/// batched live/runtime summaries (used by `/projects`).
pub async fn load_project_cards_for_user(
    db: &sqlx::PgPool,
    user: &crate::domain::user::User,
) -> Result<Vec<ProjectCard>> {
    let (teams, raw_projects) = tokio::try_join!(
        Team::list_for_user(db, user),
        Project::list_visible(db, user),
    )?;
    hydrate_project_cards(db, teams, raw_projects).await
}

/// Loads only `user`'s own and team projects for the `/` home page dashboard
/// (never shows other users' projects, even to admins).
pub async fn load_personal_project_cards_for_user(
    db: &sqlx::PgPool,
    user: &crate::domain::user::User,
) -> Result<Vec<ProjectCard>> {
    let (teams, raw_projects) = tokio::try_join!(
        Team::list_for_user(db, user),
        Project::list_for_member(db, user),
    )?;
    hydrate_project_cards(db, teams, raw_projects).await
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/index.html")]
struct ProjectsIndexTemplate {
    shared: SharedContext,
    projects: Vec<ProjectCard>,
}

async fn list_projects(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let (projects_res, shared_base) = tokio::join!(
        load_project_cards_for_user(state.db.as_ref(), &user),
        SharedContext::new(&state),
    );
    let projects = projects_res?;

    Ok(ProjectsIndexTemplate {
        shared: shared_base
            .with_user(Some(user))
            .with_canonical_path("/projects")
            .with_meta(PageMeta::new().title("Projects").robots("noindex,nofollow")),
        projects,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_new_project.html")]
struct NewProjectModal {
    teams: Vec<Team>,
    logos: &'static [LogoChoice],
    templates: Vec<ProjectTemplate>,
}

async fn new_project_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let (teams, templates) = tokio::try_join!(
        Team::list_for_user(state.db.as_ref(), &user),
        ProjectTemplate::list_approved(state.db.as_ref()),
    )?;
    Ok(NewProjectModal {
        teams,
        logos: &PROJECT_LOGOS,
        templates,
    })
}

async fn create_project(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<impl IntoResponse> {
    let mut name = String::new();
    let mut description = String::new();
    let mut logo = String::new();
    let mut team_id_raw = String::new();
    let mut template_slug = String::new();
    let mut logo_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid form upload: {e}")))?
    {
        let field_name = field.name().unwrap_or_default().to_string();
        if field_name == "logo_file" {
            let bytes = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("Failed reading logo upload: {e}")))?;
            if !bytes.is_empty() {
                if bytes.len() > crate::domain::project::MAX_PROJECT_LOGO_BYTES {
                    return Err(AppError::BadRequest(
                        "Project logo must be 2 MiB or smaller.".into(),
                    ));
                }
                if crate::domain::project::detect_raster_image_mime(&bytes).is_none() {
                    return Err(AppError::BadRequest(
                        "Unsupported image format. Upload a PNG, JPEG, WebP, or GIF image.".into(),
                    ));
                }
                logo_bytes = Some(bytes.to_vec());
            }
        } else {
            let text = field.text().await.unwrap_or_default();
            match field_name.as_str() {
                "name" => name = text,
                "description" => description = text,
                "logo" => logo = text,
                "team_id" => team_id_raw = text,
                "template_slug" => template_slug = text,
                _ => {}
            }
        }
    }

    if name.trim().is_empty() {
        return Err(AppError::BadRequest("Project name is required.".into()));
    }

    let team_id = team_id_raw.trim().parse::<PrimaryKey>().ok();
    let template_slug = template_slug.trim();
    let project = if !template_slug.is_empty() {
        let resolved_logo = if logo.trim() == "auto" {
            ""
        } else {
            logo.trim()
        };
        let (project, _count) = state
            .orchestrator
            .create_project_from_template(
                &user,
                template_slug,
                &name,
                &description,
                resolved_logo,
                team_id,
            )
            .await?;
        if let Ok(envs) = Environment::list_for_project(state.db.as_ref(), project.id).await
            && let Some(prod) = envs.into_iter().find(|e| e.is_production)
            && let Err(err) = state
                .orchestrator
                .deploy_environment(&user, project.id, prod.id)
                .await
        {
            warn!(
                project_id = project.id,
                env_id = prod.id,
                %err,
                "auto-deploy after template project creation failed"
            );
        }
        project
    } else {
        let resolved_logo = if logo.trim() == "auto" || logo.trim().is_empty() {
            "rocket"
        } else {
            logo.trim()
        };
        state
            .orchestrator
            .create_project_with_options(&user, &name, &description, resolved_logo, team_id)
            .await?
    };

    if let Some(bytes) = logo_bytes {
        Project::save_custom_logo(state.db.as_ref(), project.id, &bytes).await?;
    }

    let url = format!("/projects/{}", project.id);
    Ok(redirect!(&url, &headers))
}

async fn serve_project_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_access(state.db.as_ref(), &user, &project).await?;
    let Some((content_type, data, _hash)) =
        Project::load_custom_logo(state.db.as_ref(), project.id).await?
    else {
        return Err(AppError::NotFound("Custom logo not found.".into()));
    };
    Ok((
        [
            (CONTENT_TYPE, content_type),
            (
                CACHE_CONTROL,
                "private, max-age=31536000, immutable".to_string(),
            ),
            (
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                "nosniff".to_string(),
            ),
        ],
        data,
    ))
}

async fn upload_project_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;

    let mut uploaded: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid logo upload: {e}")))?
    {
        if field.name() == Some("logo_file") {
            let bytes = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("Failed reading logo file: {e}")))?;
            if !bytes.is_empty() {
                uploaded = Some(bytes.to_vec());
            }
            break;
        }
    }

    let Some(bytes) = uploaded else {
        return Err(AppError::BadRequest(
            "Choose a PNG, JPEG, WebP, or GIF image to upload.".into(),
        ));
    };

    Project::save_custom_logo(state.db.as_ref(), project.id, &bytes).await?;
    Ok(refresh!(&headers))
}

async fn delete_project_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    Project::clear_custom_logo(state.db.as_ref(), project.id).await?;
    Ok(refresh!(&headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_settings_modal.html")]
struct ProjectSettingsModal {
    project: Project,
    teams: Vec<Team>,
    environments: Vec<Environment>,
    logos: &'static [LogoChoice],
    can_create_teams: bool,
    webhook_url: String,
    webhook_secret: String,
    webhook_sync: ProjectWebhookSyncReport,
}

async fn resolve_project_webhook_url(
    db: &crate::infra::db::DbPool,
    project_id: PrimaryKey,
    headers: &HeaderMap,
) -> String {
    let base_url = if let Ok(Some(cfg)) = connect::load_client(db).await
        && !cfg.dashboard_url.trim().is_empty()
    {
        cfg.dashboard_url
    } else {
        origin::resolve(Some(headers))
    };
    format!(
        "{}/api/webhooks/github/{}",
        base_url.trim_end_matches('/'),
        project_id
    )
}

fn spawn_project_webhook_sync(
    db: crate::infra::db::SharedDatabase,
    project_id: PrimaryKey,
    actor_user_id: PrimaryKey,
    webhook_url: String,
    force_update: bool,
    allow_host_github_token: bool,
) {
    tokio::spawn(async move {
        let Ok(project) = Project::find_by_id(db.as_ref(), project_id).await else {
            return;
        };
        if !force_update && !project.auto_deploy && !project.pr_environments {
            return;
        }
        let Ok(secret) = Project::ensure_webhook_secret(db.as_ref(), &project).await else {
            return;
        };
        let report = source_picker::sync_project_github_webhooks(
            db.as_ref(),
            source_picker::ProjectWebhookSyncInput {
                project_id: project.id,
                actor_user_id: Some(actor_user_id),
                project_owner_id: project.user_id,
                webhook_url: &webhook_url,
                webhook_secret: &secret,
                force_update,
                allow_host_github_token,
            },
        )
        .await;
        for r in report.results {
            if r.ok {
                tracing::info!(project_id, repo = %r.repo, detail = %r.detail, "GitHub project webhook synced");
            } else {
                tracing::warn!(project_id, repo = %r.repo, detail = %r.detail, "GitHub project webhook sync skipped");
            }
        }
    });
}

async fn render_project_settings_modal(
    state: &SharedState,
    user: &crate::domain::user::User,
    project: Project,
    headers: &HeaderMap,
    live_sync_report: Option<ProjectWebhookSyncReport>,
) -> Result<ProjectSettingsModal> {
    let db = state.db.as_ref();
    let (teams, all_envs, webhook_secret) = tokio::try_join!(
        Team::list_for_user(db, user),
        Environment::list_for_project(db, project.id),
        Project::ensure_webhook_secret(db, &project),
    )?;
    let environments: Vec<Environment> = all_envs
        .into_iter()
        .filter(|e| !e.is_pr_preview())
        .collect();
    let webhook_url = resolve_project_webhook_url(db, project.id, headers).await;
    let allow_host_gh =
        user.is_admin() || !crate::infra::capabilities::current().cloud_compute_enabled;
    let webhook_sync = match live_sync_report {
        Some(report) => report,
        None => {
            source_picker::project_webhook_status_preview(
                db,
                project.id,
                Some(user.id),
                project.user_id,
                &webhook_url,
                allow_host_gh,
            )
            .await
        }
    };
    Ok(ProjectSettingsModal {
        project,
        teams,
        environments,
        logos: &PROJECT_LOGOS,
        can_create_teams: user.can_create_teams(),
        webhook_url,
        webhook_secret,
        webhook_sync,
    })
}

async fn project_settings_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    render_project_settings_modal(&state, &user, project, &headers, None).await
}

#[derive(Deserialize)]
struct UpdateProjectSettingsForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    logo: String,
    #[serde(default)]
    team_id: String,
    #[serde(default)]
    auto_deploy: Option<String>,
    #[serde(default)]
    pr_environments: Option<String>,
    #[serde(default)]
    pr_base_environment_id: String,
    #[serde(default)]
    cdn_caching: Option<String>,
}

impl Validate for UpdateProjectSettingsForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Project name is required.".into()));
        }
        Ok(())
    }
}

async fn update_project_settings(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<UpdateProjectSettingsForm>,
) -> Result<impl IntoResponse> {
    let team_id = form.team_id.trim().parse::<PrimaryKey>().ok();
    let pr_base_environment_id = form
        .pr_base_environment_id
        .trim()
        .parse::<PrimaryKey>()
        .ok();
    state
        .orchestrator
        .update_project(
            &user,
            id,
            UpdateProject {
                name: form.name,
                description: form.description,
                logo: form.logo,
                team_id,
                auto_deploy: form.auto_deploy.is_some(),
                pr_environments: form.pr_environments.is_some(),
                pr_base_environment_id,
                cdn_caching: form.cdn_caching.is_some(),
            },
        )
        .await?;
    if form.auto_deploy.is_some() || form.pr_environments.is_some() {
        let allow_host_gh =
            user.is_admin() || !crate::infra::capabilities::current().cloud_compute_enabled;
        let webhook_url = resolve_project_webhook_url(state.db.as_ref(), id, &headers).await;
        spawn_project_webhook_sync(
            state.db.clone(),
            id,
            user.id,
            webhook_url,
            false,
            allow_host_gh,
        );
    }
    Ok(refresh!(&headers))
}

async fn rotate_project_webhook(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_can_write(db, &user, &project).await?;
    let new_secret = Project::rotate_webhook_secret(db, project.id).await?;
    let webhook_url = resolve_project_webhook_url(db, project.id, &headers).await;
    let allow_host_gh =
        user.is_admin() || !crate::infra::capabilities::current().cloud_compute_enabled;
    let report = source_picker::sync_project_github_webhooks(
        db,
        source_picker::ProjectWebhookSyncInput {
            project_id: project.id,
            actor_user_id: Some(user.id),
            project_owner_id: project.user_id,
            webhook_url: &webhook_url,
            webhook_secret: &new_secret,
            force_update: true,
            allow_host_github_token: allow_host_gh,
        },
    )
    .await;
    if headers
        .get("HX-Target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t == "modal" || t == "#modal")
    {
        let refreshed = Project::find_by_id(db, project.id).await?;
        return Ok(
            render_project_settings_modal(&state, &user, refreshed, &headers, Some(report))
                .await?
                .into_response(),
        );
    }
    Ok(refresh!(&headers))
}

async fn sync_project_webhook(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_can_write(db, &user, &project).await?;
    let secret = Project::ensure_webhook_secret(db, &project).await?;
    let webhook_url = resolve_project_webhook_url(db, project.id, &headers).await;
    let allow_host_gh =
        user.is_admin() || !crate::infra::capabilities::current().cloud_compute_enabled;
    let report = source_picker::sync_project_github_webhooks(
        db,
        source_picker::ProjectWebhookSyncInput {
            project_id: project.id,
            actor_user_id: Some(user.id),
            project_owner_id: project.user_id,
            webhook_url: &webhook_url,
            webhook_secret: &secret,
            force_update: true,
            allow_host_github_token: allow_host_gh,
        },
    )
    .await;
    if headers
        .get("HX-Target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t == "modal" || t == "#modal")
    {
        let refreshed = Project::find_by_id(db, project.id).await?;
        return Ok(
            render_project_settings_modal(&state, &user, refreshed, &headers, Some(report))
                .await?
                .into_response(),
        );
    }
    Ok(refresh!(&headers))
}

const MAX_GITHUB_WEBHOOK_BYTES: usize = 1024 * 1024;
const MAX_BUILDS_WEBHOOK_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Default)]
struct GitHubWebhookRepo {
    #[serde(default)]
    clone_url: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    ssh_url: Option<String>,
    #[serde(default)]
    full_name: String,
}

#[derive(Deserialize, Default)]
struct GitHubWebhookPrHead {
    #[serde(rename = "ref", default)]
    git_ref: String,
    #[serde(default)]
    repo: Option<GitHubWebhookRepo>,
}

#[derive(Deserialize, Default)]
struct GitHubWebhookPr {
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    head: Option<GitHubWebhookPrHead>,
}

#[derive(Deserialize, Default)]
struct GitHubWebhookPayload {
    #[serde(default)]
    repository: Option<GitHubWebhookRepo>,
    #[serde(rename = "ref", default)]
    git_ref: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    pull_request: Option<GitHubWebhookPr>,
}

async fn github_webhook(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !crate::infra::capabilities::current().projects_enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Webhooks are handled by self-hosted Homebody nodes." })),
        );
    }
    if body.len() > MAX_GITHUB_WEBHOOK_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "Webhook payload exceeds 1 MiB limit." })),
        );
    }

    let project = match Project::find_by_id(state.db.as_ref(), id).await {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Project not found." })),
            );
        }
    };

    let secret = project.decrypted_webhook_secret();
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !Project::verify_github_signature(&secret, &body, sig) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid webhook signature." })),
        );
    }

    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if event == "ping" {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": "pong" })),
        );
    }

    let payload: GitHubWebhookPayload = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid JSON webhook payload." })),
            );
        }
    };

    let mut repo_urls = Vec::new();
    if let Some(repo) = &payload.repository {
        for url in [&repo.clone_url, &repo.html_url, &repo.ssh_url]
            .into_iter()
            .flatten()
        {
            repo_urls.push(url.clone());
        }
    }

    match event {
        "push" => {
            let branch = payload
                .git_ref
                .strip_prefix("refs/heads/")
                .unwrap_or_default()
                .to_string();
            let state_clone = state.clone();
            let project_clone = project.clone();
            tokio::spawn(async move {
                let _ = state_clone
                    .orchestrator
                    .handle_github_push_webhook(&project_clone, &repo_urls, &branch)
                    .await;
            });
            (
                StatusCode::ACCEPTED,
                Json(json!({ "ok": true, "event": "push", "auto_deploy": project.auto_deploy })),
            )
        }
        "pull_request" => {
            let action = payload.action;
            let pr_number = payload
                .number
                .or_else(|| payload.pull_request.as_ref().and_then(|p| p.number))
                .unwrap_or(0);
            let head_branch = payload
                .pull_request
                .as_ref()
                .and_then(|p| p.head.as_ref())
                .map(|h| h.git_ref.clone())
                .unwrap_or_default();
            if pr_number == 0 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Missing pull request number." })),
                );
            }
            // Block untrusted cross-repo (fork) PRs from deploying with project secrets.
            // Compare head and base repo full_name directly (do not check `head.repo.fork`,
            // which is `true` even for same-repo PRs when the repository itself is a fork).
            let base_repo_full = payload
                .repository
                .as_ref()
                .map(|r| r.full_name.as_str())
                .unwrap_or("");
            let head_repo_full = payload
                .pull_request
                .as_ref()
                .and_then(|p| p.head.as_ref())
                .and_then(|h| h.repo.as_ref())
                .map(|r| r.full_name.as_str())
                .unwrap_or("");
            if action != "closed"
                && (base_repo_full.is_empty()
                    || head_repo_full.is_empty()
                    || !head_repo_full.eq_ignore_ascii_case(base_repo_full))
            {
                return (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "ignored": "fork_pull_request" })),
                );
            }
            let state_clone = state.clone();
            let project_clone = project.clone();
            tokio::spawn(async move {
                let _ = state_clone
                    .orchestrator
                    .handle_github_pr_webhook(
                        &project_clone,
                        &action,
                        pr_number,
                        &repo_urls,
                        &head_branch,
                    )
                    .await;
            });
            (
                StatusCode::ACCEPTED,
                Json(
                    json!({ "ok": true, "event": "pull_request", "pr": pr_number, "pr_environments": project.pr_environments }),
                ),
            )
        }
        _ => (
            StatusCode::OK,
            Json(json!({ "ok": true, "ignored": event })),
        ),
    }
}

#[derive(Deserialize, Default)]
struct ProjectQuery {
    env: Option<PrimaryKey>,
    tab: Option<String>,
}

struct CanvasServiceCard {
    service: Service,
    update_notice: Option<PluginUpdateNotice>,
    link_labels: String,
    linked_slugs: Vec<String>,
    fleet_region_count: usize,
    edge_geo_enabled: bool,
}

struct ProjectPluginOption {
    plugin: Plugin,
    installed_count: usize,
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/show.html")]
struct ProjectShowTemplate {
    shared: SharedContext,
    project: Project,
    project_team: Option<Team>,
    environments: Vec<Environment>,
    active_env: Environment,
    active_env_base_name: Option<String>,
    effective_pr_base_env_id: Option<PrimaryKey>,
    active_tab: String,
    can_write: bool,
    services: Vec<CanvasServiceCard>,
    stopped_service_count: usize,
    scheduled_deletions: Vec<Service>,
    plugins: Vec<ProjectPluginOption>,
    any_deploying: bool,
    settings: Option<ProjectSettingsModal>,
}

impl ProjectShowTemplate {
    fn is_pr_base_env(&self, id: &PrimaryKey) -> bool {
        self.effective_pr_base_env_id == Some(*id)
    }
}

async fn show_project(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    Query(query): Query<ProjectQuery>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_access(db, &user, &project).await?;
    let can_write = Project::ensure_user_can_write(db, &user, &project)
        .await
        .is_ok();

    let requested_tab = match query
        .tab
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("usage") => "usage",
        Some("plugins") => "plugins",
        Some("settings") if can_write => "settings",
        _ => "canvas",
    };
    let active_tab = requested_tab.to_string();

    let (project_team, environments, shared_base) = tokio::join!(
        async {
            match project.team_id {
                Some(tid) => Team::find_by_id(db, tid).await.ok(),
                None => None,
            }
        },
        Environment::list_for_project(db, project.id),
        SharedContext::new(&state),
    );
    let environments = environments?;
    let active_env = query
        .env
        .and_then(|env_id| environments.iter().find(|e| e.id == env_id).cloned())
        .or_else(|| environments.first().cloned())
        .ok_or_else(|| AppError::NotFound("Project has no environments.".into()))?;
    let active_env_base_name = active_env
        .base_environment_id
        .and_then(|bid| environments.iter().find(|e| e.id == bid))
        .map(|e| e.name.clone());
    let effective_pr_base_env_id = if project.pr_environments {
        project
            .pr_base_environment_id
            .filter(|bid| {
                environments
                    .iter()
                    .any(|e| e.id == *bid && !e.is_pr_preview())
            })
            .or_else(|| environments.iter().find(|e| e.is_production).map(|e| e.id))
    } else {
        None
    };

    if active_tab == "settings" {
        let settings = Some(
            render_project_settings_modal(&state, &user, project.clone(), &headers, None).await?,
        );
        let title = format!("{} Settings", project.name);
        return Ok(ProjectShowTemplate {
            shared: shared_base
                .with_user(Some(user))
                .with_canonical_path(format!("/projects/{}", project.id))
                .with_meta(PageMeta::new().title(title).robots("noindex,nofollow")),
            project,
            project_team,
            environments,
            active_env,
            active_env_base_name,
            effective_pr_base_env_id,
            active_tab,
            can_write,
            services: Vec::new(),
            stopped_service_count: 0,
            scheduled_deletions: Vec::new(),
            plugins: Vec::new(),
            any_deploying: false,
            settings,
        });
    }

    let (raw_services, scheduled_deletions) = tokio::try_join!(
        Service::list_for_environment(db, active_env.id),
        Service::list_scheduled_for_deletion(db, active_env.id),
    )?;
    let any_deploying = raw_services.iter().any(|s| s.status.is_in_progress());
    let stopped_service_count = raw_services
        .iter()
        .filter(|s| {
            !s.is_native_builtin_plugin()
                && !s.status.is_in_progress()
                && s.status != crate::domain::value_objects::orchestrator::ServiceStatus::Running
        })
        .count();

    let plugins = if active_tab == "plugins" {
        Plugin::list_enabled(db).await?
    } else if active_tab == "canvas" {
        let pids: Vec<PrimaryKey> = raw_services
            .iter()
            .filter_map(|s| s.plugin_id)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        Plugin::find_by_ids(db, &pids).await?
    } else {
        Vec::new()
    };
    let plugin_by_id: std::collections::HashMap<PrimaryKey, &Plugin> =
        plugins.iter().map(|p| (p.id, p)).collect();
    let mut installed_counts: std::collections::HashMap<PrimaryKey, usize> =
        std::collections::HashMap::new();
    for s in &raw_services {
        if let Some(pid) = s.plugin_id {
            *installed_counts.entry(pid).or_insert(0) += 1;
        }
    }

    let raw_service_ids: Vec<PrimaryKey> = raw_services.iter().map(|s| s.id).collect();
    let (fleet_targets_all, lb_configs_env, cron_jobs_env) = if active_tab == "canvas" {
        let (ft, lb, cj) = tokio::join!(
            crate::domain::fleet::ServiceFleetTarget::list_for_services(db, &raw_service_ids),
            crate::domain::load_balancer::LoadBalancerConfig::list_for_environment(
                db,
                active_env.id
            ),
            crate::domain::cron_job::CronJob::list_for_environment(db, active_env.id),
        );
        (
            ft.unwrap_or_default(),
            lb.unwrap_or_default(),
            cj.unwrap_or_default(),
        )
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };
    let slug_by_id: std::collections::HashMap<PrimaryKey, String> = raw_services
        .iter()
        .map(|s| (s.id, s.slug.to_string()))
        .collect();
    let cron_targets_by_service = build_cron_outbound_targets(&cron_jobs_env, &slug_by_id);

    let active_native_links: Vec<(
        PrimaryKey,
        String,
        &'static str,
        std::collections::HashSet<PrimaryKey>,
    )> = raw_services
        .iter()
        .filter(|s| s.status == crate::domain::value_objects::orchestrator::ServiceStatus::Running)
        .filter_map(|s| {
            let (label, targets) = if s.is_telemetry_plugin() {
                (
                    "HTTP telemetry",
                    s.attached_service_ids().into_iter().collect(),
                )
            } else if s.is_builds_plugin() {
                (
                    "serverless build",
                    s.attached_service_ids().into_iter().collect(),
                )
            } else if s.is_backups_plugin() {
                ("backup", s.attached_service_ids().into_iter().collect())
            } else if s.is_status_page_plugin() {
                (
                    "status monitor",
                    s.attached_service_ids().into_iter().collect(),
                )
            } else if s.is_load_balancer_plugin() {
                (
                    "load balancer",
                    s.attached_service_ids().into_iter().collect(),
                )
            } else if s.is_worm_audit_plugin() {
                ("WORM audit", s.attached_service_ids().into_iter().collect())
            } else {
                return None;
            };
            Some((s.id, s.slug.to_string(), label, targets))
        })
        .collect();
    let mut fleet_counts_by_service: std::collections::HashMap<PrimaryKey, usize> =
        std::collections::HashMap::new();
    for t in fleet_targets_all {
        *fleet_counts_by_service.entry(t.service_id).or_insert(0) += 1;
    }
    let edge_geo_lb_ids: std::collections::HashSet<PrimaryKey> = lb_configs_env
        .into_iter()
        .filter(|c| c.edge_geo_enabled)
        .map(|c| c.service_id)
        .collect();

    let services: Vec<CanvasServiceCard> = raw_services
        .into_iter()
        .map(|service| {
            let update_notice = service
                .plugin_id
                .and_then(|pid| plugin_by_id.get(&pid).copied())
                .and_then(|plugin| service.update_notice(plugin));
            let mut link_labels = service.linked_summary_pairs();
            let mut linked_slugs = service.linked_service_slugs();
            for (plugin_svc_id, plugin_slug, kind_label, attached_ids) in &active_native_links {
                if service.id != *plugin_svc_id && attached_ids.contains(&service.id) {
                    append_canvas_link(
                        &mut link_labels,
                        &mut linked_slugs,
                        plugin_slug,
                        kind_label,
                    );
                }
            }
            // Cron Scheduler invokes target services, so arrows point outward
            // from the cron service toward each target it calls.
            if service.is_cron_plugin()
                && service.status
                    == crate::domain::value_objects::orchestrator::ServiceStatus::Running
                && let Some(target_slugs) = cron_targets_by_service.get(&service.id)
            {
                for target_slug in target_slugs {
                    append_canvas_link(
                        &mut link_labels,
                        &mut linked_slugs,
                        target_slug,
                        "cron schedule",
                    );
                }
            }
            let fleet_region_count = fleet_counts_by_service
                .get(&service.id)
                .copied()
                .unwrap_or(0);
            let edge_geo_enabled = edge_geo_lb_ids.contains(&service.id);
            CanvasServiceCard {
                service,
                update_notice,
                link_labels,
                linked_slugs,
                fleet_region_count,
                edge_geo_enabled,
            }
        })
        .collect();

    let plugin_options: Vec<ProjectPluginOption> = if active_tab == "plugins" {
        plugins
            .into_iter()
            .map(|plugin| {
                let installed_count = installed_counts.get(&plugin.id).copied().unwrap_or(0);
                ProjectPluginOption {
                    plugin,
                    installed_count,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let title = format!("{} Canvas", project.name);
    Ok(ProjectShowTemplate {
        shared: shared_base
            .with_user(Some(user))
            .with_canonical_path(format!("/projects/{}", project.id))
            .with_meta(PageMeta::new().title(title).robots("noindex,nofollow")),
        project,
        project_team,
        environments,
        active_env,
        active_env_base_name,
        effective_pr_base_env_id,
        active_tab,
        can_write,
        services,
        stopped_service_count,
        scheduled_deletions,
        plugins: plugin_options,
        any_deploying,
        settings: None,
    })
}

async fn delete_project(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.orchestrator.delete_project(&user, id).await?;
    Ok(redirect!("/projects", &headers))
}

#[derive(Deserialize, Default)]
struct UsagePeriodQuery {
    #[serde(default)]
    period: String,
    #[serde(default)]
    limits_saved: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "usage/index.html")]
struct AccountUsageTemplate {
    shared: SharedContext,
    usage: crate::domain::usage::AccountUsageSummary,
    project_usage: Vec<crate::domain::usage::ProjectUsageRowCost>,
    pricing: crate::domain::billing::BillingPricingConfig,
    period_cost: crate::domain::billing::UsageCostBreakdown,
    billing: crate::domain::billing::AccountBillingOverview,
    cloud_compute_enabled: bool,
    limits_saved: bool,
}

async fn account_usage_page(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<UsagePeriodQuery>,
) -> Result<impl IntoResponse> {
    let (period_key, since, until, period_label) =
        crate::domain::usage::usage_period_window(&query.period, Utc::now());
    let cloud_compute_enabled = crate::infra::capabilities::current().cloud_compute_enabled;
    let (shared_base, projects, teams_res, pricing_res) = tokio::join!(
        SharedContext::new(&state),
        Project::list_visible(state.db.as_ref(), &user),
        crate::domain::team::Team::list_for_user(state.db.as_ref(), &user),
        crate::domain::billing::BillingPricingConfig::load(state.db.as_ref()),
    );
    let projects = projects?;
    let team_ids: Vec<PrimaryKey> = teams_res
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.id)
        .collect();
    let pricing = pricing_res.unwrap_or_default();
    let (usage_res, billing_res) = tokio::join!(
        crate::domain::usage::UsageBucket::summarize_for_user(
            state.db.as_ref(),
            user.id,
            &projects,
            &team_ids,
            (since, until),
            period_key,
            period_label,
        ),
        crate::domain::billing::load_account_billing_overview(
            state.db.as_ref(),
            user.id,
            &user.role,
            &pricing,
            cloud_compute_enabled,
        ),
    );
    let usage = usage_res?;
    let billing = billing_res?;
    let period_cost = pricing.estimate_cost(
        usage.vcpu_millis_seconds,
        usage.memory_mib_seconds,
        usage.disk_mib_seconds,
        usage.egress_bytes,
        usage.build_seconds,
    );
    let project_usage = usage.projects_with_cost(&pricing);

    let shared = shared_base
        .with_user(Some(user))
        .with_canonical_path("/usage")
        .with_meta(PageMeta::private("Usage"));

    Ok(AccountUsageTemplate {
        shared,
        usage,
        project_usage,
        pricing,
        period_cost,
        billing,
        cloud_compute_enabled,
        limits_saved: query.limits_saved.is_some(),
    })
}

#[derive(Deserialize)]
struct UpdateSpendLimitsForm {
    soft_limit_dollars: i64,
    hard_limit_dollars: i64,
}

async fn update_spend_limits_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<UpdateSpendLimitsForm>,
) -> Result<impl IntoResponse> {
    let soft_cents = form.soft_limit_dollars.clamp(1, 100_000) * 100;
    let hard_cents = form.hard_limit_dollars.clamp(1, 100_000) * 100;
    crate::domain::billing::UserBillingAccount::update_spend_limits(
        state.db.as_ref(),
        &user,
        soft_cents,
        hard_cents.max(soft_cents),
    )
    .await?;
    info!(
        user_id = user.id,
        soft_cents, hard_cents, "updated account cloud spend limits"
    );
    Ok(redirect!("/usage?limits_saved=1", &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "usage/_project_detail.html")]
struct AccountUsageProjectDetailPartial {
    detail: crate::domain::usage::ProjectUsageDetail,
    pricing: crate::domain::billing::BillingPricingConfig,
    cloud_compute_enabled: bool,
}

async fn account_usage_project_detail(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<UsagePeriodQuery>,
) -> Result<impl IntoResponse> {
    let (project_res, pricing_res) = tokio::join!(
        Project::find_by_id(state.db.as_ref(), id),
        crate::domain::billing::BillingPricingConfig::load(state.db.as_ref()),
    );
    let project = project_res?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let pricing = pricing_res.unwrap_or_default();
    let (_key, since, until, period_label) =
        crate::domain::usage::usage_period_window(&query.period, Utc::now());
    let detail = crate::domain::usage::UsageBucket::detail_for_project(
        state.db.as_ref(),
        &project,
        since,
        until,
        period_label,
        &pricing,
    )
    .await?;
    let cloud_compute_enabled = crate::infra::capabilities::current().cloud_compute_enabled;
    Ok(AccountUsageProjectDetailPartial {
        detail,
        pricing,
        cloud_compute_enabled,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_project_usage.html")]
struct ProjectUsagePartial {
    project: Project,
    active_env: Environment,
    usage: ProjectUsageSnapshot,
    monthly: crate::domain::usage::UsageSummary,
}

async fn project_usage_partial(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<ProjectQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;

    let environments = Environment::list_for_project(state.db.as_ref(), project.id).await?;
    let active_env = query
        .env
        .and_then(|env_id| environments.iter().find(|e| e.id == env_id).cloned())
        .or_else(|| environments.first().cloned())
        .ok_or_else(|| AppError::NotFound("Project has no environments.".into()))?;

    let services = Service::list_for_environment(state.db.as_ref(), active_env.id).await?;
    let active_tel = services.iter().find(|s| {
        s.is_telemetry_plugin()
            && s.status == crate::domain::value_objects::orchestrator::ServiceStatus::Running
    });
    let telemetry_service_id = active_tel.map(|t| t.id);
    let attached_ids: std::collections::HashSet<PrimaryKey> = active_tel
        .map(|t| t.telemetry_attached_ids().into_iter().collect())
        .unwrap_or_default();
    let (month_since, month_until, month_label) =
        crate::domain::usage::current_month_window(Utc::now());
    let (usage, monthly_res) = tokio::join!(
        project_metrics::collect_project_usage(
            project.id,
            active_env.id,
            &services,
            telemetry_service_id,
            &attached_ids,
        ),
        crate::domain::usage::UsageBucket::summarize_for_project_env(
            state.db.as_ref(),
            project.id,
            active_env.id,
            month_since,
            month_until,
            month_label.clone(),
        ),
    );
    let monthly = monthly_res.unwrap_or_else(|_| crate::domain::usage::UsageSummary {
        period_label: month_label,
        ..Default::default()
    });

    Ok(ProjectUsagePartial {
        project,
        active_env,
        usage,
        monthly,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_service_usage.html")]
struct ServiceUsagePartial {
    project: Project,
    service: Service,
    usage: ServiceUsageRow,
    host_disk: Option<HostDiskStats>,
    monthly: crate::domain::usage::UsageSummary,
}

async fn service_usage_partial(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let active_tel =
        Service::find_active_telemetry_for_environment(state.db.as_ref(), service.environment_id)
            .await
            .ok()
            .flatten();
    let telemetry_service_id = active_tel.as_ref().map(|t| t.id);
    let is_attached = active_tel
        .as_ref()
        .is_some_and(|t| t.telemetry_attached_ids().contains(&service.id));
    let (month_since, month_until, month_label) =
        crate::domain::usage::current_month_window(Utc::now());
    let ((usage, host_disk), monthly_res) = tokio::join!(
        project_metrics::collect_service_usage(&service, telemetry_service_id, is_attached),
        crate::domain::usage::UsageBucket::summarize_for_service(
            state.db.as_ref(),
            service.id,
            month_since,
            month_until,
            month_label.clone(),
        ),
    );
    let monthly = monthly_res.unwrap_or_else(|_| crate::domain::usage::UsageSummary {
        period_label: month_label,
        ..Default::default()
    });
    Ok(ServiceUsagePartial {
        project,
        service,
        usage,
        host_disk,
        monthly,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_service_database.html")]
struct ServiceDatabasePartial {
    project: Project,
    service: Service,
    db: crate::infra::db_viewer::DatabaseView,
    can_write: bool,
    can_dump_import: bool,
    restorable_backups: Vec<crate::infra::backups::ServiceBackup>,
    backup_notice: Option<String>,
    backup_error: Option<String>,
}

fn db_dump_import_supported() -> bool {
    let caps = crate::infra::capabilities::current();
    caps.local_docker_workloads_enabled() || caps.fleet_enabled()
}

async fn load_restorable_database_backups(
    db: &sqlx::PgPool,
    project_id: PrimaryKey,
    service: &Service,
) -> Vec<crate::infra::backups::ServiceBackup> {
    let engine = crate::infra::backups::BackupEngine::detect(service);
    crate::infra::backups::ServiceBackup::list_restorable_for_database(
        db, project_id, service.id, engine, 15,
    )
    .await
    .unwrap_or_default()
}

fn redact_connection_uri_password(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw.trim())
        && parsed.password().is_some()
    {
        let _ = parsed.set_password(Some("••••••••"));
        return parsed.to_string();
    }
    raw.to_string()
}

fn redact_env_values_for_read_only(
    env_vars: &std::collections::BTreeMap<String, String>,
) -> String {
    env_vars
        .keys()
        .map(|k| format!("{k}=••••••••"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Deserialize, Default)]
struct DatabaseBrowseQuery {
    #[serde(default)]
    table: String,
    #[serde(default)]
    page: usize,
}

async fn service_database_partial(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<DatabaseBrowseQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    if crate::infra::db_viewer::DatabaseKind::detect(&service).is_none() {
        return Err(AppError::BadRequest(
            "This service is not a supported database.".into(),
        ));
    }
    let can_write = Project::ensure_user_can_write(state.db.as_ref(), &user, &project)
        .await
        .is_ok();
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;
    let selected = (!query.table.trim().is_empty()).then_some(query.table.as_str());
    let (mut db, restorable_backups) = tokio::join!(
        crate::infra::db_viewer::inspect_database_for_service(
            state.db.as_ref(),
            &project,
            &env,
            &service,
            selected,
            query.page,
        ),
        load_restorable_database_backups(state.db.as_ref(), project.id, &service),
    );
    if !can_write {
        db.connection_internal = redact_connection_uri_password(&db.connection_internal);
    }
    Ok(ServiceDatabasePartial {
        project,
        service,
        db,
        can_write,
        can_dump_import: can_write && db_dump_import_supported(),
        restorable_backups,
        backup_notice: None,
        backup_error: None,
    })
}

#[derive(Deserialize)]
struct DatabaseSqlForm {
    #[serde(default)]
    sql: String,
}

impl Validate for DatabaseSqlForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn run_service_database_query(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<DatabaseSqlForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    if crate::infra::db_viewer::DatabaseKind::detect(&service).is_none() {
        return Err(AppError::BadRequest(
            "This service is not a supported database.".into(),
        ));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;
    let (db, restorable_backups) = tokio::join!(
        crate::infra::db_viewer::run_query_for_service(
            state.db.as_ref(),
            &project,
            &env,
            &service,
            &form.sql,
            false,
            true,
        ),
        load_restorable_database_backups(state.db.as_ref(), project.id, &service),
    );
    Ok(ServiceDatabasePartial {
        project,
        service,
        db,
        can_write: true,
        can_dump_import: db_dump_import_supported(),
        restorable_backups,
        backup_notice: None,
        backup_error: None,
    })
}

#[derive(Deserialize)]
struct DatabaseDumpQuery {
    #[serde(default)]
    format: String,
}

async fn dump_service_database(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<DatabaseDumpQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;
    let gzip = matches!(
        query.format.trim().to_ascii_lowercase().as_str(),
        "gz" | "gzip" | "sql.gz"
    );
    let dump = crate::infra::db_viewer::stream_database_dump_for_service(
        state.db.as_ref(),
        &project,
        &env,
        &service,
        gzip,
    )
    .await?;
    let disposition = format!("attachment; filename=\"{}\"", dump.filename);
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                dump.content_type.to_string(),
            ),
            (axum::http::header::CONTENT_DISPOSITION, disposition),
            (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
        ],
        dump.body,
    ))
}

async fn import_service_database(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    mut multipart: axum::extract::Multipart,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;

    let mut file_bytes: Vec<u8> = Vec::new();
    let mut file_name = String::new();
    let mut pasted_sql = String::new();
    let mut reset_schema = false;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid import upload: {e}")))?
    {
        match field.name() {
            Some("dump_file") => {
                if let Some(name) = field.file_name() {
                    file_name = name.trim().to_string();
                }
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Could not read dump file: {e}")))?;
                if data.len() > crate::infra::db_viewer::MAX_IMPORT_BYTES {
                    return Err(AppError::BadRequest(
                        "Dump file exceeds the 100 MB upload limit.".to_string(),
                    ));
                }
                file_bytes = data.to_vec();
            }
            Some("sql_text") => {
                pasted_sql = field.text().await.unwrap_or_default();
            }
            Some("reset_schema") => {
                let raw = field.text().await.unwrap_or_default();
                reset_schema = matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "on" | "yes"
                );
            }
            _ => {}
        }
    }

    let (payload, label) = if !file_bytes.is_empty() {
        (file_bytes, file_name)
    } else {
        (pasted_sql.into_bytes(), "pasted.sql".to_string())
    };

    let (db, restorable_backups) = tokio::join!(
        crate::infra::db_viewer::import_database_for_service(
            state.db.as_ref(),
            &project,
            &env,
            &service,
            &payload,
            &label,
            reset_schema,
        ),
        load_restorable_database_backups(state.db.as_ref(), project.id, &service),
    );

    Ok(ServiceDatabasePartial {
        project,
        service,
        db,
        can_write: true,
        can_dump_import: db_dump_import_supported(),
        restorable_backups,
        backup_notice: None,
        backup_error: None,
    })
}

async fn backup_service_database(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    if crate::infra::db_viewer::DatabaseKind::detect(&service).is_none() {
        return Err(AppError::BadRequest(
            "This service is not a supported database.".into(),
        ));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;

    let (backup_notice, backup_error) = match state
        .orchestrator
        .trigger_service_backup(&user, project.id, service.id, service.id)
        .await
    {
        Ok(bk) => (
            Some(format!(
                "Snapshot #{} captured ({}).",
                bk.id,
                bk.size_label()
            )),
            None,
        ),
        Err(err) => (None, Some(err.to_string())),
    };

    let (db, restorable_backups) = tokio::join!(
        crate::infra::db_viewer::inspect_database_for_service(
            state.db.as_ref(),
            &project,
            &env,
            &service,
            None,
            0,
        ),
        load_restorable_database_backups(state.db.as_ref(), project.id, &service),
    );

    Ok(ServiceDatabasePartial {
        project,
        service,
        db,
        can_write: true,
        can_dump_import: db_dump_import_supported(),
        restorable_backups,
        backup_notice,
        backup_error,
    })
}

async fn restore_service_database_backup(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backup_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    if crate::infra::db_viewer::DatabaseKind::detect(&service).is_none() {
        return Err(AppError::BadRequest(
            "This service is not a supported database.".into(),
        ));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;

    let (backup_notice, backup_error) = match state
        .orchestrator
        .restore_service_backup(&user, project.id, service.id, backup_id)
        .await
    {
        Ok(msg) => (Some(msg), None),
        Err(err) => (None, Some(err.to_string())),
    };

    let (db, restorable_backups) = tokio::join!(
        crate::infra::db_viewer::inspect_database_for_service(
            state.db.as_ref(),
            &project,
            &env,
            &service,
            None,
            0,
        ),
        load_restorable_database_backups(state.db.as_ref(), project.id, &service),
    );

    Ok(ServiceDatabasePartial {
        project,
        service,
        db,
        can_write: true,
        can_dump_import: db_dump_import_supported(),
        restorable_backups,
        backup_notice,
        backup_error,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_new_environment.html")]
struct NewEnvironmentModal {
    project: Project,
    environments: Vec<Environment>,
}

async fn new_environment_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_can_write(db, &user, &project).await?;
    let environments: Vec<Environment> = Environment::list_for_project(db, project.id)
        .await?
        .into_iter()
        .filter(|e| !e.is_pr_preview())
        .collect();
    Ok(NewEnvironmentModal {
        project,
        environments,
    })
}

#[derive(Deserialize)]
struct CreateEnvironmentForm {
    name: String,
    #[serde(default)]
    base_environment_id: String,
    #[serde(default)]
    blank_secrets: Option<String>,
    #[serde(default)]
    auto_deploy: Option<String>,
}

impl Validate for CreateEnvironmentForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Environment name is required.".into()));
        }
        Ok(())
    }
}

async fn create_environment(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<CreateEnvironmentForm>,
) -> Result<impl IntoResponse> {
    let base_environment_id = form.base_environment_id.trim().parse::<PrimaryKey>().ok();
    let blank_secrets = form.blank_secrets.is_some();
    let env = state
        .orchestrator
        .create_environment_with_options(&user, id, &form.name, base_environment_id, blank_secrets)
        .await?;
    if form.auto_deploy.is_some() && base_environment_id.is_some() {
        let state_clone = state.clone();
        let user_clone = user.clone();
        let env_id = env.id;
        tokio::spawn(async move {
            let _ = state_clone
                .orchestrator
                .deploy_environment(&user_clone, id, env_id)
                .await;
        });
    }
    let url = format!("/projects/{}?env={}", id, env.id);
    Ok(redirect!(&url, &headers))
}

async fn deploy_environment_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((id, env_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .deploy_environment(&user, id, env_id)
        .await?;
    let url = format!("/projects/{id}?env={env_id}");
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_save_template.html")]
struct SaveTemplateModal {
    project: Project,
    environment: Environment,
    suggested_slug: String,
    suggested_author: String,
    exportable_services: Vec<String>,
    skipped_services: Vec<String>,
    categories: &'static [(&'static str, &'static str)],
    logos: &'static [LogoChoice],
}

async fn save_template_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<ProjectQuery>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_can_write(db, &user, &project).await?;
    let envs = Environment::list_for_project(db, project.id).await?;
    let environment = query
        .env
        .and_then(|eid| envs.iter().find(|e| e.id == eid).cloned())
        .or_else(|| envs.into_iter().next())
        .ok_or_else(|| AppError::NotFound("Project has no environments.".into()))?;
    let (exportable_services, skipped_services) =
        Service::exportable_preview_for_environment(db, environment.id).await?;
    let suggested_slug = format!("{}-template", project.slug.as_str());
    let suggested_author = if user.full_name.trim().is_empty() {
        "community".to_string()
    } else {
        user.full_name.trim().to_string()
    };
    Ok(SaveTemplateModal {
        project,
        environment,
        suggested_slug,
        suggested_author,
        exportable_services,
        skipped_services,
        categories: TEMPLATE_CATEGORIES,
        logos: &PROJECT_LOGOS,
    })
}

#[derive(Deserialize)]
struct SaveTemplateForm {
    environment_id: PrimaryKey,
    slug: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    logo: String,
    #[serde(default)]
    author: String,
}

impl Validate for SaveTemplateForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Template name is required.".into()));
        }
        crate::domain::value_objects::slug::Slug::parse(&self.slug)?;
        Ok(())
    }
}

async fn save_project_as_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SaveTemplateForm>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, id).await?;
    Project::ensure_user_can_write(db, &user, &project).await?;
    let env = Environment::find_by_id(db, form.environment_id).await?;
    if env.project_id != project.id {
        return Err(AppError::Forbidden(
            "Environment does not belong to this project.".into(),
        ));
    }

    let services = Service::list_for_environment(db, env.id).await?;
    let plugin_ids: Vec<PrimaryKey> = services
        .iter()
        .filter_map(|s| s.plugin_id)
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let plugins = Plugin::find_by_ids(db, &plugin_ids).await?;
    let plugins_by_id: std::collections::HashMap<PrimaryKey, Plugin> =
        plugins.into_iter().map(|p| (p.id, p)).collect();
    let author = if form.author.trim().is_empty() {
        "community"
    } else {
        form.author.trim()
    };

    let manifest_toml = TemplateManifest::export_from_environment(
        TemplateMetadata {
            slug: form.slug,
            name: form.name,
            version: "1.0.0".to_string(),
            author: author.to_string(),
            description: form.description,
            category: form.category,
            logo: form.logo,
        },
        &services,
        &plugins_by_id,
    )?;

    let caps = crate::infra::capabilities::current();
    let auto_approve =
        user.is_admin() || (!connect::is_relay_enabled() && !caps.cloud_compute_enabled);
    let template = ProjectTemplate::submit(db, &manifest_toml, user.id, auto_approve).await?;
    crate::infra::api::templates::invalidate_registry_cache();
    let url = if template.is_approved() {
        format!("/templates/{}", template.slug)
    } else {
        format!("/templates?submitted={}", template.slug)
    };
    Ok(redirect!(&url, &headers))
}

async fn delete_environment(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((id, env_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .delete_environment(&user, id, env_id)
        .await?;
    let url = format!("/projects/{id}");
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_new_service.html")]
struct NewServiceModal {
    project: Project,
    environment_id: PrimaryKey,
    can_use_local_folder: bool,
}

async fn new_service_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<ProjectQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let envs = Environment::list_for_project(state.db.as_ref(), project.id).await?;
    let environment_id = query
        .env
        .filter(|eid| envs.iter().any(|e| e.id == *eid))
        .or_else(|| envs.first().map(|e| e.id))
        .ok_or_else(|| AppError::NotFound("Environment not found.".into()))?;
    let can_use_local_folder =
        user.is_admin() && crate::infra::capabilities::current().local_docker_workloads_enabled();
    Ok(NewServiceModal {
        project,
        environment_id,
        can_use_local_folder,
    })
}

#[derive(Deserialize, Default)]
struct BrowseDirQuery {
    path: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_folder_browser.html")]
struct FolderBrowserPartial {
    listing: DirListing,
}

async fn browse_dir_partial(
    CurrentUser(user): CurrentUser,
    Query(query): Query<BrowseDirQuery>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() || !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return Err(AppError::Forbidden(
            "Local host folder browsing is only available to self-hosted administrators."
                .to_string(),
        ));
    }
    let path = query.path;
    let listing =
        tokio::task::spawn_blocking(move || source_picker::list_directory(path.as_deref()))
            .await
            .map_err(|e| AppError::Internal(format!("Folder browse task failed: {e}")))??;
    Ok(FolderBrowserPartial { listing })
}

#[derive(Deserialize, Default)]
struct PickFolderQuery {
    start: Option<String>,
}

async fn pick_local_folder(
    CurrentUser(user): CurrentUser,
    Query(query): Query<PickFolderQuery>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() || !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return Err(AppError::Forbidden(
            "Local host folder picking is only available to self-hosted administrators."
                .to_string(),
        ));
    }
    let outcome = source_picker::pick_native_folder(query.start.as_deref()).await;
    Ok(Json(outcome))
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_github_picker.html")]
struct GitHubPickerPartial {
    gh: GitHubReposState,
}

fn allow_host_github_for_user(user: &crate::domain::user::User) -> bool {
    let caps = crate::infra::capabilities::current();
    user.is_admin() && caps.local_docker_workloads_enabled()
}

async fn github_repos_partial(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let gh = source_picker::fetch_github_repos_for_user(
        state.db.as_ref(),
        user.id,
        allow_host_github_for_user(&user),
    )
    .await;
    Ok(GitHubPickerPartial { gh })
}

#[derive(Deserialize)]
struct GitHubTokenForm {
    token: String,
}

async fn github_token_partial(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    axum::Form(form): axum::Form<GitHubTokenForm>,
) -> Result<impl IntoResponse> {
    let allow_host = allow_host_github_for_user(&user);
    match source_picker::connect_user_github_pat(state.db.as_ref(), user.id, &form.token).await {
        Ok(_) => {
            let gh =
                source_picker::fetch_github_repos_for_user(state.db.as_ref(), user.id, allow_host)
                    .await;
            Ok(GitHubPickerPartial { gh })
        }
        Err(err) => {
            let mut gh =
                source_picker::fetch_github_repos_for_user(state.db.as_ref(), user.id, allow_host)
                    .await;
            gh.error = Some(err.to_string());
            Ok(GitHubPickerPartial { gh })
        }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_github_login.html")]
struct GitHubLoginPartial {
    challenge: GitHubLoginChallenge,
}

async fn github_login_partial(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    if !allow_host_github_for_user(&user) {
        return Err(AppError::Forbidden(
            "Host GitHub CLI sign-in is only available to self-hosted node admins.".to_string(),
        ));
    }
    let challenge = source_picker::start_github_device_login(state.db.as_ref().clone()).await?;
    Ok(GitHubLoginPartial { challenge })
}

async fn github_logout_partial(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let allow_host = allow_host_github_for_user(&user);
    source_picker::disconnect_user_github(state.db.as_ref(), user.id, allow_host).await?;
    let gh =
        source_picker::fetch_github_repos_for_user(state.db.as_ref(), user.id, allow_host).await;
    Ok(GitHubPickerPartial { gh })
}

#[derive(Deserialize)]
struct CreateServiceForm {
    environment_id: PrimaryKey,
    name: String,
    source_kind: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    git_repo: String,
    #[serde(default)]
    git_branch: String,
    #[serde(default)]
    start_command: String,
    #[serde(default)]
    internal_port: String,
    #[serde(default)]
    public_domain: String,
    #[serde(default)]
    env_vars: String,
    #[serde(default)]
    build_only: Option<String>,
}

impl Validate for CreateServiceForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Service name is required.".into()));
        }
        ServiceSourceKind::parse(&self.source_kind)?;
        crate::use_cases::orchestrator::validate_start_command(&self.start_command)?;
        Ok(())
    }
}

async fn create_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<CreateServiceForm>,
) -> Result<impl IntoResponse> {
    let source_kind = ServiceSourceKind::parse(&form.source_kind)?;
    let internal_port = form.internal_port.trim().parse::<i32>().unwrap_or(8080);

    let svc = state
        .orchestrator
        .create_service(
            &user,
            id,
            form.environment_id,
            &form.name,
            source_kind,
            &form.image,
            &form.git_repo,
            &form.git_branch,
            &form.start_command,
            internal_port,
            &form.public_domain,
            &form.env_vars,
        )
        .await?;

    if form.build_only.is_some() && svc.supports_build_only() {
        Service::update_build_only(state.db.as_ref(), svc.id, true).await?;
    }

    if source_kind == ServiceSourceKind::Git
        && source_picker::parse_github_owner_repo(&form.git_repo).is_some()
    {
        let webhook_url = resolve_project_webhook_url(state.db.as_ref(), id, &headers).await;
        let allow_host_token =
            !crate::infra::capabilities::current().cloud_compute_enabled || user.is_admin();
        spawn_project_webhook_sync(
            state.db.clone(),
            id,
            user.id,
            webhook_url,
            false,
            allow_host_token,
        );
    }

    if !svc.is_native_builtin_plugin()
        && let Err(err) = state.orchestrator.deploy_service(&user, svc.id).await
    {
        warn!(
            project_id = id,
            service_id = svc.id,
            %err,
            "auto-deploy after service creation failed"
        );
    }

    let url = format!("/projects/{}?env={}", id, form.environment_id);
    Ok(redirect!(&url, &headers))
}

struct FormattedDeployment {
    deployment: Deployment,
    log_lines: Vec<FormattedLogLine>,
    service_name: String,
    builder_label: String,
}

fn infer_builder_label(logs: &str) -> String {
    if logs.contains("Build Machine") || logs.contains("[worker]") {
        "Build Machine".to_string()
    } else if logs.contains("remote build runner")
        || logs.contains("build phase:")
        || logs.contains("cloud build runner")
        || logs.contains("cloud build phase")
        || logs.contains("AWS CodeBuild")
    {
        "Remote Build".to_string()
    } else if logs.contains("GitHub Actions") || logs.contains("[serverless]") {
        "GitHub Cloud".to_string()
    } else if logs.contains("remote Docker/BuildKit") {
        "Remote BuildKit".to_string()
    } else if logs.contains("prebuilt image") {
        "Build Webhook".to_string()
    } else {
        "Local Docker".to_string()
    }
}

fn format_deployments(
    deployments: Vec<Deployment>,
    service_names: &std::collections::HashMap<PrimaryKey, String>,
) -> Vec<FormattedDeployment> {
    deployments
        .into_iter()
        .map(|deployment| {
            let service_name = service_names
                .get(&deployment.service_id)
                .cloned()
                .unwrap_or_default();
            let builder_label = infer_builder_label(&deployment.logs);
            let log_lines = log_format::format_log_lines_with_fallback(
                &deployment.logs,
                Some(deployment.started_at),
            );
            FormattedDeployment {
                deployment,
                log_lines,
                service_name,
                builder_label,
            }
        })
        .collect()
}

const DEPLOYMENTS_PAGE_SIZE: i64 = 5;

async fn load_deployments_for_inspector(
    db: &sqlx::PgPool,
    service: &Service,
    siblings: &[Service],
    page: i64,
) -> Result<(
    crate::infra::pagination::Paginated<FormattedDeployment>,
    bool,
    usize,
)> {
    let page = page.max(1);
    let names: std::collections::HashMap<PrimaryKey, String> =
        siblings.iter().map(|s| (s.id, s.name.clone())).collect();
    let (raw, total, active_count) = if service.is_builds_plugin() {
        // Defense-in-depth: only load deployments for services belonging to this environment.
        let attached: Vec<PrimaryKey> = service
            .builds_attached_ids()
            .into_iter()
            .filter(|id| names.contains_key(id))
            .collect();
        Deployment::list_for_services_page(db, &attached, page, DEPLOYMENTS_PAGE_SIZE).await?
    } else {
        Deployment::list_for_service_page(db, service.id, page, DEPLOYMENTS_PAGE_SIZE).await?
    };
    let has_running_cron = if service.build_only {
        crate::domain::cron_job::CronRun::find_latest_running_for_target_service(db, service.id)
            .await
            .ok()
            .flatten()
            .is_some()
    } else {
        false
    };
    let has_active = active_count > 0 || service.status.is_in_progress() || has_running_cron;
    let paged = crate::infra::pagination::Paginated::new(
        format_deployments(raw, &names),
        total,
        page,
        DEPLOYMENTS_PAGE_SIZE,
    );
    Ok((paged, has_active, active_count))
}

struct TelemetryTargetOption {
    service_id: PrimaryKey,
    name: String,
    public_domain: String,
    is_attached: bool,
}

struct BuildsTargetOption {
    service_id: PrimaryKey,
    name: String,
    git_repo: String,
    webhook_url: String,
    is_attached: bool,
    build_compute_type: String,
}

struct BackupsTargetOption {
    service_id: PrimaryKey,
    name: String,
    engine_label: &'static str,
    is_running: bool,
    is_attached: bool,
    last_backup_size: String,
}

struct FormattedBackup {
    backup: crate::infra::backups::ServiceBackup,
    log_lines: Vec<FormattedLogLine>,
}

struct StatusPathMonitorOption {
    monitor_id: PrimaryKey,
    label: String,
    probe_path: String,
    state_label: &'static str,
    led_class: &'static str,
    latency_label: String,
}

struct StatusTargetOption {
    service_id: PrimaryKey,
    name: String,
    probe_target: String,
    state_label: &'static str,
    led_class: &'static str,
    latency_label: String,
    is_attached: bool,
    paths: Vec<StatusPathMonitorOption>,
}

struct LbBackendView {
    backend: crate::domain::load_balancer::LoadBalancerBackend,
    display_name: String,
    target_summary: String,
    live: crate::infra::load_balancer::BackendLiveStatus,
}

struct CronJobView {
    job: crate::domain::cron_job::CronJob,
    target_summary: String,
}

struct CronRunView {
    run: crate::domain::cron_job::CronRun,
    job_name: String,
    log_lines: Vec<FormattedLogLine>,
}

struct FleetTargetChoice {
    node: crate::domain::fleet::FleetNode,
    assigned: bool,
    status: String,
    public_url: String,
    last_error: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_inspect_service.html")]
struct InspectServiceModal {
    project: Project,
    service: Service,
    update_notice: Option<PluginUpdateNotice>,
    auto_upgrade_policies: &'static [AutoUpgradePolicy],
    telemetry_targets: Vec<TelemetryTargetOption>,
    builds_targets: Vec<BuildsTargetOption>,
    builds_attached: bool,
    builds_managed_automatically: bool,
    builds_has_personal_builder: bool,
    builds_target_platform: String,
    builds_backend_label: String,
    builds_is_aws_codebuild: bool,
    builds_default_compute_label: String,
    builds_allow_high_tier_runner: bool,
    builds_webhook_url: String,
    backups_targets: Vec<BackupsTargetOption>,
    backups_attached: bool,
    backups_engine_label: &'static str,
    backups_backend_label: &'static str,
    backups_schedule_label: &'static str,
    backups_retention: u32,
    backups_list: Vec<FormattedBackup>,
    backups_notice: Option<String>,
    backups_error: Option<String>,
    status_page: Option<crate::domain::status_page::StatusPage>,
    status_page_path: String,
    status_page_share_url: String,
    status_badge_path: String,
    status_badge_html: String,
    status_badge_md: String,
    status_badge_light_path: String,
    status_badge_light_html: String,
    status_badge_light_md: String,
    status_targets: Vec<StatusTargetOption>,
    status_custom_monitors: Vec<crate::domain::status_page::StatusMonitor>,
    status_incidents: Vec<crate::domain::status_page::StatusIncident>,
    status_notice: Option<String>,
    status_error: Option<String>,
    lb_config: Option<crate::domain::load_balancer::LoadBalancerConfig>,
    lb_backends: Vec<LbBackendView>,
    lb_eligible_services: Vec<Service>,
    lb_algorithms: &'static [crate::domain::load_balancer::LbAlgorithm],
    lb_notice: Option<String>,
    lb_error: Option<String>,
    cron_jobs: Vec<CronJobView>,
    cron_runs: Vec<CronRunView>,
    has_running_cron_runs: bool,
    cron_eligible_services: Vec<Service>,
    cron_notice: Option<String>,
    cron_error: Option<String>,
    worm_vault: Option<crate::domain::worm_audit::WormVault>,
    worm_ingest_url: String,
    worm_write_token: String,
    worm_targets: Vec<WormTargetOption>,
    worm_total_count: i64,
    worm_verification: Option<crate::domain::worm_audit::WormChainVerification>,
    worm_curl_snippet: String,
    worm_curl_html: String,
    worm_js_snippet: String,
    worm_js_html: String,
    worm_python_snippet: String,
    worm_python_html: String,
    worm_rust_snippet: String,
    worm_rust_html: String,
    worm_webhook_snippet: String,
    worm_webhook_html: String,
    worm_notice: Option<String>,
    worm_error: Option<String>,
    fleet_choices: Vec<FleetTargetChoice>,
    fleet_notice: Option<String>,
    fleet_error: Option<String>,
    is_admin: bool,
    can_write: bool,
    oob_header: bool,
    local_docker_enabled: bool,
    can_use_local_folder: bool,
    can_manage_fleet: bool,
    deployments: crate::infra::pagination::Paginated<FormattedDeployment>,
    has_active_deployments: bool,
    active_build_count: usize,
    runtime_log_lines: Vec<FormattedLogLine>,
    env_text: String,
    active_links: Vec<ActiveEnvLink>,
    sibling_groups: Vec<SiblingVarGroup>,
    active_tab: &'static str,
    cloudflare: Option<CloudflareConfig>,
    connect_client: Option<ConnectClientConfig>,
    connect_domain: String,
    default_subdomain: String,
    fleet_cname_target: String,
    connect_cname_target: String,
    server_public_ip: String,
    homebody_proxy_port: String,
    has_unverified_domains: bool,
    user_cf_dns_connected: bool,
    service_domains: Vec<crate::domain::service::ServiceDomain>,
    domain_error: Option<String>,
    limits_cloud_mode: bool,
    limits_owner_is_pro: bool,
    limits_max_cpu_label: String,
    limits_max_memory_mb: i32,
    limits_max_pids: i32,
    limits_effective_summary: String,
    limits_error: Option<String>,
}

impl InspectServiceModal {
    fn cname_target_for_domain(&self, dom: &crate::domain::service::ServiceDomain) -> &str {
        if dom.provider == "fleet_custom" {
            self.fleet_cname_target.as_str()
        } else {
            self.connect_cname_target.as_str()
        }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_cron_runs.html")]
struct CronRunsPartial {
    project: Project,
    service: Service,
    cron_runs: Vec<CronRunView>,
    has_running_cron_runs: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_service_deployments.html")]
struct ServiceDeploymentsPartial {
    project: Project,
    service: Service,
    can_write: bool,
    oob_header: bool,
    deployments: crate::infra::pagination::Paginated<FormattedDeployment>,
    has_active_deployments: bool,
    active_build_count: usize,
    runtime_log_lines: Vec<FormattedLogLine>,
}

async fn load_inspect_modal(
    state: &SharedState,
    user: &crate::domain::user::User,
    project: Project,
    service_id: PrimaryKey,
    active_tab: &'static str,
    domain_error: Option<String>,
) -> Result<InspectServiceModal> {
    load_inspect_modal_ext(
        state,
        user,
        project,
        service_id,
        active_tab,
        domain_error,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn load_inspect_modal_ext(
    state: &SharedState,
    user: &crate::domain::user::User,
    project: Project,
    service_id: PrimaryKey,
    active_tab: &'static str,
    domain_error: Option<String>,
    backups_notice: Option<String>,
    backups_error: Option<String>,
) -> Result<InspectServiceModal> {
    Project::ensure_user_can_read(state.db.as_ref(), user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let siblings = Service::list_for_environment(state.db.as_ref(), service.environment_id).await?;
    let active_links = service.active_links(&siblings);
    let sibling_groups = service.sibling_var_groups(&siblings);
    let (deployments, has_active_deployments, active_build_count) =
        load_deployments_for_inspector(state.db.as_ref(), &service, &siblings, 1).await?;
    let db = state.db.as_ref();
    let local_docker_enabled =
        crate::infra::capabilities::current().local_docker_workloads_enabled();
    let can_write = Project::ensure_user_can_write(db, user, &project)
        .await
        .is_ok();
    let fetch_runtime_logs = !service.is_native_builtin_plugin()
        && !service.status.is_in_progress()
        && (local_docker_enabled || active_tab == "logs");
    let (
        runtime_log_lines,
        cloudflare_res,
        connect_client_res,
        service_domains_res,
        update_notice,
        builds_cfg_res,
        builds_target_platform,
    ) = tokio::join!(
        async {
            if !fetch_runtime_logs {
                Vec::new()
            } else {
                state
                    .orchestrator
                    .runtime_logs(user, service.id)
                    .await
                    .ok()
                    .flatten()
                    .map(|raw| log_format::format_log_lines(&raw))
                    .unwrap_or_default()
            }
        },
        cloudflare::load_config(db),
        connect::load_client(db),
        Service::list_domains(db, service.id),
        async {
            match service.plugin_id {
                Some(pid) => Plugin::find_by_id(db, pid)
                    .await
                    .ok()
                    .and_then(|plugin| service.update_notice(&plugin)),
                None => None,
            }
        },
        crate::infra::builds::load_config(db),
        crate::infra::builds::detect_target_platform(),
    );
    let hide_host_infra =
        crate::infra::capabilities::current().cloud_compute_enabled && !user.is_admin();
    let cloudflare = if hide_host_infra {
        None
    } else {
        cloudflare_res.ok().flatten()
    };
    let connect_client = if hide_host_infra {
        None
    } else {
        connect_client_res.ok().flatten()
    };
    let connect_domain = connect::relay_domain();
    let default_subdomain = match &connect_client {
        Some(hc) => hc.default_app_subdomain(service.slug.as_str()),
        None => service.slug.to_string(),
    };
    let mut service_domains = service_domains_res.unwrap_or_default();
    let telemetry_targets: Vec<TelemetryTargetOption> = if service.is_telemetry_plugin() {
        let attached_set: std::collections::HashSet<PrimaryKey> =
            service.telemetry_attached_ids().into_iter().collect();
        siblings
            .iter()
            .filter(|s| s.id != service.id && !s.is_native_builtin_plugin())
            .map(|s| TelemetryTargetOption {
                service_id: s.id,
                name: s.name.clone(),
                public_domain: s.public_domain.clone(),
                is_attached: attached_set.contains(&s.id),
            })
            .collect()
    } else {
        Vec::new()
    };
    let builds_cfg = builds_cfg_res.unwrap_or_default();
    let builds_is_aws_codebuild =
        builds_cfg.backend == crate::infra::builds::BuildsBackend::AwsCodeBuild;
    let builds_backend_label = if builds_is_aws_codebuild && !user.is_admin() {
        "Homebody Cloud Builds".to_string()
    } else {
        builds_cfg.backend.label().to_string()
    };
    let builds_default_compute_label = builds_cfg.aws_compute_short_label().to_string();
    let builds_allow_high_tier_runner =
        user.is_admin() || !crate::infra::capabilities::current().cloud_compute_enabled;
    let builds_base_url = connect_client
        .as_ref()
        .map(|hc| hc.dashboard_url.trim_end_matches('/').to_string())
        .unwrap_or_else(|| origin::resolve(None).trim_end_matches('/').to_string());
    let builds_targets: Vec<BuildsTargetOption> = if service.is_builds_plugin() {
        let attached_set: std::collections::HashSet<PrimaryKey> =
            service.builds_attached_ids().into_iter().collect();
        siblings
            .iter()
            .filter(|s| {
                s.id != service.id
                    && !s.is_native_builtin_plugin()
                    && (s.plugin_id.is_none()
                        || !s.git_repo.trim().is_empty()
                        || attached_set.contains(&s.id))
            })
            .map(|s| BuildsTargetOption {
                service_id: s.id,
                name: s.name.clone(),
                git_repo: s.git_repo.clone(),
                webhook_url: format!("{builds_base_url}/api/webhooks/builds/{}", s.id),
                is_attached: attached_set.contains(&s.id),
                build_compute_type: s.build_compute_type.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let builds_attached = !service.is_native_builtin_plugin()
        && Service::is_service_builds_attached(
            state.db.as_ref(),
            service.environment_id,
            service.id,
        )
        .await
        .unwrap_or(false);
    let builds_managed_automatically =
        !crate::infra::capabilities::current().local_docker_workloads_enabled();
    let builds_has_personal_builder = !service.is_native_builtin_plugin()
        && !service.git_repo.trim().is_empty()
        && crate::infra::build_worker::has_online_worker_for_user(
            state.db.as_ref(),
            project.user_id,
        )
        .await;
    let builds_webhook_url = format!("{builds_base_url}/api/webhooks/builds/{}", service.id);
    let backups_attached = !service.is_native_builtin_plugin()
        && siblings.iter().any(|s| {
            s.is_backups_plugin()
                && s.status == crate::domain::value_objects::orchestrator::ServiceStatus::Running
                && s.backups_attached_ids().contains(&service.id)
        });
    let (backups_cfg_res, raw_backups) = tokio::join!(
        crate::infra::backups::load_config(state.db.as_ref()),
        async {
            if service.is_backups_plugin() {
                crate::infra::backups::ServiceBackup::list_for_environment(
                    state.db.as_ref(),
                    project.id,
                    service.environment_id,
                    30,
                )
                .await
                .unwrap_or_default()
            } else if !service.is_native_builtin_plugin() {
                crate::infra::backups::ServiceBackup::list_for_service(
                    state.db.as_ref(),
                    service.id,
                    10,
                )
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
    );
    let backups_cfg = backups_cfg_res.unwrap_or_default();
    let backups_backend_label = backups_cfg.backend.label();
    let backups_schedule_label = backups_cfg.schedule.label();
    let backups_retention = backups_cfg.retention_count;
    let backups_engine_label = crate::infra::backups::BackupEngine::detect(&service).label();
    let backups_targets: Vec<BackupsTargetOption> = if service.is_backups_plugin() {
        let attached_set: std::collections::HashSet<PrimaryKey> =
            service.backups_attached_ids().into_iter().collect();
        siblings
            .iter()
            .filter(|s| s.id != service.id && !s.is_native_builtin_plugin())
            .map(|s| {
                let last_backup_size = raw_backups
                    .iter()
                    .find(|b| b.service_id == Some(s.id) && b.status == "succeeded")
                    .map(|b| b.size_label())
                    .unwrap_or_default();
                BackupsTargetOption {
                    service_id: s.id,
                    name: s.name.clone(),
                    engine_label: crate::infra::backups::BackupEngine::detect(s).label(),
                    is_running: s.status
                        == crate::domain::value_objects::orchestrator::ServiceStatus::Running,
                    is_attached: attached_set.contains(&s.id),
                    last_backup_size,
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let backups_list: Vec<FormattedBackup> = raw_backups
        .into_iter()
        .map(|backup| {
            let log_lines =
                log_format::format_log_lines_with_fallback(&backup.logs, Some(backup.created_at));
            FormattedBackup { backup, log_lines }
        })
        .collect();
    let (
        status_page,
        status_page_path,
        status_page_share_url,
        status_badge_path,
        status_badge_html,
        status_badge_md,
        status_badge_light_path,
        status_badge_light_html,
        status_badge_light_md,
        status_targets,
        status_custom_monitors,
        status_incidents,
    ) = if service.is_status_page_plugin() {
        let page = crate::domain::status_page::StatusPage::ensure_for_service(
            state.db.as_ref(),
            &service,
            &project,
        )
        .await
        .ok();
        let attached_ids = service.status_page_attached_ids();
        let (monitors_res, incidents_res) = tokio::join!(
            crate::domain::status_page::StatusMonitor::list_for_page(state.db.as_ref(), service.id),
            crate::domain::status_page::StatusIncident::list_for_page(
                state.db.as_ref(),
                service.id,
                10,
            ),
        );
        let mut monitors = monitors_res.unwrap_or_default();
        let incidents = incidents_res.unwrap_or_default();
        let eligible_set: std::collections::HashSet<PrimaryKey> = siblings
            .iter()
            .filter(|s| s.id != service.id && s.is_status_page_eligible())
            .map(|s| s.id)
            .collect();
        let eligible_attached_set: std::collections::HashSet<PrimaryKey> = attached_ids
            .iter()
            .copied()
            .filter(|id| eligible_set.contains(id))
            .collect();
        let existing_target_set: std::collections::HashSet<PrimaryKey> = monitors
            .iter()
            .filter_map(|m| m.target_service_id)
            .collect();
        if existing_target_set != eligible_attached_set {
            let _ = crate::domain::status_page::StatusMonitor::sync_attached_services(
                state.db.as_ref(),
                service.id,
                &siblings,
                &attached_ids,
            )
            .await;
            monitors = crate::domain::status_page::StatusMonitor::list_for_page(
                state.db.as_ref(),
                service.id,
            )
            .await
            .unwrap_or(monitors);
        }
        let targets: Vec<StatusTargetOption> = siblings
            .iter()
            .filter(|s| s.id != service.id && s.is_status_page_eligible())
            .map(|s| {
                let svc_monitors: Vec<&crate::domain::status_page::StatusMonitor> = monitors
                    .iter()
                    .filter(|m| m.target_service_id == Some(s.id))
                    .collect();
                let first_mon = svc_monitors.first().copied();
                let probe_target = if !s.public_domain.is_empty() {
                    s.public_domain.clone()
                } else if !s.local_url.is_empty() {
                    s.local_url.clone()
                } else {
                    format!("container:{}", s.slug)
                };
                let (state_label, led_class) =
                    if svc_monitors.iter().any(|m| m.current_state == "down") {
                        ("Down", "led-failed")
                    } else if svc_monitors.iter().any(|m| m.current_state == "degraded") {
                        ("Degraded", "led-building")
                    } else if let Some(m) = first_mon {
                        (m.state_label(), m.led_class())
                    } else {
                        ("Not monitored", "led-stopped")
                    };
                let paths: Vec<StatusPathMonitorOption> = svc_monitors
                    .iter()
                    .map(|m| StatusPathMonitorOption {
                        monitor_id: m.id,
                        label: m.label.clone(),
                        probe_path: m.probe_path.clone(),
                        state_label: m.state_label(),
                        led_class: m.led_class(),
                        latency_label: m
                            .last_latency_ms
                            .map(|ms| format!("{ms} ms"))
                            .unwrap_or_default(),
                    })
                    .collect();
                StatusTargetOption {
                    service_id: s.id,
                    name: s.name.clone(),
                    probe_target,
                    state_label,
                    led_class,
                    latency_label: first_mon
                        .and_then(|m| m.last_latency_ms)
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_default(),
                    is_attached: eligible_attached_set.contains(&s.id),
                    paths,
                }
            })
            .collect();
        let custom_monitors: Vec<_> = monitors.into_iter().filter(|m| m.is_custom_url()).collect();
        let path = page
            .as_ref()
            .map(|p| format!("/status/{}", p.public_slug))
            .unwrap_or_default();
        let share_url = if path.is_empty() {
            String::new()
        } else if let Some(ref cfg) = connect_client
            && !cfg.dashboard_url.trim().is_empty()
        {
            format!("{}{}", cfg.dashboard_url.trim_end_matches('/'), path)
        } else {
            path.clone()
        };
        let badge_path = page
            .as_ref()
            .map(|p| format!("/status/{}/badge.svg", p.public_slug))
            .unwrap_or_default();
        let badge_light_path = if badge_path.is_empty() {
            String::new()
        } else {
            format!("{badge_path}?theme=light")
        };
        let badge_share_url = if badge_path.is_empty() {
            String::new()
        } else if let Some(ref cfg) = connect_client
            && !cfg.dashboard_url.trim().is_empty()
        {
            format!("{}{}", cfg.dashboard_url.trim_end_matches('/'), badge_path)
        } else {
            badge_path.clone()
        };
        let badge_light_share_url = if badge_share_url.is_empty() {
            String::new()
        } else {
            format!("{badge_share_url}?theme=light")
        };
        let badge_alt_raw = page
            .as_ref()
            .map(|p| p.title.as_str())
            .unwrap_or("Service Status");
        let badge_alt_html = badge_alt_raw
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let badge_alt_md = badge_alt_raw.replace(['[', ']'], "");
        let badge_html = if badge_share_url.is_empty() {
            String::new()
        } else {
            format!(
                r#"<a href="{share_url}" target="_blank" rel="noopener noreferrer"><img src="{badge_share_url}" alt="{badge_alt_html}" /></a>"#
            )
        };
        let badge_md = if badge_share_url.is_empty() {
            String::new()
        } else {
            format!("[![{badge_alt_md}]({badge_share_url})]({share_url})")
        };
        let badge_light_html = if badge_light_share_url.is_empty() {
            String::new()
        } else {
            format!(
                r#"<a href="{share_url}" target="_blank" rel="noopener noreferrer"><img src="{badge_light_share_url}" alt="{badge_alt_html}" /></a>"#
            )
        };
        let badge_light_md = if badge_light_share_url.is_empty() {
            String::new()
        } else {
            format!("[![{badge_alt_md}]({badge_light_share_url})]({share_url})")
        };
        (
            page,
            path,
            share_url,
            badge_path,
            badge_html,
            badge_md,
            badge_light_path,
            badge_light_html,
            badge_light_md,
            targets,
            custom_monitors,
            incidents,
        )
    } else {
        (
            None,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    };
    let (lb_config, lb_backends, lb_eligible_services) = if service.is_load_balancer_plugin() {
        let cfg = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
            state.db.as_ref(),
            service.id,
            project.id,
            service.environment_id,
        )
        .await
        .ok();
        let eligible: Vec<Service> = siblings
            .iter()
            .filter(|s| s.id != service.id && s.is_status_page_eligible())
            .cloned()
            .collect();
        let mut views = Vec::new();
        if let Some(ref c) = cfg {
            let (backends_res, env_res) = tokio::join!(
                crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
                    state.db.as_ref(),
                    c.id,
                ),
                Environment::find_by_id(state.db.as_ref(), service.environment_id),
            );
            let backends = backends_res.unwrap_or_default();
            let env_slug = env_res
                .map(|e| e.slug.to_string())
                .unwrap_or_else(|_| "production".to_string());
            let has_local_backend = backends.iter().any(|b| b.target_service_id.is_some());
            let live_ports = if has_local_backend && !crate::infra::node::is_container_mode() {
                Some(crate::infra::docker::batch_inspect_live_loopback_urls().await)
            } else {
                None
            };
            let svc_map: std::collections::HashMap<PrimaryKey, Service> =
                siblings.iter().map(|s| (s.id, s.clone())).collect();
            for b in backends {
                let live = crate::infra::load_balancer::snapshot_backend_status(
                    &b,
                    &svc_map,
                    project.slug.as_str(),
                    &env_slug,
                    live_ports.as_ref(),
                )
                .await;
                let (display_name, target_summary) = if let Some(tid) = b.target_service_id {
                    let target = svc_map.get(&tid);
                    let name = if !b.label.trim().is_empty() {
                        b.label.clone()
                    } else {
                        target
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| format!("service #{tid}"))
                    };
                    let summary = target
                        .map(|s| {
                            if !s.local_url.is_empty() {
                                s.local_url.clone()
                            } else {
                                format!("{}:{}", s.internal_hostname(), s.internal_port)
                            }
                        })
                        .unwrap_or_else(|| "deleted service".to_string());
                    (name, summary)
                } else {
                    let name = if !b.label.trim().is_empty() {
                        b.label.clone()
                    } else {
                        b.external_url.clone()
                    };
                    (name, b.external_url.clone())
                };
                views.push(LbBackendView {
                    backend: b,
                    display_name,
                    target_summary,
                    live,
                });
            }
        }
        (cfg, views, eligible)
    } else {
        (None, Vec::new(), Vec::new())
    };
    let (cron_jobs, cron_runs, has_running_cron_runs, cron_eligible_services) = if service
        .is_cron_plugin()
    {
        let eligible: Vec<Service> = siblings
            .iter()
            .filter(|s| s.id != service.id && !s.is_native_builtin_plugin())
            .cloned()
            .collect();
        let (jobs_res, runs_res) = tokio::join!(
            crate::domain::cron_job::CronJob::list_for_cron_service(state.db.as_ref(), service.id),
            crate::domain::cron_job::CronRun::list_recent_for_cron_service(
                state.db.as_ref(),
                service.id,
                15,
            ),
        );
        let jobs = jobs_res.unwrap_or_default();
        let runs = runs_res.unwrap_or_default();
        let svc_map: std::collections::HashMap<PrimaryKey, &Service> =
            siblings.iter().map(|s| (s.id, s)).collect();
        let job_name_map: std::collections::HashMap<PrimaryKey, String> =
            jobs.iter().map(|j| (j.id, j.name.clone())).collect();

        let job_views: Vec<CronJobView> = jobs
            .into_iter()
            .map(|job| {
                let target_summary = if job.is_service_command() {
                    let svc_name = job
                        .target_service_id
                        .and_then(|tid| svc_map.get(&tid))
                        .map(|s| s.name.as_str())
                        .unwrap_or("deleted service");
                    let cmd = if !job.command_override.is_empty() {
                        job.command_override.as_str()
                    } else {
                        job.target_service_id
                            .and_then(|tid| svc_map.get(&tid))
                            .map(|s| s.start_command.as_str())
                            .unwrap_or("")
                    };
                    if cmd.is_empty() {
                        format!("run {svc_name} (default command)")
                    } else {
                        format!("run {svc_name}: {cmd}")
                    }
                } else if let Some(tid) = job.target_service_id {
                    let svc_slug = svc_map
                        .get(&tid)
                        .map(|s| s.slug.as_str())
                        .unwrap_or("service");
                    format!("{} {svc_slug}{}", job.http_method, job.http_url)
                } else {
                    format!("{} {}", job.http_method, job.http_url)
                };
                CronJobView {
                    job,
                    target_summary,
                }
            })
            .collect();

        let run_views: Vec<CronRunView> = runs
            .into_iter()
            .map(|run| {
                let job_name = job_name_map
                    .get(&run.job_id)
                    .cloned()
                    .unwrap_or_else(|| format!("Job #{}", run.job_id));
                let log_lines = log_format::format_log_lines(&run.output);
                CronRunView {
                    run,
                    job_name,
                    log_lines,
                }
            })
            .collect();

        let has_running_cron_runs = run_views.iter().any(|r| r.run.status == "running");
        (job_views, run_views, has_running_cron_runs, eligible)
    } else {
        (Vec::new(), Vec::new(), false, Vec::new())
    };

    let (
        worm_vault,
        worm_ingest_url,
        worm_write_token,
        worm_targets,
        worm_total_count,
        worm_curl_snippet,
        worm_js_snippet,
        worm_python_snippet,
        worm_rust_snippet,
        worm_webhook_snippet,
    ) = if service.is_worm_audit_plugin() {
        let env_opt = Environment::find_by_id(state.db.as_ref(), service.environment_id)
            .await
            .ok();
        let vault = if let Some(ref env) = env_opt {
            crate::domain::worm_audit::WormVault::ensure_for_service(
                state.db.as_ref(),
                &service,
                &project,
                env,
            )
            .await
            .ok()
        } else {
            None
        };
        let attached_set: std::collections::HashSet<PrimaryKey> =
            service.worm_audit_attached_ids().into_iter().collect();
        let targets: Vec<WormTargetOption> = siblings
            .iter()
            .filter(|s| s.id != service.id && !s.is_native_builtin_plugin())
            .map(|s| WormTargetOption {
                id: s.id,
                name: s.name.clone(),
                slug: s.slug.to_string(),
                attached: attached_set.contains(&s.id),
                env_wired: s.env_vars.contains_key("WORM_INGEST_URL")
                    && s.env_vars.contains_key("WORM_WRITE_TOKEN"),
            })
            .collect();
        if let Some(ref v) = vault {
            let base = origin::resolve(None);
            let ingest_url = v.ingest_url(&base);
            // Security: never expose plaintext WORM write token to read-only team members.
            let write_token = if can_write {
                v.decrypted_write_token().unwrap_or_default()
            } else {
                String::new()
            };
            let total_count = v.last_sequence;
            let (curl_s, js_s, py_s, rust_s, wh_s) = build_worm_tutorial_snippets(&ingest_url);
            (
                vault,
                ingest_url,
                write_token,
                targets,
                total_count,
                curl_s,
                js_s,
                py_s,
                rust_s,
                wh_s,
            )
        } else {
            (
                None,
                String::new(),
                String::new(),
                targets,
                0,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        }
    } else {
        (
            None,
            String::new(),
            String::new(),
            Vec::new(),
            0,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        )
    };
    let fleet_choices: Vec<FleetTargetChoice> = if service.supports_replicas() && !hide_host_infra {
        let (all_nodes, assigned_targets) = tokio::join!(
            crate::domain::fleet::FleetNode::list_all(state.db.as_ref()),
            crate::domain::fleet::ServiceFleetTarget::list_for_service(
                state.db.as_ref(),
                service.id
            ),
        );
        let assigned_map: std::collections::HashMap<
            PrimaryKey,
            crate::domain::fleet::ServiceFleetTarget,
        > = assigned_targets
            .unwrap_or_default()
            .into_iter()
            .map(|t| (t.fleet_node_id, t))
            .collect();
        all_nodes
            .unwrap_or_default()
            .into_iter()
            .map(|node| {
                let t = assigned_map.get(&node.id);
                FleetTargetChoice {
                    node,
                    assigned: t.is_some(),
                    status: t.map(|x| x.status.clone()).unwrap_or_default(),
                    public_url: t.map(|x| x.public_url.clone()).unwrap_or_default(),
                    last_error: t.map(|x| x.last_error.clone()).unwrap_or_default(),
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let env_text = if can_write {
        service.env_vars_text()
    } else {
        redact_env_values_for_read_only(&service.env_vars)
    };
    let has_manual_domains =
        local_docker_enabled && service_domains.iter().any(|d| d.provider == "manual");
    let (user_cf_dns_connected, server_public_ip) = tokio::join!(
        cloudflare::user_has_dns_token(state.db.as_ref(), user.id),
        async {
            if has_manual_domains {
                crate::infra::domain_verify::detect_public_ipv4()
                    .await
                    .unwrap_or_default()
            } else {
                String::new()
            }
        }
    );
    let homebody_proxy_port = crate::infra::node::host_port();
    let mut fleet_cname_target = crate::infra::edge_tunnel::custom_domain_edge_cname()
        .or_else(|| {
            service_domains
                .iter()
                .find(|d| d.provider == "fleet")
                .or_else(|| service_domains.iter().find(|d| d.provider == "fleet_named"))
                .map(|d| d.hostname.clone())
        })
        .unwrap_or_default();
    if fleet_cname_target.is_empty()
        && !local_docker_enabled
        && service.source_kind != ServiceSourceKind::Plugin
        && (service.status == crate::domain::value_objects::orchestrator::ServiceStatus::Running
            || service_domains.iter().any(|d| d.provider == "fleet_custom"))
    {
        fleet_cname_target =
            crate::infra::fleet::resolve_or_ensure_fleet_cname_target(state.db.as_ref(), &service)
                .await;
        if !fleet_cname_target.is_empty()
            && let Ok(refreshed) = Service::list_domains(state.db.as_ref(), service.id).await
        {
            service_domains = refreshed;
        }
    }
    let connect_cname_target = service_domains
        .iter()
        .find(|d| d.provider == "connect")
        .map(|d| d.hostname.clone())
        .or_else(|| {
            connect_client
                .as_ref()
                .and_then(|hc| cloudflare::hostname_from_url(&hc.dashboard_url))
        })
        .unwrap_or_default();
    let has_unverified_domains = service_domains.iter().any(|d| !d.is_verified());
    let caps = crate::infra::capabilities::current();
    let limits_cloud_mode = caps.cloud_compute_enabled && !user.is_admin();
    let limits_owner_is_pro = if !limits_cloud_mode {
        true
    } else if user.id == project.user_id {
        user.is_pro() || user.is_admin()
    } else {
        crate::domain::user::User::find_by_id(state.db.as_ref(), project.user_id)
            .await
            .map(|o| o.is_pro() || o.is_admin())
            .unwrap_or(false)
    };
    let (limits_max_cpu_mc, limits_max_memory_mb, limits_max_pids) = if limits_cloud_mode {
        let c = caps.cloud_ceilings_for_plan(limits_owner_is_pro);
        (
            c.cpu_limit_millicores
                .unwrap_or(crate::infra::capabilities::FREE_CLOUD_MAX_CPU_MILLICORES),
            c.memory_limit_mb
                .unwrap_or(crate::infra::capabilities::FREE_CLOUD_MAX_MEMORY_MB),
            c.pids_limit
                .unwrap_or(crate::infra::capabilities::FREE_CLOUD_MAX_PIDS_LIMIT),
        )
    } else {
        (
            crate::domain::service::MAX_CPU_MILLICORES,
            crate::domain::service::MAX_MEMORY_LIMIT_MB,
            crate::domain::service::MAX_PIDS_LIMIT,
        )
    };
    let limits_max_cpu_label = if limits_max_cpu_mc % 1000 == 0 {
        (limits_max_cpu_mc / 1000).to_string()
    } else {
        format!("{:.2}", f64::from(limits_max_cpu_mc) / 1000.0)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    };
    let limits_effective_summary = if caps.strict_isolation {
        let eff = caps.effective_limits_for_plan(service.resource_limits(), limits_owner_is_pro);
        let mut parts = Vec::new();
        if let Some(mc) = eff.cpu_limit_millicores {
            let cpu_s = if mc % 1000 == 0 {
                (mc / 1000).to_string()
            } else {
                format!("{:.2}", f64::from(mc) / 1000.0)
                    .trim_end_matches('0')
                    .trim_end_matches('.')
                    .to_string()
            };
            parts.push(format!("{cpu_s} vCPU"));
        }
        if let Some(mb) = eff.memory_limit_mb {
            if mb >= 1024 && mb % 1024 == 0 {
                parts.push(format!("{} GiB RAM", mb / 1024));
            } else {
                parts.push(format!("{mb} MiB RAM"));
            }
        }
        if let Some(p) = eff.pids_limit {
            parts.push(format!("{p} PIDs"));
        }
        if parts.is_empty() {
            "Unlimited".to_string()
        } else {
            parts.join(" · ")
        }
    } else {
        service.resource_limits_summary()
    };
    Ok(InspectServiceModal {
        project,
        service,
        update_notice,
        auto_upgrade_policies: AutoUpgradePolicy::ALL,
        telemetry_targets,
        builds_targets,
        builds_attached,
        builds_managed_automatically,
        builds_has_personal_builder,
        builds_target_platform,
        builds_backend_label,
        builds_is_aws_codebuild,
        builds_default_compute_label,
        builds_allow_high_tier_runner,
        builds_webhook_url,
        backups_targets,
        backups_attached,
        backups_engine_label,
        backups_backend_label,
        backups_schedule_label,
        backups_retention,
        backups_list,
        backups_notice,
        backups_error,
        status_page,
        status_page_path,
        status_page_share_url,
        status_badge_path,
        status_badge_html,
        status_badge_md,
        status_badge_light_path,
        status_badge_light_html,
        status_badge_light_md,
        status_targets,
        status_custom_monitors,
        status_incidents,
        status_notice: None,
        status_error: None,
        lb_config,
        lb_backends,
        lb_eligible_services,
        lb_algorithms: crate::domain::load_balancer::LbAlgorithm::ALL,
        lb_notice: None,
        lb_error: None,
        cron_jobs,
        cron_runs,
        has_running_cron_runs,
        cron_eligible_services,
        cron_notice: None,
        cron_error: None,
        worm_vault,
        worm_ingest_url,
        worm_write_token,
        worm_targets,
        worm_total_count,
        worm_verification: None,
        worm_curl_html: crate::infra::markdown::highlight_code_block("sh", &worm_curl_snippet),
        worm_curl_snippet,
        worm_js_html: crate::infra::markdown::highlight_code_block("ts", &worm_js_snippet),
        worm_js_snippet,
        worm_python_html: crate::infra::markdown::highlight_code_block(
            "python",
            &worm_python_snippet,
        ),
        worm_python_snippet,
        worm_rust_html: crate::infra::markdown::highlight_code_block("rust", &worm_rust_snippet),
        worm_rust_snippet,
        worm_webhook_html: crate::infra::markdown::highlight_code_block(
            "sh",
            &worm_webhook_snippet,
        ),
        worm_webhook_snippet,
        worm_notice: None,
        worm_error: None,
        fleet_choices,
        fleet_notice: None,
        fleet_error: None,
        is_admin: user.is_admin(),
        can_write,
        oob_header: false,
        local_docker_enabled,
        can_use_local_folder: user.is_admin() && local_docker_enabled,
        can_manage_fleet: !hide_host_infra,
        deployments,
        has_active_deployments,
        active_build_count,
        runtime_log_lines,
        env_text,
        active_links,
        sibling_groups,
        active_tab,
        cloudflare,
        connect_client,
        connect_domain,
        default_subdomain,
        fleet_cname_target,
        connect_cname_target,
        server_public_ip,
        homebody_proxy_port,
        has_unverified_domains,
        user_cf_dns_connected,
        service_domains,
        domain_error,
        limits_cloud_mode,
        limits_owner_is_pro,
        limits_max_cpu_label,
        limits_max_memory_mb,
        limits_max_pids,
        limits_effective_summary,
        limits_error: None,
    })
}

async fn inspect_service_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let svc = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if svc.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let default_tab = if svc.is_database_service()
        && svc.status == crate::domain::value_objects::orchestrator::ServiceStatus::Running
    {
        "database"
    } else if svc.is_worm_audit_plugin() {
        "worm-log"
    } else {
        "logs"
    };
    load_inspect_modal(&state, &user, project, service_id, default_tab, None).await
}

#[derive(Deserialize, Default)]
struct DeploymentsPageQuery {
    page: Option<i64>,
}

async fn service_deployments_partial(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<DeploymentsPageQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let siblings_owned;
    let siblings: &[Service] = if service.is_builds_plugin() {
        siblings_owned =
            Service::list_for_environment(state.db.as_ref(), service.environment_id).await?;
        &siblings_owned
    } else {
        std::slice::from_ref(&service)
    };
    let can_write = Project::ensure_user_can_write(state.db.as_ref(), &user, &project)
        .await
        .is_ok();
    let page = query.page.unwrap_or(1).max(1);
    let (deploys_res, runtime_logs) = tokio::join!(
        load_deployments_for_inspector(state.db.as_ref(), &service, siblings, page),
        async {
            if service.is_native_builtin_plugin() || service.status.is_in_progress() {
                None
            } else {
                state
                    .orchestrator
                    .runtime_logs_for_authorized_service(&service)
                    .await
            }
        }
    );
    let (deployments, has_active_deployments, active_build_count) = deploys_res?;
    let runtime_log_lines = runtime_logs
        .map(|raw| log_format::format_log_lines(&raw))
        .unwrap_or_default();
    let panel = ServiceDeploymentsPartial {
        project,
        service,
        can_write,
        oob_header: true,
        deployments,
        has_active_deployments,
        active_build_count,
        runtime_log_lines,
    };
    // Avoid triggering a full #project-canvas reload on every 2s/5s log poll
    // (the canvas already polls independently and updates on user mutations).
    if has_active_deployments || active_build_count > 0 {
        Ok(panel.into_response())
    } else {
        Ok(([("HX-Trigger", "canvasUpdated")], panel).into_response())
    }
}

#[derive(Deserialize, Default)]
struct DeployQuery {
    modal: Option<u8>,
}

async fn deploy_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<DeployQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state.orchestrator.deploy_service(&user, service.id).await?;
    if query.modal == Some(1) {
        let modal = load_inspect_modal(&state, &user, project, service.id, "logs", None).await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        )
            .into_response());
    }
    Ok(refresh!(&headers).into_response())
}

async fn upgrade_service_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<DeployQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state
        .orchestrator
        .upgrade_plugin_service(&user, service.id)
        .await?;
    if query.modal == Some(1) {
        let modal = load_inspect_modal(&state, &user, project, service.id, "logs", None).await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        )
            .into_response());
    }
    Ok(refresh!(&headers).into_response())
}

#[derive(Deserialize)]
struct AutoUpgradeForm {
    auto_upgrade: String,
}

impl Validate for AutoUpgradeForm {
    fn validate(&self) -> Result<()> {
        AutoUpgradePolicy::parse(&self.auto_upgrade)?;
        Ok(())
    }
}

async fn update_service_auto_upgrade(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<AutoUpgradeForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let policy = AutoUpgradePolicy::parse(&form.auto_upgrade)?;
    state
        .orchestrator
        .set_service_auto_upgrade(&user, service.id, policy)
        .await?;
    let modal = load_inspect_modal(&state, &user, project, service.id, "settings", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct ToggleTelemetryForm {
    target_service_id: PrimaryKey,
    #[serde(default)]
    attached: String,
    #[serde(default)]
    return_tab: String,
}

impl Validate for ToggleTelemetryForm {
    fn validate(&self) -> Result<()> {
        if self.target_service_id <= 0 {
            return Err(AppError::BadRequest("Invalid target service.".into()));
        }
        Ok(())
    }
}

async fn toggle_native_plugin_attachment(
    user: crate::domain::user::User,
    state: SharedState,
    project_id: PrimaryKey,
    service_id: PrimaryKey,
    form: ToggleTelemetryForm,
    plugin_kind: &'static str,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let attach = matches!(
        form.attached.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    match plugin_kind {
        "telemetry" => {
            state
                .orchestrator
                .set_telemetry_attachment(
                    &user,
                    project.id,
                    service.environment_id,
                    form.target_service_id,
                    attach,
                )
                .await?;
        }
        "builds" => {
            state
                .orchestrator
                .set_builds_attachment(
                    &user,
                    project.id,
                    service.environment_id,
                    form.target_service_id,
                    attach,
                )
                .await?;
        }
        "backups" => {
            state
                .orchestrator
                .set_backups_attachment(
                    &user,
                    project.id,
                    service.environment_id,
                    form.target_service_id,
                    attach,
                )
                .await?;
        }
        _ => {}
    }
    let tab = if plugin_kind == "telemetry" && form.return_tab == "usage" {
        "usage"
    } else if plugin_kind != "telemetry" && form.return_tab == "settings" {
        "settings"
    } else {
        "logs"
    };
    let modal = load_inspect_modal(&state, &user, project, service.id, tab, None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn toggle_service_telemetry(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ToggleTelemetryForm>,
) -> Result<impl IntoResponse> {
    toggle_native_plugin_attachment(user, state, project_id, service_id, form, "telemetry").await
}

async fn toggle_service_builds(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ToggleTelemetryForm>,
) -> Result<impl IntoResponse> {
    toggle_native_plugin_attachment(user, state, project_id, service_id, form, "builds").await
}

#[derive(Deserialize)]
struct UpdateServiceBuildRunnerForm {
    #[serde(default)]
    target_service_id: PrimaryKey,
    #[serde(default)]
    build_compute_type: String,
    #[serde(default)]
    return_tab: String,
}

impl Validate for UpdateServiceBuildRunnerForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_service_build_runner(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateServiceBuildRunnerForm>,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .update_service_build_runner(
            &user,
            project_id,
            service_id,
            (form.target_service_id > 0).then_some(form.target_service_id),
            &form.build_compute_type,
        )
        .await?;
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    let tab = if form.return_tab.trim() == "settings" {
        "settings"
    } else {
        "overview"
    };
    load_inspect_modal(&state, &user, project, service_id, tab, None).await
}

async fn toggle_service_backups(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ToggleTelemetryForm>,
) -> Result<impl IntoResponse> {
    toggle_native_plugin_attachment(user, state, project_id, service_id, form, "backups").await
}

#[derive(Deserialize, Default)]
struct RunBackupForm {
    #[serde(default)]
    target_service_id: PrimaryKey,
    #[serde(default)]
    return_tab: String,
}

impl Validate for RunBackupForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn run_service_backup_now(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<RunBackupForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let (notice, err) = if form.target_service_id > 0 {
        match state
            .orchestrator
            .trigger_service_backup(&user, project.id, service.id, form.target_service_id)
            .await
        {
            Ok(b) => (Some(b.summary), None),
            Err(e) => (None, Some(e.to_string())),
        }
    } else if service.is_backups_plugin() {
        let ids = service.backups_attached_ids();
        if ids.is_empty() {
            (
                None,
                Some("Attach at least one service before running backups.".to_string()),
            )
        } else {
            let mut ok_count = 0usize;
            let mut first_err: Option<String> = None;
            for tid in ids {
                match state
                    .orchestrator
                    .trigger_service_backup(&user, project.id, service.id, tid)
                    .await
                {
                    Ok(_) => ok_count += 1,
                    Err(e) if first_err.is_none() => first_err = Some(e.to_string()),
                    Err(_) => {}
                }
            }
            if ok_count > 0 && first_err.is_none() {
                (
                    Some(format!(
                        "Captured {ok_count} encrypted snapshot{} successfully.",
                        if ok_count == 1 { "" } else { "s" }
                    )),
                    None,
                )
            } else if ok_count > 0 {
                (Some(format!("Captured {ok_count} snapshot(s).")), first_err)
            } else {
                (None, first_err)
            }
        }
    } else {
        match state
            .orchestrator
            .trigger_service_backup(&user, project.id, service.id, service.id)
            .await
        {
            Ok(b) => (Some(b.summary), None),
            Err(e) => (None, Some(e.to_string())),
        }
    };

    let tab = if form.return_tab == "settings" {
        "settings"
    } else {
        "logs"
    };
    let modal =
        load_inspect_modal_ext(&state, &user, project, service.id, tab, None, notice, err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

#[derive(Deserialize, Default)]
struct BackupActionQuery {
    #[serde(default)]
    tab: String,
}

async fn restore_service_backup_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backup_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    Query(query): Query<BackupActionQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let (notice, err) = match state
        .orchestrator
        .restore_service_backup(&user, project.id, service.id, backup_id)
        .await
    {
        Ok(msg) => (Some(msg), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let tab = if query.tab == "settings" {
        "settings"
    } else {
        "logs"
    };
    let modal =
        load_inspect_modal_ext(&state, &user, project, service.id, tab, None, notice, err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn download_service_backup_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backup_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (filename, bytes) = state
        .orchestrator
        .download_service_backup(&user, project_id, service_id, backup_id)
        .await?;
    let disposition = format!("attachment; filename=\"{filename}\"");
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/octet-stream".to_string(),
            ),
            (axum::http::header::CONTENT_DISPOSITION, disposition),
            (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    ))
}

async fn delete_service_backup_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backup_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    Query(query): Query<BackupActionQuery>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let (notice, err) = match state
        .orchestrator
        .delete_service_backup(&user, project.id, service.id, backup_id)
        .await
    {
        Ok(_) => (Some("Backup snapshot deleted.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let tab = if query.tab == "settings" {
        "settings"
    } else {
        "logs"
    };
    let modal =
        load_inspect_modal_ext(&state, &user, project, service.id, tab, None, notice, err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn load_status_service_for_write(
    state: &SharedState,
    user: &crate::domain::user::User,
    project_id: PrimaryKey,
    service_id: PrimaryKey,
) -> Result<(Project, Service)> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id || !service.is_status_page_plugin() {
        return Err(AppError::NotFound("Status Page plugin not found.".into()));
    }
    let _ = crate::domain::status_page::StatusPage::ensure_for_service(
        state.db.as_ref(),
        &service,
        &project,
    )
    .await?;
    Ok((project, service))
}

async fn render_status_modal(
    state: &SharedState,
    user: &crate::domain::user::User,
    project: Project,
    service_id: PrimaryKey,
    notice: Option<String>,
    err: Option<String>,
    trigger_canvas: bool,
) -> Result<axum::response::Response> {
    let mut modal = load_inspect_modal(state, user, project, service_id, "logs", None).await?;
    modal.status_notice = notice;
    modal.status_error = err;
    if trigger_canvas {
        Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        )
            .into_response())
    } else {
        Ok((
            [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
            modal,
        )
            .into_response())
    }
}

async fn toggle_service_status_page(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ToggleTelemetryForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let attach = matches!(
        form.attached.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    let (notice, err) = match state
        .orchestrator
        .set_status_page_attachment(
            &user,
            project.id,
            service.id,
            form.target_service_id,
            attach,
        )
        .await
    {
        Ok(()) => (
            Some(if attach {
                "Service attached to status page.".to_string()
            } else {
                "Service detached from status page.".to_string()
            }),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, true).await
}

#[derive(Deserialize)]
struct StatusPageSettingsForm {
    public_slug: String,
    title: String,
    #[serde(default)]
    subtitle: String,
    #[serde(default)]
    is_public: String,
    #[serde(default)]
    check_interval_secs: i32,
}

impl Validate for StatusPageSettingsForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_status_page_settings(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<StatusPageSettingsForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let is_public = matches!(
        form.is_public.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    let interval = if form.check_interval_secs <= 0 {
        60
    } else {
        form.check_interval_secs
    };
    let (notice, err) = match crate::domain::status_page::StatusPage::update_settings(
        state.db.as_ref(),
        service.id,
        &form.public_slug,
        &form.title,
        &form.subtitle,
        is_public,
        interval,
    )
    .await
    {
        Ok(page) => (
            Some(format!("Status page saved (/status/{}).", page.public_slug)),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

async fn check_status_page_now(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) =
        match crate::infra::status_monitor::probe_status_page_now(state.db.as_ref(), service.id)
            .await
        {
            Ok(()) => (Some("Completed live uptime probes.".to_string()), None),
            Err(e) => (None, Some(e.to_string())),
        };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct AddCustomMonitorForm {
    label: String,
    probe_url: String,
}

impl Validate for AddCustomMonitorForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn add_status_custom_monitor(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<AddCustomMonitorForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusMonitor::create_custom(
        state.db.as_ref(),
        service.id,
        &form.label,
        &form.probe_url,
    )
    .await
    {
        Ok(mon) => {
            let db_bg = state.db.clone();
            let sid = service.id;
            tokio::spawn(async move {
                let _ =
                    crate::infra::status_monitor::probe_status_page_now(db_bg.as_ref(), sid).await;
            });
            (Some(format!("Added monitor '{}'.", mon.label)), None)
        }
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct UpdateMonitorPathForm {
    probe_path: String,
}

impl Validate for UpdateMonitorPathForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_status_monitor_path(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, monitor_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateMonitorPathForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusMonitor::update_probe_path(
        state.db.as_ref(),
        service.id,
        monitor_id,
        &form.probe_path,
    )
    .await
    {
        Ok(()) => (Some("Probe path updated.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct AddServicePathForm {
    #[serde(default)]
    label: String,
    probe_path: String,
}

impl Validate for AddServicePathForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn add_status_service_path(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, target_service_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<AddServicePathForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let target = Service::find_by_id(state.db.as_ref(), target_service_id).await?;
    if target.project_id != project.id || target.environment_id != service.environment_id {
        return Err(AppError::NotFound("Target service not found.".into()));
    }
    if !service.status_page_attached_ids().contains(&target.id) {
        return Err(AppError::BadRequest(
            "Attach this service before adding extra health paths.".into(),
        ));
    }
    let (notice, err) = match crate::domain::status_page::StatusMonitor::add_service_path(
        state.db.as_ref(),
        service.id,
        &target,
        &form.label,
        &form.probe_path,
    )
    .await
    {
        Ok(mon) => {
            let db_bg = state.db.clone();
            let sid = service.id;
            tokio::spawn(async move {
                let _ =
                    crate::infra::status_monitor::probe_status_page_now(db_bg.as_ref(), sid).await;
            });
            (Some(format!("Added path '{}'.", mon.probe_path)), None)
        }
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

async fn delete_status_service_path(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, monitor_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusMonitor::delete_service_path(
        state.db.as_ref(),
        service.id,
        monitor_id,
    )
    .await
    {
        Ok(()) => (Some("Removed health path.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

async fn delete_status_custom_monitor(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, monitor_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusMonitor::delete_custom(
        state.db.as_ref(),
        service.id,
        monitor_id,
    )
    .await
    {
        Ok(()) => (Some("Removed custom monitor.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct CreateStatusIncidentForm {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    impact: String,
}

impl Validate for CreateStatusIncidentForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn create_status_incident(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<CreateStatusIncidentForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let status = if form.status.trim().is_empty() {
        "investigating"
    } else {
        form.status.as_str()
    };
    let impact = if form.impact.trim().is_empty() {
        "minor"
    } else {
        form.impact.as_str()
    };
    let (notice, err) = match crate::domain::status_page::StatusIncident::create(
        state.db.as_ref(),
        service.id,
        &form.title,
        &form.body,
        status,
        impact,
    )
    .await
    {
        Ok(_) => (Some("Incident posted to status page.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct UpdateStatusIncidentForm {
    status: String,
    #[serde(default)]
    body: Option<String>,
}

impl Validate for UpdateStatusIncidentForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_status_incident(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, incident_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateStatusIncidentForm>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusIncident::update(
        state.db.as_ref(),
        service.id,
        incident_id,
        &form.status,
        form.body.as_deref().filter(|s| !s.trim().is_empty()),
    )
    .await
    {
        Ok(inc) => (
            Some(format!("Incident marked as {}.", inc.status_label())),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

async fn delete_status_incident(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, incident_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service) =
        load_status_service_for_write(&state, &user, project_id, service_id).await?;
    let (notice, err) = match crate::domain::status_page::StatusIncident::delete(
        state.db.as_ref(),
        service.id,
        incident_id,
    )
    .await
    {
        Ok(()) => (Some("Incident deleted.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render_status_modal(&state, &user, project, service.id, notice, err, false).await
}

#[derive(Deserialize)]
struct BuildsWebhookPayload {
    image: String,
    #[serde(default)]
    sha: String,
    #[serde(default)]
    branch: String,
}

/// Signed webhook invoked by serverless build pipelines (e.g. GitHub Actions
/// `homebody-build.yml`) to push a freshly built Docker image directly into a
/// service that has the **Homebody Builds** plugin configured.
async fn homebody_builds_webhook(
    State(state): State<SharedState>,
    Path(service_id): Path<PrimaryKey>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !crate::infra::capabilities::current().projects_enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Homebody Builds webhooks are handled by self-hosted nodes." })),
        );
    }
    if body.len() > MAX_BUILDS_WEBHOOK_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "Builds webhook payload exceeds 64 KiB limit." })),
        );
    }

    let db = state.db.as_ref();
    let service = match Service::find_by_id(db, service_id).await {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Service not found." })),
            );
        }
    };
    let project = match Project::find_by_id(db, service.project_id).await {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Project not found." })),
            );
        }
    };

    let secret = project.decrypted_webhook_secret();
    let sig = headers
        .get("x-homebody-builds-signature")
        .or_else(|| headers.get("x-hub-signature-256"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if secret.is_empty() || !Project::verify_github_signature(&secret, &body, sig) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid Homebody Builds webhook signature." })),
        );
    }

    let builds_attached =
        Service::is_service_builds_attached(db, service.environment_id, service.id)
            .await
            .unwrap_or(false);
    if !builds_attached {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Homebody Builds plugin is not attached to this service.",
                "service_id": service.id,
            })),
        );
    }

    let payload: BuildsWebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    json!({ "error": "Invalid JSON payload; expected {\"image\": \"ghcr.io/...:tag\"}." }),
                ),
            );
        }
    };

    let builds_cfg = crate::infra::builds::load_config(db)
        .await
        .unwrap_or_default();
    let valid_image = match crate::infra::builds::validate_pushed_image_for_service(
        &service,
        &builds_cfg,
        &payload.image,
    ) {
        Ok(img) => img,
        Err(reason) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason })));
        }
    };

    if !payload.branch.trim().is_empty()
        && !service.git_branch.trim().is_empty()
        && payload.branch.trim() != service.git_branch.trim()
    {
        return (
            StatusCode::OK,
            Json(json!({
                "status": "ignored",
                "reason": format!("branch '{}' does not match '{}'", payload.branch.trim(), service.git_branch.trim()),
            })),
        );
    }

    let owner = match crate::domain::user::User::find_by_id(db, project.user_id).await {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Project owner not found." })),
            );
        }
    };

    match state
        .orchestrator
        .deploy_service_with_prebuilt_image(&owner, service.id, valid_image.clone())
        .await
    {
        Ok(dep) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "deploying",
                "deployment_id": dep.id,
                "service_id": service.id,
                "image": valid_image,
                "sha": payload.sha,
            })),
        ),
        Err(err) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn stop_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state.orchestrator.stop_service(&user, service.id).await?;
    Ok(refresh!(&headers))
}

#[derive(Deserialize)]
struct UpdateEnvForm {
    #[serde(default)]
    env_vars: String,
}

impl Validate for UpdateEnvForm {
    fn validate(&self) -> Result<()> {
        Service::parse_env_text(&self.env_vars)?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct RenameServiceForm {
    name: String,
}

impl Validate for RenameServiceForm {
    fn validate(&self) -> Result<()> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Service name must be between 1 and 80 characters.".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct UpdateServerlessForm {
    #[serde(default)]
    serverless: Option<String>,
    #[serde(default)]
    idle_timeout_minutes: Option<i32>,
}

async fn update_service_serverless(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateServerlessForm>,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .update_service_serverless(
            &user,
            project_id,
            service_id,
            form.serverless.is_some(),
            form.idle_timeout_minutes,
        )
        .await?;
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    let modal = load_inspect_modal(&state, &user, project, service_id, "settings", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateBuildOnlyForm {
    #[serde(default)]
    build_only: Option<String>,
}

async fn update_service_build_only(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateBuildOnlyForm>,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .update_service_build_only(&user, project_id, service_id, form.build_only.is_some())
        .await?;
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    let modal = load_inspect_modal(&state, &user, project, service_id, "settings", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateReplicasForm {
    replicas: i32,
}

async fn update_service_replicas(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateReplicasForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    let rolled_out = state
        .orchestrator
        .scale_service_replicas(&user, project.id, service_id, form.replicas)
        .await?;
    let target_tab = if rolled_out.is_some() {
        "logs"
    } else {
        "settings"
    };
    let modal = load_inspect_modal(&state, &user, project, service_id, target_tab, None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateResourceLimitsForm {
    #[serde(default)]
    cpu_cores: String,
    #[serde(default)]
    memory_mb: String,
    #[serde(default)]
    pids_limit: String,
}

async fn update_service_resource_limits(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateResourceLimitsForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    let parsed = crate::domain::service::ServiceLimits::parse_inputs(
        &form.cpu_cores,
        &form.memory_mb,
        &form.pids_limit,
    );
    let outcome = match parsed {
        Ok(limits) => {
            state
                .orchestrator
                .update_service_resource_limits(&user, project.id, service_id, limits)
                .await
        }
        Err(err) => Err(err),
    };
    let (target_tab, limits_error) = match outcome {
        Ok(Some(_)) => ("logs", None),
        Ok(None) => ("settings", None),
        Err(AppError::BadRequest(msg) | AppError::Forbidden(msg)) => ("settings", Some(msg)),
        Err(err) => return Err(err),
    };
    let mut modal =
        load_inspect_modal(&state, &user, project, service_id, target_tab, None).await?;
    modal.limits_error = limits_error;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateLoadBalancerConfigForm {
    algorithm: String,
    health_path: String,
    health_interval_secs: i32,
    unhealthy_threshold: i32,
    #[serde(default)]
    sticky_sessions: Option<String>,
}

async fn update_load_balancer_config_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateLoadBalancerConfigForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .update_load_balancer_config(
            &user,
            project.id,
            service_id,
            crate::use_cases::orchestrator::UpdateLoadBalancerConfigInput {
                algorithm: crate::domain::load_balancer::LbAlgorithm::parse(&form.algorithm),
                health_path: &form.health_path,
                health_interval_secs: form.health_interval_secs,
                unhealthy_threshold: form.unhealthy_threshold,
                sticky_sessions: form.sticky_sessions.is_some(),
            },
        )
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(_) => modal.lb_notice = Some("Load balancer routing settings saved.".to_string()),
        Err(err) => modal.lb_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct AddLoadBalancerBackendForm {
    #[serde(default)]
    target_service_id: String,
    #[serde(default)]
    external_url: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    path_prefix: String,
    #[serde(default = "default_lb_weight")]
    weight: i32,
    #[serde(default)]
    is_backup: Option<String>,
}

fn default_lb_weight() -> i32 {
    100
}

async fn add_load_balancer_backend_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<AddLoadBalancerBackendForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let target_service_id = form
        .target_service_id
        .trim()
        .parse::<PrimaryKey>()
        .ok()
        .filter(|&id| id > 0);
    let res = state
        .orchestrator
        .add_load_balancer_backend(
            &user,
            project.id,
            service_id,
            crate::use_cases::orchestrator::AddLoadBalancerBackendInput {
                target_service_id,
                external_url: &form.external_url,
                label: &form.label,
                region: &form.region,
                path_prefix: if form.path_prefix.trim().is_empty() {
                    "/"
                } else {
                    form.path_prefix.as_str()
                },
                weight: form.weight,
                is_backup: form.is_backup.is_some(),
            },
        )
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(_) => modal.lb_notice = Some("Backend added and live routes updated.".to_string()),
        Err(err) => modal.lb_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct AddCronJobForm {
    #[serde(default)]
    name: String,
    schedule: String,
    #[serde(default)]
    job_kind: String,
    #[serde(default)]
    target_service_id: String,
    #[serde(default)]
    http_target_service_id: String,
    #[serde(default)]
    command_override: String,
    #[serde(default)]
    http_method: String,
    #[serde(default)]
    http_url: String,
    #[serde(default)]
    http_headers: String,
    #[serde(default)]
    http_body: String,
    #[serde(default = "default_cron_timeout")]
    timeout_secs: i32,
}

fn default_cron_timeout() -> i32 {
    300
}

async fn add_cron_job_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<AddCronJobForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let kind = crate::domain::cron_job::normalize_job_kind(&form.job_kind);
    let raw_target = if kind == "http_request" {
        form.http_target_service_id.trim()
    } else {
        form.target_service_id.trim()
    };
    let target_service_id = raw_target.parse::<PrimaryKey>().ok().filter(|&id| id > 0);
    let res = state
        .orchestrator
        .create_cron_job(
            &user,
            project.id,
            service_id,
            crate::use_cases::orchestrator::CreateCronJobRequest {
                name: &form.name,
                schedule: &form.schedule,
                job_kind: kind,
                target_service_id,
                command_override: &form.command_override,
                http_method: &form.http_method,
                http_url: &form.http_url,
                http_headers: &form.http_headers,
                http_body: &form.http_body,
                timeout_secs: form.timeout_secs,
            },
        )
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(job) => {
            modal.cron_notice = Some(format!("Scheduled '{}' ({}).", job.name, job.schedule))
        }
        Err(err) => modal.cron_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn toggle_cron_job_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, job_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .toggle_cron_job(&user, project.id, service_id, job_id)
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(true) => modal.cron_notice = Some("Cron job resumed.".to_string()),
        Ok(false) => modal.cron_notice = Some("Cron job paused.".to_string()),
        Err(err) => modal.cron_error = Some(err.to_string()),
    }
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn cron_runs_partial_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let project = Project::find_by_id(db, project_id).await?;
    Project::ensure_user_can_read(db, &user, &project).await?;
    let service = Service::find_by_id(db, service_id).await?;
    if service.project_id != project.id || !service.is_cron_plugin() {
        return Err(AppError::NotFound(
            "Cron Scheduler service not found.".into(),
        ));
    }
    let (jobs_res, runs_res) = tokio::join!(
        crate::domain::cron_job::CronJob::list_for_cron_service(db, service.id),
        crate::domain::cron_job::CronRun::list_recent_for_cron_service(db, service.id, 15),
    );
    let jobs = jobs_res.unwrap_or_default();
    let runs = runs_res.unwrap_or_default();
    let job_name_map: std::collections::HashMap<PrimaryKey, String> =
        jobs.into_iter().map(|j| (j.id, j.name)).collect();
    let cron_runs: Vec<CronRunView> = runs
        .into_iter()
        .map(|run| {
            let job_name = job_name_map
                .get(&run.job_id)
                .cloned()
                .unwrap_or_else(|| format!("Job #{}", run.job_id));
            let log_lines = log_format::format_log_lines(&run.output);
            CronRunView {
                run,
                job_name,
                log_lines,
            }
        })
        .collect();
    let has_running_cron_runs = cron_runs.iter().any(|r| r.run.status == "running");
    Ok(CronRunsPartial {
        project,
        service,
        cron_runs,
        has_running_cron_runs,
    })
}

async fn run_cron_job_now_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, job_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .start_cron_job_now(&user, project.id, service_id, job_id)
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok((job_name, _run)) => {
            modal.cron_notice = Some(format!(
                "Started '{job_name}'. Live logs are streaming below."
            ));
        }
        Err(err) => modal.cron_error = Some(err.to_string()),
    }
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn delete_cron_job_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, job_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .delete_cron_job(&user, project.id, service_id, job_id)
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(()) => modal.cron_notice = Some("Cron job deleted.".to_string()),
        Err(err) => modal.cron_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateLoadBalancerBackendForm {
    #[serde(default)]
    label: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    path_prefix: String,
    #[serde(default = "default_lb_weight")]
    weight: i32,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    is_backup: Option<String>,
}

async fn update_load_balancer_backend_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backend_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UpdateLoadBalancerBackendForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .update_load_balancer_backend(
            &user,
            project.id,
            service_id,
            backend_id,
            crate::use_cases::orchestrator::UpdateLoadBalancerBackendInput {
                label: &form.label,
                region: &form.region,
                path_prefix: if form.path_prefix.trim().is_empty() {
                    "/"
                } else {
                    form.path_prefix.as_str()
                },
                weight: form.weight,
                enabled: form.enabled.is_some(),
                is_backup: form.is_backup.is_some(),
            },
        )
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(_) => modal.lb_notice = Some("Backend rule updated.".to_string()),
        Err(err) => modal.lb_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn delete_load_balancer_backend_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id, backend_id)): Path<(PrimaryKey, PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .remove_load_balancer_backend(&user, project.id, service_id, backend_id)
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(_) => modal.lb_notice = Some("Backend removed.".to_string()),
        Err(err) => modal.lb_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateFleetTargetsForm {
    #[serde(default)]
    fleet_node_ids: Vec<PrimaryKey>,
}

async fn update_service_fleet_targets(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum_extra::extract::Form(form): axum_extra::extract::Form<UpdateFleetTargetsForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let res = state
        .orchestrator
        .set_service_fleet_targets(&user, project.id, service_id, &form.fleet_node_ids, None)
        .await;
    let mut modal =
        load_inspect_modal(&state, &user, project, service_id, "settings", None).await?;
    match res {
        Ok((_, 0)) => modal.fleet_notice = Some("Regional fleet placement saved.".to_string()),
        Ok((_, n)) => {
            modal.fleet_notice = Some(format!(
                "Regional placement saved and rollout queued to {n} fleet server(s)."
            ))
        }
        Err(err) => modal.fleet_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct ToggleGeoRouterForm {
    enable: String,
}

async fn toggle_load_balancer_geo_router_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<ToggleGeoRouterForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let enable = matches!(form.enable.trim(), "1" | "true" | "on");
    let res = state
        .orchestrator
        .toggle_load_balancer_edge_geo(&user, project.id, service_id, enable)
        .await;
    let mut modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
    match res {
        Ok(Some(pattern)) => {
            modal.lb_notice = Some(format!(
                "$0 Cloudflare Edge Geo-Router deployed on {pattern}."
            ))
        }
        Ok(None) => modal.lb_notice = Some("Cloudflare Edge Geo-Router disabled.".to_string()),
        Err(err) => modal.lb_error = Some(err.to_string()),
    }
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn wake_service_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state
        .orchestrator
        .wake_service(&user, project_id, service_id)
        .await?;

    if headers
        .get("HX-Target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t == "modal" || t == "#modal")
    {
        let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
        let modal = load_inspect_modal(&state, &user, project, service_id, "logs", None).await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        )
            .into_response());
    }
    Ok(refresh!(&headers).into_response())
}

async fn rename_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<RenameServiceForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state
        .orchestrator
        .rename_service(&user, service.id, &form.name)
        .await?;
    let modal = load_inspect_modal(&state, &user, project, service.id, "settings", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateStartCommandForm {
    #[serde(default)]
    start_command: String,
}

impl Validate for UpdateStartCommandForm {
    fn validate(&self) -> Result<()> {
        crate::use_cases::orchestrator::validate_start_command(&self.start_command)?;
        Ok(())
    }
}

async fn update_service_start_command(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateStartCommandForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state
        .orchestrator
        .update_service_start_command(&user, service.id, &form.start_command)
        .await?;
    let modal = load_inspect_modal(&state, &user, project, service.id, "settings", None).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

#[derive(Deserialize)]
struct UpdateSourceForm {
    #[serde(default)]
    image: String,
    #[serde(default)]
    git_repo: String,
    #[serde(default)]
    git_branch: String,
    #[serde(default)]
    internal_port: String,
}

impl Validate for UpdateSourceForm {
    fn validate(&self) -> Result<()> {
        if self.image.trim().is_empty() && self.git_repo.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Provide either a container image or a Git repo URL / local path.".to_string(),
            ));
        }
        Ok(())
    }
}

async fn update_service_source(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateSourceForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let port = form
        .internal_port
        .trim()
        .parse::<i32>()
        .unwrap_or(service.internal_port);
    state
        .orchestrator
        .update_service_source(
            &user,
            service.id,
            &form.image,
            &form.git_repo,
            &form.git_branch,
            port,
        )
        .await?;
    let modal = load_inspect_modal(&state, &user, project, service.id, "settings", None).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn update_service_env(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UpdateEnvForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let redeployed = state
        .orchestrator
        .update_service_env(&user, service.id, &form.env_vars)
        .await?;
    let tab = if redeployed { "logs" } else { "variables" };
    let modal = load_inspect_modal(&state, &user, project, service.id, tab, None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}
#[derive(Deserialize)]
struct LinkEnvForm {
    source_service_id: PrimaryKey,
    #[serde(default)]
    source_key: String,
    #[serde(default)]
    target_key: String,
    #[serde(default)]
    mode: String,
}

impl Validate for LinkEnvForm {
    fn validate(&self) -> Result<()> {
        if self.mode != "all" && self.source_key.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Choose a variable to link.".to_string(),
            ));
        }
        Ok(())
    }
}

async fn link_service_env(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<LinkEnvForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    if form.mode == "all" {
        state
            .orchestrator
            .link_all_primary_from_sibling(&user, service.id, form.source_service_id)
            .await?;
    } else {
        let target = if form.target_key.trim().is_empty() {
            None
        } else {
            Some(form.target_key.as_str())
        };
        state
            .orchestrator
            .link_service_env(
                &user,
                service.id,
                form.source_service_id,
                &form.source_key,
                target,
            )
            .await?;
    }

    let modal = load_inspect_modal(&state, &user, project, service.id, "variables", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize)]
struct UnlinkEnvForm {
    target_key: String,
}

impl Validate for UnlinkEnvForm {
    fn validate(&self) -> Result<()> {
        if self.target_key.trim().is_empty() {
            return Err(AppError::BadRequest("Variable name is required.".into()));
        }
        Ok(())
    }
}

async fn unlink_service_env(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<UnlinkEnvForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    state
        .orchestrator
        .unlink_service_env(&user, service.id, &form.target_key)
        .await?;
    let modal = load_inspect_modal(&state, &user, project, service.id, "variables", None).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn delete_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let env_id = service.environment_id;
    let pid = state.orchestrator.delete_service(&user, service.id).await?;
    let url = format!("/projects/{pid}?env={env_id}");
    Ok(redirect!(&url, &headers))
}

async fn restore_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let env_id = service.environment_id;
    let pid = state
        .orchestrator
        .restore_service(&user, service.id)
        .await?;
    let url = format!("/projects/{pid}?env={env_id}");
    Ok(redirect!(&url, &headers))
}

async fn purge_service(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project_id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let env_id = service.environment_id;
    let pid = state
        .orchestrator
        .purge_service_now(&user, service.id)
        .await?;
    let url = format!("/projects/{pid}?env={env_id}");
    Ok(redirect!(&url, &headers))
}

#[derive(Deserialize)]
struct ConnectCloudflareForm {
    api_token: String,
}

impl Validate for ConnectCloudflareForm {
    fn validate(&self) -> Result<()> {
        if self.api_token.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Cloudflare API token is required.".into(),
            ));
        }
        Ok(())
    }
}

async fn start_service_connect(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to connect Homebody.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let err = match connect::instant_client_connect(state.db.as_ref(), None, None, None).await {
        Ok((_, warn)) => warn,
        Err(e) => Some(e.to_string()),
    };
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn connect_service_cloudflare(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ConnectCloudflareForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to connect Cloudflare.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let err = match cloudflare::connect_with_api_token(state.db.as_ref(), &form.api_token).await {
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn disconnect_service_cloudflare(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to disconnect Cloudflare.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let _ = cloudflare::disconnect_config(state.db.as_ref()).await;
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", None).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

#[derive(Deserialize)]
struct PublishDomainForm {
    #[serde(default)]
    subdomain: String,
}

impl Validate for PublishDomainForm {
    fn validate(&self) -> Result<()> {
        let sub = self.subdomain.trim().trim_matches('.');
        if sub.is_empty() || sub == "@" {
            return Err(AppError::BadRequest(
                "Enter a subdomain (e.g. my-app).".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct PublishCustomDomainForm {
    #[serde(default)]
    subdomain: String,
    zone_id: String,
}

impl Validate for PublishCustomDomainForm {
    fn validate(&self) -> Result<()> {
        if self.zone_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Select one of your Cloudflare domains.".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize, Default)]
struct PublishCloudCustomDomainForm {
    #[serde(default)]
    hostname: String,
}

impl Validate for PublishCloudCustomDomainForm {
    fn validate(&self) -> Result<()> {
        if self.hostname.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Enter a custom domain (e.g. app.yourdomain.com).".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize, Default)]
struct RemoveDomainForm {
    #[serde(default)]
    hostname: String,
}

impl Validate for RemoveDomainForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn publish_custom_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<PublishCustomDomainForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to publish custom domains.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let telemetry_active = Service::is_service_telemetry_attached(
        state.db.as_ref(),
        service.environment_id,
        service.id,
    )
    .await
    .unwrap_or(false);
    let use_app_proxy = service.is_load_balancer_plugin()
        || cloudflare::is_valid_loopback_target(&service.local_url);
    let tunnel_target = if use_app_proxy {
        crate::infra::app_proxy::proxy_target_url()
    } else {
        service.local_url.clone()
    };

    let err = match cloudflare::load_config(state.db.as_ref()).await? {
        None => Some("Connect your Cloudflare account first to add custom domains.".to_string()),
        Some(cf) => match cf.zone_for_id(form.zone_id.trim()) {
            None => Some("Selected Cloudflare domain was not found on your account.".to_string()),
            Some(zone) => match cloudflare::build_hostname(&form.subdomain, &zone.name) {
                Err(e) => Some(e.to_string()),
                Ok(hostname) => {
                    if let Some(owner_id) =
                        Service::find_domain_owner(state.db.as_ref(), &hostname).await?
                        && owner_id != service.id
                    {
                        Some(format!(
                            "Domain '{hostname}' is already attached to another service."
                        ))
                    } else if cloudflare::hostname_from_url(&cf.dashboard_url)
                        .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
                        || connect::load_client(state.db.as_ref())
                            .await?
                            .and_then(|hc| cloudflare::hostname_from_url(&hc.dashboard_url))
                            .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
                    {
                        Some(format!(
                            "Domain '{hostname}' is reserved for the Homebody dashboard."
                        ))
                    } else {
                        match cloudflare::publish_hostname(&cf, &zone.id, &hostname, &tunnel_target)
                            .await
                        {
                            Ok(https_url) => {
                                Service::upsert_domain(
                                    state.db.as_ref(),
                                    service.id,
                                    &hostname,
                                    &https_url,
                                    "cloudflare",
                                    &zone.id,
                                )
                                .await?;
                                if service.is_load_balancer_plugin() {
                                    crate::infra::load_balancer::sync_environment_routes(
                                        state.db.as_ref(),
                                        service.environment_id,
                                    )
                                    .await;
                                } else if use_app_proxy {
                                    let upstreams =
                                        crate::infra::app_proxy::resolve_upstreams_for_service(
                                            state.db.as_ref(),
                                            service.id,
                                            &service.local_url,
                                        )
                                        .await;
                                    crate::infra::app_proxy::register_replica_route(
                                        &https_url,
                                        service.id,
                                        project.id,
                                        service.environment_id,
                                        &upstreams,
                                        telemetry_active,
                                    );
                                }
                                None
                            }
                            Err(e) => Some(e.to_string()),
                        }
                    }
                }
            },
        },
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn publish_direct_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<PublishCloudCustomDomainForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to attach custom domains.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let telemetry_active = Service::is_service_telemetry_attached(
        state.db.as_ref(),
        service.environment_id,
        service.id,
    )
    .await
    .unwrap_or(false);
    let use_app_proxy = service.is_load_balancer_plugin()
        || cloudflare::is_valid_loopback_target(&service.local_url);

    let err = if !use_app_proxy {
        Some("Deploy this service first before attaching a custom domain.".to_string())
    } else if let Some(hostname) = crate::infra::app_proxy::normalize_proxy_hostname(&form.hostname)
    {
        let is_dashboard_conflict = {
            let mut reserved_hosts: Vec<String> = Vec::new();
            if let Ok(Some(hc)) = connect::load_client(state.db.as_ref()).await
                && let Some(h) = cloudflare::hostname_from_url(&hc.dashboard_url)
            {
                reserved_hosts.push(h);
            }
            if let Ok(Some(cf)) = cloudflare::load_config(state.db.as_ref()).await
                && let Some(h) = cloudflare::hostname_from_url(&cf.dashboard_url)
            {
                reserved_hosts.push(h);
            }
            if let Some(cfg_origin) = crate::infra::origin::configured()
                && let Some(h) = cloudflare::hostname_from_url(&cfg_origin)
            {
                reserved_hosts.push(h);
            }
            let wildcard_suffix = hostname.strip_prefix("*.");
            reserved_hosts.iter().any(|r| {
                r.eq_ignore_ascii_case(&hostname)
                    || wildcard_suffix.is_some_and(|parent| {
                        r.to_ascii_lowercase()
                            .strip_suffix(&format!(".{parent}"))
                            .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.'))
                    })
            })
        };
        if let Some(owner_id) = Service::find_domain_owner(state.db.as_ref(), &hostname).await?
            && owner_id != service.id
        {
            Some(format!(
                "Domain '{hostname}' is already attached to another service."
            ))
        } else if is_dashboard_conflict {
            Some(format!(
                "Domain '{hostname}' is reserved for the Homebody dashboard."
            ))
        } else {
            let https_url = format!("https://{hostname}");
            Service::upsert_pending_domain(
                state.db.as_ref(),
                service.id,
                crate::domain::service::PendingDomainInput {
                    hostname: &hostname,
                    url: &https_url,
                    provider: "manual",
                    zone_id: "",
                    verification_token: "",
                    ownership_txt_name: "",
                    ownership_txt_value: "",
                    last_error: "",
                },
            )
            .await?;
            if service.is_load_balancer_plugin() {
                crate::infra::load_balancer::sync_environment_routes(
                    state.db.as_ref(),
                    service.environment_id,
                )
                .await;
            } else {
                let upstreams = crate::infra::app_proxy::resolve_upstreams_for_service(
                    state.db.as_ref(),
                    service.id,
                    &service.local_url,
                )
                .await;
                crate::infra::app_proxy::register_replica_route(
                    &https_url,
                    service.id,
                    project.id,
                    service.environment_id,
                    &upstreams,
                    telemetry_active,
                );
            }
            None
        }
    } else {
        Some(
            "Enter a valid domain name (e.g. app.example.com, *.example.com, or * for catch-all)."
                .to_string(),
        )
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn publish_connect_custom_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<PublishCloudCustomDomainForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to attach custom domains.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let use_app_proxy = service.is_load_balancer_plugin()
        || cloudflare::is_valid_loopback_target(&service.local_url);
    let telemetry_active = Service::is_service_telemetry_attached(
        state.db.as_ref(),
        service.environment_id,
        service.id,
    )
    .await
    .unwrap_or(false);

    let err = if !use_app_proxy {
        Some("Deploy this service first before attaching a custom domain.".to_string())
    } else if let Some(hc) = connect::load_client(state.db.as_ref()).await? {
        match cloudflare::validate_custom_domain_hostname(&form.hostname) {
            Err(e) => Some(e.to_string()),
            Ok(hostname) => {
                if hc.owns_zone_hostname(&hostname) {
                    Some(format!(
                        "Use the Free {} Domain form below for *.{} subdomains.",
                        hc.domain, hc.domain
                    ))
                } else if let Some(owner_id) =
                    Service::find_domain_owner(state.db.as_ref(), &hostname).await?
                    && owner_id != service.id
                {
                    Some(format!(
                        "Domain '{hostname}' is already attached to another service."
                    ))
                } else {
                    let https_url = format!("https://{hostname}");
                    let token = crate::infra::domain_verify::generate_verification_token();
                    let txt_name = crate::infra::domain_verify::ownership_txt_name(&hostname);
                    let txt_value = crate::infra::domain_verify::ownership_txt_value(&token);
                    let dom = Service::upsert_pending_domain(
                        state.db.as_ref(),
                        service.id,
                        crate::domain::service::PendingDomainInput {
                            hostname: &hostname,
                            url: &https_url,
                            provider: "connect_custom",
                            zone_id: "",
                            verification_token: &token,
                            ownership_txt_name: &txt_name,
                            ownership_txt_value: &txt_value,
                            last_error: "",
                        },
                    )
                    .await?;

                    // Register local app_proxy route so incoming traffic from
                    // homebody.cloud's Edge Tunnel forwards cleanly on Host match.
                    if service.is_load_balancer_plugin() {
                        crate::infra::load_balancer::sync_environment_routes(
                            state.db.as_ref(),
                            service.environment_id,
                        )
                        .await;
                    } else {
                        let upstreams = crate::infra::app_proxy::resolve_upstreams_for_service(
                            state.db.as_ref(),
                            service.id,
                            &service.local_url,
                        )
                        .await;
                        crate::infra::app_proxy::register_replica_route(
                            &https_url,
                            service.id,
                            project.id,
                            service.environment_id,
                            &upstreams,
                            telemetry_active,
                        );
                    }

                    let cname_target = Service::list_domains(state.db.as_ref(), service.id)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .find(|d| d.provider == "connect")
                        .map(|d| d.hostname)
                        .or_else(|| cloudflare::hostname_from_url(&hc.dashboard_url))
                        .unwrap_or_default();

                    if cloudflare::user_has_dns_token(state.db.as_ref(), user.id).await
                        && !cname_target.is_empty()
                    {
                        let _ = cloudflare::set_user_cloudflare_custom_domain_records(
                            state.db.as_ref(),
                            user.id,
                            &hostname,
                            &cname_target,
                            Some(&dom.verification_txt_host()),
                            Some(&dom.verification_txt_value()),
                        )
                        .await;
                    }

                    let proxy_target = crate::infra::app_proxy::proxy_target_url();
                    if let Ok(res) = connect::verify_custom_domain_route(
                        state.db.as_ref(),
                        &hostname,
                        &proxy_target,
                        &cname_target,
                        &dom.verification_txt_host(),
                        &dom.verification_txt_value(),
                    )
                    .await
                    {
                        let _ = Service::update_domain_verification(
                            state.db.as_ref(),
                            service.id,
                            &hostname,
                            crate::domain::service::DomainVerificationUpdate {
                                verification_status: &res.status,
                                zone_id: (!res.zone_id.is_empty()).then_some(res.zone_id.as_str()),
                                cf_custom_hostname_id: (!res.cf_custom_hostname_id.is_empty())
                                    .then_some(res.cf_custom_hostname_id.as_str()),
                                ownership_txt_name: None,
                                ownership_txt_value: None,
                                ssl_status: &res.ssl_status,
                                last_error: &res.diagnostic,
                            },
                        )
                        .await;
                    }
                    None
                }
            }
        }
    } else {
        Some(
            "Connect this server to Homebody Cloud first to manage custom domain SSL and tunnels automatically."
                .to_string(),
        )
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn publish_service_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<PublishDomainForm>,
) -> Result<impl IntoResponse> {
    let local_docker = crate::infra::capabilities::current().local_docker_workloads_enabled();
    if local_docker && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to publish domains.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    if !local_docker {
        let err = crate::infra::fleet::publish_custom_fleet_subdomain(
            state.db.as_ref(),
            &service,
            &form.subdomain,
        )
        .await
        .err()
        .map(|e| e.to_string());
        let modal =
            load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        ));
    }

    let allowed_domain = connect::relay_domain();
    let telemetry_active = Service::is_service_telemetry_attached(
        state.db.as_ref(),
        service.environment_id,
        service.id,
    )
    .await
    .unwrap_or(false);
    let use_app_proxy = service.is_load_balancer_plugin()
        || cloudflare::is_valid_loopback_target(&service.local_url);
    let tunnel_target = if use_app_proxy {
        crate::infra::app_proxy::proxy_target_url()
    } else {
        service.local_url.clone()
    };

    let err = if let Some(hc) = connect::load_client(state.db.as_ref()).await? {
        let candidate_host = format!(
            "{}.{}",
            form.subdomain.trim().trim_matches('.').to_ascii_lowercase(),
            hc.domain.to_ascii_lowercase()
        );
        if let Some(owner_id) =
            Service::find_domain_owner(state.db.as_ref(), &candidate_host).await?
            && owner_id != service.id
        {
            Some(format!(
                "Domain '{candidate_host}' is already attached to another service."
            ))
        } else if cloudflare::hostname_from_url(&hc.dashboard_url)
            .is_some_and(|h| h.eq_ignore_ascii_case(&candidate_host))
        {
            Some(format!(
                "Domain '{candidate_host}' is reserved for the Homebody dashboard."
            ))
        } else {
            match connect::publish_app_route(state.db.as_ref(), &form.subdomain, &tunnel_target)
                .await
            {
                Ok(https_url) => {
                    if let Some(hostname) = cloudflare::hostname_from_url(&https_url) {
                        Service::upsert_domain(
                            state.db.as_ref(),
                            service.id,
                            &hostname,
                            &https_url,
                            "connect",
                            "",
                        )
                        .await?;
                    } else {
                        Service::update_public_domain(state.db.as_ref(), service.id, &https_url)
                            .await?;
                    }
                    if service.is_load_balancer_plugin() {
                        crate::infra::load_balancer::sync_environment_routes(
                            state.db.as_ref(),
                            service.environment_id,
                        )
                        .await;
                    } else if use_app_proxy {
                        let upstreams = crate::infra::app_proxy::resolve_upstreams_for_service(
                            state.db.as_ref(),
                            service.id,
                            &service.local_url,
                        )
                        .await;
                        crate::infra::app_proxy::register_replica_route(
                            &https_url,
                            service.id,
                            project.id,
                            service.environment_id,
                            &upstreams,
                            telemetry_active,
                        );
                    }
                    None
                }
                Err(e) => Some(e.to_string()),
            }
        }
    } else {
        Some(format!(
            "Connect {allowed_domain} first to publish a free *.{allowed_domain} domain, or use Custom Domain below."
        ))
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn publish_cloud_custom_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<PublishCloudCustomDomainForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let err = match crate::infra::fleet::publish_custom_fleet_external_domain(
        state.db.as_ref(),
        user.is_admin(),
        &service,
        &form.hostname,
    )
    .await
    {
        Ok(url) => {
            // If the user connected their personal Cloudflare DNS token,
            // auto-configure BOTH the CNAME and ownership TXT records in the
            // same click (DNS-only, zero tunnels) and immediately verify.
            if cloudflare::user_has_dns_token(state.db.as_ref(), user.id).await
                && let Some(host) = cloudflare::hostname_from_url(&url)
                && let Ok(domains) = Service::list_domains(state.db.as_ref(), service.id).await
            {
                let cname_target = match crate::infra::edge_tunnel::custom_domain_edge_cname()
                    .or_else(|| {
                        domains
                            .iter()
                            .find(|d| d.provider == "fleet")
                            .or_else(|| domains.iter().find(|d| d.provider == "fleet_named"))
                            .map(|d| d.hostname.clone())
                    }) {
                    Some(c) => c,
                    None => {
                        crate::infra::fleet::resolve_or_ensure_fleet_cname_target(
                            state.db.as_ref(),
                            &service,
                        )
                        .await
                    }
                };
                if !cname_target.is_empty() {
                    let dom_opt = domains.iter().find(|d| {
                        d.provider == "fleet_custom" && d.hostname.eq_ignore_ascii_case(&host)
                    });
                    let txt_name = dom_opt.map(|d| d.verification_txt_host());
                    let txt_val = dom_opt.map(|d| d.verification_txt_value());
                    if cloudflare::set_user_cloudflare_custom_domain_records(
                        state.db.as_ref(),
                        user.id,
                        &host,
                        &cname_target,
                        txt_name.as_deref(),
                        txt_val.as_deref(),
                    )
                    .await
                    .is_ok()
                    {
                        let _ = crate::infra::fleet::verify_fleet_custom_domain(
                            state.db.as_ref(),
                            &service,
                            &host,
                        )
                        .await;
                    }
                }
            }
            None
        }
        Err(e) => Some(e.to_string()),
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

#[derive(Deserialize, Default)]
struct UserCloudflareTokenForm {
    #[serde(default)]
    api_token: String,
}

async fn connect_user_cloudflare_dns_token(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<UserCloudflareTokenForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let err = cloudflare::save_user_dns_token(state.db.as_ref(), user.id, &form.api_token)
        .await
        .err()
        .map(|e| e.to_string());
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

async fn disconnect_user_cloudflare_dns_token(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let _ = cloudflare::disconnect_user_dns_token(state.db.as_ref(), user.id).await;
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", None).await?;
    Ok((
        [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
        modal,
    ))
}

#[derive(Deserialize, Default)]
struct ApplyCloudflareCnameForm {
    #[serde(default)]
    hostname: String,
}

async fn apply_user_cloudflare_cname(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<ApplyCloudflareCnameForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let domains = Service::list_domains(state.db.as_ref(), service.id).await?;
    let owned = domains
        .iter()
        .find(|d| d.hostname.eq_ignore_ascii_case(&form.hostname));
    let err = match owned {
        None => Some("Custom domain not found on this service.".to_string()),
        Some(dom) if dom.provider == "fleet_custom" => {
            let cname_target =
                match crate::infra::edge_tunnel::custom_domain_edge_cname().or_else(|| {
                    domains
                        .iter()
                        .find(|d| d.provider == "fleet")
                        .or_else(|| domains.iter().find(|d| d.provider == "fleet_named"))
                        .map(|d| d.hostname.clone())
                }) {
                    Some(c) => c,
                    None => {
                        crate::infra::fleet::resolve_or_ensure_fleet_cname_target(
                            state.db.as_ref(),
                            &service,
                        )
                        .await
                    }
                };
            if cname_target.is_empty() {
                Some("Deploy this service first so its CNAME target is ready.".to_string())
            } else {
                let txt_name = dom.verification_txt_host();
                let txt_val = dom.verification_txt_value();
                match cloudflare::set_user_cloudflare_custom_domain_records(
                    state.db.as_ref(),
                    user.id,
                    &dom.hostname,
                    &cname_target,
                    Some(&txt_name),
                    Some(&txt_val),
                )
                .await
                {
                    Ok(()) => {
                        let _ = crate::infra::fleet::verify_fleet_custom_domain(
                            state.db.as_ref(),
                            &service,
                            &dom.hostname,
                        )
                        .await;
                        None
                    }
                    Err(e) => Some(e.to_string()),
                }
            }
        }
        Some(dom) if dom.provider == "connect_custom" => {
            let cname_target = match domains
                .iter()
                .find(|d| d.provider == "connect")
                .map(|d| d.hostname.clone())
            {
                Some(c) => c,
                None => connect::load_client(state.db.as_ref())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|hc| cloudflare::hostname_from_url(&hc.dashboard_url))
                    .unwrap_or_default(),
            };
            if cname_target.is_empty() {
                Some("Connect this server to Homebody Cloud first.".to_string())
            } else {
                let txt_name = dom.verification_txt_host();
                let txt_val = dom.verification_txt_value();
                match cloudflare::set_user_cloudflare_custom_domain_records(
                    state.db.as_ref(),
                    user.id,
                    &dom.hostname,
                    &cname_target,
                    Some(&txt_name),
                    Some(&txt_val),
                )
                .await
                {
                    Ok(()) => {
                        let proxy_target = crate::infra::app_proxy::proxy_target_url();
                        if let Ok(res) = connect::verify_custom_domain_route(
                            state.db.as_ref(),
                            &dom.hostname,
                            &proxy_target,
                            &cname_target,
                            &txt_name,
                            &txt_val,
                        )
                        .await
                        {
                            let _ = Service::update_domain_verification(
                                state.db.as_ref(),
                                service.id,
                                &dom.hostname,
                                crate::domain::service::DomainVerificationUpdate {
                                    verification_status: &res.status,
                                    zone_id: (!res.zone_id.is_empty())
                                        .then_some(res.zone_id.as_str()),
                                    cf_custom_hostname_id: (!res.cf_custom_hostname_id.is_empty())
                                        .then_some(res.cf_custom_hostname_id.as_str()),
                                    ownership_txt_name: None,
                                    ownership_txt_value: None,
                                    ssl_status: &res.ssl_status,
                                    last_error: &res.diagnostic,
                                },
                            )
                            .await;
                        }
                        None
                    }
                    Err(e) => Some(e.to_string()),
                }
            }
        }
        Some(dom) if dom.provider == "manual" => {
            if let Some(ipv4) = crate::infra::domain_verify::detect_public_ipv4().await {
                match cloudflare::set_user_cloudflare_a_record(
                    state.db.as_ref(),
                    user.id,
                    &dom.hostname,
                    &ipv4,
                )
                .await
                {
                    Ok(()) => {
                        let res = crate::infra::domain_verify::verify_manual_domain(
                            &dom.hostname,
                            Some(&ipv4),
                        )
                        .await;
                        let status = if res.verified { "active" } else { "pending" };
                        let ssl_state = if res.verified { "active" } else { "pending" };
                        let _ = Service::update_domain_verification(
                            state.db.as_ref(),
                            service.id,
                            &dom.hostname,
                            crate::domain::service::DomainVerificationUpdate {
                                verification_status: status,
                                zone_id: None,
                                cf_custom_hostname_id: None,
                                ownership_txt_name: None,
                                ownership_txt_value: None,
                                ssl_status: ssl_state,
                                last_error: &res.diagnostic,
                            },
                        )
                        .await;
                        None
                    }
                    Err(e) => Some(e.to_string()),
                }
            } else {
                Some("Could not auto-detect a public IPv4 address for this server.".to_string())
            }
        }
        Some(_) => Some("1-click DNS setup applies only to custom domains.".to_string()),
    };
    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn verify_service_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    axum::Form(form): axum::Form<ApplyCloudflareCnameForm>,
) -> Result<impl IntoResponse> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }
    let clean_host = form.hostname.trim().to_ascii_lowercase();
    let Some(dom) =
        Service::find_service_domain(state.db.as_ref(), service.id, &clean_host).await?
    else {
        let modal = load_inspect_modal(
            &state,
            &user,
            project,
            service.id,
            "networking",
            Some("Custom domain not found on this service.".to_string()),
        )
        .await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        ));
    };

    let err = match dom.provider.as_str() {
        "fleet_custom" => crate::infra::fleet::verify_fleet_custom_domain(
            state.db.as_ref(),
            &service,
            &dom.hostname,
        )
        .await
        .err()
        .map(|e| e.to_string()),
        "connect_custom" => {
            let domains = Service::list_domains(state.db.as_ref(), service.id)
                .await
                .unwrap_or_default();
            let cname_target = match domains
                .iter()
                .find(|d| d.provider == "connect")
                .map(|d| d.hostname.clone())
            {
                Some(c) => c,
                None => connect::load_client(state.db.as_ref())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|hc| cloudflare::hostname_from_url(&hc.dashboard_url))
                    .unwrap_or_default(),
            };
            let proxy_target = crate::infra::app_proxy::proxy_target_url();
            match connect::verify_custom_domain_route(
                state.db.as_ref(),
                &dom.hostname,
                &proxy_target,
                &cname_target,
                &dom.verification_txt_host(),
                &dom.verification_txt_value(),
            )
            .await
            {
                Ok(res) => {
                    let _ = Service::update_domain_verification(
                        state.db.as_ref(),
                        service.id,
                        &dom.hostname,
                        crate::domain::service::DomainVerificationUpdate {
                            verification_status: &res.status,
                            zone_id: (!res.zone_id.is_empty()).then_some(res.zone_id.as_str()),
                            cf_custom_hostname_id: (!res.cf_custom_hostname_id.is_empty())
                                .then_some(res.cf_custom_hostname_id.as_str()),
                            ownership_txt_name: None,
                            ownership_txt_value: None,
                            ssl_status: &res.ssl_status,
                            last_error: &res.diagnostic,
                        },
                    )
                    .await;
                    None
                }
                Err(e) => Some(e.to_string()),
            }
        }
        "manual" => {
            let public_ip = crate::infra::domain_verify::detect_public_ipv4().await;
            let res = crate::infra::domain_verify::verify_manual_domain(
                &dom.hostname,
                public_ip.as_deref(),
            )
            .await;
            let status = if res.verified { "active" } else { "pending" };
            let ssl_state = if res.verified { "active" } else { "pending" };
            let _ = Service::update_domain_verification(
                state.db.as_ref(),
                service.id,
                &dom.hostname,
                crate::domain::service::DomainVerificationUpdate {
                    verification_status: status,
                    zone_id: None,
                    cf_custom_hostname_id: None,
                    ownership_txt_name: None,
                    ownership_txt_value: None,
                    ssl_status: ssl_state,
                    last_error: &res.diagnostic,
                },
            )
            .await;
            None
        }
        _ => None,
    };

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

async fn remove_service_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<RemoveDomainForm>,
) -> Result<impl IntoResponse> {
    let local_docker = crate::infra::capabilities::current().local_docker_workloads_enabled();
    if local_docker && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to remove domains.".into(),
        ));
    }
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    Project::ensure_user_can_write(state.db.as_ref(), &user, &project).await?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id {
        return Err(AppError::NotFound("Service not found.".into()));
    }

    let target_hostname = if !form.hostname.trim().is_empty() {
        crate::infra::app_proxy::normalize_proxy_hostname(&form.hostname)
    } else {
        crate::infra::app_proxy::normalize_proxy_hostname(&service.public_domain)
    };

    if !local_docker {
        let err = if let Some(hostname) = target_hostname {
            crate::infra::fleet::remove_fleet_service_domain(state.db.as_ref(), &service, &hostname)
                .await
                .err()
                .map(|e| e.to_string())
        } else {
            Some("Invalid domain name.".to_string())
        };
        let modal =
            load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
        return Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        ));
    }

    let mut err = None;
    if let Some(hostname) = target_hostname {
        let owned_domains = Service::list_domains(state.db.as_ref(), service.id).await?;
        let owned_row = owned_domains
            .iter()
            .find(|d| d.hostname.eq_ignore_ascii_case(&hostname));
        let owns_target = owned_row.is_some()
            || crate::infra::app_proxy::normalize_proxy_hostname(&service.public_domain)
                .is_some_and(|h| h.eq_ignore_ascii_case(&hostname));
        if !owns_target {
            return Err(AppError::NotFound(
                "Domain not found on this service.".into(),
            ));
        }

        let provider = owned_row.map(|d| d.provider.as_str()).unwrap_or("");
        if provider == "connect_custom" {
            if let Err(e) = connect::remove_custom_domain_route(state.db.as_ref(), &hostname).await
            {
                err = Some(e.to_string());
            }
        } else if provider != "manual" {
            if let Some(hc) = connect::load_client(state.db.as_ref()).await?
                && hc.owns_zone_hostname(&hostname)
            {
                if let Err(e) = connect::remove_app_route(state.db.as_ref(), &hostname).await {
                    err = Some(e.to_string());
                }
            } else if let Some(cf) = cloudflare::load_config(state.db.as_ref()).await?
                && let Err(e) = cloudflare::remove_hostname(&cf, &hostname).await
            {
                err = Some(e.to_string());
            }
        }
        if err.is_none() {
            let full_url = format!("https://{hostname}");
            crate::infra::app_proxy::remove_route(&full_url);
            Service::remove_domain(state.db.as_ref(), service.id, &hostname).await?;
            if service.is_load_balancer_plugin() {
                let remaining = Service::list_domains(state.db.as_ref(), service.id)
                    .await
                    .unwrap_or_default();
                if remaining.is_empty() {
                    let _ =
                        crate::infra::fleet::disable_edge_geo_router(state.db.as_ref(), &service)
                            .await;
                }
                crate::infra::load_balancer::sync_environment_routes(
                    state.db.as_ref(),
                    service.environment_id,
                )
                .await;
            }
        }
    }

    let modal = load_inspect_modal(&state, &user, project, service.id, "networking", err).await?;
    Ok((
        [
            ("HX-Retarget", "#modal"),
            ("HX-Reswap", "innerHTML"),
            ("HX-Trigger", "canvasUpdated"),
        ],
        modal,
    ))
}

struct WormTargetOption {
    id: PrimaryKey,
    name: String,
    slug: String,
    attached: bool,
    env_wired: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "projects/_worm_events.html")]
struct WormEventsPartial {
    project_id: PrimaryKey,
    service_id: PrimaryKey,
    events: Vec<crate::domain::worm_audit::WormEvent>,
    total_count: i64,
    page: i64,
    total_pages: i64,
    has_active_filters: bool,
    export_qs: String,
}

#[derive(Deserialize, Default)]
struct WormSearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    page: Option<i64>,
    #[serde(default)]
    format: String,
}

fn parse_worm_date_bound(raw: &str, end_of_day: bool) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = if end_of_day {
            date.and_hms_micro_opt(23, 59, 59, 999_999)?
        } else {
            date.and_hms_opt(0, 0, 0)?
        };
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    None
}

fn encode_worm_export_qs(q: &WormSearchQuery) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut push = |k: &str, v: &str| {
        let t = v.trim();
        if !t.is_empty() {
            ser.append_pair(k, t);
        }
    };
    push("q", &q.q);
    push("source", &q.source);
    push("severity", &q.severity);
    push("actor", &q.actor);
    push("from", &q.from);
    push("to", &q.to);
    let encoded = ser.finish();
    if encoded.is_empty() {
        String::new()
    } else {
        format!("&{encoded}")
    }
}

fn build_worm_search_filter(
    q: &WormSearchQuery,
    limit: i64,
    offset: i64,
) -> (crate::domain::worm_audit::WormSearchFilter, bool) {
    let from = parse_worm_date_bound(&q.from, false);
    let to = parse_worm_date_bound(&q.to, true);
    let has_active_filters = !q.q.trim().is_empty()
        || !q.source.trim().is_empty()
        || !q.severity.trim().is_empty()
        || !q.actor.trim().is_empty()
        || from.is_some()
        || to.is_some();
    let filter = crate::domain::worm_audit::WormSearchFilter {
        query: q.q.trim().to_string(),
        source: q.source.trim().to_string(),
        severity: q.severity.trim().to_string(),
        actor: q.actor.trim().to_string(),
        from,
        to,
        limit,
        offset,
    };
    (filter, has_active_filters)
}

fn build_worm_tutorial_snippets(ingest_url: &str) -> (String, String, String, String, String) {
    let curl = format!(
        r#"curl -X POST "{ingest_url}" \
  -H "Authorization: Bearer $WORM_WRITE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: inv-9941-paid" \
  -d '{{
    "event": "invoice.paid",
    "actor": "user_42",
    "resource": "inv_9941",
    "severity": "info",
    "metadata": {{ "amount_cents": 4900, "currency": "USD" }}
  }}'"#
    );

    let js = format!(
        r#"await fetch(process.env.WORM_INGEST_URL ?? "{ingest_url}", {{
  method: "POST",
  headers: {{
    "Authorization": `Bearer ${{process.env.WORM_WRITE_TOKEN}}`,
    "Content-Type": "application/json",
    "Idempotency-Key": eventId,
  }},
  body: JSON.stringify({{
    event: "user.role_changed",
    actor: currentUser.id,
    resource: `user:${{targetUser.id}}`,
    severity: "notice",
    metadata: {{ previous_role: "member", new_role: "admin" }},
  }}),
}});"#
    );

    let py = format!(
        r#"import os, requests

requests.post(
    os.environ.get("WORM_INGEST_URL", "{ingest_url}"),
    headers={{
        "Authorization": f"Bearer {{os.environ['WORM_WRITE_TOKEN']}}",
        "Idempotency-Key": event_id,
    }},
    json={{
        "event": "document.signed",
        "actor": user_id,
        "resource": f"doc:{{doc_id}}",
        "severity": "info",
        "metadata": {{"sha256": doc_sha256}},
    }},
    timeout=5,
).raise_for_status()"#
    );

    let rust = format!(
        r#"reqwest::Client::new()
    .post(std::env::var("WORM_INGEST_URL").unwrap_or_else(|_| "{ingest_url}".into()))
    .bearer_auth(std::env::var("WORM_WRITE_TOKEN")?)
    .header("Idempotency-Key", event_id)
    .json(&serde_json::json!({{
        "event": "payout.approved",
        "actor": format!("user:{{user_id}}"),
        "resource": format!("payout:{{payout_id}}"),
        "severity": "notice",
        "metadata": {{ "amount_cents": 12500 }}
    }}))
    .send()
    .await?
    .error_for_status()?;"#
    );

    let webhook = format!(
        r#"# Point any webhook emitter (or forward Stripe/GitHub/Clerk webhooks) here:
curl -X POST "{ingest_url}" \
  -H "X-Worm-Token: $WORM_WRITE_TOKEN" \
  -H "X-Webhook-Event: charge.succeeded" \
  -H "Content-Type: application/json" \
  -d '{{ "id": "evt_1P9x", "type": "charge.succeeded", "amount": 4900 }}'"#
    );

    (curl, js, py, rust, webhook)
}

async fn load_worm_service_and_vault(
    state: &SharedState,
    user: &crate::domain::user::User,
    project_id: PrimaryKey,
    service_id: PrimaryKey,
    require_write: bool,
) -> Result<(Project, Service, crate::domain::worm_audit::WormVault)> {
    let project = Project::find_by_id(state.db.as_ref(), project_id).await?;
    if require_write {
        Project::ensure_user_can_write(state.db.as_ref(), user, &project).await?;
    } else {
        Project::ensure_user_can_read(state.db.as_ref(), user, &project).await?;
    }
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    if service.project_id != project.id || !service.is_worm_audit_plugin() {
        return Err(AppError::NotFound(
            "WORM Audit Log plugin not found.".into(),
        ));
    }
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;
    let vault = crate::domain::worm_audit::WormVault::ensure_for_service(
        state.db.as_ref(),
        &service,
        &project,
        &env,
    )
    .await?;
    Ok((project, service, vault))
}

struct WormModalUpdate {
    active_tab: &'static str,
    notice: Option<String>,
    err: Option<String>,
    verification: Option<crate::domain::worm_audit::WormChainVerification>,
    trigger_canvas: bool,
}

async fn render_worm_modal(
    state: &SharedState,
    user: &crate::domain::user::User,
    project: Project,
    service_id: PrimaryKey,
    update: WormModalUpdate,
) -> Result<axum::response::Response> {
    let mut modal =
        load_inspect_modal(state, user, project, service_id, update.active_tab, None).await?;
    modal.worm_notice = update.notice;
    modal.worm_error = update.err;
    modal.worm_verification = update.verification;
    if update.trigger_canvas {
        Ok((
            [
                ("HX-Retarget", "#modal"),
                ("HX-Reswap", "innerHTML"),
                ("HX-Trigger", "canvasUpdated"),
            ],
            modal,
        )
            .into_response())
    } else {
        Ok((
            [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
            modal,
        )
            .into_response())
    }
}

async fn worm_events_partial(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<WormSearchQuery>,
) -> Result<impl IntoResponse> {
    let (_project, _service, vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, false).await?;
    let per_page: i64 = 25;
    let page = query.page.unwrap_or(1).max(1);
    let offset = (page - 1) * per_page;
    let (filter, has_active_filters) = build_worm_search_filter(&query, per_page, offset);
    let (events, total_count) =
        crate::domain::worm_audit::WormEvent::search(state.db.as_ref(), vault.id, &filter).await?;
    let total_pages = ((total_count + per_page - 1) / per_page).max(1);
    let export_qs = encode_worm_export_qs(&query);

    Ok(WormEventsPartial {
        project_id,
        service_id,
        events,
        total_count,
        page: page.min(total_pages),
        total_pages,
        has_active_filters,
        export_qs,
    })
}

async fn export_worm_events_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    Query(query): Query<WormSearchQuery>,
) -> Result<impl IntoResponse> {
    let (_project, _service, vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, false).await?;
    let (filter, _) =
        build_worm_search_filter(&query, crate::domain::worm_audit::MAX_EXPORT_ROWS, 0);
    let (events, _) =
        crate::domain::worm_audit::WormEvent::search(state.db.as_ref(), vault.id, &filter).await?;
    let date_stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let format = query.format.trim().to_ascii_lowercase();

    match format.as_str() {
        "csv" => {
            let body = crate::domain::worm_audit::render_csv(&vault, &events);
            let filename = format!("worm-{}-{date_stamp}.csv", vault.vault_slug);
            Ok((
                [
                    (CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{filename}\""),
                    ),
                    (CACHE_CONTROL, "no-store".to_string()),
                ],
                body,
            )
                .into_response())
        }
        "bundle" => {
            let verification =
                crate::domain::worm_audit::WormEvent::verify_chain(state.db.as_ref(), &vault)
                    .await?;
            let bundle = crate::domain::worm_audit::render_legal_bundle(
                &vault,
                &events,
                &verification,
                &filter,
            );
            let body = serde_json::to_string_pretty(&bundle)
                .map_err(|e| AppError::Internal(format!("Failed serializing legal bundle: {e}")))?;
            let filename = format!("worm-{}-{date_stamp}-legal-bundle.json", vault.vault_slug);
            Ok((
                [
                    (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{filename}\""),
                    ),
                    (CACHE_CONTROL, "no-store".to_string()),
                ],
                body,
            )
                .into_response())
        }
        _ => {
            let body = crate::domain::worm_audit::render_jsonl(&vault, &events);
            let filename = format!("worm-{}-{date_stamp}.jsonl", vault.vault_slug);
            Ok((
                [
                    (
                        CONTENT_TYPE,
                        "application/x-ndjson; charset=utf-8".to_string(),
                    ),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{filename}\""),
                    ),
                    (CACHE_CONTROL, "no-store".to_string()),
                ],
                body,
            )
                .into_response())
        }
    }
}

async fn verify_worm_chain_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service, vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, false).await?;
    let report =
        crate::domain::worm_audit::WormEvent::verify_chain(state.db.as_ref(), &vault).await?;
    let (notice, err) = if report.verified {
        (
            Some(format!(
                "Chain verified: all {} permanent record(s) intact (tip {}).",
                report.checked_count,
                &report.root_hash[..report.root_hash.len().min(12)]
            )),
            None,
        )
    } else {
        (
            None,
            Some(
                report
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| "Integrity verification failed.".to_string()),
            ),
        )
    };
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-log",
            notice,
            err,
            verification: Some(report),
            trigger_canvas: false,
        },
    )
    .await
}

async fn send_worm_test_event_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service, vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, true).await?;
    let (recorded, _) = crate::domain::worm_audit::WormEvent::append(
        state.db.as_ref(),
        vault.id,
        crate::domain::worm_audit::AppendWormEvent {
            source: "app".to_string(),
            event_type: "audit.test_event".to_string(),
            severity: "notice".to_string(),
            actor: format!("user:{}", user.id),
            resource: vault.vault_slug.clone(),
            service_id: Some(service.id),
            service_name: service.name.clone(),
            idempotency_key: None,
            payload: json!({
                "message": "Test event recorded from Homebody WORM inspector",
                "retention": "permanent",
            }),
        },
    )
    .await?;
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-log",
            notice: Some(format!(
                "Recorded permanent test event #{} (hash {}).",
                recorded.sequence_no,
                recorded.short_hash()
            )),
            err: None,
            verification: None,
            trigger_canvas: false,
        },
    )
    .await
}

async fn toggle_worm_attachment_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<ToggleTelemetryForm>,
) -> Result<impl IntoResponse> {
    let (project, service, _vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, true).await?;
    let attach = matches!(
        form.attached.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    let (notice, err) = match state
        .orchestrator
        .set_worm_audit_attachment(
            &user,
            project.id,
            service.id,
            form.target_service_id,
            attach,
        )
        .await
    {
        Ok(()) => (
            Some(if attach {
                "Service attached to WORM Audit Log.".to_string()
            } else {
                "Service detached from WORM Audit Log.".to_string()
            }),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-tutorial",
            notice,
            err,
            verification: None,
            trigger_canvas: true,
        },
    )
    .await
}

#[derive(Deserialize)]
struct WireWormEnvForm {
    target_service_id: PrimaryKey,
}

impl Validate for WireWormEnvForm {
    fn validate(&self) -> Result<()> {
        if self.target_service_id <= 0 {
            return Err(AppError::BadRequest("Invalid target service.".into()));
        }
        Ok(())
    }
}

async fn wire_worm_env_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<WireWormEnvForm>,
) -> Result<impl IntoResponse> {
    let (project, service, _vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, true).await?;
    let base_origin = origin::resolve(None);
    let (notice, err) = match state
        .orchestrator
        .inject_worm_env_into_service(
            &user,
            project.id,
            service.id,
            form.target_service_id,
            &base_origin,
        )
        .await
    {
        Ok(redeployed) => (
            Some(if redeployed {
                "Injected WORM_INGEST_URL and WORM_WRITE_TOKEN and triggered a rolling redeploy."
                    .to_string()
            } else {
                "Injected WORM_INGEST_URL and WORM_WRITE_TOKEN into service environment variables."
                    .to_string()
            }),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-tutorial",
            notice,
            err,
            verification: None,
            trigger_canvas: true,
        },
    )
    .await
}

#[derive(Deserialize, Default)]
struct WormCaptureSettingsForm {
    #[serde(default)]
    capture_platform_events: String,
    #[serde(default)]
    capture_http_mutations: String,
    #[serde(default)]
    http_path_prefixes: String,
}

impl Validate for WormCaptureSettingsForm {
    fn validate(&self) -> Result<()> {
        if self.http_path_prefixes.chars().count() > 500 {
            return Err(AppError::BadRequest(
                "HTTP path prefixes filter must be 500 characters or fewer.".into(),
            ));
        }
        Ok(())
    }
}

async fn update_worm_settings_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
    ValidatedForm(form): ValidatedForm<WormCaptureSettingsForm>,
) -> Result<impl IntoResponse> {
    let (project, service, _vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, true).await?;
    let capture_platform = matches!(
        form.capture_platform_events
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "on" | "yes"
    );
    let capture_http = matches!(
        form.capture_http_mutations
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "on" | "yes"
    );
    let (notice, err) = match state
        .orchestrator
        .update_worm_capture_settings(
            &user,
            project.id,
            service.id,
            capture_platform,
            capture_http,
            &form.http_path_prefixes,
        )
        .await
    {
        Ok(_) => (
            Some("Updated WORM capture policy and recorded the change in the audit log.".into()),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-policy",
            notice,
            err,
            verification: None,
            trigger_canvas: false,
        },
    )
    .await
}

async fn rotate_worm_token_handler(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((project_id, service_id)): Path<(PrimaryKey, PrimaryKey)>,
) -> Result<impl IntoResponse> {
    let (project, service, _vault) =
        load_worm_service_and_vault(&state, &user, project_id, service_id, true).await?;
    let (notice, err) = match state
        .orchestrator
        .rotate_worm_write_token(&user, project.id, service.id)
        .await
    {
        Ok((vault, _)) => (
            Some(format!(
                "Rotated write-only ingest token (new prefix {}). Existing records remain untouched; re-inject env vars on attached services.",
                vault.write_token_prefix
            )),
            None,
        ),
        Err(e) => (None, Some(e.to_string())),
    };
    render_worm_modal(
        &state,
        &user,
        project,
        service.id,
        WormModalUpdate {
            active_tab: "worm-tutorial",
            notice,
            err,
            verification: None,
            trigger_canvas: false,
        },
    )
    .await
}

fn append_canvas_link(
    link_labels: &mut String,
    linked_slugs: &mut Vec<String>,
    target_slug: &str,
    kind_label: &str,
) {
    if !link_labels.is_empty() {
        link_labels.push(';');
    }
    link_labels.push_str(target_slug);
    link_labels.push(':');
    link_labels.push_str(kind_label);
    if !linked_slugs.iter().any(|s| s == target_slug) {
        linked_slugs.push(target_slug.to_string());
    }
}

fn build_cron_outbound_targets(
    cron_jobs: &[crate::domain::cron_job::CronJob],
    slug_by_id: &std::collections::HashMap<PrimaryKey, String>,
) -> std::collections::HashMap<PrimaryKey, std::collections::BTreeSet<String>> {
    let mut targets: std::collections::HashMap<PrimaryKey, std::collections::BTreeSet<String>> =
        std::collections::HashMap::new();
    for j in cron_jobs {
        if j.enabled
            && let Some(tid) = j.target_service_id
            && tid != j.cron_service_id
            && let Some(target_slug) = slug_by_id.get(&tid)
        {
            targets
                .entry(j.cron_service_id)
                .or_default()
                .insert(target_slug.clone());
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cron_job(
        cron_service_id: PrimaryKey,
        target_service_id: Option<PrimaryKey>,
        enabled: bool,
    ) -> crate::domain::cron_job::CronJob {
        let now = Utc::now();
        crate::domain::cron_job::CronJob {
            id: 1,
            cron_service_id,
            project_id: 1,
            environment_id: 1,
            name: "tick".into(),
            schedule: "*/5 * * * *".into(),
            job_kind: "service_command".into(),
            target_service_id,
            command_override: String::new(),
            http_method: "POST".into(),
            http_url: String::new(),
            http_headers_encrypted: String::new(),
            http_body: String::new(),
            timeout_secs: 60,
            enabled,
            last_run_at: None,
            last_status: String::new(),
            last_duration_ms: 0,
            last_exit_code: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn cron_canvas_links_point_from_scheduler_to_called_targets() {
        let slugs = std::collections::HashMap::from([
            (10, "cron-scheduler".to_string()),
            (20, "worker".to_string()),
            (30, "api".to_string()),
            (40, "disabled-target".to_string()),
        ]);
        let jobs = vec![
            cron_job(10, Some(20), true),
            cron_job(10, Some(30), true),
            cron_job(10, Some(20), true),  // duplicate target
            cron_job(10, Some(40), false), // paused job ignored
            cron_job(10, Some(10), true),  // self-link ignored
            cron_job(10, None, true),      // external URL job has no target card
        ];

        let outbound = build_cron_outbound_targets(&jobs, &slugs);
        let cron_targets = outbound.get(&10).expect("cron scheduler has targets");
        let mut link_labels = String::new();
        let mut linked_slugs = Vec::new();
        for target_slug in cron_targets {
            append_canvas_link(
                &mut link_labels,
                &mut linked_slugs,
                target_slug,
                "cron schedule",
            );
        }

        assert_eq!(link_labels, "api:cron schedule;worker:cron schedule");
        assert_eq!(linked_slugs, vec!["api".to_string(), "worker".to_string()]);
        assert!(!outbound.contains_key(&20));
        assert!(!outbound.contains_key(&30));
    }
}
