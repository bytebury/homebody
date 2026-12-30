use crate::domain::environment::Environment;
use crate::domain::plugin::Plugin;
use crate::domain::project::Project;
use crate::domain::project_template::{
    MAX_TEMPLATE_ENV_VALUE_LEN, ProjectTemplate, RegistryTemplateEntry, TEMPLATE_CATEGORIES,
    TemplateManifest, normalize_template_category,
};
use crate::domain::team::Team;
use crate::domain::user::User;
use crate::domain::value_objects::slug::Slug;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::connect;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const REGISTRY_CACHE_TTL: Duration = Duration::from_secs(60);

type RegistryFeedCacheEntry = Option<(Instant, Bytes)>;

static REGISTRY_FEED_CACHE: LazyLock<Mutex<RegistryFeedCacheEntry>> =
    LazyLock::new(|| Mutex::new(None));

/// Returns whether `template` should be visible to `user`.
/// - Unapproved templates are visible only to cloud hub admins, local host admins,
///   or the original submitter.
/// - Locally created self-hosted templates (`!is_relay_enabled() && submitted_by_user_id.is_some()`)
///   stay private to signed-in local admins and their submitters.
pub(crate) fn is_visible_to_user(template: &ProjectTemplate, user: Option<&User>) -> bool {
    let is_private_local = !connect::is_relay_enabled() && template.submitted_by_user_id.is_some();
    if template.is_approved() && !is_private_local {
        return true;
    }
    let Some(u) = user else {
        return false;
    };
    crate::infra::api::ensure_cloud_hub_admin(u).is_ok()
        || crate::infra::api::ensure_local_host_admin(u).is_ok()
        || template.submitted_by_user_id == Some(u.id)
}

pub fn invalidate_registry_cache() {
    let mut guard = REGISTRY_FEED_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/templates/registry", get(registry_feed))
        .route("/templates", get(list_templates).post(submit_template))
        .route("/templates/sync", post(sync_templates))
        .route("/templates/new", get(new_template_modal))
        .route(
            "/templates/{slug}",
            get(show_template).delete(delete_template),
        )
        .route(
            "/templates/{slug}/manifest.toml",
            get(download_template_toml),
        )
        .route(
            "/templates/{slug}/edit",
            get(edit_template_modal).post(update_template),
        )
        .route("/templates/{slug}/use", post(use_template))
        .route("/templates/{slug}/apply", post(apply_template))
        .route("/templates/{slug}/approve", post(approve_template))
        .route("/templates/{slug}/reject", post(reject_template))
}

#[derive(Serialize)]
struct TemplateRegistryFeedBody {
    templates: Vec<RegistryTemplateEntry>,
}

/// Public read-only registry feed served by `homebody.cloud` so self-hosted
/// Homebody instances can pull official and approved community templates.
/// Only exposed when running as the hosted hub (`connect::is_relay_enabled()`).
async fn registry_feed(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() {
        return Err(AppError::NotFound(
            "Registry feed is only hosted on homebody.cloud.".into(),
        ));
    }
    {
        let guard = REGISTRY_FEED_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((ts, bytes)) = guard.as_ref()
            && ts.elapsed() < REGISTRY_CACHE_TTL
        {
            return Ok((
                [
                    (CONTENT_TYPE, "application/json"),
                    (CACHE_CONTROL, "public, max-age=60"),
                ],
                bytes.clone(),
            ));
        }
    }

    let templates: Vec<RegistryTemplateEntry> = ProjectTemplate::list_approved(state.db.as_ref())
        .await?
        .into_iter()
        .map(|t| t.to_registry_entry())
        .collect();
    let bytes = Bytes::from(
        serde_json::to_vec(&TemplateRegistryFeedBody { templates })
            .map_err(|e| AppError::Internal(format!("Failed serializing template feed: {e}")))?,
    );

    {
        let mut guard = REGISTRY_FEED_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now(), bytes.clone()));
    }

    Ok((
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "public, max-age=60"),
        ],
        bytes,
    ))
}

#[derive(Deserialize, Default)]
struct TemplateFilterQuery {
    category: Option<String>,
    q: Option<String>,
    synced: Option<u8>,
    count: Option<usize>,
    approved: Option<String>,
    rejected: Option<String>,
    submitted: Option<String>,
    applied: Option<usize>,
}

struct PendingTemplateView {
    template: ProjectTemplate,
    warnings: Vec<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "templates/index.html")]
struct TemplatesIndexTemplate {
    shared: SharedContext,
    templates: Vec<ProjectTemplate>,
    pending_templates: Vec<PendingTemplateView>,
    active_category: String,
    search_query: String,
    categories: &'static [(&'static str, &'static str)],
    notice: Option<String>,
    can_submit: bool,
}

async fn list_templates(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<TemplateFilterQuery>,
) -> Result<impl IntoResponse> {
    let is_hub_admin = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());
    let can_submit = user.as_ref().is_some_and(|u| {
        if connect::is_relay_enabled() {
            true
        } else {
            u.is_admin()
        }
    });

    let (approved_res, pending_res, shared_base) = tokio::join!(
        ProjectTemplate::list_approved(state.db.as_ref()),
        async {
            if is_hub_admin {
                ProjectTemplate::list_pending(state.db.as_ref()).await
            } else {
                Ok(Vec::new())
            }
        },
        SharedContext::new(&state),
    );
    let mut templates = approved_res?;
    templates.retain(|t| is_visible_to_user(t, user.as_ref()));
    let pending_raw = pending_res?;

    let pending_templates: Vec<PendingTemplateView> = if !pending_raw.is_empty() {
        let known_plugins: HashSet<String> = Plugin::list_enabled(state.db.as_ref())
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.is_approved())
            .map(|p| p.slug.to_string())
            .collect();
        pending_raw
            .into_iter()
            .map(|template| {
                let warnings = template
                    .parsed_manifest()
                    .map(|m| m.audit_warnings(&known_plugins))
                    .unwrap_or_else(|e| vec![e.to_string()]);
                PendingTemplateView { template, warnings }
            })
            .collect()
    } else {
        Vec::new()
    };

    let active_category = query
        .category
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !active_category.is_empty()
        && TEMPLATE_CATEGORIES
            .iter()
            .any(|(slug, _)| *slug == active_category)
    {
        let normalized = normalize_template_category(&active_category);
        templates.retain(|t| t.category == normalized);
    }

    let search_query = query.q.unwrap_or_default().trim().to_string();
    if !search_query.is_empty() {
        let terms: Vec<String> = search_query
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        templates.retain(|t| {
            let haystack = format!(
                "{} {} {} {} {} {}",
                t.name,
                t.slug,
                t.category,
                t.author,
                t.description,
                t.service_badges().join(" ")
            )
            .to_ascii_lowercase();
            terms.iter().all(|term| haystack.contains(term))
        });
    }

    let notice = if query.synced == Some(1) {
        let count = query.count.unwrap_or(0);
        Some(if count == 0 {
            "Template gallery is already up to date.".to_string()
        } else {
            format!("Synced {count} template update(s) from the Homebody community registry.")
        })
    } else if let Some(slug) = query.approved.as_deref().and_then(|s| Slug::parse(s).ok()) {
        Some(format!("Approved and published template `{slug}`."))
    } else if let Some(slug) = query.rejected.as_deref().and_then(|s| Slug::parse(s).ok()) {
        Some(format!("Rejected template `{slug}`."))
    } else if let Some(slug) = query.submitted.as_deref().and_then(|s| Slug::parse(s).ok()) {
        Some(format!(
            "Submitted template `{slug}` to the admin approval queue."
        ))
    } else {
        query
            .applied
            .map(|n| format!("Applied template ({n} service(s) added)."))
    };

    Ok(TemplatesIndexTemplate {
        shared: shared_base
            .with_user(user)
            .with_canonical_path("/templates")
            .with_meta(PageMeta::new().title("Project Templates").description(
                "One-click official and community Homebody project blueprints with Postgres, caches, backups, status monitors, and custom plugins.",
            )),
        templates,
        pending_templates,
        active_category,
        search_query,
        categories: TEMPLATE_CATEGORIES,
        notice,
        can_submit,
    })
}

async fn sync_templates(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_local_host_admin(&user)?;
    let count = state.orchestrator.sync_template_registry().await?;
    let url = format!("/templates?synced=1&count={count}");
    Ok(redirect!(&url, &headers))
}

const SAMPLE_TEMPLATE_MANIFEST: &str = r#"[template]
slug = "my-fullstack-starter"
name = "Postgres + Redis + Status Monitor"
version = "1.0.0"
author = "community"
description = "Starter stack with PostgreSQL 18, Redis 7, encrypted backups, and a public Status Page."
category = "fullstack"
logo = "rocket"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Redis 7"
plugin = "redis"

[[services]]
name = "Encrypted Backups"
plugin = "homebody-backups"
attach_to = ["PostgreSQL 18"]

[[services]]
name = "Status Page"
plugin = "status-page"
"#;

#[derive(Template, WebTemplate)]
#[template(path = "templates/_new_template.html")]
struct NewTemplateModal {
    sample_manifest: &'static str,
    will_auto_approve: bool,
}

async fn new_template_modal(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() {
        crate::infra::api::ensure_local_host_admin(&user)?;
    }
    let will_auto_approve = !connect::is_relay_enabled() || user.is_admin();
    Ok(NewTemplateModal {
        sample_manifest: SAMPLE_TEMPLATE_MANIFEST,
        will_auto_approve,
    })
}

#[derive(Deserialize)]
struct SubmitTemplateForm {
    manifest_toml: String,
}

impl Validate for SubmitTemplateForm {
    fn validate(&self) -> Result<()> {
        TemplateManifest::parse(&self.manifest_toml)?;
        Ok(())
    }
}

async fn submit_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SubmitTemplateForm>,
) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() {
        crate::infra::api::ensure_local_host_admin(&user)?;
    }
    let auto_approve = !connect::is_relay_enabled() || user.is_admin();
    let template = ProjectTemplate::submit(
        state.db.as_ref(),
        &form.manifest_toml,
        user.id,
        auto_approve,
    )
    .await?;
    invalidate_registry_cache();
    let url = if template.is_approved() {
        format!("/templates/{}", template.slug)
    } else {
        format!("/templates?submitted={}", template.slug)
    };
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "templates/_edit_template.html")]
struct EditTemplateModal {
    template: ProjectTemplate,
}

async fn edit_template_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let template = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    ensure_can_edit_template(&user, &template)?;
    Ok(EditTemplateModal { template })
}

async fn update_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SubmitTemplateForm>,
) -> Result<impl IntoResponse> {
    let existing = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    ensure_can_edit_template(&user, &existing)?;
    // On homebody.cloud, non-admin edits must re-enter the approval queue so
    // an author cannot bypass moderation after initial approval.
    let reset_approval =
        connect::is_relay_enabled() && crate::infra::api::ensure_cloud_hub_admin(&user).is_err();
    let updated = ProjectTemplate::update(
        state.db.as_ref(),
        &slug,
        &form.manifest_toml,
        reset_approval,
    )
    .await?;
    invalidate_registry_cache();
    let url = if updated.is_approved() {
        format!("/templates/{}", updated.slug)
    } else {
        format!("/templates?submitted={}", updated.slug)
    };
    Ok(redirect!(&url, &headers))
}

fn ensure_can_edit_template(user: &User, template: &ProjectTemplate) -> Result<()> {
    if template.is_official() {
        return Err(AppError::BadRequest(
            "Official built-in templates cannot be edited directly.".into(),
        ));
    }
    let is_hub_admin = crate::infra::api::ensure_cloud_hub_admin(user).is_ok();
    let is_local_admin = crate::infra::api::ensure_local_host_admin(user).is_ok();
    let is_owner = template.submitted_by_user_id == Some(user.id);
    if !(is_hub_admin || is_local_admin || is_owner) {
        return Err(AppError::Forbidden(
            "Only the template author or an administrator can edit this template.".into(),
        ));
    }
    Ok(())
}

async fn download_template_toml(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let template = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    if !is_visible_to_user(&template, user.as_ref()) {
        return Err(AppError::NotFound("Project template not found.".into()));
    }
    let disposition = format!(
        "attachment; filename=\"{}-homebody-template.toml\"",
        template.slug
    );
    Ok((
        [
            (CONTENT_TYPE, "application/toml; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, disposition),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        template.manifest_toml,
    ))
}

struct TargetProjectEnvOption {
    project_id: PrimaryKey,
    project_name: String,
    env_id: PrimaryKey,
    env_name: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "templates/show.html")]
struct TemplateShowTemplate {
    shared: SharedContext,
    template: ProjectTemplate,
    manifest: TemplateManifest,
    highlighted_manifest_html: String,
    blank_env_keys: Vec<(String, String)>,
    audit_warnings: Vec<String>,
    teams: Vec<Team>,
    target_envs: Vec<TargetProjectEnvOption>,
    can_review: bool,
    can_edit: bool,
    can_delete: bool,
    cloud_submit_url: String,
}

async fn show_template(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let template = ProjectTemplate::find_by_slug(db, &slug).await?;
    let can_review = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());
    let is_local_admin = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_local_host_admin(u).is_ok());
    let can_deploy = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_projects_access(u).is_ok());
    let is_submitter = user
        .as_ref()
        .is_some_and(|u| template.submitted_by_user_id == Some(u.id));

    if !is_visible_to_user(&template, user.as_ref()) {
        return Err(AppError::NotFound("Project template not found.".into()));
    }

    let manifest = template.parsed_manifest()?;
    let blank_env_keys = manifest.blank_env_keys();
    let highlighted_manifest_html =
        crate::infra::markdown::highlight_toml_html(&template.manifest_toml);

    let (teams, target_envs, audit_warnings, shared_base) = tokio::join!(
        async {
            match &user {
                Some(u) if can_deploy => Team::list_for_user(db, u).await.unwrap_or_default(),
                _ => Vec::new(),
            }
        },
        async {
            if let Some(u) = &user
                && can_deploy
            {
                let projects = Project::list_visible(db, u).await.unwrap_or_default();
                let project_ids: Vec<PrimaryKey> = projects.iter().map(|p| p.id).collect();
                let project_names: HashMap<PrimaryKey, String> =
                    projects.into_iter().map(|p| (p.id, p.name)).collect();
                let envs = Environment::list_for_projects(db, &project_ids)
                    .await
                    .unwrap_or_default();
                envs.into_iter()
                    .filter(|e| !e.is_pr_preview())
                    .filter_map(|e| {
                        let project_name = project_names.get(&e.project_id)?.clone();
                        Some(TargetProjectEnvOption {
                            project_id: e.project_id,
                            project_name,
                            env_id: e.id,
                            env_name: e.name,
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            }
        },
        async {
            if can_review || !template.is_official() {
                let known: HashSet<String> = Plugin::list_enabled(db)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| p.is_approved())
                    .map(|p| p.slug.to_string())
                    .collect();
                manifest.audit_warnings(&known)
            } else {
                Vec::new()
            }
        },
        SharedContext::new(&state),
    );

    let can_edit = !template.is_official() && (can_review || is_local_admin || is_submitter);
    let can_delete = !template.is_official() && (can_review || is_local_admin);
    let cloud_submit_url = format!("{}/templates", connect::relay_url().trim_end_matches('/'));

    let title = format!("{} Template", template.name);
    let description = template.description.clone();
    let path = format!("/templates/{}", template.slug);

    Ok(TemplateShowTemplate {
        shared: shared_base
            .with_user(user)
            .with_canonical_path(path)
            .with_meta(PageMeta::new().title(title).description(description)),
        template,
        manifest,
        highlighted_manifest_html,
        blank_env_keys,
        audit_warnings,
        teams,
        target_envs,
        can_review,
        can_edit,
        can_delete,
        cloud_submit_url,
    })
}

fn parse_env_override_fields(
    pairs: &[(String, String)],
    blank_keys: &[(String, String)],
) -> Result<BTreeMap<(String, String), String>> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        if let Some(idx_str) = k.strip_prefix("env_override_")
            && let Ok(idx) = idx_str.parse::<usize>()
            && let Some((svc_name, env_key)) = blank_keys.get(idx)
        {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
                return Err(AppError::BadRequest(format!(
                    "Environment variable '{env_key}' for '{svc_name}' must be a single line."
                )));
            }
            if trimmed.len() > MAX_TEMPLATE_ENV_VALUE_LEN {
                return Err(AppError::BadRequest(format!(
                    "Environment variable '{env_key}' for '{svc_name}' exceeds {MAX_TEMPLATE_ENV_VALUE_LEN} bytes."
                )));
            }
            let unquoted = crate::domain::service::Service::unquote_env_value(trimmed);
            map.insert((svc_name.clone(), env_key.clone()), unquoted);
        }
    }
    Ok(map)
}

async fn use_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let field = |name: &str| -> String {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let name = field("name");
    if name.trim().is_empty() {
        return Err(AppError::BadRequest("Project name is required.".into()));
    }
    let description = field("description");
    let team_id = field("team_id").trim().parse::<PrimaryKey>().ok();
    let auto_deploy = pairs.iter().any(|(k, _)| k == "auto_deploy");

    let tpl = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    let blank_keys = tpl
        .parsed_manifest()
        .map(|m| m.blank_env_keys())
        .unwrap_or_default();
    let env_overrides = parse_env_override_fields(&pairs, &blank_keys)?;

    let (project, _service_count) = state
        .orchestrator
        .create_project_from_template_with_env(
            &user,
            &slug,
            crate::use_cases::orchestrator::TemplateProjectRequest {
                name: &name,
                description: &description,
                logo: "",
                team_id,
                env_overrides: &env_overrides,
            },
        )
        .await?;

    if auto_deploy
        && let Ok(envs) = Environment::list_for_project(state.db.as_ref(), project.id).await
        && let Some(prod) = envs.into_iter().find(|e| e.is_production)
    {
        let state_clone = state.clone();
        let u = user.clone();
        let pid = project.id;
        tokio::spawn(async move {
            let _ = state_clone
                .orchestrator
                .deploy_environment(&u, pid, prod.id)
                .await;
        });
    }

    let url = format!("/projects/{}", project.id);
    Ok(redirect!(&url, &headers))
}

async fn apply_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let target = pairs
        .iter()
        .find(|(k, _)| k == "target_project_env")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let (project_id, env_id) = target
        .split_once(':')
        .and_then(|(p, e)| Some((p.parse::<PrimaryKey>().ok()?, e.parse::<PrimaryKey>().ok()?)))
        .ok_or_else(|| AppError::BadRequest("Select a target project environment.".into()))?;
    let auto_deploy = pairs.iter().any(|(k, _)| k == "auto_deploy");

    let tpl = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    let blank_keys = tpl
        .parsed_manifest()
        .map(|m| m.blank_env_keys())
        .unwrap_or_default();
    let env_overrides = parse_env_override_fields(&pairs, &blank_keys)?;

    let _count = state
        .orchestrator
        .apply_template_to_environment(&user, &slug, project_id, env_id, &env_overrides)
        .await?;

    if auto_deploy {
        let state_clone = state.clone();
        let u = user.clone();
        tokio::spawn(async move {
            let _ = state_clone
                .orchestrator
                .deploy_environment(&u, project_id, env_id)
                .await;
        });
    }

    let url = format!("/projects/{project_id}?env={env_id}");
    Ok(redirect!(&url, &headers))
}

#[derive(Deserialize, Default)]
struct ReviewTemplateForm {
    #[serde(default)]
    reason: String,
}

impl Validate for ReviewTemplateForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn approve_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let updated = ProjectTemplate::approve(state.db.as_ref(), &slug, user.id).await?;
    invalidate_registry_cache();
    let url = format!("/templates?approved={}", updated.slug);
    Ok(redirect!(&url, &headers))
}

async fn reject_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<ReviewTemplateForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let updated = ProjectTemplate::reject(state.db.as_ref(), &slug, &form.reason).await?;
    invalidate_registry_cache();
    let url = format!("/templates?rejected={}", updated.slug);
    Ok(redirect!(&url, &headers))
}

async fn delete_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let allowed = crate::infra::api::ensure_cloud_hub_admin(&user).is_ok()
        || crate::infra::api::ensure_local_host_admin(&user).is_ok();
    if !allowed {
        return Err(AppError::Forbidden(
            "Only administrators can delete templates.".into(),
        ));
    }
    ProjectTemplate::delete(state.db.as_ref(), &slug).await?;
    invalidate_registry_cache();
    Ok(redirect!("/templates", &headers))
}
