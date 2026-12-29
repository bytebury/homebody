use crate::domain::project_template::{
    ProjectTemplate, RegistryTemplateEntry, TEMPLATE_CATEGORIES, TemplateManifest,
    normalize_template_category,
};
use crate::domain::team::Team;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::connect;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::routing::{get, post};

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
        .route("/templates/{slug}/use", post(use_template))
        .route("/templates/{slug}/approve", post(approve_template))
        .route("/templates/{slug}/reject", post(reject_template))
}

#[derive(Serialize)]
struct TemplateRegistryFeedBody {
    templates: Vec<RegistryTemplateEntry>,
}

/// Public read-only registry feed served by `homebody.cloud` so self-hosted
/// Homebody instances can pull official and approved community templates.
async fn registry_feed(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    let templates: Vec<RegistryTemplateEntry> = ProjectTemplate::list_approved(state.db.as_ref())
        .await?
        .into_iter()
        .map(|t| t.to_registry_entry())
        .collect();
    Ok((
        [(CACHE_CONTROL, "public, max-age=60")],
        Json(TemplateRegistryFeedBody { templates }),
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
}

#[derive(Template, WebTemplate)]
#[template(path = "templates/index.html")]
struct TemplatesIndexTemplate {
    shared: SharedContext,
    templates: Vec<ProjectTemplate>,
    pending_templates: Vec<ProjectTemplate>,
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

    let mut templates = ProjectTemplate::list_approved(state.db.as_ref()).await?;
    let pending_templates = if is_hub_admin {
        ProjectTemplate::list_pending(state.db.as_ref()).await?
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
            format!("Synced {count} template(s) from the Homebody community registry.")
        })
    } else if let Some(slug) = query.approved.filter(|s| !s.trim().is_empty()) {
        Some(format!("Approved and published template `{slug}`."))
    } else if let Some(slug) = query.rejected.filter(|s| !s.trim().is_empty()) {
        Some(format!("Rejected template `{slug}`."))
    } else {
        query
            .submitted
            .filter(|s| !s.trim().is_empty())
            .map(|slug| format!("Submitted template `{slug}` to the admin approval queue."))
    };

    Ok(TemplatesIndexTemplate {
        shared: SharedContext::new(&state)
            .await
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
plugin = "redis-7"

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
    let url = if template.is_approved() {
        format!("/templates/{}", template.slug)
    } else {
        format!("/templates?submitted={}", template.slug)
    };
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "templates/show.html")]
struct TemplateShowTemplate {
    shared: SharedContext,
    template: ProjectTemplate,
    manifest: TemplateManifest,
    highlighted_manifest_html: String,
    teams: Vec<Team>,
    can_review: bool,
    can_delete: bool,
}

async fn show_template(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let template = ProjectTemplate::find_by_slug(state.db.as_ref(), &slug).await?;
    let can_review = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());
    let is_local_admin = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_local_host_admin(u).is_ok());
    let is_submitter = user
        .as_ref()
        .is_some_and(|u| template.submitted_by_user_id == Some(u.id));

    if !template.is_approved() && !can_review && !is_submitter {
        return Err(AppError::NotFound("Project template not found.".into()));
    }

    let manifest = template.parsed_manifest()?;
    let highlighted_manifest_html =
        crate::infra::markdown::highlight_toml_html(&template.manifest_toml);
    let teams = match &user {
        Some(u) if is_local_admin => Team::list_for_user(state.db.as_ref(), u).await?,
        _ => Vec::new(),
    };
    let can_delete = !template.is_official() && (can_review || is_local_admin);

    let title = format!("{} Template", template.name);
    let description = template.description.clone();
    let path = format!("/templates/{}", template.slug);

    Ok(TemplateShowTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path(path)
            .with_meta(PageMeta::new().title(title).description(description)),
        template,
        manifest,
        highlighted_manifest_html,
        teams,
        can_review,
        can_delete,
    })
}

#[derive(Deserialize)]
struct UseTemplateForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    team_id: String,
}

impl Validate for UseTemplateForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Project name is required.".into()));
        }
        Ok(())
    }
}

async fn use_template(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<UseTemplateForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_local_host_admin(&user)?;
    let team_id = form.team_id.trim().parse::<PrimaryKey>().ok();
    let (project, _service_count) = state
        .orchestrator
        .create_project_from_template(&user, &slug, &form.name, &form.description, "", team_id)
        .await?;
    let url = format!("/projects/{}", project.id);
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
    Ok(redirect!("/templates", &headers))
}
