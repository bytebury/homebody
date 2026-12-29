use crate::domain::plugin::{Plugin, RegistryPluginEntry};
use crate::domain::project::Project;
use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::plugins::audit::PluginAuditReport;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use std::collections::BTreeMap;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/plugins/registry", get(registry_feed))
        .route("/plugins", get(list_plugins).post(register_plugin))
        .route("/plugins/sync", post(sync_official_plugins))
        .route("/plugins/new", get(new_plugin_modal))
        .route("/plugins/{slug}", get(show_plugin).delete(delete_plugin))
        .route("/plugins/{slug}/edit", get(edit_plugin_modal))
        .route("/plugins/{slug}/update", post(update_official_plugin))
        .route("/plugins/{slug}/approve", post(approve_plugin))
        .route("/plugins/{slug}/reject", post(reject_plugin))
        .route("/plugins/{slug}/install", post(install_plugin))
        .route("/plugins/{slug}/toggle", post(toggle_plugin))
}

#[derive(Serialize)]
struct RegistryFeedBody {
    plugins: Vec<RegistryPluginEntry>,
}

/// Public read-only registry feed served by `homebody.cloud` so self-hosted
/// Homebody instances can pull official plugin updates & CVE patches without
/// requiring an account or API key.
async fn registry_feed(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    let plugins: Vec<RegistryPluginEntry> = Plugin::list_official_enabled(state.db.as_ref())
        .await?
        .into_iter()
        .map(|p| p.to_registry_entry())
        .collect();
    Ok((
        [(CACHE_CONTROL, "public, max-age=60")],
        Json(RegistryFeedBody { plugins }),
    ))
}

#[derive(Deserialize, Default)]
struct PluginFilterQuery {
    category: Option<String>,
    q: Option<String>,
    synced: Option<u8>,
    updated: Option<usize>,
    upgraded: Option<usize>,
    approved: Option<String>,
    rejected: Option<String>,
    submitted: Option<String>,
}

struct PendingPluginView {
    plugin: Plugin,
    audit: PluginAuditReport,
}

#[derive(Template, WebTemplate)]
#[template(path = "plugins/index.html")]
struct PluginsIndexTemplate {
    shared: SharedContext,
    plugins: Vec<Plugin>,
    pending_plugins: Vec<PendingPluginView>,
    active_category: String,
    search_query: String,
    categories: &'static [PluginCategory],
    sync_notice: Option<String>,
}

async fn list_plugins(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<PluginFilterQuery>,
) -> Result<impl IntoResponse> {
    let is_hub_admin = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());

    let (all_plugins_res, shared) = tokio::join!(
        Plugin::list_all(state.db.as_ref()),
        SharedContext::new(&state),
    );
    let mut plugins = Vec::new();
    let mut pending_raw = Vec::new();
    for plugin in all_plugins_res? {
        if plugin.is_approved() {
            plugins.push(plugin);
        } else if is_hub_admin && plugin.is_pending() {
            pending_raw.push(plugin);
        }
    }
    pending_raw.sort_by_key(|p| (p.created_at, p.id));
    let pending_plugins: Vec<PendingPluginView> = pending_raw
        .into_iter()
        .map(|plugin| {
            let audit = plugin.audit_report();
            PendingPluginView { plugin, audit }
        })
        .collect();

    let active_category = query
        .category
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if let Ok(cat) = PluginCategory::parse(&active_category) {
        plugins.retain(|p| p.category == cat);
    }

    let search_query = query.q.unwrap_or_default().trim().to_string();
    if !search_query.is_empty() {
        let terms: Vec<String> = search_query
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        plugins.retain(|p| {
            let haystack = format!(
                "{} {} {} {} {}",
                p.name,
                p.slug,
                p.category.as_str(),
                p.runtime_image(),
                p.description
            )
            .to_ascii_lowercase();
            terms.iter().all(|t| haystack.contains(t))
        });
    }

    let sync_notice = if query.synced == Some(1) {
        let updated = query.updated.unwrap_or(0);
        let upgraded = query.upgraded.unwrap_or(0);
        Some(if updated == 0 && upgraded == 0 {
            "All official plugins are already up to date.".to_string()
        } else {
            format!(
                "Synced official registry: {updated} plugin update(s) fetched, {upgraded} service(s) auto-upgraded."
            )
        })
    } else if let Some(slug) = query
        .approved
        .as_deref()
        .and_then(|s| crate::domain::value_objects::slug::Slug::parse(s).ok())
    {
        Some(format!("Approved and published plugin `{slug}`."))
    } else if let Some(slug) = query
        .rejected
        .as_deref()
        .and_then(|s| crate::domain::value_objects::slug::Slug::parse(s).ok())
    {
        Some(format!("Rejected plugin `{slug}`."))
    } else {
        query
            .submitted
            .as_deref()
            .and_then(|s| crate::domain::value_objects::slug::Slug::parse(s).ok())
            .map(|slug| format!("Submitted plugin `{slug}` to the admin approval queue."))
    };

    Ok(PluginsIndexTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path("/plugins")
            .with_meta(PageMeta::new().title("Plugin Hub").description(
                "Browse built-in and community Homebody plugins for databases, caches, proxies, storage, and custom lifecycle hooks.",
            )),
        plugins,
        pending_plugins,
        active_category,
        search_query,
        categories: PluginCategory::ALL,
        sync_notice,
    })
}

async fn sync_official_plugins(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_local_host_admin(&user)?;
    let report = state
        .orchestrator
        .sync_plugin_registry_and_auto_upgrade()
        .await?;
    let url = format!(
        "/plugins?synced=1&updated={}&upgraded={}",
        report.plugins_updated, report.services_auto_upgraded
    );
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "plugins/_edit_plugin.html")]
struct EditPluginModal {
    plugin: Plugin,
}

async fn edit_plugin_modal(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    if !plugin.is_official {
        return Err(AppError::BadRequest(
            "Only official plugins can be updated from the official release flow.".into(),
        ));
    }
    Ok(EditPluginModal { plugin })
}

#[derive(Deserialize)]
struct UpdateOfficialPluginForm {
    manifest_toml: String,
    #[serde(default)]
    source_url: String,
    #[serde(default)]
    is_security_update: String,
    #[serde(default)]
    security_advisory: String,
}

impl Validate for UpdateOfficialPluginForm {
    fn validate(&self) -> Result<()> {
        PluginManifest::parse(&self.manifest_toml)?;
        Ok(())
    }
}

async fn update_official_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<UpdateOfficialPluginForm>,
) -> Result<impl IntoResponse> {
    let is_security = matches!(
        form.is_security_update.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    let updated = state
        .orchestrator
        .admin_update_official_plugin(
            &user,
            &slug,
            &form.manifest_toml,
            &form.source_url,
            is_security,
            &form.security_advisory,
        )
        .await?;
    let url = format!("/plugins/{}", updated.slug);
    Ok(redirect!(&url, &headers))
}

const SAMPLE_MANIFEST: &str = r#"[plugin]
slug = "meilisearch"
name = "Meilisearch"
version = "1.12.0"
author = "community"
description = "Lightning-fast full-text search engine for self-hosted and cloud apps."
category = "database"
icon = "search"

[runtime]
image = "getmeili/meilisearch:v1.12"
internal_port = 7700
volumes = ["/meili_data"]

[runtime.default_env]
MEILI_MASTER_KEY = "{{MASTER_KEY}}"

[[config]]
key = "MASTER_KEY"
label = "Master Key"
field_type = "secret"
description = "Auto-generated if left blank."

[[exports]]
key = "MEILI_URL"
template = "http://{{INTERNAL_HOST}}:{{PORT}}"
description = "Internal Meilisearch endpoint."
"#;

#[derive(Template, WebTemplate)]
#[template(path = "plugins/_new_plugin.html")]
struct NewPluginModal {
    sample_manifest: &'static str,
}

async fn new_plugin_modal(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    Ok(NewPluginModal {
        sample_manifest: SAMPLE_MANIFEST,
    })
}

#[derive(Deserialize)]
struct RegisterPluginForm {
    manifest_toml: String,
    #[serde(default)]
    source_url: String,
    #[serde(default)]
    logo_url: String,
}

impl Validate for RegisterPluginForm {
    fn validate(&self) -> Result<()> {
        PluginManifest::parse(&self.manifest_toml)?;
        Ok(())
    }
}

async fn register_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<RegisterPluginForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let logo_url = form.logo_url.trim();
    let (plugin, _logo) = state
        .orchestrator
        .submit_plugin_for_review(
            &user,
            &form.manifest_toml,
            &form.source_url,
            None,
            (!logo_url.is_empty()).then_some(logo_url),
            !user.is_admin(),
        )
        .await?;
    let url = format!("/plugins/{}", plugin.slug);
    Ok(redirect!(&url, &headers))
}

#[derive(Deserialize, Default)]
struct ReviewPluginForm {
    #[serde(default)]
    review_notes: String,
}

impl Validate for ReviewPluginForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn approve_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<ReviewPluginForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    let updated = state
        .orchestrator
        .approve_plugin(&user, plugin.id, &form.review_notes)
        .await?;
    let url = format!("/plugins?approved={}", updated.slug);
    Ok(redirect!(&url, &headers))
}

async fn reject_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<ReviewPluginForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    let updated = state
        .orchestrator
        .reject_plugin(&user, plugin.id, &form.review_notes)
        .await?;
    let url = format!("/plugins?rejected={}", updated.slug);
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "plugins/show.html")]
struct PluginShowTemplate {
    shared: SharedContext,
    plugin: Plugin,
    manifest: PluginManifest,
    audit: PluginAuditReport,
    highlighted_manifest_html: String,
    projects: Vec<Project>,
    can_manage: bool,
}

async fn show_plugin(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    let can_manage = user
        .as_ref()
        .is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());
    let is_submitter = user
        .as_ref()
        .is_some_and(|u| plugin.owner_user_id == Some(u.id));
    if !plugin.is_approved() && !can_manage && !is_submitter {
        return Err(AppError::NotFound("Plugin not found.".into()));
    }

    let manifest = plugin.parsed_manifest()?;
    let audit = plugin.audit_report();
    let highlighted_manifest_html =
        crate::infra::markdown::highlight_toml_html(&plugin.manifest_toml);
    let (projects_res, shared) = tokio::join!(
        async {
            match &user {
                Some(u) if crate::infra::api::ensure_local_host_admin(u).is_ok() => {
                    Project::list_visible(state.db.as_ref(), u).await
                }
                _ => Ok(Vec::new()),
            }
        },
        SharedContext::new(&state),
    );
    let projects = projects_res?;

    let title = format!("{} Plugin", plugin.name);
    let description = plugin.description.clone();
    let path = format!("/plugins/{}", plugin.slug);

    Ok(PluginShowTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path(path)
            .with_meta(PageMeta::new().title(title).description(description)),
        plugin,
        manifest,
        audit,
        highlighted_manifest_html,
        projects,
        can_manage,
    })
}

#[derive(Deserialize)]
struct InstallPluginForm {
    project_id: PrimaryKey,
    #[serde(default)]
    environment_id: String,
    #[serde(default)]
    service_name: String,
}

impl Validate for InstallPluginForm {
    fn validate(&self) -> Result<()> {
        if self.project_id <= 0 {
            return Err(AppError::BadRequest("Select a project first.".into()));
        }
        Ok(())
    }
}

async fn install_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<InstallPluginForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_local_host_admin(&user)?;
    let env_id = form.environment_id.trim().parse::<PrimaryKey>().ok();
    let svc = state
        .orchestrator
        .install_plugin(
            &user,
            &slug,
            form.project_id,
            env_id,
            Some(&form.service_name),
            &BTreeMap::new(),
        )
        .await?;
    let url = format!("/projects/{}?env={}", svc.project_id, svc.environment_id);
    Ok(redirect!(&url, &headers))
}

async fn toggle_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    state.orchestrator.toggle_plugin(&user, plugin.id).await?;
    Ok(refresh!(&headers))
}

async fn delete_plugin(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_cloud_hub_admin(&user)?;
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    state.orchestrator.delete_plugin(&user, plugin.id).await?;
    Ok(redirect!("/plugins", &headers))
}
