use crate::domain::Access;
use crate::domain::plugin::Plugin;
use crate::domain::project::Project;
use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use std::collections::BTreeMap;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/plugins", get(list_plugins).post(register_plugin))
        .route("/plugins/new", get(new_plugin_modal))
        .route("/plugins/{slug}", get(show_plugin).delete(delete_plugin))
        .route("/plugins/{slug}/install", post(install_plugin))
        .route("/plugins/{slug}/toggle", post(toggle_plugin))
}

#[derive(Deserialize, Default)]
struct PluginFilterQuery {
    category: Option<String>,
    q: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "plugins/index.html")]
struct PluginsIndexTemplate {
    shared: SharedContext,
    plugins: Vec<Plugin>,
    active_category: String,
    search_query: String,
    categories: &'static [PluginCategory],
}

async fn list_plugins(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<PluginFilterQuery>,
) -> Result<impl IntoResponse> {
    let mut plugins = Plugin::list_all(state.db.as_ref()).await?;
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

    Ok(PluginsIndexTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/plugins")
            .with_meta(PageMeta::new().title("Plugin Hub").description(
                "Browse built-in and community Homebody plugins for databases, caches, proxies, storage, and custom lifecycle hooks.",
            )),
        plugins,
        active_category,
        search_query,
        categories: PluginCategory::ALL,
    })
}

const SAMPLE_MANIFEST: &str = r#"[plugin]
slug = "meilisearch"
name = "Meilisearch"
version = "1.12.0"
author = "community"
description = "Lightning-fast full-text search engine for self-hosted and cloud apps."
category = "database"
icon = "search"
supports_providers = ["self_hosted", "aws", "gcp"]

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

async fn new_plugin_modal(CurrentUser(_user): CurrentUser) -> impl IntoResponse {
    NewPluginModal {
        sample_manifest: SAMPLE_MANIFEST,
    }
}

#[derive(Deserialize)]
struct RegisterPluginForm {
    manifest_toml: String,
    #[serde(default)]
    source_url: String,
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
    let plugin = state
        .orchestrator
        .register_community_plugin(&user, &form.manifest_toml, &form.source_url)
        .await?;
    let url = format!("/plugins/{}", plugin.slug);
    Ok(redirect!(&url, &headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "plugins/show.html")]
struct PluginShowTemplate {
    shared: SharedContext,
    plugin: Plugin,
    manifest: PluginManifest,
    projects: Vec<Project>,
    can_manage: bool,
}

async fn show_plugin(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    let manifest = plugin.parsed_manifest()?;
    let can_manage = user.as_ref().is_some_and(|u| u.can_write(&plugin));
    let projects = match &user {
        Some(u) if crate::infra::api::ensure_local_host_admin(u).is_ok() => {
            Project::list_for_user(state.db.as_ref(), u.id).await?
        }
        _ => Vec::new(),
    };

    let title = format!("{} Plugin", plugin.name);
    let description = plugin.description.clone();
    let path = format!("/plugins/{}", plugin.slug);

    Ok(PluginShowTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path(path)
            .with_meta(PageMeta::new().title(title).description(description)),
        plugin,
        manifest,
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
    let plugin = Plugin::find_by_slug(state.db.as_ref(), &slug).await?;
    state.orchestrator.delete_plugin(&user, plugin.id).await?;
    Ok(redirect!("/plugins", &headers))
}
