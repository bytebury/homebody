use crate::domain::app_settings::{AppSettings, UpdateAppSettings};
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::infra::webhooks;
use crate::prelude::*;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum_extra::extract::Form;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/admin/settings", get(settings_page))
        .route("/admin/settings", post(update_settings))
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/settings.html")]
struct AdminSettingsTemplate {
    shared: SharedContext,
    settings: AppSettings,
    inferred_origin: String,
}

async fn settings_page(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<AdminSettingsTemplate> {
    let settings = AppSettings::load(state.db.as_ref()).await?;
    let inferred_origin = origin::resolve("", Some(&headers));
    Ok(AdminSettingsTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(Some(admin))
            .with_canonical_path("/admin/settings")
            .with_meta(PageMeta::private("App Settings")),
        settings,
        inferred_origin,
    })
}

#[derive(Deserialize)]
struct SettingsForm {
    #[serde(default)]
    app_name: String,
    #[serde(default)]
    site_url: String,
    #[serde(default)]
    seo_default_title: String,
    #[serde(default)]
    seo_default_description: String,
    #[serde(default)]
    seo_default_image: String,
    #[serde(default)]
    seo_twitter_handle: String,
    #[serde(default)]
    seo_robots: String,
    #[serde(default)]
    web_app_name: String,
    #[serde(default)]
    web_app_short_name: String,
    #[serde(default)]
    web_app_theme_color: String,
    #[serde(default)]
    web_app_background_color: String,
    #[serde(default)]
    web_app_display: String,
    web_app_service_worker: Option<String>,
    #[serde(default)]
    stripe_monthly_pro: String,
    #[serde(default)]
    stripe_annual_pro: String,
    #[serde(default)]
    oauth_allowed_targets: String,
}

async fn update_settings(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Result<impl IntoResponse> {
    let current = AppSettings::load(state.db.as_ref()).await?;
    admin.ensure_can_write(&current)?;

    let mut update = UpdateAppSettings {
        app_name: form.app_name,
        site_url: form.site_url,
        seo_default_title: form.seo_default_title,
        seo_default_description: form.seo_default_description,
        seo_default_image: form.seo_default_image,
        seo_twitter_handle: form.seo_twitter_handle,
        seo_robots: form.seo_robots,
        web_app_name: form.web_app_name,
        web_app_short_name: form.web_app_short_name,
        web_app_theme_color: form.web_app_theme_color,
        web_app_background_color: form.web_app_background_color,
        web_app_display: form.web_app_display,
        web_app_service_worker: form.web_app_service_worker.is_some(),
        stripe_monthly_pro: form.stripe_monthly_pro,
        stripe_annual_pro: form.stripe_annual_pro,
        oauth_allowed_targets: form.oauth_allowed_targets,
    };
    update.validate()?;

    let saved = AppSettings::save(state.db.as_ref(), &update).await?;
    state.site_cache.invalidate();
    webhooks::settings_updated(&saved, &admin);
    info!(user_id = admin.id, app_name = %saved.app_name, "app settings updated");

    Ok(redirect!("/admin/settings", &headers))
}
