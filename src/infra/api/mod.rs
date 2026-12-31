use crate::AppError;
use crate::SharedState;
use crate::domain::user::User;
use crate::infra::csrf;
use crate::infra::origin;
use crate::infra::seo::{PageMeta, SeoConfig, WebAppConfig};
use crate::infra::site::SiteSnapshot;
use crate::infra::theme::{self, Theme};
use crate::prelude::Result;
use axum::Router;
use chrono::Datelike;
use std::sync::Arc;

/// Redirects the user appropriately based on the request origin.
///
/// Standard browser requests receive a typical 303 Redirect.
/// HTMX requests receive a 200 OK with the `HX-Redirect` header,
/// preventing HTMX from swapping the redirect target into the
/// current element and forcing a full-page navigation instead.
#[macro_export]
macro_rules! redirect {
    ($url:expr, $headers:expr) => {{
        use axum::response::IntoResponse;
        if $headers.contains_key("HX-Request") {
            (axum::http::StatusCode::OK, [("HX-Redirect", $url)]).into_response()
        } else {
            axum::response::Redirect::to($url).into_response()
        }
    }};
}

/// Refreshes the browser.
#[macro_export]
macro_rules! refresh {
    ($headers:expr) => {{
        use axum::response::IntoResponse;
        if $headers.contains_key("HX-Request") {
            (axum::http::StatusCode::OK, [("HX-Refresh", "true")]).into_response()
        } else {
            (axum::http::StatusCode::OK, [("Refresh", "0")]).into_response()
        }
    }};
}

/// A public page that needs nothing but the shared context: defines the
/// handler `$handler` rendering `templates/$template` at `$path`.
///
/// ```ignore
/// static_page!(about, "about.html", "/about", PageMeta::new().title("About"));
/// // then: .route("/about", get(about))
/// ```
#[macro_export]
macro_rules! static_page {
    ($handler:ident, $template:literal, $path:literal, $meta:expr) => {
        async fn $handler(
            $crate::infra::api::extract::maybe_current_user::MaybeCurrentUser(user): $crate::infra::api::extract::maybe_current_user::MaybeCurrentUser,
            axum::extract::State(state): axum::extract::State<$crate::SharedState>,
        ) -> impl axum::response::IntoResponse {
            #[derive(askama::Template, askama_web::WebTemplate)]
            #[template(path = $template)]
            struct Page {
                shared: $crate::infra::api::SharedContext,
            }
            Page {
                shared: $crate::infra::api::SharedContext::new(&state).await
                    .with_user(user)
                    .with_canonical_path($path)
                    .with_meta($meta),
            }
        }
    };
}

/// An uploaded image as the browser gets it. An id's image never changes,
/// so it is cached for a year (`images::CACHE_CONTROL`).
pub fn image_response(
    image: crate::infra::images::ServedImage,
) -> impl axum::response::IntoResponse {
    use axum::http::header;
    (
        [
            (header::CONTENT_TYPE, image.content_type),
            (
                header::CACHE_CONTROL,
                crate::infra::images::CACHE_CONTROL.to_string(),
            ),
        ],
        image.bytes,
    )
}

pub mod admin;
pub mod announcements;
pub mod auth;
pub mod auth_test;
pub mod avatars;
pub mod builds_worker;
pub mod cloud;
pub mod connect;
pub mod core;
pub mod countries;
pub mod docs;
pub mod extract;
pub mod feature_toggles;
pub mod fleet;
pub mod mcp;
pub mod node;
pub mod payments;
pub mod plugins;
pub mod projects;
pub mod releases;
pub mod settings;
pub mod status;
pub mod teams;
pub mod templates;
pub mod users;
pub mod worm;

pub fn routes(state: SharedState) -> Router<SharedState> {
    let local_host_routes = Router::new()
        .merge(projects::routes())
        .merge(node::routes())
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            require_local_host_admin,
        ));

    let router = Router::new()
        .merge(core::routes())
        .merge(docs::routes())
        .merge(mcp::routes())
        .merge(admin::routes())
        .merge(cloud::routes())
        .merge(feature_toggles::routes())
        .merge(auth::routes())
        .merge(users::routes())
        .merge(settings::routes())
        .merge(countries::routes())
        .merge(announcements::routes())
        .merge(releases::routes())
        .merge(status::routes())
        .merge(avatars::routes())
        .merge(payments::routes())
        .merge(plugins::routes())
        .merge(templates::routes())
        .merge(teams::routes())
        .merge(projects::webhook_routes())
        .merge(worm::routes())
        .merge(builds_worker::routes())
        .merge(fleet::routes())
        .merge(connect::routes())
        .merge(local_host_routes);

    if auth_test::is_enabled() {
        tracing::warn!("Test auth shim is enabled. Never enable this in production.");
        return router.merge(auth_test::routes());
    }
    router
}

/// Ensures the caller is an admin on the hosted `homebody.cloud` hub (never
/// a self-hosted installation). Used to gate official plugin registry releases.
pub(crate) fn ensure_cloud_hub_admin(user: &User) -> Result<()> {
    if !crate::infra::connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Official plugin updates can only be published from homebody.cloud.".into(),
        ));
    }
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only Homebody administrators can publish official plugin updates.".into(),
        ));
    }
    Ok(())
}

/// Ensures the caller is an admin on a host that supports local or cloud fleet
/// administration (self-hosted admin or Cloud PaaS admin).
pub(crate) fn ensure_local_host_admin(user: &User) -> Result<()> {
    let caps = crate::infra::capabilities::current();
    if !caps.fleet_enabled() {
        return Err(AppError::Forbidden(
            "In-house orchestration is only available on self-hosted or Cloud Compute Homebody servers."
                .into(),
        ));
    }
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only administrators can manage host and fleet settings.".into(),
        ));
    }
    Ok(())
}

/// Enforces project/service authorization parity between Web (`/projects`) and
/// MCP (`/mcp`):
/// - Cloud Compute (`caps.cloud_compute_enabled`): any signed-in user (per-project
///   IDOR/RBAC is enforced by every handler/tool).
/// - Self-hosted (`!caps.cloud_compute_enabled`): administrators only.
/// - Relay-only hub (`!caps.projects_enabled()`): forbidden.
pub(crate) fn ensure_projects_access(user: &User) -> Result<()> {
    let caps = crate::infra::capabilities::current();
    if !caps.projects_enabled() {
        return Err(AppError::Forbidden(
            "Projects are only available on self-hosted or Cloud Compute Homebody servers.".into(),
        ));
    }
    if !caps.cloud_compute_enabled && !user.is_admin() && !user.has_team_membership {
        return Err(AppError::Forbidden(
            "Only administrators or shared team members can access projects on a self-hosted Homebody server.".into(),
        ));
    }
    Ok(())
}

/// Guards `/projects`, `/usage`, and `/node`:
/// - On a relay-only `homebody.cloud` hub (`!caps.projects_enabled()`), GET
///   visits to `/projects` or `/node` redirect cleanly to `/connect`, while all
///   sub-routes and mutations return `403 Forbidden`.
/// - On a Cloud PaaS control plane (`caps.cloud_compute_enabled`), any signed-in
///   user may access `/projects` and `/usage` (per-project IDOR/RBAC is enforced
///   by every handler), while `/node` remains strictly admin-only.
/// - On self-hosted installations, only signed-in administrators may access
///   local orchestration and host security controls.
async fn require_local_host_admin(
    axum::extract::State(state): axum::extract::State<SharedState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::Method;
    use axum::response::IntoResponse;

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let caps = crate::infra::capabilities::current();

    if !caps.projects_enabled() {
        if method == Method::GET && matches!(path.as_str(), "/projects" | "/node" | "/usage") {
            return redirect!("/connect", &headers).into_response();
        }
        return AppError::Forbidden(
            "In-house orchestration is only available on self-hosted Homebody installations."
                .into(),
        )
        .into_response();
    }

    let is_node_admin_route = path == "/node" || path.starts_with("/node/");
    let (mut parts, body) = req.into_parts();
    match extract::session_user(&mut parts, &state).await {
        Ok(Some(user)) if user.is_admin() => {
            next.run(axum::extract::Request::from_parts(parts, body))
                .await
        }
        Ok(Some(user))
            if !is_node_admin_route && (caps.cloud_compute_enabled || user.has_team_membership) =>
        {
            next.run(axum::extract::Request::from_parts(parts, body))
                .await
        }
        Ok(Some(_)) => {
            AppError::Forbidden("Only administrators can manage host and node settings.".into())
                .into_response()
        }
        Ok(None) => AppError::Unauthorized.into_response(),
        Err(err) => err.into_response(),
    }
}

pub struct SharedContext {
    /// App-wide state (assets, DB, payments flag). An `Arc`, so building a
    /// context per page copies nothing.
    pub state: SharedState,
    pub user: Option<User>,
    pub canonical_path: Option<String>,
    pub page_meta: PageMeta,
    /// The banner, feature toggles, and app settings, cached briefly per process.
    pub site: Arc<SiteSnapshot>,
    /// Effective SEO config resolved from admin settings + inferred origin.
    pub seo: SeoConfig,
    /// Effective web-app manifest config resolved from admin settings.
    pub web_app: WebAppConfig,
    /// Current UTC year — stamped on each request and used by the footer
    /// copyright line so it rolls over without a code change.
    pub current_year: i32,
    /// Per-browser CSRF token echoed into `<meta name="csrf-token">`.
    pub csrf_token: String,
    /// Active UI theme (`dark` = Hearth & Linen, `light` = Daylight Paper).
    pub theme: Theme,
}

impl SharedContext {
    pub async fn new(state: &SharedState) -> Self {
        let site = state.site_cache.get_or_load(state.db.as_ref()).await;
        let site_url = origin::resolve(None);
        let seo = state.seo.with_site_url(site_url);
        let web_app = state.web_app.clone();
        Self {
            state: state.clone(),
            user: None,
            canonical_path: None,
            page_meta: PageMeta::new(),
            site,
            seo,
            web_app,
            current_year: chrono::Utc::now().year(),
            csrf_token: csrf::current_token(),
            theme: theme::current(),
        }
    }

    pub fn theme(&self) -> &'static str {
        self.theme.as_str()
    }

    pub fn is_light_theme(&self) -> bool {
        self.theme == Theme::Light
    }

    pub fn color_scheme(&self) -> &'static str {
        self.theme.as_str()
    }

    pub fn theme_color(&self) -> &'static str {
        self.theme.theme_color()
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn app_name(&self) -> &str {
        &self.state.app_name
    }

    /// Current Homebody release version (prefers the latest published release
    /// tag on `homebody.cloud`, otherwise the baked `APP_VERSION`/Git/Cargo tag).
    pub fn app_version(&self) -> String {
        if self.is_cloud_hub()
            && let Some(tag) = &self.site.latest_release_tag
        {
            return tag.clone();
        }
        crate::infra::self_update::current_release_version()
    }

    /// Whether this server is running as the hosted `homebody.cloud` Connect
    /// hub rather than a user's self-hosted home server.
    pub fn is_cloud_hub(&self) -> bool {
        crate::infra::connect::is_relay_enabled()
    }

    /// Whether the current visitor is an administrator on this server
    /// (works on both self-hosted servers and the Cloud Hub).
    pub fn is_admin(&self) -> bool {
        self.user.as_ref().is_some_and(|u| u.is_admin())
    }

    /// Whether the current visitor is a site admin on the hosted
    /// `homebody.cloud` hub (Control Panel + official plugin registry).
    pub fn is_cloud_admin(&self) -> bool {
        self.is_cloud_hub() && self.is_admin()
    }

    /// Whether the current visitor is a Homebody admin on the hosted
    /// `homebody.cloud` hub and may release official plugin updates.
    pub fn can_publish_official_plugins(&self) -> bool {
        self.is_cloud_admin()
    }

    /// Whether the current visitor can manage local host orchestration
    /// (`/projects`, `/node`): true on self-hosted installations for admins,
    /// and also true for Cloud PaaS admins managing Fleet compute nodes.
    pub fn can_manage_local_host(&self) -> bool {
        let caps = crate::infra::capabilities::current();
        caps.fleet_enabled() && self.user.as_ref().is_some_and(|u| u.is_admin())
    }

    /// Whether the signed-in visitor can use `/projects` and `/usage`.
    pub fn can_use_projects(&self) -> bool {
        let caps = crate::infra::capabilities::current();
        if !caps.projects_enabled() {
            return false;
        }
        if caps.cloud_compute_enabled {
            self.user.is_some()
        } else {
            self.user
                .as_ref()
                .is_some_and(|u| u.is_admin() || u.has_team_membership)
        }
    }

    /// Whether to show the Teams link in the navbar/menu: true for Pro/Admin
    /// users (who can create teams) or any Free user who belongs to a team.
    pub fn show_teams_nav(&self) -> bool {
        self.user
            .as_ref()
            .is_some_and(|u| u.can_create_teams() || u.has_team_membership)
    }

    /// True when a newer Homebody image is published and ready to install on
    /// this self-hosted node (in-memory cached, zero latency per request).
    pub fn homebody_update_available(&self) -> bool {
        self.can_manage_local_host() && crate::infra::self_update::cached_status().update_available
    }

    /// Clean version label of the newest published Homebody build (prefers
    /// release version number over raw commit hash).
    pub fn homebody_latest_version(&self) -> Option<String> {
        crate::infra::self_update::cached_status().latest_label()
    }

    /// Whether this request is a local development session (debug build on
    /// localhost), enabling local-only developer shortcuts like the nav tier
    /// switcher.
    pub fn is_local_dev(&self) -> bool {
        cfg!(debug_assertions) && origin::is_current_request_local()
    }

    /// Whether Stripe is configured, so billing links can be hidden.
    pub fn payments_enabled(&self) -> bool {
        self.state.payments_use_cases.is_some()
    }

    /// Whether `user` may upload their own profile photo (any email account;
    /// Google and GitHub accounts show their OAuth avatar).
    pub fn can_upload_photo(&self, user: &User) -> bool {
        user.signs_in_with_email()
    }

    /// Whether Google sign-in is configured.
    pub fn google_enabled(&self) -> bool {
        crate::infra::auth::google::is_configured()
    }

    /// Whether GitHub OAuth sign-in is configured.
    pub fn github_enabled(&self) -> bool {
        crate::infra::auth::github::is_configured()
    }

    /// Whether at least one OAuth provider (Google or GitHub) is configured.
    pub fn any_oauth_enabled(&self) -> bool {
        self.google_enabled() || self.github_enabled()
    }

    pub fn with_user(self, user: Option<User>) -> Self {
        Self { user, ..self }
    }

    pub fn with_canonical_path(self, path: impl Into<String>) -> Self {
        Self {
            canonical_path: Some(path.into()),
            ..self
        }
    }

    pub fn with_meta(self, page_meta: PageMeta) -> Self {
        Self { page_meta, ..self }
    }

    /// URL for a file under `/assets/` with its content hash appended, so
    /// browsers cache it until it changes. See `infra/assets.rs`.
    pub fn asset(&self, path: &str) -> String {
        self.state.assets.url(path)
    }

    pub fn page_title(&self) -> &str {
        self.page_meta
            .title
            .as_deref()
            .unwrap_or(&self.seo.default_title)
    }

    pub fn title_tag(&self) -> String {
        match &self.page_meta.title {
            Some(title) if title != self.app_name() => {
                format!("{} | {}", title, self.app_name())
            }
            _ => self.seo.default_title.clone(),
        }
    }

    pub fn meta_description(&self) -> &str {
        self.page_meta
            .description
            .as_deref()
            .unwrap_or(&self.seo.default_description)
    }

    pub fn meta_robots(&self) -> &str {
        self.page_meta.robots.as_deref().unwrap_or(&self.seo.robots)
    }

    pub fn canonical_url(&self) -> String {
        format!(
            "{}{}",
            self.seo.site_url,
            self.canonical_path.as_deref().unwrap_or("/")
        )
    }

    pub fn image_url(&self) -> String {
        absolute_url(
            &self.seo.site_url,
            self.page_meta
                .image_url
                .as_deref()
                .unwrap_or(&self.seo.default_image),
        )
    }

    pub fn has_image(&self) -> bool {
        !self.image_url().is_empty()
    }

    pub fn has_twitter_handle(&self) -> bool {
        !self.seo.twitter_handle.is_empty()
    }

    pub fn structured_data_json(&self) -> String {
        if self.canonical_path.as_deref() == Some("/") && self.page_meta.kind != "article" {
            let mut app_node = serde_json::json!({
                "@type": "SoftwareApplication",
                "name": self.app_name(),
                "applicationCategory": "DeveloperApplication",
                "operatingSystem": "Linux, Docker",
                "description": self.meta_description(),
                "url": self.canonical_url(),
                "offers": {
                    "@type": "Offer",
                    "price": "0",
                    "priceCurrency": "USD"
                },
                "featureList": [
                    "GitHub-to-HTTPS Docker deployments",
                    "Zero-open-port *.homebody.nexus tunnels and 1-click Cloudflare custom domains",
                    "Built-in PostgreSQL and SQLite database viewer",
                    "Serverless sleep and automatic wake-on-request",
                    "AES-256-GCM encrypted secrets and automated database backups",
                    "Remote Docker build offload via Homebody Builds"
                ]
            });
            let image_url = self.image_url();
            if !image_url.is_empty() {
                app_node["image"] = serde_json::json!(image_url);
            }
            let graph = serde_json::json!({
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "WebSite",
                        "name": self.app_name(),
                        "url": self.canonical_url(),
                        "description": self.meta_description()
                    },
                    app_node
                ]
            });
            return script_json(&graph);
        }

        let mut data = serde_json::json!({
            "@context": "https://schema.org",
            "@type": if self.page_meta.kind == "article" { "Article" } else { "WebSite" },
            "name": self.page_title(),
            "description": self.meta_description(),
            "url": self.canonical_url(),
        });

        if self.page_meta.kind == "article" {
            data["headline"] = serde_json::json!(self.page_title());
            if let Some(published_at) = self.page_meta.published_at {
                data["datePublished"] = serde_json::json!(published_at.to_rfc3339());
            }
            if let Some(updated_at) = self.page_meta.updated_at {
                data["dateModified"] = serde_json::json!(updated_at.to_rfc3339());
            }
        }

        let image_url = self.image_url();
        if !image_url.is_empty() {
            data["image"] = serde_json::json!(image_url);
        }

        script_json(&data)
    }
}

/// Serializes `value` for embedding inside a `<script>` element. A user's
/// name in the JSON could otherwise close the element with `</script>`, so
/// `<`, `>` and `&` are written as JSON unicode escapes, which parse to the
/// same string.
pub fn script_json(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn absolute_url(site_url: &str, value: &str) -> String {
    if value.is_empty() || value.starts_with("http://") || value.starts_with("https://") {
        value.to_string()
    } else if value.starts_with('/') {
        format!("{}{}", site_url, value)
    } else {
        format!("{}/{}", site_url, value)
    }
}

#[cfg(test)]
mod tests {
    use super::script_json;

    #[test]
    fn json_in_a_script_tag_cannot_close_it() {
        let name = "</script><script>alert(1)</script> & <!--";
        let json = script_json(&serde_json::json!({ "name": name }));
        assert!(!json.contains('<') && !json.contains('>') && !json.contains('&'));
        // The escapes are JSON, so the value reads back unchanged.
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["name"], name);
    }
}
