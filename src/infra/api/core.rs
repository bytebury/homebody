use crate::domain::app_settings::AppSettings;
use crate::domain::blog::Blog;
use crate::domain::plugin::Plugin;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::markdown::escape_html;
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/", get(homepage))
        .route("/privacy", get(privacy))
        .route("/terms", get(terms))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/site.webmanifest", get(site_webmanifest))
        .route("/service-worker.js", get(service_worker_js))
}

#[derive(Template, WebTemplate)]
#[template(path = "homepage.html")]
struct HomepageTemplate {
    shared: SharedContext,
    plugins: Vec<Plugin>,
}

async fn homepage(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let plugins = Plugin::list_enabled(state.db.as_ref()).await?;
    Ok(HomepageTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/")
            .with_meta(PageMeta::new().description(
                "Run-it-yourself cloud orchestrator for self-hosted Docker, AWS, and GCP with first-class community plugins.",
            )),
        plugins,
    })
}

static_page!(
    privacy,
    "privacy.html",
    "/privacy",
    PageMeta::new().title("Privacy Policy")
);
static_page!(
    terms,
    "terms.html",
    "/terms",
    PageMeta::new().title("Terms of Service")
);

async fn robots_txt(State(state): State<SharedState>) -> impl IntoResponse {
    let settings = AppSettings::load(state.db.as_ref())
        .await
        .unwrap_or_default();
    let site_url = origin::resolve(&settings.site_url, None);
    let body = format!("User-agent: *\nAllow: /\nSitemap: {site_url}/sitemap.xml\n");
    ([(CONTENT_TYPE, "text/plain; charset=utf-8")], body)
}

async fn sitemap_xml(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    let settings = AppSettings::load(state.db.as_ref())
        .await
        .unwrap_or_default();
    let site_url = origin::resolve(&settings.site_url, None);
    let mut urls = vec![
        sitemap_url(&site_url, "/", None),
        sitemap_url(&site_url, "/plugins", None),
        sitemap_url(&site_url, "/releases", None),
        sitemap_url(&site_url, "/sign-in", None),
        sitemap_url(&site_url, "/sign-up", None),
        sitemap_url(&site_url, "/privacy", None),
        sitemap_url(&site_url, "/terms", None),
    ];

    for release in Blog::find_all_for_sitemap(state.db.as_ref()).await? {
        urls.push(sitemap_url(
            &site_url,
            &format!("/releases/{}/{}", release.id, release.slug()),
            Some(release.updated_at),
        ));
    }

    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
{}
</urlset>
"#,
        urls.join("")
    );
    Ok(([(CONTENT_TYPE, "application/xml; charset=utf-8")], body))
}

async fn site_webmanifest(State(state): State<SharedState>) -> impl IntoResponse {
    let settings = AppSettings::load(state.db.as_ref())
        .await
        .unwrap_or_default();
    let web_app = settings.web_app_config();
    let manifest = serde_json::json!({
        "name": web_app.name,
        "short_name": web_app.short_name,
        "start_url": "/",
        "scope": "/",
        "display": web_app.display,
        "background_color": web_app.background_color,
        "theme_color": web_app.theme_color,
        "icons": [
            {
                "src": state.assets.url("/assets/images/app-icon.png"),
                "sizes": "128x128",
                "type": "image/png",
                "purpose": "any maskable"
            }
        ]
    });
    (
        [(CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        manifest.to_string(),
    )
}

async fn service_worker_js() -> impl IntoResponse {
    let body = r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));
"#;
    ([(CONTENT_TYPE, "text/javascript; charset=utf-8")], body)
}

fn sitemap_url(site_url: &str, path: &str, updated_at: Option<DateTime<Utc>>) -> String {
    let lastmod = updated_at
        .map(|updated_at| format!("    <lastmod>{}</lastmod>\n", updated_at.to_rfc3339()))
        .unwrap_or_default();
    format!(
        "  <url>\n    <loc>{}{}</loc>\n{}</url>\n",
        escape_html(site_url),
        escape_html(path),
        lastmod
    )
}
