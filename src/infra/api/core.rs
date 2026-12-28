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
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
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

async fn robots_txt() -> impl IntoResponse {
    let site_url = origin::resolve(None);
    let body = format!("User-agent: *\nAllow: /\nSitemap: {site_url}/sitemap.xml\n");
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
}

async fn sitemap_xml(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    let site_url = origin::resolve(None);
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
    Ok((
        [
            (CONTENT_TYPE, "application/xml; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    ))
}

async fn site_webmanifest(State(state): State<SharedState>) -> impl IntoResponse {
    let web_app = &state.web_app;
    let is_cloud = crate::infra::connect::is_relay_enabled();
    let start_url = if is_cloud { "/connect" } else { "/projects" };
    let icon_svg = state.assets.url("/assets/images/app-icon.svg");
    let icon_192 = state.assets.url("/assets/images/app-icon-192.png");
    let icon_512 = state.assets.url("/assets/images/app-icon-512.png");
    let icon_maskable_512 = state.assets.url("/assets/images/app-icon-maskable-512.png");
    let shortcuts = if is_cloud {
        serde_json::json!([
            {
                "name": "My Home Servers",
                "short_name": "Servers",
                "url": "/connect"
            },
            {
                "name": "Plugin Hub",
                "short_name": "Plugins",
                "url": "/plugins"
            }
        ])
    } else {
        serde_json::json!([
            {
                "name": "Projects",
                "short_name": "Projects",
                "url": "/projects"
            },
            {
                "name": "Node Security",
                "short_name": "Node",
                "url": "/node"
            },
            {
                "name": "Plugin Hub",
                "short_name": "Plugins",
                "url": "/plugins"
            }
        ])
    };
    let manifest = serde_json::json!({
        "name": web_app.name,
        "short_name": web_app.short_name,
        "description": "Zero-exposure self-hosted cloud orchestrator for Docker, AWS, GCP, and community plugins.",
        "start_url": start_url,
        "scope": "/",
        "display": web_app.display,
        "orientation": "portrait-primary",
        "background_color": web_app.background_color,
        "theme_color": web_app.theme_color,
        "icons": [
            {
                "src": icon_192,
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": icon_512,
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": icon_maskable_512,
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable"
            },
            {
                "src": icon_svg,
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any"
            }
        ],
        "shortcuts": shortcuts
    });
    (
        [
            (CONTENT_TYPE, "application/manifest+json; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        manifest.to_string(),
    )
}

async fn service_worker_js(State(state): State<SharedState>) -> impl IntoResponse {
    let icon_url = state.assets.url("/assets/images/app-icon-192.png");
    let default_url = if crate::infra::connect::is_relay_enabled() {
        "/connect"
    } else {
        "/projects"
    };
    let body = format!(
        r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {{
  let data = {{ title: "Homebody", body: "New home server update.", url: "{default_url}", tag: "homebody" }};
  if (event.data) {{
    try {{
      const parsed = event.data.json();
      data = Object.assign(data, parsed);
    }} catch (_) {{
      data.body = event.data.text() || data.body;
    }}
  }}
  event.waitUntil(
    self.registration.showNotification(data.title, {{
      body: data.body,
      icon: "{icon_url}",
      badge: "{icon_url}",
      tag: data.tag || "homebody",
      renotify: true,
      data: {{ url: data.url || "{default_url}" }},
    }})
  );
}});

self.addEventListener("notificationclick", (event) => {{
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || "{default_url}";
  event.waitUntil(
    self.clients.matchAll({{ type: "window", includeUncontrolled: true }}).then((clients) => {{
      for (const client of clients) {{
        if ("focus" in client) {{
          client.navigate(target).catch(() => {{}});
          return client.focus();
        }}
      }}
      if (self.clients.openWindow) {{
        return self.clients.openWindow(target);
      }}
    }})
  );
}});
"#
    );
    (
        [
            (CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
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
