use crate::domain::blog::Blog;
use crate::prelude::*;

/// Default display name for the application. Replaced automatically by
/// `./init.sh` and overridable via the `APP_NAME` environment variable.
pub const DEFAULT_APP_NAME: &str = "Homebody";

pub fn app_name_from_env() -> String {
    env_non_empty("APP_NAME").unwrap_or_else(|| DEFAULT_APP_NAME.to_string())
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone)]
pub struct SeoConfig {
    pub site_url: String,
    pub default_title: String,
    pub default_description: String,
    pub default_image: String,
    pub twitter_handle: String,
    pub robots: String,
}

impl SeoConfig {
    pub fn from_env(app_name: &str) -> Self {
        Self {
            site_url: String::new(),
            default_title: env_non_empty("SEO_DEFAULT_TITLE").unwrap_or_else(|| {
                format!("{app_name} | Self-Hosted Cloud & Railway Alternative")
            }),
            default_description: env_non_empty("SEO_DEFAULT_DESCRIPTION").unwrap_or_else(|| {
                format!(
                    "{app_name} is a self-hosted Railway alternative in a single Rust binary. Git-to-HTTPS deploys, built-in database viewer, serverless sleep, encrypted backups, and plugins on your own hardware."
                )
            }),
            default_image: env_non_empty("SEO_DEFAULT_IMAGE").unwrap_or_default(),
            twitter_handle: env_non_empty("SEO_TWITTER_HANDLE").unwrap_or_default(),
            robots: env_non_empty("SEO_ROBOTS").unwrap_or_else(|| "index,follow".to_string()),
        }
    }

    pub fn with_site_url(&self, site_url: String) -> Self {
        Self {
            site_url,
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone)]
pub struct WebAppConfig {
    pub name: String,
    pub short_name: String,
    pub theme_color: String,
    pub background_color: String,
    pub display: String,
    pub service_worker_enabled: bool,
}

impl WebAppConfig {
    pub fn from_env(app_name: &str) -> Self {
        let display = env_non_empty("WEB_APP_DISPLAY")
            .filter(|d| {
                matches!(
                    d.as_str(),
                    "standalone" | "minimal-ui" | "fullscreen" | "browser"
                )
            })
            .unwrap_or_else(|| "standalone".to_string());
        // Smart default: enable the PWA service worker out of the box so users
        // can install Homebody on mobile and receive Web Push alerts without
        // extra environment configuration.
        let service_worker_enabled = env_non_empty("WEB_APP_SERVICE_WORKER")
            .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        Self {
            name: env_non_empty("WEB_APP_NAME").unwrap_or_else(|| app_name.to_string()),
            short_name: env_non_empty("WEB_APP_SHORT_NAME").unwrap_or_else(|| app_name.to_string()),
            theme_color: env_non_empty("WEB_APP_THEME_COLOR")
                .unwrap_or_else(|| "#1a1410".to_string()),
            background_color: env_non_empty("WEB_APP_BACKGROUND_COLOR")
                .unwrap_or_else(|| "#1a1410".to_string()),
            display,
            service_worker_enabled,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PageMeta {
    pub title: Option<String>,
    pub description: Option<String>,
    pub image_url: Option<String>,
    pub robots: Option<String>,
    pub kind: String,
    pub published_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for PageMeta {
    fn default() -> Self {
        Self {
            title: None,
            description: None,
            image_url: None,
            robots: None,
            kind: "website".to_string(),
            published_at: None,
            updated_at: None,
        }
    }
}

impl PageMeta {
    pub fn new() -> Self {
        Self::default()
    }

    /// A page search engines must not index: admin pages, settings, billing.
    pub fn private(title: impl Into<String>) -> Self {
        Self::new().title(title).robots("noindex,nofollow")
    }

    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn image_url(mut self, image_url: impl Into<String>) -> Self {
        self.image_url = Some(image_url.into());
        self
    }

    pub fn robots(mut self, robots: impl Into<String>) -> Self {
        self.robots = Some(robots.into());
        self
    }

    pub fn article(blog: &Blog) -> Self {
        let mut meta = Self::new()
            .title(&blog.title)
            .description(blog.excerpt())
            .kind("article");
        if let Some(url) = blog.cover_url() {
            meta = meta.image_url(url);
        }
        meta.published_at = Some(blog.created_at);
        meta.updated_at = Some(blog.updated_at);
        meta
    }

    fn kind(mut self, kind: impl Into<String>) -> Self {
        self.kind = kind.into();
        self
    }
}
