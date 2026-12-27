use crate::domain::blog::Blog;
use crate::prelude::*;

#[derive(Debug, Clone)]
pub struct SeoConfig {
    pub site_url: String,
    pub default_title: String,
    pub default_description: String,
    pub default_image: String,
    pub twitter_handle: String,
    pub robots: String,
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
