use crate::domain::Access;
use crate::domain::user::User;
use crate::infra::seo::{SeoConfig, WebAppConfig};
use crate::prelude::*;

/// Singleton row in `app_settings` holding all non-secret application
/// configuration managed from `/admin/settings`.
///
/// Env vars are only for secrets (`BYTEBURY_API_TOKEN`, `DATABASE_URL`,
/// `ADMIN_EMAILS`, optional Google OAuth / Stripe secret keys). Everything
/// here is editable at runtime by admins without restarting or touching env.
#[derive(Debug, Clone, FromRow)]
pub struct AppSettings {
    pub app_name: String,
    pub site_url: String,
    pub seo_default_title: String,
    pub seo_default_description: String,
    pub seo_default_image: String,
    pub seo_twitter_handle: String,
    pub seo_robots: String,
    pub web_app_name: String,
    pub web_app_short_name: String,
    pub web_app_theme_color: String,
    pub web_app_background_color: String,
    pub web_app_display: String,
    pub web_app_service_worker: bool,
    pub stripe_monthly_pro: String,
    pub stripe_annual_pro: String,
    pub oauth_allowed_targets: String,
    pub updated_at: DateTime<Utc>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            app_name: "Homebody".to_string(),
            site_url: String::new(),
            seo_default_title: String::new(),
            seo_default_description: String::new(),
            seo_default_image: String::new(),
            seo_twitter_handle: String::new(),
            seo_robots: "index,follow".to_string(),
            web_app_name: String::new(),
            web_app_short_name: String::new(),
            web_app_theme_color: "#0c0f1d".to_string(),
            web_app_background_color: "#0c0f1d".to_string(),
            web_app_display: "standalone".to_string(),
            web_app_service_worker: false,
            stripe_monthly_pro: String::new(),
            stripe_annual_pro: String::new(),
            oauth_allowed_targets: String::new(),
            updated_at: Utc::now(),
        }
    }
}

/// Validated settings payload submitted from `/admin/settings`.
#[derive(Debug, Clone)]
pub struct UpdateAppSettings {
    pub app_name: String,
    pub site_url: String,
    pub seo_default_title: String,
    pub seo_default_description: String,
    pub seo_default_image: String,
    pub seo_twitter_handle: String,
    pub seo_robots: String,
    pub web_app_name: String,
    pub web_app_short_name: String,
    pub web_app_theme_color: String,
    pub web_app_background_color: String,
    pub web_app_display: String,
    pub web_app_service_worker: bool,
    pub stripe_monthly_pro: String,
    pub stripe_annual_pro: String,
    pub oauth_allowed_targets: String,
}

impl UpdateAppSettings {
    pub fn validate(&mut self) -> Result<()> {
        self.app_name = self.app_name.trim().to_string();
        if self.app_name.is_empty() {
            return Err(AppError::BadRequest("App name is required.".to_string()));
        }
        if self.app_name.chars().count() > 120 {
            return Err(AppError::BadRequest(
                "App name must be 120 characters or fewer.".to_string(),
            ));
        }

        self.site_url = normalize_origin_opt(&self.site_url, "Site URL")?;
        self.seo_default_title = self.seo_default_title.trim().to_string();
        self.seo_default_description = self.seo_default_description.trim().to_string();
        self.seo_default_image = self.seo_default_image.trim().to_string();
        self.seo_twitter_handle = self.seo_twitter_handle.trim().to_string();
        self.seo_robots = {
            let trimmed = self.seo_robots.trim();
            if trimmed.is_empty() {
                "index,follow".to_string()
            } else {
                trimmed.to_string()
            }
        };

        self.web_app_name = self.web_app_name.trim().to_string();
        self.web_app_short_name = self.web_app_short_name.trim().to_string();
        self.web_app_theme_color = default_if_empty(&self.web_app_theme_color, "#0c0f1d");
        self.web_app_background_color = default_if_empty(&self.web_app_background_color, "#0c0f1d");
        self.web_app_display = default_if_empty(&self.web_app_display, "standalone");
        if !matches!(
            self.web_app_display.as_str(),
            "standalone" | "minimal-ui" | "fullscreen" | "browser"
        ) {
            return Err(AppError::BadRequest(
                "Web app display mode must be standalone, minimal-ui, fullscreen, or browser."
                    .to_string(),
            ));
        }

        self.stripe_monthly_pro = self.stripe_monthly_pro.trim().to_string();
        self.stripe_annual_pro = self.stripe_annual_pro.trim().to_string();

        let mut normalized_targets = Vec::new();
        for entry in self.oauth_allowed_targets.split(',') {
            let trimmed = entry.trim();
            if !trimmed.is_empty() {
                normalized_targets.push(normalize_oauth_target(trimmed)?);
            }
        }
        self.oauth_allowed_targets = normalized_targets.join(", ");

        Ok(())
    }
}

fn default_if_empty(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_origin_opt(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::BadRequest(format!(
            "{field} must not contain control characters."
        )));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        AppError::BadRequest(format!(
            "{field} must be a valid http:// or https:// origin (e.g. https://example.com)."
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(AppError::BadRequest(format!(
            "{field} must start with http:// or https:// and include a host."
        )));
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::BadRequest(format!(
            "{field} must be an origin without a path or query string (e.g. https://example.com)."
        )));
    }
    Ok(parsed.origin().ascii_serialization())
}

/// Validates a single `oauth_allowed_targets` rule to match what
/// `oauth_state::is_allowed_target` accepts at runtime: an `https://` origin,
/// bare hostname, or single-`*` wildcard host (never `http://` or paths).
fn normalize_oauth_target(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") {
        return Err(AppError::BadRequest(
            "OAuth allowed target must use https:// (not http://).".to_string(),
        ));
    }
    let host_part = trimmed.strip_prefix("https://").unwrap_or(trimmed);
    if host_part.is_empty()
        || host_part.matches('*').count() > 1
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'*'))
    {
        return Err(AppError::BadRequest(
            "OAuth allowed target must be an https:// origin or host (optional single `*` wildcard, e.g. https://staging.example.com or *.preview.example.com)."
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

impl AppSettings {
    pub async fn load<'e, E>(exec: E) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            AppSettings,
            r#"
            SELECT app_name,
                   site_url,
                   seo_default_title,
                   seo_default_description,
                   seo_default_image,
                   seo_twitter_handle,
                   seo_robots,
                   web_app_name,
                   web_app_short_name,
                   web_app_theme_color,
                   web_app_background_color,
                   web_app_display,
                   web_app_service_worker,
                   stripe_monthly_pro,
                   stripe_annual_pro,
                   oauth_allowed_targets,
                   updated_at
            FROM app_settings
            WHERE id = 1
            "#
        )
        .fetch_optional(exec)
        .await?;

        Ok(row.unwrap_or_default())
    }

    pub async fn save<'e, E>(exec: E, update: &UpdateAppSettings) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            AppSettings,
            r#"
            INSERT INTO app_settings (
                id,
                app_name,
                site_url,
                seo_default_title,
                seo_default_description,
                seo_default_image,
                seo_twitter_handle,
                seo_robots,
                web_app_name,
                web_app_short_name,
                web_app_theme_color,
                web_app_background_color,
                web_app_display,
                web_app_service_worker,
                stripe_monthly_pro,
                stripe_annual_pro,
                oauth_allowed_targets,
                updated_at
            )
            VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, now())
            ON CONFLICT (id) DO UPDATE SET
                app_name = EXCLUDED.app_name,
                site_url = EXCLUDED.site_url,
                seo_default_title = EXCLUDED.seo_default_title,
                seo_default_description = EXCLUDED.seo_default_description,
                seo_default_image = EXCLUDED.seo_default_image,
                seo_twitter_handle = EXCLUDED.seo_twitter_handle,
                seo_robots = EXCLUDED.seo_robots,
                web_app_name = EXCLUDED.web_app_name,
                web_app_short_name = EXCLUDED.web_app_short_name,
                web_app_theme_color = EXCLUDED.web_app_theme_color,
                web_app_background_color = EXCLUDED.web_app_background_color,
                web_app_display = EXCLUDED.web_app_display,
                web_app_service_worker = EXCLUDED.web_app_service_worker,
                stripe_monthly_pro = EXCLUDED.stripe_monthly_pro,
                stripe_annual_pro = EXCLUDED.stripe_annual_pro,
                oauth_allowed_targets = EXCLUDED.oauth_allowed_targets,
                updated_at = now()
            RETURNING app_name,
                      site_url,
                      seo_default_title,
                      seo_default_description,
                      seo_default_image,
                      seo_twitter_handle,
                      seo_robots,
                      web_app_name,
                      web_app_short_name,
                      web_app_theme_color,
                      web_app_background_color,
                      web_app_display,
                      web_app_service_worker,
                      stripe_monthly_pro,
                      stripe_annual_pro,
                      oauth_allowed_targets,
                      updated_at
            "#,
            update.app_name,
            update.site_url,
            update.seo_default_title,
            update.seo_default_description,
            update.seo_default_image,
            update.seo_twitter_handle,
            update.seo_robots,
            update.web_app_name,
            update.web_app_short_name,
            update.web_app_theme_color,
            update.web_app_background_color,
            update.web_app_display,
            update.web_app_service_worker,
            update.stripe_monthly_pro,
            update.stripe_annual_pro,
            update.oauth_allowed_targets,
        )
        .fetch_one(exec)
        .await?;

        Ok(row)
    }

    pub fn effective_site_url(&self, fallback_origin: &str) -> String {
        let configured = self.site_url.trim().trim_end_matches('/');
        if !configured.is_empty() {
            configured.to_string()
        } else {
            fallback_origin.trim_end_matches('/').to_string()
        }
    }

    pub fn seo_config(&self, fallback_origin: &str) -> SeoConfig {
        let site_url = self.effective_site_url(fallback_origin);
        let default_title = if self.seo_default_title.is_empty() {
            self.app_name.clone()
        } else {
            self.seo_default_title.clone()
        };
        let default_description = if self.seo_default_description.is_empty() {
            format!("{} is a full-stack Rust web application.", self.app_name)
        } else {
            self.seo_default_description.clone()
        };
        let robots = if self.seo_robots.is_empty() {
            "index,follow".to_string()
        } else {
            self.seo_robots.clone()
        };
        SeoConfig {
            site_url,
            default_title,
            default_description,
            default_image: self.seo_default_image.clone(),
            twitter_handle: self.seo_twitter_handle.clone(),
            robots,
        }
    }

    pub fn web_app_config(&self) -> WebAppConfig {
        WebAppConfig {
            name: if self.web_app_name.is_empty() {
                self.app_name.clone()
            } else {
                self.web_app_name.clone()
            },
            short_name: if self.web_app_short_name.is_empty() {
                self.app_name.clone()
            } else {
                self.web_app_short_name.clone()
            },
            theme_color: default_if_empty(&self.web_app_theme_color, "#0c0f1d"),
            background_color: default_if_empty(&self.web_app_background_color, "#0c0f1d"),
            display: default_if_empty(&self.web_app_display, "standalone"),
            service_worker_enabled: self.web_app_service_worker,
        }
    }

    pub fn oauth_allowed_targets_list(&self) -> Vec<String> {
        self.oauth_allowed_targets
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

impl Access<AppSettings> for User {
    fn can_read(&self, _entity: &AppSettings) -> bool {
        true
    }

    fn can_write(&self, _entity: &AppSettings) -> bool {
        self.is_admin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_update() -> UpdateAppSettings {
        UpdateAppSettings {
            app_name: "My Cool App".to_string(),
            site_url: "https://myapp.example.com/".to_string(),
            seo_default_title: String::new(),
            seo_default_description: String::new(),
            seo_default_image: String::new(),
            seo_twitter_handle: "@myapp".to_string(),
            seo_robots: String::new(),
            web_app_name: String::new(),
            web_app_short_name: String::new(),
            web_app_theme_color: String::new(),
            web_app_background_color: String::new(),
            web_app_display: "standalone".to_string(),
            web_app_service_worker: false,
            stripe_monthly_pro: "price_monthly".to_string(),
            stripe_annual_pro: "price_annual".to_string(),
            oauth_allowed_targets: "https://staging.example.com/, *.preview.example.com"
                .to_string(),
        }
    }

    #[test]
    fn validates_and_normalizes_settings() {
        let mut update = sample_update();
        update.validate().unwrap();
        assert_eq!(update.site_url, "https://myapp.example.com");
        assert_eq!(update.seo_robots, "index,follow");
        assert_eq!(update.web_app_theme_color, "#0c0f1d");
        assert_eq!(
            update.oauth_allowed_targets,
            "https://staging.example.com, *.preview.example.com"
        );

        let mut http_target = sample_update();
        http_target.oauth_allowed_targets = "http://localhost:8080".to_string();
        assert!(http_target.validate().is_err());
    }

    #[test]
    fn rejects_invalid_site_url_or_empty_name() {
        let mut empty_name = sample_update();
        empty_name.app_name = "   ".to_string();
        assert!(empty_name.validate().is_err());

        let mut bad_url = sample_update();
        bad_url.site_url = "https://myapp.example.com/subpath".to_string();
        assert!(bad_url.validate().is_err());

        let mut bad_display = sample_update();
        bad_display.web_app_display = "popup".to_string();
        assert!(bad_display.validate().is_err());
    }

    #[test]
    fn effective_configs_fall_back_to_app_name_and_inferred_origin() {
        let settings = AppSettings {
            app_name: "Acme".to_string(),
            ..AppSettings::default()
        };
        let seo = settings.seo_config("https://acme.up.railway.app");
        assert_eq!(seo.site_url, "https://acme.up.railway.app");
        assert_eq!(seo.default_title, "Acme");
        assert_eq!(
            seo.default_description,
            "Acme is a full-stack Rust web application."
        );
        let web_app = settings.web_app_config();
        assert_eq!(web_app.name, "Acme");
        assert_eq!(web_app.short_name, "Acme");
    }
}
