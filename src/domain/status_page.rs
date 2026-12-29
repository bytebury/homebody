//! Built-in native Status Page & Uptime Monitor domain models and SQL queries.
//!
//! Each `status-page` plugin service owns one `status_pages` row, zero or more
//! `status_page_monitors` (attached sibling services or custom HTTPS URLs),
//! compact per-day `status_page_daily_rollups`, and `status_page_incidents`.

use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::value_objects::slug::Slug;
use crate::infra::plugins::hooks;
use crate::prelude::*;
use chrono::{Duration, NaiveDate};
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration as StdDuration, Instant};

pub const HISTORY_DAYS: i64 = 30;
pub const MIN_CHECK_INTERVAL_SECS: i32 = 30;
pub const MAX_CHECK_INTERVAL_SECS: i32 = 3600;
const MAX_CUSTOM_MONITORS_PER_PAGE: i64 = 25;
const MAX_PATHS_PER_SERVICE: i64 = 10;

#[derive(Debug, Clone, Serialize)]
pub struct StatusPage {
    pub service_id: PrimaryKey,
    pub public_slug: String,
    pub title: String,
    pub subtitle: String,
    pub is_public: bool,
    pub check_interval_secs: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusMonitor {
    pub id: PrimaryKey,
    pub status_service_id: PrimaryKey,
    pub target_service_id: Option<PrimaryKey>,
    pub label: String,
    pub probe_url: String,
    pub probe_path: String,
    pub expected_status: i32,
    pub current_state: String,
    pub last_status_code: Option<i32>,
    pub last_latency_ms: Option<i32>,
    pub last_error: String,
    pub consecutive_failures: i32,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_changed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl StatusMonitor {
    pub fn is_custom_url(&self) -> bool {
        self.target_service_id.is_none()
    }

    pub fn state_label(&self) -> &'static str {
        match self.current_state.as_str() {
            "operational" => "Operational",
            "degraded" => "Degraded",
            "down" => "Down",
            "sleeping" => "Sleeping",
            "deploying" => "Deploying",
            _ => "Pending",
        }
    }

    pub fn led_class(&self) -> &'static str {
        match self.current_state.as_str() {
            "operational" => "led-running",
            "degraded" => "led-building",
            "down" => "led-failed",
            "sleeping" => "led-sleeping",
            "deploying" => "led-building",
            _ => "led-stopped",
        }
    }

    pub fn badge_class(&self) -> &'static str {
        match self.current_state.as_str() {
            "operational" => "badge-success",
            "degraded" => "badge-warning",
            "down" => "badge-danger",
            "sleeping" => "badge-indigo",
            "deploying" => "badge-accent",
            _ => "badge-neutral",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DailyRollup {
    pub monitor_id: PrimaryKey,
    pub day: NaiveDate,
    pub checks_total: i32,
    pub checks_ok: i32,
    pub checks_degraded: i32,
    pub checks_down: i32,
    pub latency_sum_ms: i64,
    pub latency_samples: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusIncident {
    pub id: PrimaryKey,
    pub status_service_id: PrimaryKey,
    pub title: String,
    pub body: String,
    pub status: String,
    pub impact: String,
    pub resolved_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl StatusIncident {
    pub fn is_resolved(&self) -> bool {
        self.status == "resolved"
    }

    pub fn status_label(&self) -> &'static str {
        match self.status.as_str() {
            "investigating" => "Investigating",
            "identified" => "Identified",
            "monitoring" => "Monitoring",
            "resolved" => "Resolved",
            _ => "Update",
        }
    }

    pub fn impact_badge_class(&self) -> &'static str {
        if self.is_resolved() {
            return "badge-success";
        }
        match self.impact.as_str() {
            "critical" | "major" => "badge-danger",
            "minor" => "badge-warning",
            _ => "badge-info",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DayBar {
    pub date_label: String,
    pub css_class: &'static str,
    pub tooltip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusMonitorView {
    pub monitor: StatusMonitor,
    pub uptime_pct: Option<f64>,
    pub uptime_label: String,
    pub avg_latency_ms: Option<i64>,
    pub bars: Vec<DayBar>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusPagePublicView {
    pub page: StatusPage,
    pub project_logo: String,
    pub project_custom_logo_url: String,
    pub overall_state: String,
    pub overall_label: String,
    pub overall_led_class: &'static str,
    pub overall_banner_class: &'static str,
    pub overall_uptime_label: String,
    pub monitors: Vec<StatusMonitorView>,
    pub active_incidents: Vec<StatusIncident>,
    pub past_incidents: Vec<StatusIncident>,
    pub last_checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct ProbeTransition {
    pub previous_state: String,
    pub new_state: String,
}

pub fn normalize_probe_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::BadRequest(
            "Probe path must be a single path without whitespace (max 256 chars).".into(),
        ));
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

pub fn validate_public_slug(raw: &str) -> Result<String> {
    let parsed = Slug::parse(raw)?;
    let s = parsed.as_str();
    if matches!(s, "api" | "assets" | "new" | "edit" | "admin" | "json") {
        return Err(AppError::BadRequest(format!(
            "Status page slug '{s}' is reserved."
        )));
    }
    Ok(s.to_string())
}

pub fn normalize_incident_status(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "investigating" => Ok("investigating"),
        "identified" => Ok("identified"),
        "monitoring" => Ok("monitoring"),
        "resolved" => Ok("resolved"),
        other => Err(AppError::BadRequest(format!(
            "Invalid incident status '{other}'. Use investigating, identified, monitoring, or resolved."
        ))),
    }
}

pub fn normalize_incident_impact(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok("none"),
        "minor" => Ok("minor"),
        "major" => Ok("major"),
        "critical" => Ok("critical"),
        other => Err(AppError::BadRequest(format!(
            "Invalid incident impact '{other}'. Use none, minor, major, or critical."
        ))),
    }
}

const STATUS_VIEW_CACHE_TTL: StdDuration = StdDuration::from_secs(15);

type StatusViewCacheMap =
    std::collections::HashMap<PrimaryKey, (Instant, Arc<StatusPagePublicView>)>;

static STATUS_VIEW_CACHE: LazyLock<Mutex<StatusViewCacheMap>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

impl StatusPage {
    pub fn invalidate_cache(service_id: PrimaryKey) {
        let mut guard = STATUS_VIEW_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&service_id);
    }

    /// Returns a 15-second cached `Arc<StatusPagePublicView>` to serve high-QPS
    /// `/status/{slug}/badge.svg`, `/json`, and HTML hits without hitting Postgres
    /// 4 times per request.
    pub async fn cached_public_view(db: &PgPool, page: Self) -> Result<Arc<StatusPagePublicView>> {
        let sid = page.service_id;
        {
            let guard = STATUS_VIEW_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, cached)) = guard.get(&sid)
                && ts.elapsed() < STATUS_VIEW_CACHE_TTL
                && cached.page.updated_at == page.updated_at
            {
                return Ok(Arc::clone(cached));
            }
        }
        let view = Arc::new(Self::build_public_view(db, page).await?);
        let mut guard = STATUS_VIEW_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.retain(|_, (ts, _)| ts.elapsed() < STATUS_VIEW_CACHE_TTL);
            if guard.len() >= 256 {
                guard.clear();
            }
        }
        guard.insert(sid, (Instant::now(), Arc::clone(&view)));
        Ok(view)
    }

    pub async fn find_by_service_id(db: &PgPool, service_id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            StatusPage,
            r#"
            SELECT service_id, public_slug, title, subtitle, is_public,
                   check_interval_secs, created_at, updated_at
              FROM status_pages
             WHERE service_id = $1
            "#,
            service_id
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_public_slug(db: &PgPool, public_slug: &str) -> Result<Option<Self>> {
        let clean = public_slug.trim().to_ascii_lowercase();
        let row = sqlx::query_as!(
            StatusPage,
            r#"
            SELECT sp.service_id, sp.public_slug, sp.title, sp.subtitle, sp.is_public,
                   sp.check_interval_secs, sp.created_at, sp.updated_at
              FROM status_pages sp
              JOIN services s ON s.id = sp.service_id
             WHERE sp.public_slug = $1
               AND s.scheduled_delete_at IS NULL
            "#,
            clean
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Creates the `status_pages` metadata row for a `status-page` service if
    /// it doesn't exist yet, picking a collision-free public slug from the project.
    pub async fn ensure_for_service(
        db: &PgPool,
        service: &Service,
        project: &Project,
    ) -> Result<Self> {
        if let Some(existing) = Self::find_by_service_id(db, service.id).await? {
            return Ok(existing);
        }

        let base_slug = project.slug.as_str();
        let title = format!("{} Status", project.name);
        let subtitle = "Live service availability and incident history".to_string();

        for suffix in 0..=20 {
            let candidate = if suffix == 0 {
                base_slug.to_string()
            } else if suffix == 1 {
                format!("{base_slug}-status")
            } else {
                format!("{base_slug}-{suffix}")
            };
            let Ok(clean_slug) = validate_public_slug(&candidate) else {
                continue;
            };
            let inserted = sqlx::query_as!(
                StatusPage,
                r#"
                INSERT INTO status_pages (service_id, public_slug, title, subtitle)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (public_slug) DO NOTHING
                RETURNING service_id, public_slug, title, subtitle, is_public,
                          check_interval_secs, created_at, updated_at
                "#,
                service.id,
                clean_slug,
                title,
                subtitle,
            )
            .fetch_optional(db)
            .await?;

            if let Some(page) = inserted {
                return Ok(page);
            }
            if let Some(existing) = Self::find_by_service_id(db, service.id).await? {
                return Ok(existing);
            }
        }

        let fallback_slug = format!("status-{}", service.id);
        let page = sqlx::query_as!(
            StatusPage,
            r#"
            INSERT INTO status_pages (service_id, public_slug, title, subtitle)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (service_id) DO UPDATE SET updated_at = NOW()
            RETURNING service_id, public_slug, title, subtitle, is_public,
                      check_interval_secs, created_at, updated_at
            "#,
            service.id,
            fallback_slug,
            title,
            subtitle,
        )
        .fetch_one(db)
        .await?;
        Ok(page)
    }

    /// Clones a source environment's `StatusPage` metadata into `target_service`,
    /// preserving `is_public`, `subtitle`, and `check_interval_secs` while giving
    /// the cloned environment its own non-colliding slug and title.
    pub async fn clone_from_source(
        db: &PgPool,
        src: &StatusPage,
        target_service: &Service,
        project: &Project,
        target_env: &crate::domain::environment::Environment,
    ) -> Result<Self> {
        let base_slug = format!("{}-{}", project.slug.as_str(), target_env.slug.as_str());
        let title = format!("{} ({}) Status", project.name, target_env.name);
        let trimmed_title: String = title.chars().take(120).collect();

        for suffix in 0..=20 {
            let candidate = if suffix == 0 {
                base_slug.clone()
            } else {
                format!("{base_slug}-{suffix}")
            };
            let Ok(clean_slug) = validate_public_slug(&candidate) else {
                continue;
            };
            let inserted = sqlx::query_as!(
                StatusPage,
                r#"
                INSERT INTO status_pages (service_id, public_slug, title, subtitle, is_public, check_interval_secs)
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (public_slug) DO NOTHING
                RETURNING service_id, public_slug, title, subtitle, is_public,
                          check_interval_secs, created_at, updated_at
                "#,
                target_service.id,
                clean_slug,
                trimmed_title,
                src.subtitle,
                src.is_public,
                src.check_interval_secs,
            )
            .fetch_optional(db)
            .await?;

            if let Some(page) = inserted {
                Self::invalidate_cache(page.service_id);
                return Ok(page);
            }
        }

        let fallback_slug = format!("status-{}", target_service.id);
        let page = sqlx::query_as!(
            StatusPage,
            r#"
            INSERT INTO status_pages (service_id, public_slug, title, subtitle, is_public, check_interval_secs)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (service_id) DO UPDATE
               SET title = EXCLUDED.title,
                   subtitle = EXCLUDED.subtitle,
                   is_public = EXCLUDED.is_public,
                   check_interval_secs = EXCLUDED.check_interval_secs,
                   updated_at = NOW()
            RETURNING service_id, public_slug, title, subtitle, is_public,
                      check_interval_secs, created_at, updated_at
            "#,
            target_service.id,
            fallback_slug,
            trimmed_title,
            src.subtitle,
            src.is_public,
            src.check_interval_secs,
        )
        .fetch_one(db)
        .await?;
        Self::invalidate_cache(page.service_id);
        Ok(page)
    }

    pub async fn update_settings(
        db: &PgPool,
        service_id: PrimaryKey,
        public_slug: &str,
        title: &str,
        subtitle: &str,
        is_public: bool,
        check_interval_secs: i32,
    ) -> Result<Self> {
        let slug = validate_public_slug(public_slug)?;
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 120 {
            return Err(AppError::BadRequest(
                "Status page title must be between 1 and 120 characters.".into(),
            ));
        }
        let subtitle = subtitle.trim();
        if subtitle.chars().count() > 240 {
            return Err(AppError::BadRequest(
                "Status page subtitle must be 240 characters or fewer.".into(),
            ));
        }
        let interval = check_interval_secs.clamp(MIN_CHECK_INTERVAL_SECS, MAX_CHECK_INTERVAL_SECS);

        let row = sqlx::query_as!(
            StatusPage,
            r#"
            UPDATE status_pages
               SET public_slug = $2,
                   title = $3,
                   subtitle = $4,
                   is_public = $5,
                   check_interval_secs = $6,
                   updated_at = NOW()
             WHERE service_id = $1
            RETURNING service_id, public_slug, title, subtitle, is_public,
                      check_interval_secs, created_at, updated_at
            "#,
            service_id,
            slug,
            title,
            subtitle,
            is_public,
            interval,
        )
        .fetch_optional(db)
        .await
        .map_err(|err| {
            if err
                .as_database_error()
                .and_then(|d| d.constraint())
                .is_some_and(|c| c.contains("public_slug"))
            {
                AppError::BadRequest(format!(
                    "Status page URL slug '{slug}' is already in use by another status page."
                ))
            } else {
                AppError::from(err)
            }
        })?
        .ok_or_else(|| AppError::NotFound("Status page not found.".into()))?;

        Self::invalidate_cache(service_id);
        Ok(row)
    }

    pub async fn list_active_pages(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            StatusPage,
            r#"
            SELECT sp.service_id, sp.public_slug, sp.title, sp.subtitle, sp.is_public,
                   sp.check_interval_secs, sp.created_at, sp.updated_at
              FROM status_pages sp
              JOIN services s ON s.id = sp.service_id
             WHERE s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY sp.service_id ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Loads monitors, 30-day rollups, incidents, and owning project logo in
    /// parallel (zero N+1 queries) and assembles the public status page view model.
    pub async fn build_public_view(db: &PgPool, page: Self) -> Result<StatusPagePublicView> {
        let since = Utc::now().date_naive() - Duration::days(HISTORY_DAYS - 1);
        let (monitors_res, rollups_res, incidents_res, meta_res) = tokio::join!(
            StatusMonitor::list_for_page(db, page.service_id),
            DailyRollup::list_for_page_since(db, page.service_id, since),
            StatusIncident::list_for_page(db, page.service_id, 20),
            sqlx::query!(
                r#"
                SELECT p.logo, s.status
                  FROM services s
                  JOIN projects p ON p.id = s.project_id
                 WHERE s.id = $1
                "#,
                page.service_id
            )
            .fetch_optional(db),
        );
        let monitors = monitors_res?;
        let rollups = rollups_res?;
        let incidents = incidents_res?;
        let (project_logo, monitoring_paused) = match meta_res.ok().flatten() {
            Some(row) => (row.logo, row.status != "running"),
            None => ("rocket".into(), false),
        };
        let project_custom_logo_url = if let Some(hash) = project_logo.strip_prefix("custom:")
            && !hash.is_empty()
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            format!("/status/{}/logo?v={hash}", page.public_slug)
        } else {
            String::new()
        };

        let mut rollup_map: HashMap<(PrimaryKey, NaiveDate), DailyRollup> =
            HashMap::with_capacity(rollups.len());
        for r in rollups {
            rollup_map.insert((r.monitor_id, r.day), r);
        }

        let today = Utc::now().date_naive();
        let last_checked_at = monitors.iter().filter_map(|m| m.last_checked_at).max();

        let mut total_checks_all: i64 = 0;
        let mut ok_checks_all: i64 = 0;
        let mut monitor_views = Vec::with_capacity(monitors.len());

        for monitor in monitors {
            let (bars, m_total, m_ok, lat_sum, lat_samples) =
                build_day_bars(monitor.id, today, &rollup_map);
            total_checks_all += m_total;
            ok_checks_all += m_ok;

            let uptime_pct = if m_total > 0 {
                Some((m_ok as f64 / m_total as f64) * 100.0)
            } else {
                None
            };
            let uptime_label = match uptime_pct {
                Some(pct) if (pct - 100.0).abs() < 0.005 => "100%".to_string(),
                Some(pct) => format!("{pct:.2}%"),
                None if monitor.current_state == "sleeping" => String::new(),
                None => "Pending".to_string(),
            };
            let avg_latency_ms = if lat_samples > 0 {
                Some(lat_sum / lat_samples)
            } else {
                monitor.last_latency_ms.map(i64::from)
            };

            monitor_views.push(StatusMonitorView {
                monitor,
                uptime_pct,
                uptime_label,
                avg_latency_ms,
                bars,
            });
        }

        let (active_incidents, past_incidents): (Vec<_>, Vec<_>) =
            incidents.into_iter().partition(|inc| !inc.is_resolved());

        let has_down = monitor_views
            .iter()
            .any(|v| v.monitor.current_state == "down")
            || active_incidents
                .iter()
                .any(|i| matches!(i.impact.as_str(), "major" | "critical"));
        let has_degraded = monitor_views
            .iter()
            .any(|v| v.monitor.current_state == "degraded")
            || active_incidents.iter().any(|i| i.impact == "minor");

        let all_unknown = !monitor_views.is_empty()
            && monitor_views
                .iter()
                .all(|v| v.monitor.current_state == "unknown");

        let (overall_state, overall_label, overall_led_class, overall_banner_class) =
            if monitoring_paused {
                (
                    "paused",
                    "Monitoring Paused",
                    "led-stopped",
                    "status-banner-neutral",
                )
            } else if monitor_views.is_empty() && active_incidents.is_empty() {
                (
                    "empty",
                    "No Monitors Attached Yet",
                    "led-stopped",
                    "status-banner-neutral",
                )
            } else if has_down {
                (
                    "outage",
                    "Service Disruption Detected",
                    "led-failed",
                    "status-banner-down",
                )
            } else if has_degraded {
                (
                    "degraded",
                    "Degraded Performance",
                    "led-building",
                    "status-banner-degraded",
                )
            } else if all_unknown && active_incidents.is_empty() {
                (
                    "pending",
                    "Pending Initial Checks",
                    "led-stopped",
                    "status-banner-neutral",
                )
            } else {
                (
                    "operational",
                    "All Systems Operational",
                    "led-running",
                    "status-banner-ok",
                )
            };

        let overall_uptime_label = if total_checks_all > 0 {
            let pct = (ok_checks_all as f64 / total_checks_all as f64) * 100.0;
            if (pct - 100.0).abs() < 0.005 {
                "100%".to_string()
            } else {
                format!("{pct:.2}%")
            }
        } else {
            "Pending".to_string()
        };

        Ok(StatusPagePublicView {
            page,
            project_logo,
            project_custom_logo_url,
            overall_state: overall_state.to_string(),
            overall_label: overall_label.to_string(),
            overall_led_class,
            overall_banner_class,
            overall_uptime_label,
            monitors: monitor_views,
            active_incidents,
            past_incidents,
            last_checked_at,
        })
    }
}

fn build_day_bars(
    monitor_id: PrimaryKey,
    today: NaiveDate,
    rollups: &HashMap<(PrimaryKey, NaiveDate), DailyRollup>,
) -> (Vec<DayBar>, i64, i64, i64, i64) {
    let mut bars = Vec::with_capacity(HISTORY_DAYS as usize);
    let mut total_checks: i64 = 0;
    let mut ok_checks: i64 = 0;
    let mut latency_sum: i64 = 0;
    let mut latency_samples: i64 = 0;

    for offset in (0..HISTORY_DAYS).rev() {
        let day = today - Duration::days(offset);
        let date_label = day.format("%b %d").to_string();
        if let Some(r) = rollups.get(&(monitor_id, day))
            && r.checks_total > 0
        {
            let tot = i64::from(r.checks_total);
            let up = (i64::from(r.checks_ok) + i64::from(r.checks_degraded)).min(tot);
            total_checks += tot;
            ok_checks += up;
            latency_sum += r.latency_sum_ms;
            latency_samples += i64::from(r.latency_samples);

            let pct = (up as f64 / tot as f64) * 100.0;
            let degraded_ratio = f64::from(r.checks_degraded) / tot as f64;
            let css_class =
                if (r.checks_down >= 2 && pct < 98.0) || (r.checks_down > 0 && pct < 95.0) {
                    "uptime-bar-down"
                } else if r.checks_down > 0 || (r.checks_degraded >= 3 && degraded_ratio > 0.05) {
                    "uptime-bar-degraded"
                } else {
                    "uptime-bar-ok"
                };
            let lat_part = if r.latency_samples > 0 {
                format!(
                    " ({} ms avg)",
                    r.latency_sum_ms / i64::from(r.latency_samples)
                )
            } else {
                String::new()
            };
            let tooltip = format!("{date_label}: {pct:.1}% uptime{lat_part}");
            bars.push(DayBar {
                date_label,
                css_class,
                tooltip,
            });
        } else {
            bars.push(DayBar {
                date_label: date_label.clone(),
                css_class: "uptime-bar-empty",
                tooltip: format!("{date_label}: No data"),
            });
        }
    }

    (bars, total_checks, ok_checks, latency_sum, latency_samples)
}

impl StatusMonitor {
    pub async fn list_for_page(db: &PgPool, status_service_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            StatusMonitor,
            r#"
            SELECT id, status_service_id, target_service_id, label, probe_url,
                   probe_path, expected_status, current_state, last_status_code,
                   last_latency_ms, last_error, consecutive_failures,
                   last_checked_at, last_changed_at, created_at
              FROM status_page_monitors
             WHERE status_service_id = $1
             ORDER BY (target_service_id IS NULL) ASC, id ASC
            "#,
            status_service_id
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Synchronizes attached sibling-service monitors for a `status-page`
    /// plugin while preserving additional configured paths, custom URL monitors,
    /// and existing check history. Non-eligible services (databases / plugins)
    /// are excluded automatically.
    pub async fn sync_attached_services(
        db: &PgPool,
        status_service_id: PrimaryKey,
        env_services: &[Service],
        attached_ids: &[PrimaryKey],
    ) -> Result<()> {
        let attached_set: HashSet<PrimaryKey> = attached_ids.iter().copied().collect();
        let eligible_set: HashSet<PrimaryKey> = env_services
            .iter()
            .filter(|s| s.is_status_page_eligible())
            .map(|s| s.id)
            .collect();
        let existing = Self::list_for_page(db, status_service_id).await?;

        // Remove detached or ineligible sibling-service monitors (never touch custom URL monitors).
        for m in &existing {
            if let Some(tid) = m.target_service_id
                && (!attached_set.contains(&tid) || !eligible_set.contains(&tid))
            {
                sqlx::query!(
                    "DELETE FROM status_page_monitors WHERE id = $1 AND status_service_id = $2",
                    m.id,
                    status_service_id
                )
                .execute(db)
                .await?;
            }
        }

        let existing_targets: HashSet<PrimaryKey> = existing
            .iter()
            .filter_map(|m| m.target_service_id)
            .collect();

        // Ensure every eligible attached service has at least one default `/` path monitor.
        for svc in env_services {
            if !attached_set.contains(&svc.id)
                || !svc.is_status_page_eligible()
                || existing_targets.contains(&svc.id)
            {
                continue;
            }
            sqlx::query!(
                r#"
                INSERT INTO status_page_monitors (status_service_id, target_service_id, label, probe_path)
                VALUES ($1, $2, $3, '/')
                ON CONFLICT (status_service_id, target_service_id, probe_path)
                WHERE target_service_id IS NOT NULL
                DO NOTHING
                "#,
                status_service_id,
                svc.id,
                svc.name,
            )
            .execute(db)
            .await?;
        }

        StatusPage::invalidate_cache(status_service_id);
        Ok(())
    }

    /// Clones every monitor (including extra health paths, custom labels, and
    /// external HTTPS URL monitors) from `src_status_service_id` to
    /// `dst_status_service_id`, remapping `target_service_id` via `id_map`.
    pub async fn clone_for_page(
        db: &PgPool,
        src_status_service_id: PrimaryKey,
        dst_status_service_id: PrimaryKey,
        id_map: &std::collections::HashMap<PrimaryKey, PrimaryKey>,
        dst_services: &[Service],
    ) -> Result<()> {
        let src_monitors = Self::list_for_page(db, src_status_service_id).await?;
        for m in src_monitors {
            if let Some(old_target) = m.target_service_id {
                let Some(&new_target) = id_map.get(&old_target) else {
                    continue;
                };
                if !dst_services
                    .iter()
                    .any(|s| s.id == new_target && s.is_status_page_eligible())
                {
                    continue;
                }
                sqlx::query!(
                    r#"
                    INSERT INTO status_page_monitors (status_service_id, target_service_id, label, probe_path, expected_status)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT DO NOTHING
                    "#,
                    dst_status_service_id,
                    new_target,
                    m.label,
                    m.probe_path,
                    m.expected_status,
                )
                .execute(db)
                .await?;
            } else if !m.probe_url.trim().is_empty() {
                sqlx::query!(
                    r#"
                    INSERT INTO status_page_monitors (status_service_id, label, probe_url, expected_status)
                    VALUES ($1, $2, $3, $4)
                    "#,
                    dst_status_service_id,
                    m.label,
                    m.probe_url,
                    m.expected_status,
                )
                .execute(db)
                .await?;
            }
        }
        StatusPage::invalidate_cache(dst_status_service_id);
        Ok(())
    }

    /// Adds an additional health check path monitor (e.g. `/api/health`) to an
    /// already-attached eligible application service.
    pub async fn add_service_path(
        db: &PgPool,
        status_service_id: PrimaryKey,
        target_service: &Service,
        raw_label: &str,
        raw_path: &str,
    ) -> Result<Self> {
        if !target_service.is_status_page_eligible() {
            return Err(AppError::BadRequest(
                "Only application services are eligible for Status Page monitoring.".into(),
            ));
        }
        let path = normalize_probe_path(raw_path)?;
        let label = raw_label.trim();
        let display_label = if label.is_empty() {
            if path == "/" {
                target_service.name.clone()
            } else {
                format!("{} ({path})", target_service.name)
            }
        } else {
            if label.chars().count() > 80 {
                return Err(AppError::BadRequest(
                    "Monitor label must be 80 characters or fewer.".into(),
                ));
            }
            label.to_string()
        };

        let count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM status_page_monitors WHERE status_service_id = $1 AND target_service_id = $2",
            status_service_id,
            target_service.id,
        )
        .fetch_one(db)
        .await?
        .unwrap_or(0);
        if count >= MAX_PATHS_PER_SERVICE {
            return Err(AppError::BadRequest(format!(
                "Maximum of {MAX_PATHS_PER_SERVICE} health paths per service."
            )));
        }

        let row = sqlx::query_as!(
            StatusMonitor,
            r#"
            INSERT INTO status_page_monitors (status_service_id, target_service_id, label, probe_path)
            VALUES ($1, $2, $3, $4)
            RETURNING id, status_service_id, target_service_id, label, probe_url,
                      probe_path, expected_status, current_state, last_status_code,
                      last_latency_ms, last_error, consecutive_failures,
                      last_checked_at, last_changed_at, created_at
            "#,
            status_service_id,
            target_service.id,
            display_label,
            path,
        )
        .fetch_one(db)
        .await
        .map_err(|err| {
            if err
                .as_database_error()
                .and_then(|d| d.constraint())
                .is_some_and(|c| c.contains("target_path_unique"))
            {
                AppError::BadRequest(format!(
                    "Path '{path}' is already monitored on {}.",
                    target_service.name
                ))
            } else {
                AppError::from(err)
            }
        })?;
        StatusPage::invalidate_cache(status_service_id);
        Ok(row)
    }

    /// Removes a single path monitor from an attached service (refuses to delete
    /// the last remaining path so callers use Detach instead).
    pub async fn delete_service_path(
        db: &PgPool,
        status_service_id: PrimaryKey,
        monitor_id: PrimaryKey,
    ) -> Result<()> {
        let target_service_id = sqlx::query_scalar!(
            r#"
            SELECT target_service_id
              FROM status_page_monitors
             WHERE id = $1 AND status_service_id = $2
            "#,
            monitor_id,
            status_service_id,
        )
        .fetch_optional(db)
        .await?
        .flatten()
        .ok_or_else(|| AppError::NotFound("Service path monitor not found.".into()))?;

        let count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM status_page_monitors WHERE status_service_id = $1 AND target_service_id = $2",
            status_service_id,
            target_service_id,
        )
        .fetch_one(db)
        .await?
        .unwrap_or(0);
        if count <= 1 {
            return Err(AppError::BadRequest(
                "At least one path is required while attached. Click Detach to stop monitoring this service."
                    .into(),
            ));
        }

        sqlx::query!(
            "DELETE FROM status_page_monitors WHERE id = $1 AND status_service_id = $2",
            monitor_id,
            status_service_id,
        )
        .execute(db)
        .await?;
        StatusPage::invalidate_cache(status_service_id);
        Ok(())
    }

    pub async fn create_custom(
        db: &PgPool,
        status_service_id: PrimaryKey,
        label: &str,
        raw_url: &str,
    ) -> Result<Self> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Monitor label must be between 1 and 80 characters.".into(),
            ));
        }
        let validated_url = hooks::validate_webhook_url(raw_url).map_err(|_| {
            AppError::BadRequest(
                "Custom monitor URL must be a valid public https:// URL (localhost and private IPs are blocked)."
                    .into(),
            )
        })?;

        let count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM status_page_monitors WHERE status_service_id = $1 AND target_service_id IS NULL",
            status_service_id
        )
        .fetch_one(db)
        .await?
        .unwrap_or(0);
        if count >= MAX_CUSTOM_MONITORS_PER_PAGE {
            return Err(AppError::BadRequest(format!(
                "Maximum of {MAX_CUSTOM_MONITORS_PER_PAGE} custom external URL monitors per status page."
            )));
        }

        let url_str = validated_url.to_string();
        let row = sqlx::query_as!(
            StatusMonitor,
            r#"
            INSERT INTO status_page_monitors (status_service_id, label, probe_url)
            VALUES ($1, $2, $3)
            RETURNING id, status_service_id, target_service_id, label, probe_url,
                      probe_path, expected_status, current_state, last_status_code,
                      last_latency_ms, last_error, consecutive_failures,
                      last_checked_at, last_changed_at, created_at
            "#,
            status_service_id,
            label,
            url_str,
        )
        .fetch_one(db)
        .await?;
        StatusPage::invalidate_cache(status_service_id);
        Ok(row)
    }

    pub async fn update_probe_path(
        db: &PgPool,
        status_service_id: PrimaryKey,
        monitor_id: PrimaryKey,
        probe_path: &str,
    ) -> Result<()> {
        let path = normalize_probe_path(probe_path)?;
        let res = sqlx::query!(
            r#"
            UPDATE status_page_monitors
               SET probe_path = $3
             WHERE id = $1
               AND status_service_id = $2
               AND target_service_id IS NOT NULL
            "#,
            monitor_id,
            status_service_id,
            path,
        )
        .execute(db)
        .await
        .map_err(|err| {
            if err
                .as_database_error()
                .and_then(|d| d.constraint())
                .is_some_and(|c| c.contains("target_path_unique"))
            {
                AppError::BadRequest(format!(
                    "Path '{path}' is already monitored on this service."
                ))
            } else {
                AppError::from(err)
            }
        })?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("Monitor not found.".into()));
        }
        StatusPage::invalidate_cache(status_service_id);
        Ok(())
    }

    pub async fn delete_custom(
        db: &PgPool,
        status_service_id: PrimaryKey,
        monitor_id: PrimaryKey,
    ) -> Result<()> {
        let res = sqlx::query!(
            r#"
            DELETE FROM status_page_monitors
             WHERE id = $1
               AND status_service_id = $2
               AND target_service_id IS NULL
            "#,
            monitor_id,
            status_service_id,
        )
        .execute(db)
        .await?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("Custom monitor not found.".into()));
        }
        StatusPage::invalidate_cache(status_service_id);
        Ok(())
    }

    /// Updates live monitor state and upserts today's daily rollup atomically.
    /// States `sleeping` and `deploying` update live display state without
    /// penalizing uptime rollups or firing outage alerts.
    pub async fn record_probe_result(
        db: &PgPool,
        monitor: &StatusMonitor,
        raw_state: &str,
        status_code: Option<i32>,
        latency_ms: Option<i32>,
        error_msg: &str,
    ) -> Result<ProbeTransition> {
        let is_failure = raw_state == "down";
        let is_explicit_service_down = error_msg.starts_with("Service is ");
        let consecutive_failures = if is_failure {
            monitor.consecutive_failures.saturating_add(1)
        } else {
            0
        };

        // Absorb isolated 1-check network blips completely:
        // - 1st transient failure: keep previous healthy state and skip rollup
        // - 2nd consecutive failure: flip to `degraded`
        // - 3rd consecutive failure (or explicit stopped/failed service): `down`
        let is_absorbed_blip = is_failure && !is_explicit_service_down && consecutive_failures == 1;
        let effective_state = if is_explicit_service_down {
            raw_state
        } else if is_absorbed_blip {
            if monitor.current_state == "operational" {
                "operational"
            } else {
                monitor.current_state.as_str()
            }
        } else if is_failure && consecutive_failures == 2 {
            "degraded"
        } else {
            raw_state
        };

        let changed = monitor.current_state != effective_state;
        let trimmed_err: String = error_msg.chars().take(240).collect();

        sqlx::query!(
            r#"
            UPDATE status_page_monitors
               SET current_state = $2,
                   last_status_code = $3,
                   last_latency_ms = $4,
                   last_error = $5,
                   consecutive_failures = $6,
                   last_checked_at = NOW(),
                   last_changed_at = CASE WHEN $7 THEN NOW() ELSE last_changed_at END
             WHERE id = $1
            "#,
            monitor.id,
            effective_state,
            status_code,
            latency_ms,
            trimmed_err,
            consecutive_failures,
            changed,
        )
        .execute(db)
        .await?;

        // Roll up confirmed probe outcomes (skip sleeping, deploying, and
        // unconfirmed 1st-tick network blips so little hiccups never stain bars).
        if !is_absorbed_blip && matches!(effective_state, "operational" | "degraded" | "down") {
            let today = Utc::now().date_naive();
            let inc_ok: i32 = i32::from(effective_state == "operational");
            let inc_deg: i32 = i32::from(effective_state == "degraded");
            let inc_down: i32 = i32::from(effective_state == "down");
            let lat_add: i64 = latency_ms.map(i64::from).unwrap_or(0).max(0);
            let lat_cnt: i32 = i32::from(latency_ms.is_some());

            sqlx::query!(
                r#"
                INSERT INTO status_page_daily_rollups
                    (monitor_id, day, checks_total, checks_ok, checks_degraded, checks_down, latency_sum_ms, latency_samples)
                VALUES ($1, $2, 1, $3, $4, $5, $6, $7)
                ON CONFLICT (monitor_id, day) DO UPDATE
                   SET checks_total = status_page_daily_rollups.checks_total + 1,
                       checks_ok = status_page_daily_rollups.checks_ok + EXCLUDED.checks_ok,
                       checks_degraded = status_page_daily_rollups.checks_degraded + EXCLUDED.checks_degraded,
                       checks_down = status_page_daily_rollups.checks_down + EXCLUDED.checks_down,
                       latency_sum_ms = status_page_daily_rollups.latency_sum_ms + EXCLUDED.latency_sum_ms,
                       latency_samples = status_page_daily_rollups.latency_samples + EXCLUDED.latency_samples
                "#,
                monitor.id,
                today,
                inc_ok,
                inc_deg,
                inc_down,
                lat_add,
                lat_cnt,
            )
            .execute(db)
            .await?;
        }

        StatusPage::invalidate_cache(monitor.status_service_id);
        Ok(ProbeTransition {
            previous_state: monitor.current_state.clone(),
            new_state: effective_state.to_string(),
        })
    }
}

impl DailyRollup {
    pub async fn list_for_page_since(
        db: &PgPool,
        status_service_id: PrimaryKey,
        since: NaiveDate,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            DailyRollup,
            r#"
            SELECT r.monitor_id, r.day, r.checks_total, r.checks_ok,
                   r.checks_degraded, r.checks_down, r.latency_sum_ms, r.latency_samples
              FROM status_page_daily_rollups r
              JOIN status_page_monitors m ON m.id = r.monitor_id
             WHERE m.status_service_id = $1
               AND r.day >= $2
             ORDER BY r.day ASC
            "#,
            status_service_id,
            since,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn prune_older_than(db: &PgPool, keep_days: i64) -> Result<u64> {
        let cutoff = Utc::now().date_naive() - Duration::days(keep_days);
        let res = sqlx::query!(
            "DELETE FROM status_page_daily_rollups WHERE day < $1",
            cutoff
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected())
    }
}

impl StatusIncident {
    pub async fn list_for_page(
        db: &PgPool,
        status_service_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            StatusIncident,
            r#"
            SELECT id, status_service_id, title, body, status, impact,
                   resolved_at, created_at, updated_at
              FROM status_page_incidents
             WHERE status_service_id = $1
             ORDER BY created_at DESC
             LIMIT $2
            "#,
            status_service_id,
            limit.clamp(1, 100),
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn create(
        db: &PgPool,
        status_service_id: PrimaryKey,
        title: &str,
        body: &str,
        status: &str,
        impact: &str,
    ) -> Result<Self> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 160 {
            return Err(AppError::BadRequest(
                "Incident title must be between 1 and 160 characters.".into(),
            ));
        }
        let body = body.trim();
        if body.chars().count() > 4000 {
            return Err(AppError::BadRequest(
                "Incident details must be 4000 characters or fewer.".into(),
            ));
        }
        let status = normalize_incident_status(status)?;
        let impact = normalize_incident_impact(impact)?;
        let resolved_at = (status == "resolved").then(Utc::now);

        let row = sqlx::query_as!(
            StatusIncident,
            r#"
            INSERT INTO status_page_incidents
                (status_service_id, title, body, status, impact, resolved_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, status_service_id, title, body, status, impact,
                      resolved_at, created_at, updated_at
            "#,
            status_service_id,
            title,
            body,
            status,
            impact,
            resolved_at,
        )
        .fetch_one(db)
        .await?;
        StatusPage::invalidate_cache(status_service_id);
        Ok(row)
    }

    pub async fn update(
        db: &PgPool,
        status_service_id: PrimaryKey,
        incident_id: PrimaryKey,
        status: &str,
        body: Option<&str>,
    ) -> Result<Self> {
        let status = normalize_incident_status(status)?;
        let is_resolved = status == "resolved";
        if let Some(b) = body
            && b.trim().chars().count() > 4000
        {
            return Err(AppError::BadRequest(
                "Incident details must be 4000 characters or fewer.".into(),
            ));
        }
        let body_opt = body.map(|b| b.trim().to_string());

        let row = sqlx::query_as!(
            StatusIncident,
            r#"
            UPDATE status_page_incidents
               SET status = $3,
                   body = COALESCE($4, body),
                   resolved_at = CASE WHEN $5 THEN COALESCE(resolved_at, NOW()) ELSE NULL END,
                   updated_at = NOW()
             WHERE id = $1 AND status_service_id = $2
            RETURNING id, status_service_id, title, body, status, impact,
                      resolved_at, created_at, updated_at
            "#,
            incident_id,
            status_service_id,
            status,
            body_opt,
            is_resolved,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Incident not found.".into()))?;
        StatusPage::invalidate_cache(status_service_id);
        Ok(row)
    }

    pub async fn delete(
        db: &PgPool,
        status_service_id: PrimaryKey,
        incident_id: PrimaryKey,
    ) -> Result<()> {
        let res = sqlx::query!(
            "DELETE FROM status_page_incidents WHERE id = $1 AND status_service_id = $2",
            incident_id,
            status_service_id,
        )
        .execute(db)
        .await?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("Incident not found.".into()));
        }
        StatusPage::invalidate_cache(status_service_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_probe_paths_and_public_slugs() {
        assert_eq!(normalize_probe_path("").unwrap(), "/");
        assert_eq!(normalize_probe_path("health").unwrap(), "/health");
        assert_eq!(
            normalize_probe_path("/api/healthz").unwrap(),
            "/api/healthz"
        );
        assert!(normalize_probe_path("/bad path").is_err());

        assert_eq!(
            validate_public_slug("my-app-status").unwrap(),
            "my-app-status"
        );
        assert!(validate_public_slug("admin").is_err());
        assert!(validate_public_slug("api").is_err());
    }

    #[test]
    fn builds_thirty_day_bars_with_clean_classes() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 29).unwrap();
        let mut rollups = HashMap::new();
        rollups.insert(
            (1, today),
            DailyRollup {
                monitor_id: 1,
                day: today,
                checks_total: 100,
                checks_ok: 100,
                checks_degraded: 0,
                checks_down: 0,
                latency_sum_ms: 4200,
                latency_samples: 100,
            },
        );
        rollups.insert(
            (1, today - Duration::days(1)),
            DailyRollup {
                monitor_id: 1,
                day: today - Duration::days(1),
                checks_total: 10,
                checks_ok: 7,
                checks_degraded: 0,
                checks_down: 3,
                latency_sum_ms: 0,
                latency_samples: 0,
            },
        );

        let (bars, total, ok, lat_sum, lat_samples) = build_day_bars(1, today, &rollups);
        assert_eq!(bars.len(), HISTORY_DAYS as usize);
        assert_eq!(total, 110);
        assert_eq!(ok, 107);
        assert_eq!(lat_sum, 4200);
        assert_eq!(lat_samples, 100);
        assert_eq!(bars.last().unwrap().css_class, "uptime-bar-ok");
        assert_eq!(bars[bars.len() - 2].css_class, "uptime-bar-down");
        assert_eq!(bars[0].css_class, "uptime-bar-empty");
    }

    #[sqlx::test]
    async fn status_page_end_to_end_ssrf_idor_and_rollups(db: PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::CreateProject;
        use crate::domain::service::CreateService;
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::test_support::insert_user;
        use std::collections::BTreeMap;

        let owner = insert_user(&db, "status-owner@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &db,
            &CreateProject {
                user_id: owner.id,
                name: "My Store".into(),
                slug: Slug::parse("my-store").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: true,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &db,
            project.id,
            "production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();

        let web = Service::create(
            &db,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "Web App".into(),
                slug: Slug::parse("web-app").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        let status_svc = Service::create(
            &db,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: "1.0.0".into(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "Status Page".into(),
                slug: Slug::parse("status-page").unwrap(),
                source_kind: ServiceSourceKind::Plugin,
                image: String::new(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: Service::encode_status_page_attached_ids(&[web.id]),
            },
        )
        .await
        .unwrap();

        // Ensure page creation is idempotent and picks clean project slug.
        let page = StatusPage::ensure_for_service(&db, &status_svc, &project)
            .await
            .unwrap();
        assert_eq!(page.public_slug, "my-store");
        assert!(page.is_public);
        let page2 = StatusPage::ensure_for_service(&db, &status_svc, &project)
            .await
            .unwrap();
        assert_eq!(page.service_id, page2.service_id);

        // Sync attached services.
        StatusMonitor::sync_attached_services(
            &db,
            status_svc.id,
            std::slice::from_ref(&web),
            &[web.id],
        )
        .await
        .unwrap();

        // Multiple paths per attached app service work and reject duplicates.
        let api_mon =
            StatusMonitor::add_service_path(&db, status_svc.id, &web, "API Health", "/api/health")
                .await
                .unwrap();
        assert_eq!(api_mon.probe_path, "/api/health");
        assert_eq!(api_mon.label, "API Health");
        assert!(
            StatusMonitor::add_service_path(&db, status_svc.id, &web, "Dup", "/api/health")
                .await
                .is_err()
        );
        StatusMonitor::delete_service_path(&db, status_svc.id, api_mon.id)
            .await
            .unwrap();

        // Databases are never eligible for Status Page monitoring.
        let pg = Service::create(
            &db,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "PostgreSQL 18".into(),
                slug: Slug::parse("postgres-18").unwrap(),
                source_kind: ServiceSourceKind::Plugin,
                image: "postgres:18-alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();
        assert!(!pg.is_status_page_eligible());
        assert!(
            StatusMonitor::add_service_path(&db, status_svc.id, &pg, "", "/")
                .await
                .is_err()
        );

        // SSRF guard must reject private/loopback/metadata/http URLs.
        assert!(
            StatusMonitor::create_custom(&db, status_svc.id, "Local", "http://127.0.0.1:8080")
                .await
                .is_err()
        );
        assert!(
            StatusMonitor::create_custom(&db, status_svc.id, "Meta", "https://169.254.169.254/")
                .await
                .is_err()
        );
        assert!(
            StatusMonitor::create_custom(&db, status_svc.id, "Private", "https://10.0.0.1/health")
                .await
                .is_err()
        );
        let custom = StatusMonitor::create_custom(
            &db,
            status_svc.id,
            "Marketing",
            "https://homebody.cloud/health",
        )
        .await
        .unwrap();
        assert!(custom.is_custom_url());

        // Mark the status-page service running so public view isn't in paused state.
        Service::update_runtime_state(
            &db,
            status_svc.id,
            crate::domain::value_objects::orchestrator::ServiceStatus::Running,
            "builtin:status-page",
            true,
        )
        .await
        .unwrap();

        // Probe transitions:
        // - 1st transient failure is absorbed (stays operational, doesn't stain rollup)
        // - 2nd consecutive failure -> degraded
        // - 3rd consecutive failure -> down
        let monitors = StatusMonitor::list_for_page(&db, status_svc.id)
            .await
            .unwrap();
        let web_mon = monitors
            .iter()
            .find(|m| m.target_service_id == Some(web.id))
            .unwrap();
        let t1 = StatusMonitor::record_probe_result(
            &db,
            web_mon,
            "operational",
            Some(200),
            Some(45),
            "",
        )
        .await
        .unwrap();
        assert_eq!(t1.new_state, "operational");

        let monitors = StatusMonitor::list_for_page(&db, status_svc.id)
            .await
            .unwrap();
        let web_mon = monitors
            .iter()
            .find(|m| m.target_service_id == Some(web.id))
            .unwrap();
        let blip = StatusMonitor::record_probe_result(
            &db,
            web_mon,
            "down",
            None,
            None,
            "Request timed out",
        )
        .await
        .unwrap();
        assert_eq!(blip.new_state, "operational");
        let after_blip = StatusPage::build_public_view(&db, page.clone())
            .await
            .unwrap();
        assert_eq!(after_blip.overall_state, "operational");
        assert_eq!(after_blip.overall_uptime_label, "100%");
        assert_eq!(
            after_blip.monitors[0].bars.last().unwrap().css_class,
            "uptime-bar-ok"
        );

        let monitors = StatusMonitor::list_for_page(&db, status_svc.id)
            .await
            .unwrap();
        let web_mon = monitors
            .iter()
            .find(|m| m.target_service_id == Some(web.id))
            .unwrap();
        let t2 = StatusMonitor::record_probe_result(
            &db,
            web_mon,
            "down",
            Some(502),
            Some(80),
            "HTTP 502",
        )
        .await
        .unwrap();
        assert_eq!(t2.new_state, "degraded");

        let monitors = StatusMonitor::list_for_page(&db, status_svc.id)
            .await
            .unwrap();
        let web_mon = monitors
            .iter()
            .find(|m| m.target_service_id == Some(web.id))
            .unwrap();
        let t3 = StatusMonitor::record_probe_result(
            &db,
            web_mon,
            "down",
            Some(502),
            Some(90),
            "HTTP 502",
        )
        .await
        .unwrap();
        assert_eq!(t3.new_state, "down");

        // Incident CRUD + cross-page IDOR isolation.
        let inc = StatusIncident::create(
            &db,
            status_svc.id,
            "Upstream hiccup",
            "Investigating.",
            "investigating",
            "minor",
        )
        .await
        .unwrap();
        assert!(
            StatusIncident::delete(&db, status_svc.id + 9999, inc.id)
                .await
                .is_err()
        );

        let view = StatusPage::build_public_view(&db, page).await.unwrap();
        assert_eq!(view.project_logo, "rocket");
        assert!(view.project_custom_logo_url.is_empty());
        assert_eq!(view.overall_state, "outage");
        assert_eq!(view.monitors.len(), 2);
        assert_eq!(view.active_incidents.len(), 1);

        let resolved =
            StatusIncident::update(&db, status_svc.id, inc.id, "resolved", Some("Fixed."))
                .await
                .unwrap();
        assert!(resolved.is_resolved());
        assert!(resolved.resolved_at.is_some());
    }
}
