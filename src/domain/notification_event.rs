//! Subscribable application events, per-user notification preferences
//! (including customizable performance/latency thresholds), and persistent
//! alert history feed.

use crate::infra::encryption;
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::HashMap;
use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertEvent {
    SignIn,
    UnauthorizedNodeAccess,
    DeploySucceeded,
    DeployFailed,
    ServiceScheduledDelete,
    HighLatency,
    Http5xxSpike,
    HighCpu,
    HighMemory,
    LowDisk,
    BackupFailed,
    PluginSecurityUpdate,
    ServiceDown,
    ServiceRecovered,
    BudgetWarning,
    BudgetExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AlertEventSpec {
    pub event: AlertEvent,
    pub key: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub default_enabled: bool,
    pub default_severity: AlertSeverity,
    pub default_threshold: Option<i32>,
    pub threshold_unit: &'static str,
    pub threshold_min: i32,
    pub threshold_max: i32,
    /// Cooldown in seconds per `(user, dedupe_tag)` so recurring metric alerts
    /// never spam the user's phone.
    pub cooldown_secs: u64,
}

pub const ALERT_EVENT_SPECS: [AlertEventSpec; 16] = [
    AlertEventSpec {
        event: AlertEvent::SignIn,
        key: "auth.sign_in",
        category: "Security & Account",
        title: "Account Sign-In",
        description: "Alert whenever someone signs in to your Homebody account (with device / IP context).",
        default_enabled: true,
        default_severity: AlertSeverity::Info,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::UnauthorizedNodeAccess,
        key: "security.unauthorized_node_access",
        category: "Security & Account",
        title: "Unauthorized Server Access Attempt",
        description: "Critical alert whenever an unauthorized account tries to access or manage one of your linked home servers (includes requester name, email, and IP in your encrypted alert history).",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 5 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::DeploySucceeded,
        key: "deploy.succeeded",
        category: "Deployments",
        title: "Deployment Succeeded",
        description: "Notify when a service build & zero-downtime deploy finishes live.",
        default_enabled: true,
        default_severity: AlertSeverity::Info,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::DeployFailed,
        key: "deploy.failed",
        category: "Deployments",
        title: "Deployment Failed",
        description: "High-priority alert whenever a build or container rollout fails.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::ServiceScheduledDelete,
        key: "service.scheduled_delete",
        category: "Deployments",
        title: "Service Scheduled for Deletion",
        description: "Notify when a service is moved to the 7-day Scheduled for Deletion grace period.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::HighLatency,
        key: "perf.high_latency",
        category: "Performance & Latency",
        title: "High Request Latency",
        description: "Alert when a service's real user p95 HTTP latency exceeds your threshold.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: Some(500),
        threshold_unit: "ms",
        threshold_min: 50,
        threshold_max: 30_000,
        cooldown_secs: 15 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::Http5xxSpike,
        key: "perf.http_5xx",
        category: "Performance & Latency",
        title: "HTTP 5xx Error Spike",
        description: "Alert when a published service starts returning server errors (5xx) to users.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: Some(3),
        threshold_unit: "errs / 5m",
        threshold_min: 1,
        threshold_max: 1000,
        cooldown_secs: 15 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::HighCpu,
        key: "perf.high_cpu",
        category: "Performance & Latency",
        title: "High Service CPU Usage",
        description: "Alert when a running service container exceeds your CPU utilization threshold.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: Some(85),
        threshold_unit: "%",
        threshold_min: 20,
        threshold_max: 100,
        cooldown_secs: 15 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::HighMemory,
        key: "perf.high_memory",
        category: "Performance & Latency",
        title: "High Service Memory Usage",
        description: "Alert when a running service container approaches its RAM limit.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: Some(85),
        threshold_unit: "%",
        threshold_min: 20,
        threshold_max: 99,
        cooldown_secs: 15 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::LowDisk,
        key: "host.low_disk",
        category: "Server & Backups",
        title: "Low Server Disk Space",
        description: "Alert when your server's disk usage crosses the threshold so you can free space before builds fail.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: Some(85),
        threshold_unit: "%",
        threshold_min: 50,
        threshold_max: 98,
        cooldown_secs: 60 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::BackupFailed,
        key: "backup.failed",
        category: "Server & Backups",
        title: "Backup Snapshot Failed",
        description: "High-priority alert if a scheduled or manual encrypted backup fails.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::PluginSecurityUpdate,
        key: "plugin.security_update",
        category: "Server & Backups",
        title: "Plugin Security Updates (CVE)",
        description: "Notify when a security patch is applied or available for an installed plugin.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::ServiceDown,
        key: "monitor.service_down",
        category: "Uptime & Status Page",
        title: "Monitored Service Down",
        description: "Critical alert when a service monitored by your Status Page fails consecutive health checks.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 15 * 60,
    },
    AlertEventSpec {
        event: AlertEvent::ServiceRecovered,
        key: "monitor.service_recovered",
        category: "Uptime & Status Page",
        title: "Monitored Service Recovered",
        description: "Notify when a previously down service returns to operational health.",
        default_enabled: true,
        default_severity: AlertSeverity::Info,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 0,
    },
    AlertEventSpec {
        event: AlertEvent::BudgetWarning,
        key: "billing.budget_warning",
        category: "Billing & Usage",
        title: "Cloud Spend Warning",
        description: "Notify when your monthly Cloud Compute spend crosses your soft warning limit or 80% of starter credits.",
        default_enabled: true,
        default_severity: AlertSeverity::Warning,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 3600,
    },
    AlertEventSpec {
        event: AlertEvent::BudgetExceeded,
        key: "billing.budget_exceeded",
        category: "Billing & Usage",
        title: "Cloud Spend Cap Reached",
        description: "Critical alert when your monthly hard spend cap or credit balance is reached and Cloud Compute services are paused.",
        default_enabled: true,
        default_severity: AlertSeverity::Critical,
        default_threshold: None,
        threshold_unit: "",
        threshold_min: 0,
        threshold_max: 0,
        cooldown_secs: 3600,
    },
];

impl AlertEvent {
    pub fn spec(self) -> &'static AlertEventSpec {
        ALERT_EVENT_SPECS
            .iter()
            .find(|s| s.event == self)
            .expect("every AlertEvent has an AlertEventSpec")
    }

    pub fn key(self) -> &'static str {
        self.spec().key
    }

    pub fn from_key(key: &str) -> Option<Self> {
        ALERT_EVENT_SPECS
            .iter()
            .find(|s| s.key == key.trim())
            .map(|s| s.event)
    }

    pub fn clamp_threshold(self, raw: Option<i32>) -> Option<i32> {
        let spec = self.spec();
        let default = spec.default_threshold?;
        let v = raw.unwrap_or(default);
        Some(v.clamp(spec.threshold_min, spec.threshold_max))
    }
}

#[derive(Debug, Clone)]
pub struct UserEventPreferenceView {
    pub key: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub enabled: bool,
    pub has_threshold: bool,
    pub threshold_value: i32,
    pub threshold_unit: &'static str,
    pub threshold_min: i32,
    pub threshold_max: i32,
}

#[derive(Debug, Clone)]
pub struct NotificationCategoryGroup {
    pub name: &'static str,
    pub items: Vec<UserEventPreferenceView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub event_key: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub url: String,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl NotificationEvent {
    pub fn is_unread(&self) -> bool {
        self.read_at.is_none()
    }

    pub fn led_class(&self) -> &'static str {
        match self.severity.as_str() {
            "critical" => "led-failed",
            "warning" => "led-building",
            _ => "led-running",
        }
    }

    pub fn badge_class(&self) -> &'static str {
        match self.severity.as_str() {
            "critical" => "badge-danger",
            "warning" => "badge-warning",
            _ => "badge-neutral",
        }
    }

    pub fn event_label(&self) -> &'static str {
        AlertEvent::from_key(&self.event_key)
            .map(|e| e.spec().title)
            .unwrap_or("Alert")
    }
}

/// Effective preference for a single `(user, event)` pair.
#[derive(Debug, Clone, Copy)]
pub struct EffectivePreference {
    pub enabled: bool,
    pub threshold: Option<i32>,
}

pub async fn get_effective_preference(
    db: &PgPool,
    user_id: PrimaryKey,
    event: AlertEvent,
) -> Result<EffectivePreference> {
    let spec = event.spec();
    let row = sqlx::query!(
        r#"
        SELECT enabled, threshold_value
          FROM user_notification_preferences
         WHERE user_id = $1 AND event_key = $2
        "#,
        user_id,
        spec.key
    )
    .fetch_optional(db)
    .await?;

    match row {
        Some(r) => Ok(EffectivePreference {
            enabled: r.enabled,
            threshold: event.clamp_threshold(r.threshold_value),
        }),
        None => Ok(EffectivePreference {
            enabled: spec.default_enabled,
            threshold: spec.default_threshold,
        }),
    }
}

/// Batch-loads effective preferences for `(user_id, event)` pairs in a single
/// Postgres query (falling back to each event's defaults when no override row
/// exists), eliminating N+1 queries in the 60-second performance alert tick.
pub async fn get_effective_preferences_for_users(
    db: &PgPool,
    user_ids: &[PrimaryKey],
    events: &[AlertEvent],
) -> Result<std::collections::HashMap<(PrimaryKey, AlertEvent), EffectivePreference>> {
    let mut out = std::collections::HashMap::with_capacity(user_ids.len() * events.len());
    if user_ids.is_empty() || events.is_empty() {
        return Ok(out);
    }

    for &uid in user_ids {
        for &ev in events {
            let spec = ev.spec();
            out.insert(
                (uid, ev),
                EffectivePreference {
                    enabled: spec.default_enabled,
                    threshold: spec.default_threshold,
                },
            );
        }
    }

    let event_keys: Vec<String> = events.iter().map(|e| e.key().to_string()).collect();
    let rows = sqlx::query!(
        r#"
        SELECT user_id, event_key, enabled, threshold_value
          FROM user_notification_preferences
         WHERE user_id = ANY($1)
           AND event_key = ANY($2)
        "#,
        user_ids,
        &event_keys,
    )
    .fetch_all(db)
    .await?;

    for r in rows {
        if let Some(ev) = AlertEvent::from_key(&r.event_key) {
            out.insert(
                (r.user_id, ev),
                EffectivePreference {
                    enabled: r.enabled,
                    threshold: ev.clamp_threshold(r.threshold_value),
                },
            );
        }
    }
    Ok(out)
}

pub async fn list_preferences_grouped(
    db: &PgPool,
    user_id: PrimaryKey,
) -> Result<(Vec<NotificationCategoryGroup>, usize)> {
    let rows = sqlx::query!(
        r#"
        SELECT event_key, enabled, threshold_value
          FROM user_notification_preferences
         WHERE user_id = $1
        "#,
        user_id
    )
    .fetch_all(db)
    .await?;

    let mut overrides: HashMap<String, (bool, Option<i32>)> = HashMap::new();
    for r in rows {
        overrides.insert(r.event_key, (r.enabled, r.threshold_value));
    }

    let mut groups: Vec<NotificationCategoryGroup> = Vec::new();
    let mut active_count = 0usize;

    for spec in &ALERT_EVENT_SPECS {
        let (enabled, threshold_opt) = match overrides.get(spec.key) {
            Some((en, thr)) => (*en, spec.event.clamp_threshold(*thr)),
            None => (spec.default_enabled, spec.default_threshold),
        };
        if enabled {
            active_count += 1;
        }
        let item = UserEventPreferenceView {
            key: spec.key,
            title: spec.title,
            description: spec.description,
            enabled,
            has_threshold: spec.default_threshold.is_some(),
            threshold_value: threshold_opt.unwrap_or(0),
            threshold_unit: spec.threshold_unit,
            threshold_min: spec.threshold_min,
            threshold_max: spec.threshold_max,
        };
        if let Some(group) = groups.iter_mut().find(|g| g.name == spec.category) {
            group.items.push(item);
        } else {
            groups.push(NotificationCategoryGroup {
                name: spec.category,
                items: vec![item],
            });
        }
    }

    Ok((groups, active_count))
}

pub async fn save_preferences(
    db: &PgPool,
    user_id: PrimaryKey,
    updates: &[(AlertEvent, bool, Option<i32>)],
) -> Result<()> {
    let mut tx = db.begin().await?;
    for &(event, enabled, raw_threshold) in updates {
        let clamped = event.clamp_threshold(raw_threshold);
        sqlx::query!(
            r#"
            INSERT INTO user_notification_preferences (user_id, event_key, enabled, threshold_value, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (user_id, event_key) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                threshold_value = EXCLUDED.threshold_value,
                updated_at = NOW()
            "#,
            user_id,
            event.key(),
            enabled,
            clamped,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn record_event(
    db: &PgPool,
    user_id: PrimaryKey,
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    url: &str,
) -> Result<NotificationEvent> {
    let title_enc = encryption::encrypt(title)?;
    let body_enc = encryption::encrypt(body)?;
    let mut row = sqlx::query_as!(
        NotificationEvent,
        r#"
        INSERT INTO notification_events (user_id, event_key, severity, title, body, url)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, user_id, event_key, severity, title, body, url, read_at, created_at
        "#,
        user_id,
        event.key(),
        severity.as_str(),
        title_enc,
        body_enc,
        url,
    )
    .fetch_one(db)
    .await?;
    row.title = title.to_string();
    row.body = body.to_string();

    // Trim to the latest 100 alerts per user so the table stays tiny forever.
    let _ = sqlx::query!(
        r#"
        DELETE FROM notification_events
         WHERE user_id = $1
           AND id NOT IN (
               SELECT id FROM notification_events
                WHERE user_id = $1
                ORDER BY created_at DESC, id DESC
                LIMIT 100
           )
        "#,
        user_id
    )
    .execute(db)
    .await;

    Ok(row)
}

pub async fn list_recent_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
    limit: i64,
) -> Result<Vec<NotificationEvent>> {
    let rows = sqlx::query_as!(
        NotificationEvent,
        r#"
        SELECT id, user_id, event_key, severity, title, body, url, read_at, created_at
          FROM notification_events
         WHERE user_id = $1
         ORDER BY created_at DESC, id DESC
         LIMIT $2
        "#,
        user_id,
        limit
    )
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|mut r| {
            r.title = encryption::decrypt(&r.title)?;
            r.body = encryption::decrypt(&r.body)?;
            Ok(r)
        })
        .collect()
}

pub async fn mark_all_read(db: &PgPool, user_id: PrimaryKey) -> Result<()> {
    sqlx::query!(
        "UPDATE notification_events SET read_at = NOW() WHERE user_id = $1 AND read_at IS NULL",
        user_id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn clear_all_for_user(db: &PgPool, user_id: PrimaryKey) -> Result<()> {
    sqlx::query!(
        "DELETE FROM notification_events WHERE user_id = $1",
        user_id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn count_unread_for_user(db: &PgPool, user_id: PrimaryKey) -> Result<i64> {
    let count: i64 = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM notification_events WHERE user_id = $1 AND read_at IS NULL",
        user_id
    )
    .fetch_one(db)
    .await?
    .unwrap_or(0);
    Ok(count)
}

// ---------------------------------------------------------------------------
// Outbound Delivery Channels (Discord, Slack, Custom Webhooks)
// ---------------------------------------------------------------------------

pub const MAX_CHANNELS_PER_USER: i64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    Discord,
    Slack,
    Webhook,
}

impl ChannelKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "discord" => Ok(Self::Discord),
            "slack" => Ok(Self::Slack),
            "webhook" => Ok(Self::Webhook),
            _ => Err(AppError::BadRequest(
                "Channel type must be Discord, Slack, or Custom Webhook.".into(),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Webhook => "webhook",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Discord => "Discord",
            Self::Slack => "Slack",
            Self::Webhook => "Webhook",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Discord => "badge-info",
            Self::Slack => "badge-warning",
            Self::Webhook => "badge-neutral",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NotificationChannel {
    pub id: PrimaryKey,
    pub kind: String,
    pub name: String,
    pub url_encrypted: String,
    pub secret_encrypted: String,
    pub enabled: bool,
    pub last_status: String,
    pub last_sent_at: Option<DateTime<Utc>>,
}

impl NotificationChannel {
    pub fn parsed_kind(&self) -> ChannelKind {
        ChannelKind::parse(&self.kind).unwrap_or(ChannelKind::Webhook)
    }

    pub fn decrypt_url(&self) -> Result<String> {
        encryption::decrypt(&self.url_encrypted)
    }

    pub fn decrypt_secret(&self) -> Result<String> {
        if self.secret_encrypted.is_empty() {
            return Ok(String::new());
        }
        encryption::decrypt(&self.secret_encrypted)
    }
}

/// Safe view of a delivery channel for HTML templates — never exposes the full
/// webhook token or HMAC secret.
#[derive(Debug, Clone)]
pub struct NotificationChannelView {
    pub id: PrimaryKey,
    pub kind_label: &'static str,
    pub badge_class: &'static str,
    pub name: String,
    pub masked_url: String,
    pub has_secret: bool,
    pub enabled: bool,
    pub last_status: String,
    pub last_sent_at: Option<DateTime<Utc>>,
}

impl NotificationChannelView {
    pub fn from_channel(ch: NotificationChannel) -> Self {
        let kind = ch.parsed_kind();
        let masked_url = ch
            .decrypt_url()
            .map(|u| mask_webhook_url(&u))
            .unwrap_or_else(|_| "(encrypted)".into());
        Self {
            id: ch.id,
            kind_label: kind.label(),
            badge_class: kind.badge_class(),
            name: ch.name,
            masked_url,
            has_secret: !ch.secret_encrypted.is_empty(),
            enabled: ch.enabled,
            last_status: ch.last_status,
            last_sent_at: ch.last_sent_at,
        }
    }

    pub fn last_status_is_error(&self) -> bool {
        let s = self.last_status.to_ascii_lowercase();
        s.starts_with("error")
            || s.starts_with("failed")
            || s.starts_with("http 4")
            || s.starts_with("http 5")
    }
}

/// Validates and normalizes a user-supplied webhook URL for `kind`, blocking
/// non-HTTPS schemes and internal/private hosts to prevent SSRF.
pub fn validate_webhook_url(kind: ChannelKind, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Webhook URL is required.".into()));
    }
    if trimmed.len() > 2048 {
        return Err(AppError::BadRequest("Webhook URL is too long.".into()));
    }
    crate::infra::plugins::hooks::validate_webhook_url(trimmed)?;
    let parsed = Url::parse(trimmed)
        .map_err(|_| AppError::BadRequest("Enter a valid HTTPS webhook URL.".into()))?;

    if let Some(Host::Domain(domain)) = parsed.host() {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        if !d.contains('.') {
            return Err(AppError::BadRequest(
                "Webhook URL must point to a public internet hostname.".into(),
            ));
        }
    }

    let host_lower = parsed
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path = parsed.path();

    match kind {
        ChannelKind::Discord => {
            let valid_host = matches!(
                host_lower.as_str(),
                "discord.com" | "discordapp.com" | "ptb.discord.com" | "canary.discord.com"
            );
            if !valid_host || !path.starts_with("/api/webhooks/") {
                return Err(AppError::BadRequest(
                    "Discord webhook URLs must start with https://discord.com/api/webhooks/."
                        .into(),
                ));
            }
        }
        ChannelKind::Slack => {
            let valid_host = matches!(
                host_lower.as_str(),
                "hooks.slack.com" | "hooks.slack-gov.com"
            );
            if !valid_host || !path.starts_with("/services/") {
                return Err(AppError::BadRequest(
                    "Slack webhook URLs must start with https://hooks.slack.com/services/.".into(),
                ));
            }
        }
        ChannelKind::Webhook => {}
    }

    Ok(parsed.to_string())
}

/// Produces a redacted URL preview suitable for displaying in settings.
pub fn mask_webhook_url(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw) else {
        return "https://…".into();
    };
    let host = parsed.host_str().unwrap_or("…");
    let path = parsed.path().trim_matches('/');
    if path.is_empty() {
        return format!("{}://{}", parsed.scheme(), host);
    }
    let segments: Vec<&str> = path.split('/').collect();
    let tail = segments.last().copied().unwrap_or("");
    let suffix = if tail.len() > 6 {
        &tail[tail.len() - 4..]
    } else {
        ""
    };
    if segments.len() >= 2 {
        if suffix.is_empty() {
            format!("{}://{}/{}/…", parsed.scheme(), host, segments[0])
        } else {
            format!("{}://{}/{}/…{}", parsed.scheme(), host, segments[0], suffix)
        }
    } else if suffix.is_empty() {
        format!("{}://{}/…", parsed.scheme(), host)
    } else {
        format!("{}://{}/…{}", parsed.scheme(), host, suffix)
    }
}

pub async fn list_channels_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
) -> Result<Vec<NotificationChannel>> {
    let rows = sqlx::query_as!(
        NotificationChannel,
        r#"
        SELECT id, kind, name, url_encrypted, secret_encrypted,
               enabled, last_status, last_sent_at
          FROM user_notification_channels
         WHERE user_id = $1
         ORDER BY created_at DESC, id DESC
        "#,
        user_id
    )
    .fetch_all(db)
    .await?;
    Ok(rows)
}

pub async fn list_channel_views_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
) -> Result<Vec<NotificationChannelView>> {
    let channels = list_channels_for_user(db, user_id).await?;
    Ok(channels
        .into_iter()
        .map(NotificationChannelView::from_channel)
        .collect())
}

pub async fn find_channel_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
    channel_id: PrimaryKey,
) -> Result<Option<NotificationChannel>> {
    let row = sqlx::query_as!(
        NotificationChannel,
        r#"
        SELECT id, kind, name, url_encrypted, secret_encrypted,
               enabled, last_status, last_sent_at
          FROM user_notification_channels
         WHERE id = $1 AND user_id = $2
        "#,
        channel_id,
        user_id
    )
    .fetch_optional(db)
    .await?;
    Ok(row)
}

pub async fn create_channel(
    db: &PgPool,
    user_id: PrimaryKey,
    kind: ChannelKind,
    raw_name: &str,
    raw_url: &str,
    raw_secret: &str,
) -> Result<NotificationChannel> {
    let existing_count: i64 = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM user_notification_channels WHERE user_id = $1",
        user_id
    )
    .fetch_one(db)
    .await?
    .unwrap_or(0);
    if existing_count >= MAX_CHANNELS_PER_USER {
        return Err(AppError::BadRequest(format!(
            "You can configure up to {MAX_CHANNELS_PER_USER} delivery channels."
        )));
    }

    let normalized_url = validate_webhook_url(kind, raw_url)?;
    let name = {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            format!("{} Alerts", kind.label())
        } else if trimmed.chars().count() > 80 {
            trimmed.chars().take(80).collect()
        } else {
            trimmed.to_string()
        }
    };
    let secret = raw_secret.trim();
    if secret.len() > 256 {
        return Err(AppError::BadRequest(
            "Signing secret must be 256 characters or fewer.".into(),
        ));
    }

    let url_encrypted = encryption::encrypt(&normalized_url)?;
    let secret_encrypted = if secret.is_empty() || kind != ChannelKind::Webhook {
        String::new()
    } else {
        encryption::encrypt(secret)?
    };

    let row = sqlx::query_as!(
        NotificationChannel,
        r#"
        INSERT INTO user_notification_channels
            (user_id, kind, name, url_encrypted, secret_encrypted)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, kind, name, url_encrypted, secret_encrypted,
                  enabled, last_status, last_sent_at
        "#,
        user_id,
        kind.as_str(),
        name,
        url_encrypted,
        secret_encrypted,
    )
    .fetch_one(db)
    .await?;

    Ok(row)
}

pub async fn toggle_channel(
    db: &PgPool,
    user_id: PrimaryKey,
    channel_id: PrimaryKey,
) -> Result<bool> {
    let enabled = sqlx::query_scalar!(
        r#"
        UPDATE user_notification_channels
           SET enabled = NOT enabled
         WHERE id = $1 AND user_id = $2
         RETURNING enabled
        "#,
        channel_id,
        user_id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("Delivery channel not found.".into()))?;
    Ok(enabled)
}

pub async fn delete_channel(
    db: &PgPool,
    user_id: PrimaryKey,
    channel_id: PrimaryKey,
) -> Result<()> {
    let affected = sqlx::query!(
        "DELETE FROM user_notification_channels WHERE id = $1 AND user_id = $2",
        channel_id,
        user_id
    )
    .execute(db)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::NotFound("Delivery channel not found.".into()));
    }
    Ok(())
}

pub async fn record_channel_delivery(
    db: &PgPool,
    channel_id: PrimaryKey,
    status: &str,
) -> Result<()> {
    let clipped: String = status.chars().take(160).collect();
    sqlx::query!(
        r#"
        UPDATE user_notification_channels
           SET last_status = $2,
               last_sent_at = NOW()
         WHERE id = $1
        "#,
        channel_id,
        clipped
    )
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_specs_have_unique_keys_and_valid_thresholds() {
        let mut keys = std::collections::HashSet::new();
        for spec in &ALERT_EVENT_SPECS {
            assert!(keys.insert(spec.key), "duplicate event key {}", spec.key);
            assert_eq!(AlertEvent::from_key(spec.key), Some(spec.event));
            if let Some(def) = spec.default_threshold {
                assert!(def >= spec.threshold_min && def <= spec.threshold_max);
                assert_eq!(
                    spec.event.clamp_threshold(Some(spec.threshold_min - 999)),
                    Some(spec.threshold_min)
                );
                assert_eq!(
                    spec.event.clamp_threshold(Some(spec.threshold_max + 999)),
                    Some(spec.threshold_max)
                );
            }
        }
    }

    #[test]
    fn validates_discord_slack_and_custom_webhook_urls_and_blocks_ssrf() {
        assert!(
            validate_webhook_url(
                ChannelKind::Discord,
                "https://discord.com/api/webhooks/123456789/abcdefTOKEN1234"
            )
            .is_ok()
        );
        assert!(
            validate_webhook_url(ChannelKind::Discord, "https://example.com/api/webhooks/1/2")
                .is_err()
        );
        assert!(
            validate_webhook_url(
                ChannelKind::Slack,
                "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX"
            )
            .is_ok()
        );
        assert!(
            validate_webhook_url(ChannelKind::Slack, "https://slack.com/services/1/2/3").is_err()
        );
        assert!(
            validate_webhook_url(ChannelKind::Webhook, "https://ops.example.com/hooks/alerts")
                .is_ok()
        );

        // SSRF & insecure scheme rejections
        for bad in [
            "http://ops.example.com/hook",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://10.0.0.5/hook",
            "https://192.168.1.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/hook",
            "https://postgres.homebody.internal/hook",
            "https://mybox.local/hook",
            "https://user:pass@ops.example.com/hook",
        ] {
            assert!(
                validate_webhook_url(ChannelKind::Webhook, bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn masks_webhook_tokens_without_exposing_secrets() {
        let masked =
            mask_webhook_url("https://discord.com/api/webhooks/1234567890/super_secret_token_9876");
        assert!(masked.starts_with("https://discord.com/api/"));
        assert!(masked.ends_with("9876"));
        assert!(!masked.contains("super_secret"));
    }
}
