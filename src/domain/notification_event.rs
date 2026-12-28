//! Subscribable application events, per-user notification preferences
//! (including customizable performance/latency thresholds), and persistent
//! alert history feed.

use crate::prelude::*;
use sqlx::PgPool;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertEvent {
    SignIn,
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

pub const ALERT_EVENT_SPECS: [AlertEventSpec; 11] = [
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
        .execute(db)
        .await?;
    }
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
    let row = sqlx::query_as!(
        NotificationEvent,
        r#"
        INSERT INTO notification_events (user_id, event_key, severity, title, body, url)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, user_id, event_key, severity, title, body, url, read_at, created_at
        "#,
        user_id,
        event.key(),
        severity.as_str(),
        title,
        body,
        url,
    )
    .fetch_one(db)
    .await?;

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
    Ok(rows)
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
}
