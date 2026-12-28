//! Central notification-event dispatcher and lightweight 60-second background
//! performance / latency / disk monitor.
//!
//! Every emitted event:
//! 1. Checks the user's subscription preference (`user_notification_preferences`).
//! 2. Enforces per-`(user_id, event_key, dedupe_tag)` cooldowns for recurring
//!    metric alerts so a slow endpoint or full disk never spams the user.
//! 3. Records the alert in `notification_events` (in-app alert feed).
//! 4. Delivers an RFC 8291 Web Push notification to all subscribed devices.

use crate::domain::notification_event::{self, AlertEvent, AlertSeverity};
use crate::infra::db::{DbPool, SharedDatabase};
use crate::infra::push::{self, PushMessage};
use crate::infra::{connect, node, project_metrics};
use crate::prelude::*;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

const MONITOR_INTERVAL: Duration = Duration::from_secs(60);

type CooldownMap = HashMap<(PrimaryKey, &'static str, String), Instant>;

static COOLDOWNS: LazyLock<Mutex<CooldownMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn check_and_stamp_cooldown(
    user_id: PrimaryKey,
    event: AlertEvent,
    dedupe_tag: &str,
    now: Instant,
) -> bool {
    let cooldown_secs = event.spec().cooldown_secs;
    if cooldown_secs == 0 {
        return true;
    }
    let key = (user_id, event.key(), dedupe_tag.to_string());
    let mut map = COOLDOWNS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&last) = map.get(&key)
        && now.saturating_duration_since(last) < Duration::from_secs(cooldown_secs)
    {
        return false;
    }
    map.insert(key, now);
    // Keep memory bounded if many tags accumulate over months of uptime.
    if map.len() > 2048 {
        map.retain(|_, &mut ts| now.saturating_duration_since(ts) < Duration::from_secs(3600));
    }
    true
}

/// Emits an alert event for `user_id` on a background task without blocking the
/// calling HTTP request or job.
pub fn emit_for_user(
    db: SharedDatabase,
    user_id: PrimaryKey,
    event: AlertEvent,
    title: impl Into<String>,
    body: impl Into<String>,
    url: impl Into<String>,
    dedupe_tag: impl Into<String>,
) {
    let title = title.into();
    let body = body.into();
    let url = url.into();
    let dedupe_tag = dedupe_tag.into();
    tokio::spawn(async move {
        let _ = emit_for_user_now(
            db.as_ref(),
            user_id,
            event,
            &title,
            &body,
            &url,
            &dedupe_tag,
        )
        .await;
    });
}

/// Evaluates user subscription & cooldown, stores the alert in
/// `notification_events`, and sends Web Push notifications if subscribed.
/// Returns `Ok(true)` if the alert fired, or `Ok(false)` if suppressed.
pub async fn emit_for_user_now(
    db: &DbPool,
    user_id: PrimaryKey,
    event: AlertEvent,
    title: &str,
    body: &str,
    url: &str,
    dedupe_tag: &str,
) -> Result<bool> {
    let pref = notification_event::get_effective_preference(db, user_id, event).await?;
    if !pref.enabled {
        return Ok(false);
    }
    if !check_and_stamp_cooldown(user_id, event, dedupe_tag, Instant::now()) {
        return Ok(false);
    }

    let severity = event.spec().default_severity;
    let _ = notification_event::record_event(db, user_id, event, severity, title, body, url).await;

    let msg = match severity {
        AlertSeverity::Critical | AlertSeverity::Warning => {
            PushMessage::alert(title, body, url, dedupe_tag)
        }
        AlertSeverity::Info => PushMessage::info(title, body, url, dedupe_tag),
    };
    if let Err(err) = push::send_to_user(db, user_id, &msg).await {
        tracing::warn!(user_id, event = event.key(), %err, "web push delivery failed");
    }
    Ok(true)
}

/// Starts the 60-second background monitor that checks real user latency, 5xx
/// error spikes, container CPU/RAM pressure, and host disk space against each
/// user's subscribed alert thresholds.
pub fn start_performance_monitor(db: SharedDatabase) {
    if connect::is_relay_enabled() {
        return;
    }
    tokio::spawn(async move {
        // Brief startup grace period so containers finish booting before first check.
        tokio::time::sleep(Duration::from_secs(45)).await;
        let mut interval = tokio::time::interval(MONITOR_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            evaluate_performance_alerts(db.as_ref()).await;
        }
    });
}

async fn evaluate_performance_alerts(db: &DbPool) {
    evaluate_traffic_alerts(db).await;
    evaluate_container_resource_alerts(db).await;
    evaluate_host_disk_alerts(db).await;
}

async fn evaluate_traffic_alerts(db: &DbPool) {
    let snapshots = project_metrics::snapshot_service_traffic_for_alerts();
    if snapshots.is_empty() {
        return;
    }

    for (service_id, stats) in snapshots {
        let row = sqlx::query!(
            r#"
            SELECT s.name AS service_name,
                   s.project_id,
                   s.environment_id,
                   p.name AS project_name,
                   p.user_id
              FROM services s
              JOIN projects p ON p.id = s.project_id
             WHERE s.id = $1
               AND s.scheduled_delete_at IS NULL
            "#,
            service_id
        )
        .fetch_optional(db)
        .await
        .ok()
        .flatten();

        let Some(r) = row else {
            continue;
        };
        let deep_link = format!(
            "/projects/{}?env={}&tab=usage",
            r.project_id, r.environment_id
        );

        if let Some(p95_ms) = stats.p95_latency_ms
            && let Ok(pref) =
                notification_event::get_effective_preference(db, r.user_id, AlertEvent::HighLatency)
                    .await
            && pref.enabled
        {
            let limit_ms = pref.threshold.unwrap_or(500).max(50) as u64;
            if p95_ms >= limit_ms {
                let title = format!("High latency on {}", r.service_name);
                let body = format!(
                    "{}: p95 latency hit {} ms (threshold: {} ms, avg {} ms across {} reqs)",
                    r.project_name,
                    p95_ms,
                    limit_ms,
                    stats.avg_latency_ms.unwrap_or(p95_ms),
                    stats.recent_requests
                );
                let _ = emit_for_user_now(
                    db,
                    r.user_id,
                    AlertEvent::HighLatency,
                    &title,
                    &body,
                    &deep_link,
                    &format!("perf-latency-{service_id}"),
                )
                .await;
            }
        }

        if stats.errors_5xx > 0
            && let Ok(pref) = notification_event::get_effective_preference(
                db,
                r.user_id,
                AlertEvent::Http5xxSpike,
            )
            .await
            && pref.enabled
        {
            let min_errors = pref.threshold.unwrap_or(3).max(1) as u64;
            if stats.errors_5xx >= min_errors {
                let title = format!("HTTP 5xx errors on {}", r.service_name);
                let body = format!(
                    "{}: {} server error(s) observed in the last 5 minutes ({} req/m).",
                    r.project_name, stats.errors_5xx, stats.requests_per_min
                );
                let _ = emit_for_user_now(
                    db,
                    r.user_id,
                    AlertEvent::Http5xxSpike,
                    &title,
                    &body,
                    &deep_link,
                    &format!("perf-5xx-{service_id}"),
                )
                .await;
            }
        }
    }
}

async fn evaluate_container_resource_alerts(db: &DbPool) {
    let running = sqlx::query!(
        r#"
        SELECT s.id AS service_id,
               s.name AS service_name,
               s.runtime_id,
               s.project_id,
               s.environment_id,
               p.name AS project_name,
               p.user_id
          FROM services s
          JOIN projects p ON p.id = s.project_id
         WHERE s.status = 'running'
           AND s.scheduled_delete_at IS NULL
           AND s.runtime_id <> ''
           AND s.runtime_id NOT LIKE 'builtin:%'
        "#
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    if running.is_empty() {
        return;
    }

    let out = tokio::time::timeout(
        Duration::from_secs(6),
        Command::new("docker")
            .args([
                "stats",
                "--no-stream",
                "--format",
                "{{.ID}}|{{.Name}}|{{.CPUPerc}}|{{.MemPerc}}",
            ])
            .output(),
    )
    .await;

    let Ok(Ok(out)) = out else {
        return;
    };
    if !out.status.success() {
        return;
    }

    let mut stats_by_key: HashMap<String, (f64, f64)> = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 4 {
            continue;
        }
        let cid = parts[0].trim();
        let name = parts[1].trim();
        let cpu = parts[2]
            .trim()
            .trim_end_matches('%')
            .parse::<f64>()
            .unwrap_or(0.0);
        let mem = parts[3]
            .trim()
            .trim_end_matches('%')
            .parse::<f64>()
            .unwrap_or(0.0);
        if !cid.is_empty() {
            stats_by_key.insert(cid.to_string(), (cpu, mem));
            if cid.len() >= 12 {
                stats_by_key.insert(cid[..12].to_string(), (cpu, mem));
            }
        }
        if !name.is_empty() {
            stats_by_key.insert(name.to_string(), (cpu, mem));
        }
    }

    for r in running {
        let rid = r.runtime_id.trim();
        let short = if rid.len() >= 12 { &rid[..12] } else { rid };
        let Some(&(cpu_pct, mem_pct)) = stats_by_key.get(rid).or_else(|| stats_by_key.get(short))
        else {
            continue;
        };
        let deep_link = format!(
            "/projects/{}?env={}&tab=usage",
            r.project_id, r.environment_id
        );

        if let Ok(pref) =
            notification_event::get_effective_preference(db, r.user_id, AlertEvent::HighCpu).await
            && pref.enabled
        {
            let limit = f64::from(pref.threshold.unwrap_or(85).clamp(20, 100));
            if cpu_pct >= limit {
                let title = format!("High CPU on {}", r.service_name);
                let body = format!(
                    "{}: container CPU is at {:.1}% (threshold: {:.0}%).",
                    r.project_name, cpu_pct, limit
                );
                let _ = emit_for_user_now(
                    db,
                    r.user_id,
                    AlertEvent::HighCpu,
                    &title,
                    &body,
                    &deep_link,
                    &format!("perf-cpu-{}", r.service_id),
                )
                .await;
            }
        }

        if let Ok(pref) =
            notification_event::get_effective_preference(db, r.user_id, AlertEvent::HighMemory)
                .await
            && pref.enabled
        {
            let limit = f64::from(pref.threshold.unwrap_or(85).clamp(20, 99));
            if mem_pct >= limit {
                let title = format!("High memory on {}", r.service_name);
                let body = format!(
                    "{}: container RAM is at {:.1}% (threshold: {:.0}%).",
                    r.project_name, mem_pct, limit
                );
                let _ = emit_for_user_now(
                    db,
                    r.user_id,
                    AlertEvent::HighMemory,
                    &title,
                    &body,
                    &deep_link,
                    &format!("perf-mem-{}", r.service_id),
                )
                .await;
            }
        }
    }
}

async fn evaluate_host_disk_alerts(db: &DbPool) {
    let telemetry = node::inspect_host_telemetry().await;
    if telemetry.disk_total_bytes == 0 {
        return;
    }
    let used_pct = f64::from(telemetry.disk_pct);

    let admin_ids: Vec<PrimaryKey> =
        sqlx::query_scalar!("SELECT id FROM users WHERE role = 'admin'")
            .fetch_all(db)
            .await
            .unwrap_or_default();

    for admin_id in admin_ids {
        if let Ok(pref) =
            notification_event::get_effective_preference(db, admin_id, AlertEvent::LowDisk).await
            && pref.enabled
        {
            let limit = f64::from(pref.threshold.unwrap_or(85).clamp(50, 98));
            if used_pct >= limit {
                let title = format!("Low server disk space ({used_pct:.0}% used)");
                let body = format!(
                    "{} has {} used of {} (threshold: {:.0}%). Check /node or prune unused images.",
                    telemetry.hostname,
                    node::HostTelemetry::fmt_bytes(telemetry.disk_used_bytes),
                    node::HostTelemetry::fmt_bytes(telemetry.disk_total_bytes),
                    limit
                );
                let _ = emit_for_user_now(
                    db,
                    admin_id,
                    AlertEvent::LowDisk,
                    &title,
                    &body,
                    "/node",
                    "host-low-disk",
                )
                .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_suppresses_duplicate_metric_alerts_within_window() {
        let now = Instant::now();
        assert!(check_and_stamp_cooldown(
            999_001,
            AlertEvent::HighLatency,
            "svc-test-1",
            now
        ));
        assert!(!check_and_stamp_cooldown(
            999_001,
            AlertEvent::HighLatency,
            "svc-test-1",
            now + Duration::from_secs(60)
        ));
        assert!(check_and_stamp_cooldown(
            999_001,
            AlertEvent::HighLatency,
            "svc-test-1",
            now + Duration::from_secs(16 * 60)
        ));
        // Sign-in has zero cooldown so every sign-in alerts immediately.
        assert!(check_and_stamp_cooldown(
            999_001,
            AlertEvent::SignIn,
            "sign-in",
            now
        ));
        assert!(check_and_stamp_cooldown(
            999_001,
            AlertEvent::SignIn,
            "sign-in",
            now + Duration::from_secs(1)
        ));
    }
}
