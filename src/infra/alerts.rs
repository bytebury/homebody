//! Central notification-event dispatcher and lightweight 60-second background
//! performance / latency / disk monitor.
//!
//! Every emitted event:
//! 1. Checks the user's subscription preference (`user_notification_preferences`).
//! 2. Enforces per-`(user_id, event_key, dedupe_tag)` cooldowns for recurring
//!    metric alerts so a slow endpoint or full disk never spams the user.
//! 3. Records the alert in `notification_events` (in-app alert feed).
//! 4. Delivers an RFC 8291 Web Push notification to all subscribed devices.

use crate::domain::notification_event::{
    self, AlertEvent, AlertSeverity, ChannelKind, NotificationChannel,
};
use crate::infra::db::{DbPool, SharedDatabase};
use crate::infra::push::{self, PushMessage};
use crate::infra::{connect, node, origin, project_metrics};
use crate::prelude::*;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

type HmacSha256 = Hmac<Sha256>;

const MONITOR_INTERVAL: Duration = Duration::from_secs(60);
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(8);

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

/// Emits a sign-in alert in the background, enriching the IP address with
/// City / Region / Country via Bytebury Geo whenever configured and resolvable.
pub fn emit_sign_in_for_user(
    db: SharedDatabase,
    user_id: PrimaryKey,
    method: impl Into<String>,
    ip: impl Into<String>,
    dedupe_tag: impl Into<String>,
) {
    let method = method.into();
    let ip = ip.into();
    let dedupe_tag = dedupe_tag.into();
    tokio::spawn(async move {
        let location = if let Ok(addr) = ip.trim().parse::<std::net::IpAddr>() {
            tokio::time::timeout(
                Duration::from_secs(3),
                crate::infra::geolocation::LocationDetails::lookup(addr),
            )
            .await
            .ok()
            .and_then(|res| res.ok())
            .and_then(|loc| loc.display_label())
        } else {
            None
        };
        let body = format_sign_in_alert_body(&method, &ip, location.as_deref());
        let _ = emit_for_user_now(
            db.as_ref(),
            user_id,
            AlertEvent::SignIn,
            "New sign-in to Homebody",
            &body,
            "/settings?tab=history",
            &dedupe_tag,
        )
        .await;
    });
}

fn format_sign_in_alert_body(method: &str, ip: &str, location: Option<&str>) -> String {
    match location.map(str::trim).filter(|s| !s.is_empty()) {
        Some(loc) => format!("Signed in {method} from {ip} · {loc}"),
        None => format!("Signed in {method} from {ip}"),
    }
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

    deliver_to_user_channels(db, user_id, event, severity, title, body, url).await;
    Ok(true)
}

async fn resolve_alert_url(db: &DbPool, url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let base = if let Ok(Some(cfg)) = connect::load_client(db).await
        && !cfg.dashboard_url.trim().is_empty()
    {
        cfg.dashboard_url
    } else {
        origin::resolve(None)
    };
    let base = base.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        base.to_string()
    } else if trimmed.starts_with('/') {
        format!("{base}{trimmed}")
    } else {
        format!("{base}/{trimmed}")
    }
}

/// Computes `sha256=<hex>` HMAC-SHA256 signature for custom webhook delivery.
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256=");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn build_discord_payload(
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    full_url: &str,
    timestamp: &str,
) -> serde_json::Value {
    let color: u32 = match severity {
        AlertSeverity::Critical => 0xF43F5E, // rose-500
        AlertSeverity::Warning => 0xF59E0B,  // amber-500
        AlertSeverity::Info => 0x34D399,     // emerald-400
    };
    let mut embed = serde_json::json!({
        "title": title,
        "description": body,
        "color": color,
        "fields": [
            { "name": "Event", "value": event.spec().title, "inline": true },
            { "name": "Severity", "value": severity.as_str().to_uppercase(), "inline": true }
        ],
        "footer": { "text": "Homebody Alerts" },
        "timestamp": timestamp
    });
    if full_url.starts_with("http://") || full_url.starts_with("https://") {
        embed["url"] = serde_json::json!(full_url);
    }
    serde_json::json!({
        "username": "Homebody",
        "embeds": [embed]
    })
}

pub fn build_slack_payload(
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    full_url: &str,
    _timestamp: &str,
) -> serde_json::Value {
    let icon = match severity {
        AlertSeverity::Critical => "🔴",
        AlertSeverity::Warning => "🟡",
        AlertSeverity::Info => "🟢",
    };
    let header_text: String = format!("{icon} {title}").chars().take(150).collect();
    let context_line = if full_url.starts_with("http://") || full_url.starts_with("https://") {
        format!(
            "*Event:* {}  |  *Severity:* {}  |  <{}|Open in Homebody>",
            event.spec().title,
            severity.as_str().to_uppercase(),
            full_url
        )
    } else {
        format!(
            "*Event:* {}  |  *Severity:* {}",
            event.spec().title,
            severity.as_str().to_uppercase()
        )
    };
    serde_json::json!({
        "text": format!("{icon} {title} — {body}"),
        "blocks": [
            {
                "type": "header",
                "text": { "type": "plain_text", "text": header_text, "emoji": true }
            },
            {
                "type": "section",
                "text": { "type": "mrkdwn", "text": body }
            },
            {
                "type": "context",
                "elements": [
                    { "type": "mrkdwn", "text": context_line }
                ]
            }
        ]
    })
}

pub fn build_webhook_payload(
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    full_url: &str,
    timestamp: &str,
) -> serde_json::Value {
    serde_json::json!({
        "source": "homebody",
        "event": event.key(),
        "event_title": event.spec().title,
        "severity": severity.as_str(),
        "title": title,
        "body": body,
        "url": full_url,
        "timestamp": timestamp
    })
}

async fn verify_dns_is_public(url: &url::Url) -> std::result::Result<(), String> {
    let host = url
        .host_str()
        .ok_or_else(|| "error: webhook URL missing host".to_string())?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "error: DNS lookup timed out".to_string())?
    .map_err(|e| format!("error: DNS lookup failed ({e})"))?;

    let mut resolved = false;
    for addr in addrs {
        resolved = true;
        if notification_event::is_disallowed_webhook_ip(addr.ip()) {
            return Err("error: webhook host resolved to a private/loopback IP".into());
        }
    }
    if !resolved {
        return Err("error: webhook host did not resolve".into());
    }
    Ok(())
}

async fn deliver_to_channel(
    channel: &NotificationChannel,
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    full_url: &str,
) -> std::result::Result<String, String> {
    let kind = channel.parsed_kind();
    let raw_url = channel
        .decrypt_url()
        .map_err(|_| "error: failed to decrypt webhook URL".to_string())?;
    let valid_url = notification_event::validate_webhook_url(kind, &raw_url)
        .map_err(|e| format!("error: {e}"))?;
    let parsed_url =
        url::Url::parse(&valid_url).map_err(|_| "error: invalid webhook URL".to_string())?;
    verify_dns_is_public(&parsed_url).await?;

    let timestamp = Utc::now().to_rfc3339();
    let payload = match kind {
        ChannelKind::Discord => {
            build_discord_payload(event, severity, title, body, full_url, &timestamp)
        }
        ChannelKind::Slack => {
            build_slack_payload(event, severity, title, body, full_url, &timestamp)
        }
        ChannelKind::Webhook => {
            build_webhook_payload(event, severity, title, body, full_url, &timestamp)
        }
    };
    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("error: failed to serialize payload ({e})"))?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(WEBHOOK_TIMEOUT)
        .user_agent("Homebody-Alerts/1.0")
        .build()
        .map_err(|e| format!("error: HTTP client init failed ({e})"))?;

    let mut req = client
        .post(valid_url)
        .header("Content-Type", "application/json")
        .header("X-Homebody-Event", event.key())
        .header("X-Homebody-Severity", severity.as_str());

    if kind == ChannelKind::Webhook
        && let Ok(secret) = channel.decrypt_secret()
        && !secret.is_empty()
    {
        let sig = sign_webhook_payload(&secret, &body_bytes);
        req = req.header("X-Homebody-Signature-256", sig);
    }

    let resp = req
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| format!("error: request failed ({e})"))?;

    let status = resp.status();
    if status.is_success() {
        Ok(format!("HTTP {} OK", status.as_u16()))
    } else {
        Err(format!("HTTP {}", status.as_u16()))
    }
}

async fn deliver_to_user_channels(
    db: &DbPool,
    user_id: PrimaryKey,
    event: AlertEvent,
    severity: AlertSeverity,
    title: &str,
    body: &str,
    url: &str,
) {
    let channels = match notification_event::list_channels_for_user(db, user_id).await {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(user_id, %err, "failed to load notification channels");
            return;
        }
    };
    let active: Vec<NotificationChannel> = channels.into_iter().filter(|c| c.enabled).collect();
    if active.is_empty() {
        return;
    }

    let full_url = resolve_alert_url(db, url).await;
    for ch in active {
        let status_text =
            match deliver_to_channel(&ch, event, severity, title, body, &full_url).await {
                Ok(ok_status) => ok_status,
                Err(err_status) => {
                    tracing::warn!(
                        user_id,
                        channel_id = ch.id,
                        channel_kind = %ch.kind,
                        status = %err_status,
                        "webhook alert delivery failed"
                    );
                    err_status
                }
            };
        let _ = notification_event::record_channel_delivery(db, ch.id, &status_text).await;
    }
}

/// Sends a one-off test alert to a single user-owned delivery channel and
/// updates its `last_status` / `last_sent_at`.
pub async fn send_test_to_channel(
    db: &DbPool,
    user_id: PrimaryKey,
    channel_id: PrimaryKey,
) -> Result<(bool, String)> {
    let channel = notification_event::find_channel_for_user(db, user_id, channel_id)
        .await?
        .ok_or_else(|| AppError::NotFound("Delivery channel not found.".into()))?;
    let full_url = resolve_alert_url(db, "/settings?tab=channels").await;
    let res = deliver_to_channel(
        &channel,
        AlertEvent::DeploySucceeded,
        AlertSeverity::Info,
        "Homebody test alert",
        &format!(
            "Your {} channel \"{}\" is connected! Subscribed Homebody events will be delivered here.",
            channel.parsed_kind().label(),
            channel.name
        ),
        &full_url,
    )
    .await;
    match res {
        Ok(status) => {
            let _ = notification_event::record_channel_delivery(db, channel.id, &status).await;
            Ok((true, format!("Delivered ({status})")))
        }
        Err(err) => {
            let _ = notification_event::record_channel_delivery(db, channel.id, &err).await;
            Ok((false, err))
        }
    }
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

    #[test]
    fn builds_discord_slack_and_signed_webhook_payloads() {
        let discord = build_discord_payload(
            AlertEvent::HighLatency,
            AlertSeverity::Warning,
            "High latency on api",
            "p95 hit 820 ms",
            "https://homebody.cloud/projects/1",
            "2026-12-28T19:00:00Z",
        );
        assert_eq!(discord["username"], "Homebody");
        assert_eq!(discord["embeds"][0]["color"], 0xF59E0B);
        assert_eq!(discord["embeds"][0]["title"], "High latency on api");

        let slack = build_slack_payload(
            AlertEvent::DeployFailed,
            AlertSeverity::Critical,
            "Deploy failed",
            "Dockerfile exit code 1",
            "https://homebody.cloud/projects/1",
            "2026-12-28T19:00:00Z",
        );
        assert!(slack["text"].as_str().unwrap().contains("Deploy failed"));
        assert_eq!(slack["blocks"].as_array().unwrap().len(), 3);

        let webhook = build_webhook_payload(
            AlertEvent::SignIn,
            AlertSeverity::Info,
            "New sign-in",
            "Signed in via GitHub",
            "https://homebody.cloud/settings",
            "2026-12-28T19:00:00Z",
        );
        assert_eq!(webhook["event"], "auth.sign_in");
        assert_eq!(webhook["severity"], "info");

        let sig = sign_webhook_payload("whsec_test_123", b"{\"hello\":\"world\"}");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);

        assert_eq!(
            format_sign_in_alert_body(
                "with Google",
                "68.227.205.231",
                Some("Austin, Texas, United States")
            ),
            "Signed in with Google from 68.227.205.231 · Austin, Texas, United States"
        );
        assert_eq!(
            format_sign_in_alert_body("with Google", "127.0.0.1", None),
            "Signed in with Google from 127.0.0.1"
        );
    }
}
