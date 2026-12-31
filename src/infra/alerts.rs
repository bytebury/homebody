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
        let in_app_body = format_sign_in_alert_body(&method, &ip, location.as_deref());
        let external_body =
            format!("New sign-in {method}. Open Homebody to review IP and location details.");
        let _ = emit_alert_dispatch(
            db.as_ref(),
            AlertDispatch {
                user_id,
                event: AlertEvent::SignIn,
                title: "New sign-in to Homebody",
                in_app_body: &in_app_body,
                external_body: &external_body,
                url: "/settings?tab=history",
                dedupe_tag: &dedupe_tag,
            },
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

/// Context for an unauthorized attempt by an authenticated user to access or
/// manage someone else's linked home server.
pub struct UnauthorizedNodeAccessAlert {
    pub owner_user_id: PrimaryKey,
    pub node_id: PrimaryKey,
    pub node_name: String,
    pub actor_user_id: PrimaryKey,
    pub actor_name: String,
    pub actor_email: String,
    pub action: &'static str,
    pub ip: String,
}

/// Emits a critical security alert to a linked server's owner when an
/// unauthorized authenticated user attempts to open or manage that server.
///
/// The requester's name, email, IP, and approximate location are stored inside
/// the owner's AES-256-GCM encrypted in-app alert history (`notification_events`),
/// while external Web Push and Discord/Slack/webhook notifications receive a
/// PII-redacted summary so third-party delivery channels and lock screens never
/// receive another user's personal data.
pub fn emit_unauthorized_node_access(db: SharedDatabase, alert: UnauthorizedNodeAccessAlert) {
    tokio::spawn(async move {
        let location = if let Ok(addr) = alert.ip.trim().parse::<std::net::IpAddr>() {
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
        let title = format!("Blocked unauthorized access to {}", alert.node_name);
        let in_app_body = format_unauthorized_access_in_app_body(
            &alert.actor_name,
            &alert.actor_email,
            alert.action,
            &alert.node_name,
            &alert.ip,
            location.as_deref(),
        );
        let external_body =
            format_unauthorized_access_external_body(alert.action, &alert.node_name);
        let dedupe_tag = format!(
            "unauth-node-{}-actor-{}",
            alert.node_id, alert.actor_user_id
        );
        tracing::warn!(
            owner_user_id = alert.owner_user_id,
            node_id = alert.node_id,
            actor_user_id = alert.actor_user_id,
            action = alert.action,
            "blocked unauthorized server access attempt"
        );
        let _ = emit_alert_dispatch(
            db.as_ref(),
            AlertDispatch {
                user_id: alert.owner_user_id,
                event: AlertEvent::UnauthorizedNodeAccess,
                title: &title,
                in_app_body: &in_app_body,
                external_body: &external_body,
                url: "/settings?tab=history",
                dedupe_tag: &dedupe_tag,
            },
        )
        .await;
    });
}

fn format_unauthorized_access_in_app_body(
    actor_name: &str,
    actor_email: &str,
    action: &str,
    node_name: &str,
    ip: &str,
    location: Option<&str>,
) -> String {
    let clean_name = actor_name.trim();
    let clean_email = actor_email.trim();
    let who = match (clean_name.is_empty(), clean_email.is_empty()) {
        (false, false) => format!("{clean_name} ({clean_email})"),
        (true, false) => clean_email.to_string(),
        (false, true) => clean_name.to_string(),
        (true, true) => "An unknown account".to_string(),
    };
    let clean_ip = ip.trim();
    let source = match (
        clean_ip.is_empty(),
        location.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (false, Some(loc)) => format!(" from {clean_ip} ({loc})"),
        (false, None) => format!(" from {clean_ip}"),
        (true, Some(loc)) => format!(" ({loc})"),
        (true, None) => String::new(),
    };
    format!("{who} tried to {action} \"{node_name}\"{source}. Access was blocked.")
}

fn format_unauthorized_access_external_body(action: &str, node_name: &str) -> String {
    format!(
        "Blocked an unauthorized attempt to {action} \"{node_name}\". Open Homebody to review account and IP details."
    )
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
    emit_alert_dispatch(
        db,
        AlertDispatch {
            user_id,
            event,
            title,
            in_app_body: body,
            external_body: body,
            url,
            dedupe_tag,
        },
    )
    .await
}

struct AlertDispatch<'a> {
    user_id: PrimaryKey,
    event: AlertEvent,
    title: &'a str,
    in_app_body: &'a str,
    external_body: &'a str,
    url: &'a str,
    dedupe_tag: &'a str,
}

async fn emit_alert_dispatch(db: &DbPool, d: AlertDispatch<'_>) -> Result<bool> {
    let pref = notification_event::get_effective_preference(db, d.user_id, d.event).await?;
    if !pref.enabled {
        return Ok(false);
    }
    if !check_and_stamp_cooldown(d.user_id, d.event, d.dedupe_tag, Instant::now()) {
        return Ok(false);
    }

    let severity = d.event.spec().default_severity;
    let _ = notification_event::record_event(
        db,
        d.user_id,
        d.event,
        severity,
        d.title,
        d.in_app_body,
        d.url,
    )
    .await;

    let msg = match severity {
        AlertSeverity::Critical | AlertSeverity::Warning => {
            PushMessage::alert(d.title, d.external_body, d.url, d.dedupe_tag)
        }
        AlertSeverity::Info => PushMessage::info(d.title, d.external_body, d.url, d.dedupe_tag),
    };
    if let Err(err) = push::send_to_user(db, d.user_id, &msg).await {
        tracing::warn!(user_id = d.user_id, event = d.event.key(), %err, "web push delivery failed");
    }

    deliver_to_user_channels(
        db,
        d.user_id,
        d.event,
        severity,
        d.title,
        d.external_body,
        d.url,
    )
    .await;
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
        "text": format!("{icon} {title}: {body}"),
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

    let mut req = crate::infra::plugins::hooks::public_http_client()
        .post(valid_url)
        .timeout(WEBHOOK_TIMEOUT)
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
        .map_err(|e| format!("error: request failed ({})", e.without_url()))?;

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
    let mut set = tokio::task::JoinSet::new();
    for ch in active {
        let title = title.to_string();
        let body = body.to_string();
        let full_url = full_url.clone();
        set.spawn(async move {
            let status_text =
                match deliver_to_channel(&ch, event, severity, &title, &body, &full_url).await {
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
            (ch.id, status_text)
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok((channel_id, status_text)) = res {
            let _ = notification_event::record_channel_delivery(db, channel_id, &status_text).await;
        }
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
    tokio::spawn(async move {
        // Brief startup grace period so containers finish booting before first check.
        tokio::time::sleep(Duration::from_secs(45)).await;
        let mut interval = tokio::time::interval(MONITOR_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if !crate::infra::capabilities::current().projects_enabled() {
                continue;
            }
            evaluate_performance_alerts(db.as_ref()).await;
        }
    });
}

async fn evaluate_performance_alerts(db: &DbPool) {
    let caps = crate::infra::capabilities::current();
    if caps.local_docker_workloads_enabled() {
        tokio::join!(
            evaluate_traffic_alerts(db),
            evaluate_container_resource_alerts(db),
            evaluate_host_disk_alerts(db),
            evaluate_fleet_node_alerts(db),
        );
    } else {
        tokio::join!(evaluate_traffic_alerts(db), evaluate_fleet_node_alerts(db),);
    }
}

/// Alerts platform admins whenever a connected Fleet compute node runs low on
/// free disk space (< 2 GiB) or free RAM (< 512 MiB).
async fn evaluate_fleet_node_alerts(db: &DbPool) {
    let Ok(nodes) = crate::domain::fleet::FleetNode::list_all(db).await else {
        return;
    };
    let pressured: Vec<_> = nodes
        .into_iter()
        .filter(|n| {
            n.is_online()
                && ((n.free_disk_mib > 0 && n.free_disk_mib < 2048)
                    || (n.ram_mib > 0 && n.free_ram_mib > 0 && n.free_ram_mib < 512))
        })
        .collect();
    if pressured.is_empty() {
        return;
    }
    let admin_ids: Vec<PrimaryKey> =
        sqlx::query_scalar!("SELECT id FROM users WHERE role = 'admin'")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    if admin_ids.is_empty() {
        return;
    }
    for n in pressured {
        if n.free_disk_mib > 0 && n.free_disk_mib < 2048 {
            let title = format!("Low disk space on Fleet node {}", n.name);
            let body = format!(
                "{} ({}) has only {} MiB free disk space remaining.",
                n.name, n.region, n.free_disk_mib
            );
            for &admin_id in &admin_ids {
                let _ = emit_for_user_now(
                    db,
                    admin_id,
                    AlertEvent::LowDisk,
                    &title,
                    &body,
                    "/node#homebody_fleet_card",
                    &format!("fleet-disk-{}", n.id),
                )
                .await;
            }
        }
        if n.ram_mib > 0 && n.free_ram_mib > 0 && n.free_ram_mib < 512 {
            let title = format!("High memory pressure on Fleet node {}", n.name);
            let body = format!(
                "{} ({}) has only {} MiB free RAM remaining (of {} MiB).",
                n.name, n.region, n.free_ram_mib, n.ram_mib
            );
            for &admin_id in &admin_ids {
                let _ = emit_for_user_now(
                    db,
                    admin_id,
                    AlertEvent::HighMemory,
                    &title,
                    &body,
                    "/node#homebody_fleet_card",
                    &format!("fleet-ram-{}", n.id),
                )
                .await;
            }
        }
    }
}

async fn evaluate_traffic_alerts(db: &DbPool) {
    let snapshots = project_metrics::snapshot_service_traffic_for_alerts();
    if snapshots.is_empty() {
        return;
    }

    let service_ids: Vec<PrimaryKey> = snapshots.iter().map(|(id, _)| *id).collect();
    let rows = sqlx::query!(
        r#"
        SELECT s.id AS service_id,
               s.name AS service_name,
               s.project_id,
               s.environment_id,
               p.name AS project_name,
               p.user_id
          FROM services s
          JOIN projects p ON p.id = s.project_id
         WHERE s.id = ANY($1)
           AND s.scheduled_delete_at IS NULL
        "#,
        &service_ids,
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return;
    }

    let mut user_ids: Vec<PrimaryKey> = rows.iter().map(|r| r.user_id).collect();
    user_ids.sort_unstable();
    user_ids.dedup();
    let prefs = notification_event::get_effective_preferences_for_users(
        db,
        &user_ids,
        &[AlertEvent::HighLatency, AlertEvent::Http5xxSpike],
    )
    .await
    .unwrap_or_default();

    let by_service: std::collections::HashMap<PrimaryKey, _> =
        rows.into_iter().map(|r| (r.service_id, r)).collect();

    for (service_id, stats) in snapshots {
        let Some(r) = by_service.get(&service_id) else {
            continue;
        };
        let deep_link = format!(
            "/projects/{}?env={}&tab=usage",
            r.project_id, r.environment_id
        );

        if let Some(p95_ms) = stats.p95_latency_ms
            && let Some(pref) = prefs.get(&(r.user_id, AlertEvent::HighLatency))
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
            && let Some(pref) = prefs.get(&(r.user_id, AlertEvent::Http5xxSpike))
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
               s.cpu_limit_millicores,
               s.replicas,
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

    let mut user_ids: Vec<PrimaryKey> = running.iter().map(|r| r.user_id).collect();
    user_ids.sort_unstable();
    user_ids.dedup();
    let runtime_ids: Vec<String> = running.iter().map(|r| r.runtime_id.clone()).collect();
    let host_cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let caps = crate::infra::capabilities::current();

    // Reuse the shared 10s cached Docker stats snapshot (aggregated across all
    // replicas 1..8) and batch-load all user preferences in parallel.
    let (stats_opt, prefs_res) = tokio::join!(
        project_metrics::cached_local_replica_cpu_mem(&runtime_ids),
        notification_event::get_effective_preferences_for_users(
            db,
            &user_ids,
            &[AlertEvent::HighCpu, AlertEvent::HighMemory],
        )
    );
    let Some(stats_by_key) = stats_opt else {
        return;
    };
    let prefs = prefs_res.unwrap_or_default();

    for r in running {
        let Some(&(raw_cpu_pct, mem_pct)) = stats_by_key.get(&r.runtime_id) else {
            continue;
        };
        let eff_cpu_mc = r.cpu_limit_millicores.or_else(|| {
            caps.cloud_compute_enabled
                .then_some(caps.default_cpu_limit_millicores)
                .flatten()
        });
        let max_cpu_pct = match eff_cpu_mc {
            Some(mc) if mc > 0 => (f64::from(mc) / 10.0) * f64::from(r.replicas.max(1)),
            _ => host_cores * 100.0,
        };
        let normalized_cpu_pct = ((raw_cpu_pct / max_cpu_pct) * 100.0).clamp(0.0, 100.0);
        let deep_link = format!(
            "/projects/{}?env={}&tab=usage",
            r.project_id, r.environment_id
        );

        if let Some(pref) = prefs.get(&(r.user_id, AlertEvent::HighCpu))
            && pref.enabled
        {
            let limit = f64::from(pref.threshold.unwrap_or(85).clamp(20, 100));
            if normalized_cpu_pct >= limit {
                let title = format!("High CPU on {}", r.service_name);
                let body = format!(
                    "{}: container CPU is at {:.1}% of quota ({:.1}% raw, threshold: {:.0}%).",
                    r.project_name, normalized_cpu_pct, raw_cpu_pct, limit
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

        if let Some(pref) = prefs.get(&(r.user_id, AlertEvent::HighMemory))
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
    let admin_ids: Vec<PrimaryKey> =
        sqlx::query_scalar!("SELECT id FROM users WHERE role = 'admin'")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    if admin_ids.is_empty() {
        return;
    }

    let (disk_opt, prefs_res) = tokio::join!(
        node::cached_root_disk(),
        notification_event::get_effective_preferences_for_users(
            db,
            &admin_ids,
            &[AlertEvent::LowDisk],
        )
    );
    let Some((hostname, disk_total_bytes, disk_used_bytes, _disk_avail, disk_pct)) = disk_opt
    else {
        return;
    };
    if disk_total_bytes == 0 {
        return;
    }
    let prefs = prefs_res.unwrap_or_default();
    let used_pct = f64::from(disk_pct);

    for admin_id in admin_ids {
        if let Some(pref) = prefs.get(&(admin_id, AlertEvent::LowDisk))
            && pref.enabled
        {
            let limit = f64::from(pref.threshold.unwrap_or(85).clamp(50, 98));
            if used_pct >= limit {
                let title = format!("Low server disk space ({used_pct:.0}% used)");
                let body = format!(
                    "{hostname} has {} used of {} (threshold: {:.0}%). Check /node or prune unused images.",
                    node::HostTelemetry::fmt_bytes(disk_used_bytes),
                    node::HostTelemetry::fmt_bytes(disk_total_bytes),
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

        let in_app = format_unauthorized_access_in_app_body(
            "Eve Intruder",
            "eve@example.com",
            "sign in to",
            "home-lab",
            "203.0.113.42",
            Some("Miami, FL, US"),
        );
        assert!(in_app.contains("Eve Intruder (eve@example.com)"));
        assert!(in_app.contains("203.0.113.42"));
        assert!(in_app.contains("Miami, FL, US"));
        assert!(in_app.contains("home-lab"));

        let external = format_unauthorized_access_external_body("sign in to", "home-lab");
        assert!(external.contains("home-lab"));
        assert!(!external.contains("eve@example.com"));
        assert!(!external.contains("203.0.113.42"));
    }
}
