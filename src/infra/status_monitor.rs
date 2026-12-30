//! Lightweight background uptime prober for the built-in `status-page` plugin.
//!
//! Runs only on self-hosted installations (`!connect::is_relay_enabled()`).
//! Every 30 seconds it inspects active `status-page` plugins whose check
//! interval has elapsed, probes attached sibling services and custom public
//! HTTPS URLs concurrently (bounded to 6 in-flight probes), updates compact
//! daily rollups, and fires `ServiceDown` / `ServiceRecovered` alerts on
//! state transitions.

use crate::domain::notification_event::AlertEvent;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::status_page::{StatusMonitor, StatusPage};
use crate::domain::value_objects::orchestrator::ServiceStatus;
use crate::infra::db::{DbPool, SharedDatabase};
use crate::infra::plugins::hooks;
use crate::infra::{alerts, app_proxy};
use crate::prelude::*;
use reqwest::Client;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use url::Url;

const TICK_INTERVAL: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const BLIP_RETRY_DELAY: Duration = Duration::from_millis(1500);
const DEGRADED_LATENCY_MS: i32 = 3000;
const MAX_CONCURRENT_PROBES: usize = 6;
const MANUAL_CHECK_COOLDOWN: Duration = Duration::from_secs(5);

static LOCAL_HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(2)
        .user_agent("homebody-status-monitor/1.0")
        .build()
        .expect("local HTTP probe client builds")
});

static LAST_MANUAL_PROBE: LazyLock<Mutex<HashMap<PrimaryKey, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct ProbeOutcome {
    state: &'static str,
    status_code: Option<i32>,
    latency_ms: Option<i32>,
    error: String,
}

/// Starts the background uptime prober whenever projects are enabled.
pub fn start(db: SharedDatabase) {
    if !crate::infra::capabilities::current().projects_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(12)).await;
        let mut interval = tokio::time::interval(TICK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            run_due_probes(db.as_ref()).await;
        }
    });
}

/// Immediately probes every monitor on a single `status-page` service
/// (used after install and when clicking "Check Now"). Rate-limited to once
/// every 5 seconds per status page to prevent probe flooding.
pub async fn probe_status_page_now(db: &DbPool, status_service_id: PrimaryKey) -> Result<()> {
    {
        let mut map = LAST_MANUAL_PROBE.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(&prev) = map.get(&status_service_id)
            && now.saturating_duration_since(prev) < MANUAL_CHECK_COOLDOWN
        {
            return Ok(());
        }
        map.insert(status_service_id, now);
        if map.len() > 256 {
            map.retain(|_, &mut ts| now.saturating_duration_since(ts) < Duration::from_secs(300));
        }
    }

    let Some(page) = StatusPage::find_by_service_id(db, status_service_id).await? else {
        return Ok(());
    };
    probe_page(db, &page, true).await;
    Ok(())
}

async fn run_due_probes(db: &DbPool) {
    let Ok(pages) = StatusPage::list_active_pages(db).await else {
        return;
    };
    if pages.len() <= 1 {
        for page in pages {
            probe_page(db, &page, false).await;
        }
        return;
    }
    let mut set = JoinSet::new();
    for page in pages {
        let db = db.clone();
        set.spawn(async move {
            probe_page(&db, &page, false).await;
        });
    }
    while set.join_next().await.is_some() {}
}

async fn probe_page(db: &DbPool, page: &StatusPage, force: bool) {
    let Ok(monitors) = StatusMonitor::list_for_page(db, page.service_id).await else {
        return;
    };
    if monitors.is_empty() {
        return;
    }

    let now = Utc::now();
    let interval = chrono::Duration::seconds(i64::from(page.check_interval_secs.max(30)));

    let due_monitors: Vec<StatusMonitor> = monitors
        .into_iter()
        .filter(|m| {
            force
                || m.last_checked_at
                    .is_none_or(|last| (now - last) >= interval)
        })
        .collect();
    if due_monitors.is_empty() {
        return;
    }

    // Batch-load the environment's sibling services once (zero N+1 queries).
    let (owner_user_id, service_map) = match Service::find_by_id(db, page.service_id).await {
        Ok(svc) => {
            let (proj_res, env_svcs_res) = tokio::join!(
                Project::find_by_id(db, svc.project_id),
                Service::list_for_environment(db, svc.environment_id),
            );
            let owner = proj_res.ok().map(|p| p.user_id);
            let map: HashMap<PrimaryKey, Service> = env_svcs_res
                .unwrap_or_default()
                .into_iter()
                .map(|s| (s.id, s))
                .collect();
            (owner, Arc::new(map))
        }
        Err(_) => (None, Arc::new(HashMap::new())),
    };

    // Probe due monitors concurrently with bounded concurrency so a slow or
    // timing-out endpoint never delays the rest of the page.
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    let mut set = JoinSet::new();

    for monitor in due_monitors {
        let sem = sem.clone();
        let svcs = service_map.clone();
        let db = db.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let outcome = if let Some(target_id) = monitor.target_service_id {
                probe_attached_service(&db, svcs.get(&target_id), &monitor).await
            } else {
                probe_external_url(&monitor.probe_url, monitor.expected_status).await
            };
            (monitor, outcome)
        });
    }

    while let Some(joined) = set.join_next().await {
        let Ok((monitor, outcome)) = joined else {
            continue;
        };

        let transition = match StatusMonitor::record_probe_result(
            db,
            &monitor,
            outcome.state,
            outcome.status_code,
            outcome.latency_ms,
            &outcome.error,
        )
        .await
        {
            Ok(t) => t,
            Err(err) => {
                warn!(
                    monitor_id = monitor.id,
                    %err,
                    "failed to record status monitor probe result"
                );
                continue;
            }
        };

        if let Some(user_id) = owner_user_id {
            let status_url = format!("/status/{}", page.public_slug);
            let dedupe = format!("status-monitor-{}", monitor.id);
            if transition.previous_state != "down" && transition.new_state == "down" {
                let reason = if outcome.error.is_empty() {
                    "Health check failed".to_string()
                } else {
                    outcome.error.clone()
                };
                let _ = alerts::emit_for_user_now(
                    db,
                    user_id,
                    AlertEvent::ServiceDown,
                    &format!("{} is down", monitor.label),
                    &format!(
                        "{} failed consecutive uptime checks: {reason}",
                        monitor.label
                    ),
                    &status_url,
                    &dedupe,
                )
                .await;
            } else if transition.previous_state == "down"
                && matches!(transition.new_state.as_str(), "operational" | "degraded")
            {
                let lat = outcome
                    .latency_ms
                    .map(|ms| format!(" ({ms} ms)"))
                    .unwrap_or_default();
                let state_desc = if transition.new_state == "degraded" {
                    "responding again (degraded latency)"
                } else {
                    "operational again"
                };
                let _ = alerts::emit_for_user_now(
                    db,
                    user_id,
                    AlertEvent::ServiceRecovered,
                    &format!("{} recovered", monitor.label),
                    &format!("{} is {state_desc}{lat}.", monitor.label),
                    &status_url,
                    &format!("{dedupe}-recovered"),
                )
                .await;
            }
        }
    }
}

async fn probe_attached_service(
    db: &DbPool,
    service: Option<&Service>,
    monitor: &StatusMonitor,
) -> ProbeOutcome {
    let Some(service) = service else {
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Service is missing".into(),
        };
    };

    if service.status.is_in_progress() {
        return ProbeOutcome {
            state: "deploying",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }
    if service.status == ServiceStatus::Sleeping || app_proxy::is_service_sleeping(service.id) {
        return ProbeOutcome {
            state: "sleeping",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }
    if service.status == ServiceStatus::Stopped {
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Service is stopped".into(),
        };
    }
    if service.status == ServiceStatus::Failed {
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Service is failed".into(),
        };
    }

    // For database/TCP-only services, verify TCP reachability or container state.
    if service.is_database_service() {
        return probe_tcp_or_container(db, service).await;
    }

    // Prefer local loopback URL (or Docker bridge container upstream when
    // Homebody runs inside Docker), falling back to published HTTPS domain,
    // then Docker container check.
    let path = if monitor.probe_path.starts_with('/') {
        monitor.probe_path.as_str()
    } else {
        "/"
    };

    if let Some(local_base) = non_empty(&service.local_url)
        && (local_base.starts_with("http://") || local_base.starts_with("https://"))
    {
        let resolved_base =
            app_proxy::resolve_upstream_for_service(db, service.id, local_base).await;
        let target_url = join_url_path(&resolved_base, path);
        return execute_http_probe(&LOCAL_HTTP_CLIENT, &target_url, monitor.expected_status).await;
    }

    // Never fall back to probing `public_domain` for serverless services:
    // hitting the public proxy resets the idle timer and could wake a sleeping
    // container. Local loopback / container inspection bypasses the proxy.
    if !service.serverless
        && let Some(public_base) = non_empty(&service.public_domain)
        && public_base.starts_with("https://")
    {
        let target_url = join_url_path(public_base, path);
        return probe_external_url(&target_url, monitor.expected_status).await;
    }

    probe_tcp_or_container(db, service).await
}

async fn probe_tcp_or_container(db: &DbPool, service: &Service) -> ProbeOutcome {
    let tcp_target = if !service.local_url.trim().is_empty() {
        let resolved =
            app_proxy::resolve_upstream_for_service(db, service.id, &service.local_url).await;
        parse_tcp_host_port(&resolved)
    } else {
        None
    };

    if let Some((host, port)) = tcp_target {
        let mut last_err = String::new();
        for attempt in 0..2 {
            if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
                return ProbeOutcome {
                    state: "operational",
                    status_code: None,
                    latency_ms: None,
                    error: String::new(),
                };
            }

            let start = Instant::now();
            match tokio::time::timeout(
                Duration::from_secs(4),
                TcpStream::connect((host.as_str(), port)),
            )
            .await
            {
                Ok(Ok(_)) => {
                    let ms = start.elapsed().as_millis().min(i32::MAX as u128) as i32;
                    return ProbeOutcome {
                        state: "operational",
                        status_code: None,
                        latency_ms: Some(ms),
                        error: String::new(),
                    };
                }
                Ok(Err(err)) => {
                    last_err = format!("TCP probe failed: {err}");
                }
                Err(_) => {
                    last_err = "TCP probe timed out".into();
                }
            }
            if attempt == 0 {
                tokio::time::sleep(BLIP_RETRY_DELAY).await;
            }
        }
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: last_err,
        };
    }

    let container_id = service.runtime_id.trim();
    if container_id.starts_with("builtin:") {
        return ProbeOutcome {
            state: "operational",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }
    if container_id.is_empty() {
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Service container is not running".into(),
        };
    }

    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return ProbeOutcome {
            state: "operational",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }

    let start = Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args(["inspect", "--format", "{{.State.Running}}", container_id])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    match out {
        Ok(Ok(o)) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true" => {
            let ms = start.elapsed().as_millis().min(i32::MAX as u128) as i32;
            ProbeOutcome {
                state: "operational",
                status_code: None,
                latency_ms: Some(ms),
                error: String::new(),
            }
        }
        _ => ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Container is not running".into(),
        },
    }
}

/// Probes an external HTTPS URL with strict SSRF protection using the shared
/// `hooks::public_http_client()` (validates URL syntax, rejects any private/
/// loopback/link-local DNS resolution inside Hyper's connector, and disables
/// redirects without allocating a fresh TLS root store per probe).
async fn probe_external_url(raw_url: &str, expected_status: i32) -> ProbeOutcome {
    let parsed = match hooks::validate_webhook_url(raw_url) {
        Ok(u) => u,
        Err(err) => {
            return ProbeOutcome {
                state: "down",
                status_code: None,
                latency_ms: None,
                error: err.to_string(),
            };
        }
    };

    let Some(host) = parsed.host_str().map(str::to_string) else {
        return ProbeOutcome {
            state: "down",
            status_code: None,
            latency_ms: None,
            error: "Probe URL is missing host".into(),
        };
    };
    if app_proxy::is_host_sleeping(&host) {
        return ProbeOutcome {
            state: "sleeping",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }

    execute_http_probe(
        hooks::public_http_client(),
        parsed.as_str(),
        expected_status,
    )
    .await
}

async fn execute_http_probe(client: &Client, url: &str, expected_status: i32) -> ProbeOutcome {
    // Retry once after a short pause on transient network/502-504 blips so a
    // brief packet drop or container reload never counts against uptime.
    for attempt in 0..2 {
        let outcome = execute_http_probe_once(client, url, expected_status).await;
        if outcome.state != "down" {
            return outcome;
        }
        let is_transient = outcome.status_code.is_none()
            || matches!(outcome.status_code, Some(502 | 503 | 504 | 520..=524));
        if attempt == 0 && is_transient {
            tokio::time::sleep(BLIP_RETRY_DELAY).await;
            continue;
        }
        return outcome;
    }
    execute_http_probe_once(client, url, expected_status).await
}

async fn execute_http_probe_once(client: &Client, url: &str, expected_status: i32) -> ProbeOutcome {
    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return ProbeOutcome {
            state: "operational",
            status_code: None,
            latency_ms: None,
            error: String::new(),
        };
    }

    let start = Instant::now();
    match client.get(url).send().await {
        Ok(resp) => {
            let ms = start.elapsed().as_millis().min(i32::MAX as u128) as i32;
            let code = i32::from(resp.status().as_u16());
            let ok = if expected_status > 0 {
                code == expected_status
            } else {
                (200..400).contains(&code)
            };
            if ok {
                let state = if ms >= DEGRADED_LATENCY_MS {
                    "degraded"
                } else {
                    "operational"
                };
                ProbeOutcome {
                    state,
                    status_code: Some(code),
                    latency_ms: Some(ms),
                    error: if state == "degraded" {
                        format!("Slow response ({ms} ms)")
                    } else {
                        String::new()
                    },
                }
            } else {
                ProbeOutcome {
                    state: "down",
                    status_code: Some(code),
                    latency_ms: Some(ms),
                    error: format!("HTTP {code}"),
                }
            }
        }
        Err(err) => {
            let msg = if err.is_timeout() {
                "Request timed out".to_string()
            } else if err.is_connect() {
                "Connection refused or unreachable".to_string()
            } else {
                "HTTP probe failed".to_string()
            };
            ProbeOutcome {
                state: "down",
                status_code: None,
                latency_ms: None,
                error: msg,
            }
        }
    }
}

fn non_empty(raw: &str) -> Option<&str> {
    let t = raw.trim();
    (!t.is_empty()).then_some(t)
}

fn join_url_path(base: &str, path: &str) -> String {
    let trimmed_base = base.trim_end_matches('/');
    if path.is_empty() || path == "/" {
        format!("{trimmed_base}/")
    } else if path.starts_with('/') {
        format!("{trimmed_base}{path}")
    } else {
        format!("{trimmed_base}/{path}")
    }
}

fn parse_tcp_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(url) = Url::parse(trimmed) {
        let host = url.host_str()?.to_string();
        let port = url.port_or_known_default()?;
        return Some((host, port));
    }
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = trimmed.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_probe_url_paths_cleanly() {
        assert_eq!(
            join_url_path("http://127.0.0.1:8080/", "/"),
            "http://127.0.0.1:8080/"
        );
        assert_eq!(
            join_url_path("http://127.0.0.1:8080", "/healthz"),
            "http://127.0.0.1:8080/healthz"
        );
        assert_eq!(
            join_url_path("https://app.homebody.nexus/", "api/ping"),
            "https://app.homebody.nexus/api/ping"
        );
    }

    #[test]
    fn parses_tcp_host_and_port_for_loopback_and_container_upstreams() {
        assert_eq!(
            parse_tcp_host_port("http://127.0.0.1:54321"),
            Some(("127.0.0.1".to_string(), 54321))
        );
        assert_eq!(
            parse_tcp_host_port("http://hb-app-prod-pg-blue:5432"),
            Some(("hb-app-prod-pg-blue".to_string(), 5432))
        );
        assert_eq!(parse_tcp_host_port(""), None);
    }
}
