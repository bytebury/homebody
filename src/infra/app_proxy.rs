//! Built-in transparent Host-based HTTP reverse proxy for deployed services.
//!
//! Routing published app domains (`*.homebody.nexus` / BYO Cloudflare) through
//! Homebody's own loopback port before forwarding to each container's ephemeral
//! `127.0.0.1:<port>` gives us two major wins with zero extra containers:
//!
//! 1. **Real user telemetry (zero synthetic polling)**: Every actual user HTTP
//!    and API call records exact end-to-end latency (ms), request count, and
//!    status class (`2xx`/`4xx`/`5xx`) into [`crate::infra::project_metrics`].
//! 2. **Instant zero-downtime port swaps on redeploy**: Cloudflare Tunnel keeps
//!    pointing at Homebody's stable loopback port while Homebody swaps the
//!    in-memory container upstream port immediately on deploy.
//!
//! The middleware is mounted *outside* Homebody's CSRF, CSP, auth, and
//! compression layers so proxied apps keep their own cookies, headers,
//! compression, and `Cache-Control` / `CDN-Cache-Control` untouched.

use crate::domain::service::Service;
use crate::infra::{cloudflare, node, project_metrics};
use crate::prelude::*;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{self, HeaderName};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::process::Command;

const MAX_RETRY_BUFFER_BYTES: usize = 1024 * 1024;
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(120);
const LOOP_GUARD_HEADER: &str = "x-homebody-proxy";
const WAKE_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-process random secret stamped on internal reverse-proxy hops so external
/// callers can never spoof `X-Homebody-Proxy` to bypass app routing and reach
/// Homebody's control plane on a published app domain.
static LOOP_GUARD_TOKEN: LazyLock<String> = LazyLock::new(|| {
    use base64::Engine;
    use rand::RngExt;
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
});

fn has_valid_loop_guard(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(LOOP_GUARD_HEADER).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let expected = LOOP_GUARD_TOKEN.as_bytes();
    let provided = val.as_bytes();
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct ProxyTarget {
    pub service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub upstream_url: String,
    pub telemetry_enabled: bool,
}

static ROUTES: LazyLock<RwLock<HashMap<String, ProxyTarget>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

static PROJECT_CDN_CACHING: LazyLock<RwLock<HashMap<PrimaryKey, bool>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Maps `service_id -> homebody-<project>-<env>` Docker bridge network name so
/// `forward_request` can re-attach on the fly if a container network hiccups.
static SERVICE_NETWORKS: LazyLock<RwLock<HashMap<PrimaryKey, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

static PROXY_DB: OnceLock<PgPool> = OnceLock::new();

/// Last inbound request / deploy / wake timestamp per service (used by the
/// serverless idle reaper to put inactive containers to sleep).
static LAST_ACTIVITY: LazyLock<RwLock<HashMap<PrimaryKey, Instant>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Services currently scaled to zero (`status = 'sleeping'`), checked on the
/// hot path of `forward_request` before proxying upstream.
static SLEEPING_SERVICES: LazyLock<RwLock<HashSet<PrimaryKey>>> =
    LazyLock::new(|| RwLock::new(HashSet::new()));

/// Per-service async wake mutex so concurrent requests to a sleeping service
/// trigger exactly one `docker start` and wait together for readiness.
static WAKE_LOCKS: LazyLock<Mutex<HashMap<PrimaryKey, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn record_service_activity(service_id: PrimaryKey) {
    LAST_ACTIVITY
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(service_id, Instant::now());
    SLEEPING_SERVICES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&service_id);
}

pub fn mark_service_sleeping(service_id: PrimaryKey) {
    SLEEPING_SERVICES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(service_id);
}

pub fn is_service_sleeping(service_id: PrimaryKey) -> bool {
    SLEEPING_SERVICES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&service_id)
}

/// Evicts all in-memory proxy state for a deleted or purged service so
/// ephemeral PR previews cannot leak memory over time.
pub fn evict_service(service_id: PrimaryKey) {
    ROUTES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, target| target.service_id != service_id);
    SERVICE_NETWORKS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&service_id);
    LAST_ACTIVITY
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&service_id);
    SLEEPING_SERVICES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&service_id);
    WAKE_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&service_id);
}

/// Evicts cached project-level proxy settings, routes, and all per-service
/// proxy state belonging to `project_id` when a project is deleted.
pub fn evict_project(project_id: PrimaryKey) {
    PROJECT_CDN_CACHING
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&project_id);
    let mut service_ids = Vec::new();
    {
        let mut routes = ROUTES.write().unwrap_or_else(|e| e.into_inner());
        routes.retain(|_, target| {
            if target.project_id == project_id {
                service_ids.push(target.service_id);
                false
            } else {
                true
            }
        });
    }
    for sid in service_ids {
        evict_service(sid);
    }
}

/// True if `host` routes to a local Homebody serverless service that is
/// currently scaled to zero (sleeping). Used by the uptime monitor so probing
/// a local serverless URL never wakes the container.
pub fn is_host_sleeping(host: &str) -> bool {
    let clean = host.trim().to_ascii_lowercase();
    lookup_target(&clean).is_some_and(|t| is_service_sleeping(t.service_id))
}

fn wake_lock_for(service_id: PrimaryKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = WAKE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(service_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Updates the in-memory CDN caching policy for `project_id`.
pub fn set_project_cdn_caching(project_id: PrimaryKey, enabled: bool) {
    let mut map = PROJECT_CDN_CACHING
        .write()
        .unwrap_or_else(|e| e.into_inner());
    map.insert(project_id, enabled);
}

fn is_project_cdn_caching_enabled(project_id: PrimaryKey) -> bool {
    let map = PROJECT_CDN_CACHING
        .read()
        .unwrap_or_else(|e| e.into_inner());
    map.get(&project_id).copied().unwrap_or(true)
}

static PROXY_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        // Per-read idle timeout instead of a total wall-clock timeout so active
        // SSE streams, AI responses, and large downloads aren't cut off at 60s.
        .read_timeout(UPSTREAM_READ_TIMEOUT)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        // Shorter than nginx's 65s default keepalive_timeout so we don't pull
        // half-closed sockets out of the pool and return spurious 502s.
        .pool_idle_timeout(Some(Duration::from_secs(10)))
        .pool_max_idle_per_host(16)
        .build()
        .expect("build reqwest client for app proxy")
});

/// Homebody's own loopback proxy target (`http://127.0.0.1:<PORT>`), which
/// Cloudflare Tunnel routes published service hostnames to.
pub fn proxy_target_url() -> String {
    format!("http://127.0.0.1:{}", node::host_port())
}

/// Validates an upstream target accepted by the built-in app proxy:
/// either a loopback URL (`http://127.0.0.1:<port>`) for bare-metal hosts, or
/// a deterministic Homebody Docker container DNS target (`http://hb-...:<port>`)
/// when Homebody itself runs inside Docker.
fn is_valid_upstream_target(raw: &str) -> bool {
    if cloudflare::is_valid_loopback_target(raw) {
        return true;
    }
    let Some(rest) = raw.trim().strip_prefix("http://") else {
        return false;
    };
    let rest = rest.trim_end_matches('/');
    let Some((host, port_str)) = rest.rsplit_once(':') else {
        return false;
    };
    host.starts_with("hb-")
        && host.len() <= 128
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Resolves the best HTTP upstream for proxying a published service:
/// - Bare-metal host: `local_url` (`http://127.0.0.1:<host_port>`).
/// - Inside Docker (`HOMEBODY_CONTAINER=1`): attaches Homebody to the
///   service's Docker bridge network and routes to `http://hb-...:<port>`
///   directly so `127.0.0.1` container-namespace isolation never causes 502s.
pub async fn resolve_upstream_for_service(
    db: &PgPool,
    service_id: PrimaryKey,
    local_url: &str,
) -> String {
    if !node::is_container_mode() {
        return local_url.to_string();
    }
    let row = sqlx::query!(
        r#"
        SELECT p.slug AS project_slug,
               e.slug AS env_slug,
               s.slug AS service_slug,
               s.internal_port,
               s.runtime_id
          FROM services s
          JOIN projects p ON p.id = s.project_id
          JOIN environments e ON e.id = s.environment_id
         WHERE s.id = $1
        "#,
        service_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();

    if let Some(r) = row {
        let network = format!("homebody-{}-{}", r.project_slug, r.env_slug);
        SERVICE_NETWORKS
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(service_id, network);
        let runtime_id = (!r.runtime_id.trim().is_empty()).then_some(r.runtime_id.as_str());
        if let Some(target) = crate::infra::docker::resolve_container_proxy_target(
            &r.project_slug,
            &r.env_slug,
            &r.service_slug,
            r.internal_port,
            runtime_id,
        )
        .await
        {
            return target;
        }
    }
    local_url.to_string()
}

/// Registers or updates a published service route in memory.
pub fn register_route(
    public_domain: &str,
    service_id: PrimaryKey,
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    upstream_url: &str,
    telemetry_enabled: bool,
) {
    let Some(host) = cloudflare::hostname_from_url(public_domain) else {
        return;
    };
    if !is_valid_upstream_target(upstream_url) {
        return;
    }
    let clean_upstream = upstream_url.trim().trim_end_matches('/').to_string();
    // Guard against accidentally proxying Homebody to itself.
    if clean_upstream == proxy_target_url() {
        return;
    }
    let mut map = ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.insert(
        host,
        ProxyTarget {
            service_id,
            project_id,
            environment_id,
            upstream_url: clean_upstream,
            telemetry_enabled,
        },
    );
}

/// Removes a published service route from memory.
pub fn remove_route(public_domain: &str) {
    let Some(host) = cloudflare::hostname_from_url(public_domain) else {
        return;
    };
    let mut map = ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.remove(&host);
}

/// Removes all routes under a disconnected zone (e.g. `homebody.nexus`).
pub fn clear_zone(zone_domain: &str) {
    let suffix = format!(
        ".{}",
        zone_domain.trim().trim_matches('.').to_ascii_lowercase()
    );
    if suffix.len() <= 1 {
        return;
    }
    let mut map = ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.retain(|host, _| !host.ends_with(&suffix));
}

/// Hydrates the in-memory proxy route table from Postgres on startup for ALL
/// published local services so every app gets zero-downtime blue/green atomic
/// cutovers, stale keep-alive retry, and CDN caching controls, while recording
/// traffic/latency telemetry only for services attached to the `telemetry` plugin.
pub async fn init_from_db(db: &PgPool) {
    let _ = PROXY_DB.set(db.clone());
    if let Ok(sleeping_ids) = sqlx::query_scalar!(
        "SELECT id FROM services WHERE status = 'sleeping' AND scheduled_delete_at IS NULL"
    )
    .fetch_all(db)
    .await
    {
        let mut set = SLEEPING_SERVICES.write().unwrap_or_else(|e| e.into_inner());
        for sid in sleeping_ids {
            set.insert(sid);
        }
    }

    if let Ok(projects) = sqlx::query!("SELECT id, cdn_caching FROM projects")
        .fetch_all(db)
        .await
    {
        let mut map = PROJECT_CDN_CACHING
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for p in projects {
            map.insert(p.id, p.cdn_caching);
        }
    }

    let telemetry_attached: std::collections::HashSet<PrimaryKey> =
        Service::list_published_for_telemetry_proxy(db)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(service_id, _, _, _, _)| service_id)
            .collect();

    let Ok(rows) = sqlx::query!(
        r#"
        SELECT s.id, s.project_id, s.environment_id, d.url AS domain_url, s.local_url
          FROM service_domains d
          JOIN services s ON s.id = d.service_id
         WHERE d.url LIKE 'https://%'
           AND s.local_url LIKE 'http://127.0.0.1:%'
        UNION
        SELECT id, project_id, environment_id, public_domain AS domain_url, local_url
          FROM services
         WHERE public_domain LIKE 'https://%'
           AND local_url LIKE 'http://127.0.0.1:%'
        "#
    )
    .fetch_all(db)
    .await
    else {
        return;
    };

    let mut domains = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(service_id) = row.id else { continue };
        let Some(project_id) = row.project_id else {
            continue;
        };
        let Some(environment_id) = row.environment_id else {
            continue;
        };
        let Some(domain_url) = row.domain_url else {
            continue;
        };
        let Some(local_url) = row.local_url else {
            continue;
        };
        let upstream = resolve_upstream_for_service(db, service_id, &local_url).await;
        register_route(
            &domain_url,
            service_id,
            project_id,
            environment_id,
            &upstream,
            telemetry_attached.contains(&service_id),
        );
        domains.push(domain_url);
    }

    if !domains.is_empty() && !crate::infra::connect::is_relay_enabled() {
        let db = db.clone();
        let target = proxy_target_url();
        tokio::spawn(async move {
            for domain in domains {
                let _ = cloudflare::sync_hostname_target(&db, &domain, &target).await;
            }
        });
    }
}

/// Reconciles telemetry flags and proxy routes for every published service in
/// `environment_id` while keeping zero-downtime proxy routing active for all
/// published local apps.
pub async fn sync_environment_telemetry(db: &PgPool, environment_id: PrimaryKey) {
    let attached: std::collections::HashSet<PrimaryKey> =
        match Service::find_active_telemetry_for_environment(db, environment_id).await {
            Ok(Some(tel)) => tel.telemetry_attached_ids().into_iter().collect(),
            _ => std::collections::HashSet::new(),
        };
    let Ok(services) = Service::list_for_environment(db, environment_id).await else {
        return;
    };
    let proxy_target = proxy_target_url();
    let service_ids: Vec<PrimaryKey> = services.iter().map(|s| s.id).collect();
    let domains_by_service = Service::list_domains_for_services(db, &service_ids)
        .await
        .unwrap_or_default();

    for svc in services {
        if !cloudflare::is_valid_loopback_target(&svc.local_url) {
            continue;
        }
        let mut urls: Vec<String> = domains_by_service
            .get(&svc.id)
            .map(|list| list.iter().map(|d| d.url.clone()).collect())
            .unwrap_or_default();
        if svc.public_domain.starts_with("https://") && !urls.contains(&svc.public_domain) {
            urls.push(svc.public_domain.clone());
        }
        if urls.is_empty() {
            continue;
        }
        let upstream = resolve_upstream_for_service(db, svc.id, &svc.local_url).await;
        for url in urls {
            register_route(
                &url,
                svc.id,
                svc.project_id,
                svc.environment_id,
                &upstream,
                attached.contains(&svc.id),
            );
            let _ = cloudflare::sync_hostname_target(db, &url, &proxy_target).await;
        }
    }
}

fn lookup_target(host: &str) -> Option<ProxyTarget> {
    let map = ROUTES.read().unwrap_or_else(|e| e.into_inner());
    map.get(host).cloned()
}

fn normalize_host_candidate(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    // Strip optional :port (safe for hostnames; IPv6 brackets ignored since registered
    // routes are always DNS hostnames).
    let host_no_port = if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let lower = host_no_port.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "[::1]"
        || (lower == "homebody.cloud" && crate::infra::connect::is_relay_enabled())
    {
        return None;
    }
    Some(lower)
}

#[derive(Debug, PartialEq, Eq)]
enum ExtractedHost {
    Matched(String),
    None,
    Ambiguous,
}

fn strip_host_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &trimmed[..=end + 1];
        }
        return trimmed;
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

/// Extracts the target hostname from HTTP/1.1 `Host`, HTTP/2 `:authority`
/// (`request.uri().host()`), or rightmost `X-Forwarded-Host`. Returns
/// `Ambiguous` if duplicate `Host` headers are sent or if `Host` and
/// `:authority` are both present and disagree.
fn extract_request_host(request: &Request) -> ExtractedHost {
    let headers = request.headers();
    let mut host_iter = headers.get_all(header::HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return ExtractedHost::Ambiguous;
    }
    let header_host = first_host
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let authority_host = request
        .uri()
        .host()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let primary = match (header_host, authority_host) {
        (Some(h), Some(a)) => {
            let hn = strip_host_port(h).trim_end_matches('.');
            let an = strip_host_port(a).trim_end_matches('.');
            if !hn.eq_ignore_ascii_case(an) {
                return ExtractedHost::Ambiguous;
            }
            Some(h)
        }
        (Some(h), None) => Some(h),
        (None, Some(a)) => Some(a),
        (None, None) => headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    };

    match primary.and_then(normalize_host_candidate) {
        Some(h) => ExtractedHost::Matched(h),
        None => ExtractedHost::None,
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn connection_nominated_headers(headers: &HeaderMap) -> Vec<String> {
    let mut nominated = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() && !nominated.contains(&t) {
                    nominated.push(t);
                }
            }
        }
    }
    nominated
}

fn is_nominated_hop_by_hop(name: &HeaderName, nominated: &[String]) -> bool {
    is_hop_by_hop(name)
        || nominated
            .iter()
            .any(|n| name.as_str().eq_ignore_ascii_case(n))
}

/// Outermost Axum middleware: transparently proxies requests whose `Host` or
/// HTTP/2 `:authority` matches a published Homebody service and records real
/// user latency & traffic.
pub async fn middleware(request: Request, next: Next) -> Response {
    let host = match extract_request_host(&request) {
        ExtractedHost::Matched(h) => h,
        ExtractedHost::None => return next.run(request).await,
        ExtractedHost::Ambiguous => {
            return (StatusCode::BAD_REQUEST, "Mismatched Host and :authority.").into_response();
        }
    };
    let Some(target) = lookup_target(&host) else {
        return next.run(request).await;
    };

    // Never fall through to Homebody's control plane on a matched proxy host:
    // untrusted upstream containers see `X-Homebody-Proxy`, so a real loop
    // must fail closed with 508 Loop Detected instead of exposing the dashboard.
    if has_valid_loop_guard(request.headers()) {
        return (
            StatusCode::LOOP_DETECTED,
            "Proxy loop detected for this service domain.",
        )
            .into_response();
    }

    forward_request(request, host, target).await
}

async fn forward_request(request: Request, host: String, mut target: ProxyTarget) -> Response {
    let started = Instant::now();
    let (parts, body) = request.into_parts();

    let accept_header = parts
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // Transparently wake serverless containers that have scaled to zero.
    if is_service_sleeping(target.service_id) {
        if let Some(db) = PROXY_DB.get() {
            match wake_service(db, target.service_id).await {
                Ok(Some(fresh_upstream)) => {
                    target.upstream_url = fresh_upstream;
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        service_id = target.service_id,
                        host = %host,
                        error = %err,
                        "failed to wake sleeping serverless service"
                    );
                    return branded_waking_response(&host, accept_header.as_deref());
                }
            }
        }
    } else {
        // Avoid acquiring the global write lock on every single HTTP request:
        // check under a shared read lock first and only stamp once every 5s.
        let needs_stamp = LAST_ACTIVITY
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target.service_id)
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
        if needs_stamp {
            LAST_ACTIVITY
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(target.service_id, Instant::now());
        }
    }

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_uri = format!("{}{}", target.upstream_url, path_and_query);

    let req_method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };

    let content_len = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    let is_chunked = parts.headers.contains_key(header::TRANSFER_ENCODING);
    let body_bearing_method = matches!(
        req_method,
        reqwest::Method::POST | reqwest::Method::PUT | reqwest::Method::PATCH
    );
    // HTTP/2 requests often omit both `Content-Length` and `Transfer-Encoding`;
    // stream body-bearing methods without a known small Content-Length so >1 MiB
    // uploads do not hit `413 Payload Too Large` on the retry buffer.
    let can_buffer_for_retry = !is_chunked
        && match content_len {
            Some(len) => len <= MAX_RETRY_BUFFER_BYTES,
            None => !body_bearing_method,
        };

    let peer_ip = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    let peer_is_trusted_proxy =
        peer_ip.is_some_and(crate::infra::api::extract::real_ip::is_trusted_proxy_peer);
    let client_ip = peer_ip
        .map(|ip| crate::infra::api::extract::real_ip::resolve_client_ip(ip, &parts.headers));
    let forwarded_proto = if peer_is_trusted_proxy {
        parts
            .headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .map(str::trim)
            .filter(|p| p.eq_ignore_ascii_case("http") || p.eq_ignore_ascii_case("https"))
            .unwrap_or("https")
            .to_ascii_lowercase()
    } else {
        "https".to_string()
    };
    let forwarded_for = client_ip.map(|ip| {
        let ip_str = ip.to_string();
        if peer_is_trusted_proxy {
            let existing: Vec<&str> = parts
                .headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !existing.is_empty() {
                let joined = existing.join(", ");
                let last_hop_ip = joined
                    .rsplit(',')
                    .next()
                    .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
                if last_hop_ip == Some(ip) {
                    return joined;
                }
                return format!("{joined}, {ip_str}");
            }
        }
        ip_str
    });
    let req_nominated_hop = connection_nominated_headers(&parts.headers);

    let build_base_request = |force_close: bool| {
        let mut req_builder = PROXY_CLIENT.request(req_method.clone(), &upstream_uri);
        for (name, value) in &parts.headers {
            if is_nominated_hop_by_hop(name, &req_nominated_hop)
                || name == header::HOST
                || name.as_str().eq_ignore_ascii_case(LOOP_GUARD_HEADER)
                || name.as_str().eq_ignore_ascii_case("x-forwarded-host")
                || name.as_str().eq_ignore_ascii_case("x-forwarded-proto")
                || name.as_str().eq_ignore_ascii_case("x-forwarded-for")
                || name.as_str().eq_ignore_ascii_case("x-real-ip")
                || (can_buffer_for_retry && name == header::CONTENT_LENGTH)
            {
                continue;
            }
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        req_builder = req_builder
            .header(header::HOST, &host)
            .header(LOOP_GUARD_HEADER, LOOP_GUARD_TOKEN.as_str())
            .header("x-forwarded-host", &host)
            .header("x-forwarded-proto", &forwarded_proto);
        if let Some(ip) = client_ip {
            req_builder = req_builder.header("x-real-ip", ip.to_string());
        }
        if let Some(ref xff) = forwarded_for {
            req_builder = req_builder.header("x-forwarded-for", xff.as_str());
        }
        if force_close {
            req_builder = req_builder.header(header::CONNECTION, "close");
        }
        req_builder
    };

    let upstream_resp = if can_buffer_for_retry {
        let body_bytes = match axum::body::to_bytes(body, MAX_RETRY_BUFFER_BYTES).await {
            Ok(b) => b,
            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        };

        let send_buffered = |force_close: bool| {
            let mut rb = build_base_request(force_close);
            if !body_bytes.is_empty() {
                rb = rb.body(body_bytes.clone());
            }
            rb.send()
        };

        match send_buffered(false).await {
            Ok(r) => r,
            Err(first_err)
                if first_err.is_connect() || first_err.is_request() || first_err.is_body() =>
            {
                if node::is_container_mode() {
                    let net = SERVICE_NETWORKS
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&target.service_id)
                        .cloned();
                    if let Some(network) = net {
                        crate::infra::docker::attach_self_to_network(&network).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
                match send_buffered(true).await {
                    Ok(r) => r,
                    Err(err) => {
                        if target.telemetry_enabled {
                            let latency_ms = started.elapsed().as_millis() as u64;
                            project_metrics::record_user_request(
                                target.project_id,
                                target.environment_id,
                                target.service_id,
                                StatusCode::BAD_GATEWAY.as_u16(),
                                latency_ms,
                            );
                        }
                        warn!(
                            service_id = target.service_id,
                            host = %host,
                            error = %err.without_url(),
                            "upstream app proxy request failed after retry"
                        );
                        return branded_502_response(&host, accept_header.as_deref());
                    }
                }
            }
            Err(err) => {
                if target.telemetry_enabled {
                    let latency_ms = started.elapsed().as_millis() as u64;
                    project_metrics::record_user_request(
                        target.project_id,
                        target.environment_id,
                        target.service_id,
                        StatusCode::BAD_GATEWAY.as_u16(),
                        latency_ms,
                    );
                }
                warn!(
                    service_id = target.service_id,
                    host = %host,
                    error = %err.without_url(),
                    "upstream app proxy request failed"
                );
                return branded_502_response(&host, accept_header.as_deref());
            }
        }
    } else {
        // Large or chunked request body (>1 MiB): stream straight to upstream
        // without buffering multi-megabyte uploads in RAM on small hosts.
        let req_builder =
            build_base_request(false).body(reqwest::Body::wrap_stream(body.into_data_stream()));
        match req_builder.send().await {
            Ok(r) => r,
            Err(err) => {
                if target.telemetry_enabled {
                    let latency_ms = started.elapsed().as_millis() as u64;
                    project_metrics::record_user_request(
                        target.project_id,
                        target.environment_id,
                        target.service_id,
                        StatusCode::BAD_GATEWAY.as_u16(),
                        latency_ms,
                    );
                }
                warn!(
                    service_id = target.service_id,
                    host = %host,
                    error = %err.without_url(),
                    "upstream streamed app proxy request failed"
                );
                return branded_502_response(&host, accept_header.as_deref());
            }
        }
    };

    let status_u16 = upstream_resp.status().as_u16();
    if target.telemetry_enabled {
        let latency_ms = started.elapsed().as_millis() as u64;
        project_metrics::record_user_request(
            target.project_id,
            target.environment_id,
            target.service_id,
            status_u16,
            latency_ms,
        );
    }

    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY);
    let cdn_caching = is_project_cdn_caching_enabled(target.project_id);
    let resp_nominated_hop = connection_nominated_headers(upstream_resp.headers());
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        if is_nominated_hop_by_hop(name, &resp_nominated_hop) {
            continue;
        }
        if !cdn_caching
            && matches!(
                name.as_str().to_ascii_lowercase().as_str(),
                "cache-control" | "cdn-cache-control" | "surrogate-control" | "expires" | "etag"
            )
        {
            continue;
        }
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            axum::http::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(hname, hval);
        }
    }
    if !cdn_caching {
        builder = builder
            .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
            .header("cdn-cache-control", "no-store");
    }

    let stream = upstream_resp.bytes_stream();
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn prefers_html(accept: Option<&str>) -> bool {
    match accept {
        Some(a) => {
            let lower = a.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml+xml")
        }
        None => false,
    }
}

const COZY_COFFEE_SVG: &str = r##"<svg width="26" height="26" viewBox="0 0 16 16" shape-rendering="crispEdges" aria-hidden="true"><rect x="4" y="4" width="1" height="1" fill="var(--accent)"/><rect x="5" y="3" width="1" height="1" fill="var(--accent)"/><rect x="4" y="2" width="1" height="1" fill="var(--accent)"/><rect x="7" y="4" width="1" height="1" fill="var(--accent)"/><rect x="8" y="3" width="1" height="1" fill="var(--accent)"/><rect x="7" y="2" width="1" height="1" fill="var(--accent)"/><rect x="8" y="1" width="1" height="1" fill="var(--accent)"/><rect x="10" y="4" width="1" height="1" fill="var(--accent)"/><rect x="11" y="3" width="1" height="1" fill="var(--accent)"/><rect x="10" y="2" width="1" height="1" fill="var(--accent)"/><rect x="3" y="14" width="9" height="1" fill="var(--cup-shadow)"/><rect x="12" y="7" width="2" height="1" fill="var(--cup)"/><rect x="14" y="8" width="1" height="3" fill="var(--cup)"/><rect x="12" y="11" width="2" height="1" fill="var(--cup)"/><rect x="2" y="6" width="11" height="1" fill="var(--cup)"/><rect x="2" y="7" width="1" height="5" fill="var(--cup)"/><rect x="3" y="7" width="9" height="1" fill="var(--accent)"/><rect x="12" y="7" width="1" height="5" fill="var(--cup)"/><rect x="3" y="8" width="9" height="5" fill="var(--cup)"/><rect x="11" y="8" width="1" height="4" fill="var(--cup-dim)"/><rect x="10" y="12" width="2" height="1" fill="var(--cup-dim)"/><rect x="6" y="9" width="1" height="1" fill="#d96b6b"/><rect x="8" y="9" width="1" height="1" fill="#d96b6b"/><rect x="6" y="10" width="3" height="1" fill="#d96b6b"/><rect x="7" y="11" width="1" height="1" fill="#d96b6b"/><rect x="1" y="13" width="13" height="1" fill="var(--cup)"/></svg>"##;

const COZY_STANDALONE_CSS: &str = r##":root{--bg:#12100e;--surface:#1b1714;--surface2:#0f0d0b;--border:#2e2822;--border-hi:#473e35;--text:#f5ede3;--muted:#b2a495;--dim:#96897b;--accent:#e59355;--accent-hover:#ee9f62;--accent-fg:#1b120b;--accent-soft:#271c14;--accent-border:#6b4326;--amber:#e2a447;--amber-soft:#241c11;--amber-border:#59431f;--sleep:#a195cc;--sleep-soft:#1d1a26;--sleep-border:#41385c;--btn-p-shadow:#7a4420;--btn-s-shadow:#090706;--cup:#f5ede3;--cup-dim:#cbbba8;--cup-shadow:#2c2620;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#f7f3eb;--surface:#fffdf9;--surface2:#f1ebe0;--border:#dfd6c7;--border-hi:#c4b7a3;--text:#1c1917;--muted:#574f46;--dim:#6c6257;--accent:#c45d3a;--accent-hover:#ad4f30;--accent-fg:#fffdf9;--accent-soft:#f7e6de;--accent-border:#ddb2a0;--amber:#9a6700;--amber-soft:#faf0dc;--amber-border:#e3cb9b;--sleep:#6553a6;--sleep-soft:#efeafd;--sleep-border:#cfc5f2;--btn-p-shadow:#8c3d22;--btn-s-shadow:#cfc4b2;--cup:#2a2520;--cup-dim:#5c534a;--cup-shadow:#d8cfc2;color-scheme:light}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{width:100%;max-width:460px;background:var(--surface);border:1px solid var(--border);border-radius:8px;box-shadow:0 12px 32px rgba(0,0,0,.22);padding:28px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px}
.brand{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:var(--text);font-family:Georgia,"Times New Roman",serif;font-weight:700;font-size:17px;letter-spacing:-0.015em}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:9999px;border:1px solid var(--amber-border);background:var(--amber-soft);color:var(--amber);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:500}
.pill-sleep{border-color:var(--sleep-border);background:var(--sleep-soft);color:var(--sleep)}
.dot{width:6px;height:6px;border-radius:9999px;background:currentColor;display:inline-block}
h1{margin:0 0 8px;font-family:Georgia,"Times New Roman",serif;font-size:22px;font-weight:700;letter-spacing:-0.02em;line-height:1.25}
p{margin:0 0 16px;font-size:13.5px;line-height:1.6;color:var(--muted)}
.host{background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin:0 0 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--accent);overflow-wrap:anywhere}
.actions{display:flex;flex-wrap:wrap;gap:10px}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 14px;border-radius:3px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-weight:600;text-decoration:none;cursor:pointer;border:1px solid var(--border-hi)}
.btn-primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);box-shadow:2px 2px 0 var(--btn-p-shadow)}
.btn-primary:hover{background:var(--accent-hover)}
.btn-secondary{background:var(--surface);color:var(--text);box-shadow:2px 2px 0 var(--btn-s-shadow)}
.btn-secondary:hover{border-color:var(--accent-border)}
.foot{margin-top:22px;padding-top:14px;border-top:1px solid var(--border);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--dim);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.foot a{color:var(--accent);text-decoration:none}
.foot a:hover{text-decoration:underline}"##;

fn branded_502_html(host: &str) -> String {
    let safe_host = crate::infra::markdown::escape_html(host);
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#12100e">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f7f3eb">
<title>502 | Service Sleeping or Unreachable | Homebody</title>
<style>{COZY_STANDALONE_CSS}</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      {COZY_COFFEE_SVG}
      <span>homebody</span>
    </a>
    <span class="pill"><span class="dot" aria-hidden="true"></span>502 &middot; unreachable</span>
  </div>
  <h1>This app is currently offline</h1>
  <p>Homebody couldn&rsquo;t reach the upstream container for this service. It may be stopped, starting up, or finishing a deployment.</p>
  <div class="host">{safe_host}</div>
  <div class="actions">
    <a class="btn btn-primary" href="">Try Again</a>
    <a class="btn btn-secondary" href="https://homebody.cloud/connect" rel="noopener noreferrer">Open Homebody</a>
  </div>
  <div class="foot">
    <span>Served by Homebody</span>
    <a href="https://homebody.cloud" rel="noopener noreferrer">homebody.cloud</a>
  </div>
</main>
</body>
</html>"##
    )
}

fn branded_502_response(host: &str, accept: Option<&str>) -> Response {
    if prefers_html(accept) {
        (
            StatusCode::BAD_GATEWAY,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            branded_502_html(host),
        )
            .into_response()
    } else {
        (
            StatusCode::BAD_GATEWAY,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            serde_json::json!({
                "error": "Service is temporarily unreachable. Check its logs in Homebody.",
                "status": 502,
                "host": host,
                "powered_by": "homebody"
            })
            .to_string(),
        )
            .into_response()
    }
}

fn branded_waking_html(host: &str) -> String {
    let safe_host = crate::infra::markdown::escape_html(host);
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="2">
<meta name="robots" content="noindex,nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#12100e">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f7f3eb">
<title>Waking up | Homebody</title>
<style>{COZY_STANDALONE_CSS}</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      {COZY_COFFEE_SVG}
      <span>homebody</span>
    </a>
    <span class="pill pill-sleep"><span class="dot" aria-hidden="true"></span>waking up</span>
  </div>
  <h1>Waking up this serverless app&hellip;</h1>
  <p>This service slept while idle to save CPU and power. Homebody is starting its container now and will refresh automatically in a moment.</p>
  <div class="host">{safe_host}</div>
  <div class="foot">
    <span>Serverless cold start</span>
    <a href="https://homebody.cloud" rel="noopener noreferrer">homebody.cloud</a>
  </div>
</main>
</body>
</html>"##
    )
}

fn branded_waking_response(host: &str, accept: Option<&str>) -> Response {
    if prefers_html(accept) {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (header::RETRY_AFTER, "2"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            branded_waking_html(host),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (header::RETRY_AFTER, "2"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            serde_json::json!({
                "status": 503,
                "waking": true,
                "message": "Serverless service is waking from sleep; retry in 2 seconds.",
                "host": host,
                "powered_by": "homebody"
            })
            .to_string(),
        )
            .into_response()
    }
}

/// Wakes a sleeping (or stopped) serverless service container on demand,
/// discovers its fresh loopback/bridge upstream, waits for its TCP port to
/// accept connections, and updates its live proxy routes.
pub async fn wake_service(db: &PgPool, service_id: PrimaryKey) -> Result<Option<String>> {
    let lock = wake_lock_for(service_id);
    let _guard = lock.lock().await;

    let row = sqlx::query!(
        r#"
        SELECT s.id,
               s.project_id,
               s.environment_id,
               s.slug AS service_slug,
               s.internal_port,
               s.public_domain,
               s.local_url,
               s.runtime_id,
               s.status,
               p.slug AS project_slug,
               e.slug AS env_slug
          FROM services s
          JOIN projects p ON p.id = s.project_id
          JOIN environments e ON e.id = s.environment_id
         WHERE s.id = $1
           AND s.scheduled_delete_at IS NULL
        "#,
        service_id
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        SLEEPING_SERVICES
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&service_id);
        return Ok(None);
    };

    if r.runtime_id.trim().is_empty() || r.runtime_id.starts_with("builtin:") {
        return Ok(None);
    }

    // If another concurrent request already woke it while we waited on the lock,
    // return the live upstream immediately.
    if r.status == "running" && !is_service_sleeping(service_id) {
        let upstream = resolve_upstream_for_service(db, service_id, &r.local_url).await;
        return Ok(Some(upstream));
    }

    let base_name = format!("hb-{}-{}-{}", r.project_slug, r.env_slug, r.service_slug);
    let mut candidates = Vec::new();
    if !r.runtime_id.trim().is_empty() {
        candidates.push(r.runtime_id.trim().to_string());
    }
    candidates.push(format!("{base_name}-blue"));
    candidates.push(format!("{base_name}-green"));
    candidates.push(base_name);

    let mut started_ok = false;
    for candidate in &candidates {
        let res = tokio::time::timeout(
            Duration::from_secs(12),
            Command::new("docker").args(["start", candidate]).output(),
        )
        .await;
        if let Ok(Ok(out)) = res
            && out.status.success()
        {
            started_ok = true;
            break;
        }
    }

    if !started_ok {
        return Err(AppError::Internal(
            "Could not start sleeping container; try clicking Deploy Now.".into(),
        ));
    }

    let runtime_opt = (!r.runtime_id.trim().is_empty()).then_some(r.runtime_id.as_str());
    let live_local_url = crate::infra::docker::inspect_live_loopback_url(
        &r.project_slug,
        &r.env_slug,
        &r.service_slug,
        runtime_opt,
    )
    .await
    .unwrap_or_else(|| r.local_url.clone());

    let _ = sqlx::query!(
        "UPDATE services SET status = 'running', local_url = $1, updated_at = NOW() WHERE id = $2",
        live_local_url,
        service_id,
    )
    .execute(db)
    .await;

    let upstream = resolve_upstream_for_service(db, service_id, &live_local_url).await;

    let telemetry_attached =
        match Service::find_active_telemetry_for_environment(db, r.environment_id).await {
            Ok(Some(tel)) => tel.telemetry_attached_ids().contains(&service_id),
            _ => false,
        };
    let mut urls: Vec<String> = Service::list_domains(db, service_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.url)
        .collect();
    if r.public_domain.starts_with("https://") && !urls.contains(&r.public_domain) {
        urls.push(r.public_domain.clone());
    }
    for u in urls {
        register_route(
            &u,
            r.id,
            r.project_id,
            r.environment_id,
            &upstream,
            telemetry_attached,
        );
    }

    // Wait briefly until the container's TCP port accepts connections so the
    // waking HTTP request succeeds cleanly on its very first attempt.
    if let Some(addr) = upstream.trim().strip_prefix("http://") {
        let addr = addr.trim_end_matches('/');
        let deadline = Instant::now() + WAKE_READY_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    record_service_activity(service_id);
    info!(service_id, upstream = %upstream, "woke serverless service from sleep");
    Ok(Some(upstream))
}

/// Checks all running `serverless = true` services and gracefully stops any
/// container whose last inbound activity exceeded its configured idle timeout.
pub async fn sleep_idle_serverless_services(db: &PgPool) {
    let rows = match sqlx::query!(
        r#"
        SELECT id, runtime_id, idle_timeout_minutes
          FROM services
         WHERE serverless = TRUE
           AND status = 'running'
           AND scheduled_delete_at IS NULL
           AND runtime_id <> ''
           AND runtime_id NOT LIKE 'builtin:%'
        "#
    )
    .fetch_all(db)
    .await
    {
        Ok(r) => r,
        Err(_) => return,
    };

    let now = Instant::now();
    for r in rows {
        let last = {
            let mut map = LAST_ACTIVITY.write().unwrap_or_else(|e| e.into_inner());
            *map.entry(r.id).or_insert(now)
        };
        let timeout_mins = r.idle_timeout_minutes.clamp(1, 1440) as u64;
        if now.saturating_duration_since(last) < Duration::from_secs(timeout_mins * 60) {
            continue;
        }

        let lock = wake_lock_for(r.id);
        let Ok(_guard) = lock.try_lock() else {
            continue;
        };

        // Re-check activity after acquiring lock so we never sleep a service
        // that just received traffic.
        let latest = LAST_ACTIVITY
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&r.id)
            .copied()
            .unwrap_or(now);
        if Instant::now().saturating_duration_since(latest) < Duration::from_secs(timeout_mins * 60)
        {
            continue;
        }

        let stop_res = tokio::time::timeout(
            Duration::from_secs(18),
            Command::new("docker")
                .args(["stop", "-t", "10", r.runtime_id.trim()])
                .kill_on_drop(true)
                .output(),
        )
        .await;

        if let Ok(Ok(out)) = stop_res
            && out.status.success()
        {
            // Only mark sleeping if the service is still Running on the exact
            // same container (prevents overwriting a concurrent deploy).
            if let Ok(res) = sqlx::query!(
                "UPDATE services SET status = 'sleeping', updated_at = NOW() WHERE id = $1 AND status = 'running' AND runtime_id = $2",
                r.id,
                r.runtime_id,
            )
            .execute(db)
            .await
                && res.rows_affected() == 1
            {
                mark_service_sleeping(r.id);
                info!(
                    service_id = r.id,
                    idle_timeout_minutes = timeout_mins,
                    "put idle serverless service to sleep"
                );
            }
        }
    }
}

#[derive(Default)]
struct TunnelHealthState {
    consecutive_unready: u8,
    checked_upgrade: bool,
    consecutive_restarts: u32,
    next_restart_at: Option<Instant>,
    wan_outage_logged: bool,
}

impl TunnelHealthState {
    fn reset(&mut self) {
        self.consecutive_unready = 0;
        self.consecutive_restarts = 0;
        self.next_restart_at = None;
        self.wan_outage_logged = false;
    }

    fn mark_healthy(&mut self) {
        self.consecutive_unready = 0;
        self.consecutive_restarts = 0;
        self.next_restart_at = None;
        self.wan_outage_logged = false;
    }

    fn can_restart_now(&self) -> bool {
        self.next_restart_at
            .is_none_or(|deadline| Instant::now() >= deadline)
    }

    fn record_restart_attempt(&mut self) {
        self.consecutive_unready = 0;
        self.consecutive_restarts = self.consecutive_restarts.saturating_add(1);
        let delay = tunnel_restart_backoff(self.consecutive_restarts);
        self.next_restart_at = Some(Instant::now() + delay);
    }
}

/// Exponential backoff (60s -> 120s -> 240s -> 300s cap) between consecutive
/// watchdog tunnel restarts so an extended Cloudflare or local error never
/// thrashes Docker every 30 seconds.
fn tunnel_restart_backoff(consecutive_restarts: u32) -> Duration {
    if consecutive_restarts == 0 {
        return Duration::ZERO;
    }
    let shift = consecutive_restarts.saturating_sub(1).min(3);
    let secs = (60u64 << shift).min(300);
    Duration::from_secs(secs)
}

/// Background self-healing watchdog for self-hosted servers:
/// 1. Keeps `homebody-cloudflared` and `homebody-cloudflared-custom` alive
///    (auto-restarting after crashes, OOMs, zero-edge-connection stalls with
///    WAN reachability checks and exponential backoff, or legacy upgrades).
/// 2. Reconciles published services' live Docker ephemeral loopback ports and
///    bridge network attachments so container restarts or host reboots never
///    leave Cloudflare Tunnel pointing at a stale port.
/// 3. Puts idle serverless (`serverless = true`) containers to sleep to save
///    CPU and power, waking them transparently on the next HTTP request.
pub fn start_tunnel_watchdog(db: std::sync::Arc<PgPool>) {
    let _ = PROXY_DB.set(db.as_ref().clone());
    if crate::infra::connect::is_relay_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut connect_health = TunnelHealthState::default();
        let mut custom_health = TunnelHealthState::default();
        let mut tick_count: u64 = 0;

        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);

            check_and_heal_tunnels(&db, &mut connect_health, &mut custom_health).await;
            sleep_idle_serverless_services(&db).await;

            // Reconcile published container ports on startup and every 60s.
            if tick_count == 1 || tick_count.is_multiple_of(2) {
                reconcile_published_service_ports(&db).await;
            }

            // Automatic zero-click disk hygiene:
            // - Once every 24h (2880 * 30s), aggressively prune unused build cache,
            //   unused images, and stopped containers older than 24h (running
            //   containers, active images, and named DB volumes are never touched).
            // - On startup and every 15m, check for tight disk (<2 GB free or >82%
            //   used) and immediately reclaim space if needed.
            if tick_count.is_multiple_of(2880) {
                let _ = crate::infra::docker::auto_reclaim_disk_if_needed(false).await;
            } else if tick_count == 1 || tick_count.is_multiple_of(30) {
                let _ = crate::infra::docker::auto_reclaim_disk_if_needed(true).await;
            }
        }
    });
}

async fn evaluate_tunnel_restart_reason(
    label: &str,
    status: Option<String>,
    ready_connections: Option<u32>,
    needs_upgrade_check: bool,
    health: &mut TunnelHealthState,
) -> Option<&'static str> {
    let is_running = status.as_deref() == Some("running");
    if !is_running {
        if !health.can_restart_now() {
            return None;
        }
        return Some(match status.as_deref() {
            Some(s) => {
                warn!(
                    tunnel = label,
                    status = s,
                    "tunnel container is not running"
                );
                "container stopped"
            }
            None => "container missing",
        });
    }

    if needs_upgrade_check {
        return Some("upgrading cloudflared to http2 + loopback metrics");
    }

    if let Some(ready) = ready_connections {
        if ready == 0 {
            health.consecutive_unready = health.consecutive_unready.saturating_add(1);
            if health.consecutive_unready >= 2 && health.can_restart_now() {
                // Before restarting a running cloudflared process, verify the
                // host actually has outbound WAN access so an ISP outage
                // doesn't trigger endless Docker container restarts.
                if !node::wan_tcp_reachable().await {
                    if !health.wan_outage_logged {
                        health.wan_outage_logged = true;
                        warn!(
                            tunnel = label,
                            "WAN unreachable while tunnel has 0 ready connections; waiting for internet before restarting"
                        );
                    }
                    return None;
                }
                health.wan_outage_logged = false;
                return Some("0 ready Cloudflare edge connections for 60s");
            }
        } else {
            health.mark_healthy();
        }
    } else if health.consecutive_restarts > 0 && health.can_restart_now() {
        // Container mode cannot query host loopback metrics; once the container
        // stays running past the backoff window, clear failure count.
        health.mark_healthy();
    }

    None
}

async fn check_and_heal_tunnels(
    db: &PgPool,
    connect_health: &mut TunnelHealthState,
    custom_health: &mut TunnelHealthState,
) {
    let (connect_cfg, byo_cf_cfg) = tokio::join!(
        crate::infra::connect::load_client(db),
        cloudflare::load_config(db),
    );
    let connect_cfg = connect_cfg.ok().flatten();
    let byo_cf_cfg = byo_cf_cfg.ok().flatten();

    // 1. Dedicated BYO Cloudflare custom-domains tunnel (`homebody-cloudflared-custom`)
    if byo_cf_cfg.is_some() {
        let status = node::custom_cloudflared_status().await;
        let is_running = status.as_deref() == Some("running");
        let needs_upgrade = if is_running && !custom_health.checked_upgrade {
            custom_health.checked_upgrade = true;
            node::custom_cloudflared_needs_config_upgrade().await
        } else {
            false
        };
        let ready = if is_running && !needs_upgrade {
            node::custom_cloudflared_ready_connections().await
        } else {
            None
        };
        if let Some(reason) = evaluate_tunnel_restart_reason(
            "homebody-cloudflared-custom",
            status,
            ready,
            needs_upgrade,
            custom_health,
        )
        .await
        {
            warn!(reason, "watchdog restarting homebody-cloudflared-custom");
            custom_health.record_restart_attempt();
            if let Err(err) = cloudflare::restart_configured_tunnel(db).await {
                warn!(error = %err, "watchdog failed to restart custom Cloudflare tunnel");
            } else {
                custom_health.checked_upgrade = true;
                info!(reason, "watchdog recovered custom Cloudflare tunnel");
            }
        }
    } else {
        custom_health.reset();
    }

    // 2. Homebody Connect tunnel (`homebody-cloudflared`)
    if connect_cfg.is_none() {
        connect_health.reset();
        return;
    }

    let status = node::cloudflared_container_status().await;
    let is_running = status.as_deref() == Some("running");
    let needs_upgrade = if is_running && !connect_health.checked_upgrade {
        connect_health.checked_upgrade = true;
        node::cloudflared_needs_config_upgrade().await
    } else {
        false
    };
    let ready = if is_running && !needs_upgrade {
        node::cloudflared_ready_connections().await
    } else {
        None
    };

    if let Some(reason) = evaluate_tunnel_restart_reason(
        "homebody-cloudflared",
        status,
        ready,
        needs_upgrade,
        connect_health,
    )
    .await
    {
        warn!(reason, "watchdog restarting homebody-cloudflared");
        connect_health.record_restart_attempt();
        if let Err(err) = crate::infra::connect::restart_client_tunnel(db).await {
            warn!(error = %err, "watchdog failed to restart Homebody Connect tunnel");
        } else {
            connect_health.checked_upgrade = true;
            info!(reason, "watchdog recovered Homebody Connect tunnel");
        }
    }
}

async fn reconcile_published_service_ports(db: &PgPool) {
    let rows = match sqlx::query!(
        r#"
        SELECT s.id,
               s.project_id,
               s.environment_id,
               s.public_domain,
               s.local_url,
               s.runtime_id,
               p.slug AS project_slug,
               e.slug AS env_slug,
               s.slug AS service_slug
          FROM services s
          JOIN projects p ON p.id = s.project_id
          JOIN environments e ON e.id = s.environment_id
         WHERE s.status = 'running'
           AND (
               s.public_domain LIKE 'https://%'
               OR EXISTS (
                   SELECT 1 FROM service_domains sd
                    WHERE sd.service_id = s.id
                      AND sd.url LIKE 'https://%'
               )
           )
        "#
    )
    .fetch_all(db)
    .await
    {
        Ok(r) => r,
        Err(_) => return,
    };

    if rows.is_empty() {
        return;
    }

    let service_ids: Vec<PrimaryKey> = rows.iter().map(|r| r.id).collect();
    let (telemetry_list, domains_by_service, live_ports_by_ref) = tokio::join!(
        Service::list_published_for_telemetry_proxy(db),
        Service::list_domains_for_services(db, &service_ids),
        crate::infra::docker::batch_inspect_live_loopback_urls(),
    );
    let telemetry_attached: std::collections::HashSet<PrimaryKey> = telemetry_list
        .unwrap_or_default()
        .into_iter()
        .map(|(service_id, _, _, _, _)| service_id)
        .collect();
    let domains_by_service = domains_by_service.unwrap_or_default();

    for row in rows {
        let rid = row.runtime_id.trim();
        let short_rid: String = rid.chars().take(12).collect();
        let base_name = format!(
            "hb-{}-{}-{}",
            row.project_slug, row.env_slug, row.service_slug
        );
        let live_url = (!rid.is_empty())
            .then(|| {
                live_ports_by_ref
                    .get(rid)
                    .or_else(|| live_ports_by_ref.get(&short_rid))
            })
            .flatten()
            .or_else(|| live_ports_by_ref.get(&format!("{base_name}-blue")))
            .or_else(|| live_ports_by_ref.get(&format!("{base_name}-green")))
            .or_else(|| live_ports_by_ref.get(&base_name))
            .cloned();
        let Some(live_url) = live_url else {
            continue;
        };

        let is_telemetry = telemetry_attached.contains(&row.id);
        let port_changed = live_url != row.local_url;
        let mut urls: Vec<String> = domains_by_service
            .get(&row.id)
            .map(|list| list.iter().map(|d| d.url.clone()).collect())
            .unwrap_or_default();
        if row.public_domain.starts_with("https://") && !urls.contains(&row.public_domain) {
            urls.push(row.public_domain.clone());
        }

        if port_changed {
            info!(
                service_id = row.id,
                old_url = %row.local_url,
                new_url = %live_url,
                "watchdog detected container loopback port change; syncing route"
            );
            let _ = sqlx::query!(
                "UPDATE services SET local_url = $1, updated_at = NOW() WHERE id = $2",
                live_url,
                row.id,
            )
            .execute(db)
            .await;

            let upstream = resolve_upstream_for_service(db, row.id, &live_url).await;
            for u in urls {
                register_route(
                    &u,
                    row.id,
                    row.project_id,
                    row.environment_id,
                    &upstream,
                    is_telemetry,
                );
            }
        } else {
            let needs_any = urls.iter().any(|u| {
                cloudflare::hostname_from_url(u).is_some_and(|h| lookup_target(&h).is_none())
            });
            if needs_any {
                let upstream = resolve_upstream_for_service(db, row.id, &live_url).await;
                for u in urls {
                    register_route(
                        &u,
                        row.id,
                        row.project_id,
                        row.environment_id,
                        &upstream,
                        is_telemetry,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_host_and_skips_reserved_hosts() {
        let req_with_host = |host: &str| {
            axum::http::Request::builder()
                .uri("/")
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap()
        };

        assert_eq!(
            extract_request_host(&req_with_host("bytebury.homebody.nexus")),
            ExtractedHost::Matched("bytebury.homebody.nexus".to_string())
        );

        assert_eq!(
            extract_request_host(&req_with_host("bytebury.homebody.nexus:443")),
            ExtractedHost::Matched("bytebury.homebody.nexus".to_string())
        );

        assert_eq!(
            extract_request_host(&req_with_host("localhost:9090")),
            ExtractedHost::None
        );

        assert_eq!(
            extract_request_host(&req_with_host("127.0.0.1:9090")),
            ExtractedHost::None
        );

        // On non-relay self-hosted boxes, `homebody.cloud` may be routed to a
        // deployed container (self-hosting Homebody on Homebody).
        assert_eq!(
            extract_request_host(&req_with_host("homebody.cloud")),
            if crate::infra::connect::is_relay_enabled() {
                ExtractedHost::None
            } else {
                ExtractedHost::Matched("homebody.cloud".to_string())
            }
        );
    }

    #[test]
    fn validates_loopback_and_docker_container_upstreams() {
        assert!(is_valid_upstream_target("http://127.0.0.1:32769"));
        assert!(is_valid_upstream_target(
            "http://hb-bytebury-com-production-portfolio:80"
        ));
        assert!(is_valid_upstream_target("http://hb-demo-prod-web:8080/"));

        assert!(!is_valid_upstream_target("http://evil.com:80"));
        assert!(!is_valid_upstream_target("http://169.254.169.254:80"));
        assert!(!is_valid_upstream_target("https://hb-demo-prod-web:80"));
        assert!(!is_valid_upstream_target("http://hb-demo-prod-web:0"));
        assert!(!is_valid_upstream_target("http://hb-demo.evil.com:80"));
    }

    #[test]
    fn renders_homebody_branded_502_html_and_escapes_host() {
        assert!(prefers_html(Some("text/html,application/xhtml+xml")));
        assert!(!prefers_html(Some("application/json")));
        assert!(!prefers_html(None));

        let html = branded_502_html("app<script>.homebody.nexus");
        assert!(html.contains("Served by Homebody"));
        assert!(html.contains("app&lt;script&gt;.homebody.nexus"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn registers_and_clears_proxy_routes() {
        register_route(
            "https://demo-proxy-test.homebody.nexus",
            42,
            1,
            2,
            "http://127.0.0.1:39999",
            false,
        );
        let found = lookup_target("demo-proxy-test.homebody.nexus").unwrap();
        assert_eq!(found.service_id, 42);
        assert_eq!(found.upstream_url, "http://127.0.0.1:39999");
        assert!(!found.telemetry_enabled);

        register_route(
            "https://demo-proxy-test.homebody.nexus",
            42,
            1,
            2,
            "http://hb-demo-prod-web-green:80",
            true,
        );
        let found = lookup_target("demo-proxy-test.homebody.nexus").unwrap();
        assert_eq!(found.upstream_url, "http://hb-demo-prod-web-green:80");
        assert!(found.telemetry_enabled);

        remove_route("https://demo-proxy-test.homebody.nexus");
        assert!(lookup_target("demo-proxy-test.homebody.nexus").is_none());
    }

    #[test]
    fn tracks_serverless_sleeping_state_and_renders_waking_page() {
        let sid = 999_871;
        assert!(!is_service_sleeping(sid));
        mark_service_sleeping(sid);
        assert!(is_service_sleeping(sid));
        record_service_activity(sid);
        assert!(!is_service_sleeping(sid));

        let html = branded_waking_html("sleepy<script>.homebody.nexus");
        assert!(html.contains("Waking up this serverless app"));
        assert!(html.contains("sleepy&lt;script&gt;.homebody.nexus"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn extracts_request_host_from_h2_authority_and_rejects_mismatched_host() {
        let req_h2 = axum::http::Request::builder()
            .uri("https://app.homebody.nexus/hello")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_request_host(&req_h2),
            ExtractedHost::Matched("app.homebody.nexus".to_string())
        );

        let req_mismatch = axum::http::Request::builder()
            .uri("https://evil.homebody.nexus/admin")
            .header(header::HOST, "web.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_request_host(&req_mismatch),
            ExtractedHost::Ambiguous
        );

        let req_xfh = axum::http::Request::builder()
            .uri("/path")
            .header("x-forwarded-host", "spoofed.example, real.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_request_host(&req_xfh),
            ExtractedHost::Matched("real.homebody.nexus".to_string())
        );

        let req_dup_host = axum::http::Request::builder()
            .uri("/path")
            .header(header::HOST, "a.homebody.nexus")
            .header(header::HOST, "b.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_request_host(&req_dup_host),
            ExtractedHost::Ambiguous
        );

        let mut conn_headers = HeaderMap::new();
        conn_headers.insert(
            header::CONNECTION,
            "keep-alive, x-custom-hop".parse().unwrap(),
        );
        let nominated = connection_nominated_headers(&conn_headers);
        assert!(is_nominated_hop_by_hop(
            &HeaderName::from_static("x-custom-hop"),
            &nominated
        ));
    }

    #[test]
    fn tunnel_restart_backoff_scales_and_caps_cleanly() {
        assert_eq!(tunnel_restart_backoff(0), Duration::ZERO);
        assert_eq!(tunnel_restart_backoff(1), Duration::from_secs(60));
        assert_eq!(tunnel_restart_backoff(2), Duration::from_secs(120));
        assert_eq!(tunnel_restart_backoff(3), Duration::from_secs(240));
        assert_eq!(tunnel_restart_backoff(4), Duration::from_secs(300));
        assert_eq!(tunnel_restart_backoff(20), Duration::from_secs(300));

        let mut health = TunnelHealthState::default();
        assert!(health.can_restart_now());
        health.record_restart_attempt();
        assert_eq!(health.consecutive_restarts, 1);
        assert!(!health.can_restart_now());
        health.mark_healthy();
        assert_eq!(health.consecutive_restarts, 0);
        assert!(health.can_restart_now());
    }
}
