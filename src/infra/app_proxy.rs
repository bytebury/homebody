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
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
const LOOP_GUARD_HEADER: &str = "x-homebody-proxy";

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
        .timeout(UPSTREAM_TIMEOUT)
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
        if let Some(target) = crate::infra::providers::docker::resolve_container_proxy_target(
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

    for svc in services {
        if !cloudflare::is_valid_loopback_target(&svc.local_url) {
            continue;
        }
        let mut urls: Vec<String> = Service::list_domains(db, svc.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.url)
            .collect();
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

fn extract_request_host(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
        })?;
    let host = raw
        .split(',')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_end_matches('.');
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
        || lower == "homebody.cloud"
    {
        return None;
    }
    Some(lower)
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

/// Outermost Axum middleware: transparently proxies requests whose `Host`
/// matches a published Homebody service and records real user latency & traffic.
pub async fn middleware(request: Request, next: Next) -> Response {
    if request.headers().contains_key(LOOP_GUARD_HEADER) {
        return next.run(request).await;
    }

    let Some(host) = extract_request_host(request.headers()) else {
        return next.run(request).await;
    };
    let Some(target) = lookup_target(&host) else {
        return next.run(request).await;
    };

    forward_request(request, host, target).await
}

async fn forward_request(request: Request, host: String, target: ProxyTarget) -> Response {
    let started = Instant::now();
    let (parts, body) = request.into_parts();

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

    let body_bytes = match axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    let build_upstream_request = |force_close: bool| {
        let mut req_builder = PROXY_CLIENT.request(req_method.clone(), &upstream_uri);
        for (name, value) in &parts.headers {
            if is_hop_by_hop(name) || name == header::CONTENT_LENGTH {
                continue;
            }
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        req_builder = req_builder
            .header(LOOP_GUARD_HEADER, "1")
            .header("x-forwarded-host", &host);
        if !parts.headers.contains_key("x-forwarded-proto") {
            req_builder = req_builder.header("x-forwarded-proto", "https");
        }
        if force_close {
            req_builder = req_builder.header(header::CONNECTION, "close");
        }
        if !body_bytes.is_empty() {
            req_builder = req_builder.body(body_bytes.clone());
        }
        req_builder
    };

    let accept_header = parts
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let first_attempt = build_upstream_request(false).send().await;
    let upstream_resp = match first_attempt {
        Ok(r) => r,
        Err(first_err)
            if first_err.is_connect() || first_err.is_request() || first_err.is_body() =>
        {
            // Stale keep-alive socket, brief container restart, or detached Docker
            // bridge network: self-heal the network attachment and retry once on a
            // fresh TCP connection before returning 502.
            if node::is_container_mode() {
                let net = SERVICE_NETWORKS
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&target.service_id)
                    .cloned();
                if let Some(network) = net {
                    crate::infra::providers::docker::attach_self_to_network(&network).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            match build_upstream_request(true).send().await {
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
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        if is_hop_by_hop(name) {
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

fn branded_502_html(host: &str) -> String {
    let safe_host = crate::infra::markdown::escape_html(host);
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>502 &mdash; Service Sleeping or Unreachable &middot; Homebody</title>
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#09090c;color:#f3f3f6;font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
.wrap{{width:100%;max-width:460px;background:#111116;border:1px solid #272732;box-shadow:4px 4px 0 #050507;padding:28px}}
.top{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px}}
.brand{{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:#f3f3f6;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700;font-size:14px;letter-spacing:-0.02em}}
.pill{{display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.1);color:#fcd34d;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px}}
.dot{{width:7px;height:7px;background:#fbbf24;display:inline-block}}
h1{{margin:0 0 8px;font-size:20px;font-weight:600;letter-spacing:-0.02em}}
p{{margin:0 0 16px;font-size:13px;line-height:1.6;color:#a1a1aa}}
.host{{background:#0a0a0d;border:1px solid #23232e;padding:10px 12px;margin:0 0 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#6ee7b7;overflow-wrap:anywhere}}
.actions{{display:flex;flex-wrap:wrap;gap:10px}}
.btn{{display:inline-flex;align-items:center;justify-content:center;padding:9px 14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-weight:600;text-decoration:none;cursor:pointer;border:1px solid #3c3c4e}}
.btn-primary{{background:#f3f3f6;color:#09090c;border-color:#f3f3f6;box-shadow:2px 2px 0 #34d399}}
.btn-primary:hover{{background:#ffffff}}
.btn-secondary{{background:#14141b;color:#d4d4d8}}
.btn-secondary:hover{{border-color:#525268;color:#ffffff}}
.foot{{margin-top:22px;padding-top:14px;border-top:1px solid #20202a;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#71717a;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}}
.foot a{{color:#6ee7b7;text-decoration:none}}
.foot a:hover{{text-decoration:underline}}
</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      <svg width="26" height="26" viewBox="0 0 16 16" shape-rendering="crispEdges" aria-hidden="true">
        <rect x="7" y="1" width="2" height="2" fill="#34d399"/>
        <rect x="3" y="4" width="10" height="8" fill="#f3f3f6"/>
        <rect x="4" y="5" width="8" height="6" fill="#09090c"/>
        <rect x="5" y="7" width="2" height="2" fill="#34d399"/>
        <rect x="9" y="7" width="2" height="2" fill="#34d399"/>
        <rect x="2" y="6" width="1" height="4" fill="#a1a1aa"/>
        <rect x="13" y="6" width="1" height="4" fill="#a1a1aa"/>
        <rect x="5" y="12" width="2" height="2" fill="#a1a1aa"/>
        <rect x="9" y="12" width="2" height="2" fill="#a1a1aa"/>
      </svg>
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

/// Background self-healing watchdog for self-hosted servers:
/// 1. Keeps `homebody-cloudflared` alive (auto-restarting after crashes, OOMs,
///    zero-edge-connection stalls, or legacy QUIC/open-metrics upgrades).
/// 2. Reconciles published services' live Docker ephemeral loopback ports and
///    bridge network attachments so container restarts or host reboots never
///    leave Cloudflare Tunnel pointing at a stale port.
pub fn start_tunnel_watchdog(db: std::sync::Arc<PgPool>) {
    if crate::infra::connect::is_relay_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut consecutive_unready: u8 = 0;
        let mut tick_count: u64 = 0;
        let mut checked_upgrade = false;

        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);

            check_and_heal_tunnel(&db, &mut consecutive_unready, &mut checked_upgrade).await;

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
                let _ = crate::infra::providers::docker::auto_reclaim_disk_if_needed(false).await;
            } else if tick_count == 1 || tick_count.is_multiple_of(30) {
                let _ = crate::infra::providers::docker::auto_reclaim_disk_if_needed(true).await;
            }
        }
    });
}

async fn check_and_heal_tunnel(
    db: &PgPool,
    consecutive_unready: &mut u8,
    checked_upgrade: &mut bool,
) {
    let connect_cfg = crate::infra::connect::load_client(db).await.ok().flatten();
    let byo_cf_cfg = cloudflare::load_config(db).await.ok().flatten();

    // Keep the dedicated custom-domains tunnel (`homebody-cloudflared-custom`)
    // alive whenever BYO Cloudflare is connected — independent of Homebody Connect.
    if byo_cf_cfg.is_some() && !node::custom_cloudflared_running().await {
        warn!("watchdog restarting stopped homebody-cloudflared-custom");
        if let Err(err) = cloudflare::restart_configured_tunnel(db).await {
            warn!(error = %err, "watchdog failed to restart custom Cloudflare tunnel");
        }
    }

    if connect_cfg.is_none() {
        *consecutive_unready = 0;
        return;
    }

    let status = node::cloudflared_container_status().await;
    let is_running = status.as_deref() == Some("running");
    let mut needs_restart = false;
    let mut reason = "";

    if !is_running {
        needs_restart = true;
        reason = match status.as_deref() {
            Some(s) => {
                warn!(status = s, "homebody-cloudflared is not running");
                "container stopped"
            }
            None => "container missing",
        };
    } else if !*checked_upgrade {
        *checked_upgrade = true;
        if node::cloudflared_needs_config_upgrade().await {
            needs_restart = true;
            reason = "upgrading cloudflared to http2 + loopback metrics";
        }
    } else if let Some(ready) = node::cloudflared_ready_connections().await {
        if ready == 0 {
            *consecutive_unready = consecutive_unready.saturating_add(1);
            if *consecutive_unready >= 2 {
                needs_restart = true;
                reason = "0 ready Cloudflare edge connections for 60s";
            }
        } else {
            *consecutive_unready = 0;
        }
    }

    if !needs_restart {
        return;
    }

    warn!(reason, "watchdog restarting homebody-cloudflared");
    *consecutive_unready = 0;
    if connect_cfg.is_some() {
        if let Err(err) = crate::infra::connect::restart_client_tunnel(db).await {
            warn!(error = %err, "watchdog failed to restart Homebody Connect tunnel");
        } else {
            *checked_upgrade = true;
            info!(reason, "watchdog recovered Homebody Connect tunnel");
        }
    } else if byo_cf_cfg.is_some() {
        match cloudflare::restart_configured_tunnel(db).await {
            Ok(true) => {
                *checked_upgrade = true;
                info!(reason, "watchdog recovered Cloudflare tunnel");
            }
            Ok(false) => {}
            Err(err) => {
                warn!(error = %err, "watchdog failed to restart Cloudflare tunnel");
            }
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
           AND s.public_domain LIKE 'https://%'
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

    let telemetry_attached: std::collections::HashSet<PrimaryKey> =
        Service::list_published_for_telemetry_proxy(db)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(service_id, _, _, _, _)| service_id)
            .collect();

    for row in rows {
        let runtime_id = (!row.runtime_id.trim().is_empty()).then_some(row.runtime_id.as_str());
        let Some(live_url) = crate::infra::providers::docker::inspect_live_loopback_url(
            &row.project_slug,
            &row.env_slug,
            &row.service_slug,
            runtime_id,
        )
        .await
        else {
            continue;
        };

        let is_telemetry = telemetry_attached.contains(&row.id);
        let port_changed = live_url != row.local_url;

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
            let mut urls: Vec<String> = Service::list_domains(db, row.id)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|d| d.url)
                .collect();
            if row.public_domain.starts_with("https://") && !urls.contains(&row.public_domain) {
                urls.push(row.public_domain.clone());
            }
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
            let mut urls: Vec<String> = Service::list_domains(db, row.id)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|d| d.url)
                .collect();
            if row.public_domain.starts_with("https://") && !urls.contains(&row.public_domain) {
                urls.push(row.public_domain.clone());
            }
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
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "bytebury.homebody.nexus".parse().unwrap());
        assert_eq!(
            extract_request_host(&h).as_deref(),
            Some("bytebury.homebody.nexus")
        );

        h.insert(header::HOST, "bytebury.homebody.nexus:443".parse().unwrap());
        assert_eq!(
            extract_request_host(&h).as_deref(),
            Some("bytebury.homebody.nexus")
        );

        h.insert(header::HOST, "localhost:9090".parse().unwrap());
        assert_eq!(extract_request_host(&h), None);

        h.insert(header::HOST, "127.0.0.1:9090".parse().unwrap());
        assert_eq!(extract_request_host(&h), None);

        h.insert(header::HOST, "homebody.cloud".parse().unwrap());
        assert_eq!(extract_request_host(&h), None);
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
}
