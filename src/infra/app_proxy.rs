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

use crate::domain::load_balancer::{LbAlgorithm, validate_external_backend_url};
use crate::domain::service::Service;
use crate::infra::{cloudflare, node, project_metrics};
use crate::prelude::*;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::process::Command;

const MAX_RETRY_BUFFER_BYTES: usize = 1024 * 1024;
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(120);
const LOOP_GUARD_HEADER: &str = "x-homebody-proxy";
const EXTERNAL_HOP_HEADER: &str = "x-homebody-lb-hop";
const MAX_EXTERNAL_LB_HOPS: u8 = 3;
const STICKY_COOKIE_NAME: &str = "hb_lb_node";
const STICKY_COOKIE_PREFIX: &str = "hb_lb_node=";
const MAX_TRACKED_UPSTREAMS: usize = 2048;
/// Half-open circuit-breaker cooldown so directly pooled multi-replica services
/// (without an active Load Balancer prober) automatically self-heal after 30s.
const CIRCUIT_BREAKER_COOLDOWN_MS: u64 = 30_000;
const WAKE_READY_TIMEOUT: Duration = Duration::from_secs(15);

static PROCESS_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn monotonic_now_ms() -> u64 {
    PROCESS_EPOCH.elapsed().as_millis() as u64
}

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
pub struct ProxyBackend {
    pub service_id: PrimaryKey,
    pub upstream_url: String,
    pub weight: u32,
    pub is_backup: bool,
    pub label: String,
    pub region: String,
}

#[derive(Debug, Clone)]
pub struct ProxyRouteRule {
    pub path_prefix: String,
    pub backends: Vec<ProxyBackend>,
    pub rr_counter: Arc<AtomicU64>,
}

impl ProxyRouteRule {
    pub fn new(path_prefix: String, backends: Vec<ProxyBackend>) -> Self {
        Self {
            path_prefix,
            backends,
            rr_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyTarget {
    pub service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub upstream_url: String,
    pub telemetry_enabled: bool,
    pub is_load_balancer: bool,
    pub algorithm: LbAlgorithm,
    pub sticky_sessions: bool,
    pub unhealthy_threshold: u32,
    pub rules: Vec<ProxyRouteRule>,
}

/// Lock-free per-upstream health and connection counters so the HTTP proxy hot
/// path never acquires a global write lock on normal requests.
#[derive(Debug)]
struct UpstreamRuntimeState {
    healthy: AtomicBool,
    consecutive_failures: AtomicU32,
    active_connections: Arc<AtomicUsize>,
    total_requests: AtomicU64,
    /// `u64::MAX` means no latency recorded yet.
    last_latency_ms: AtomicU64,
    /// `0` means no HTTP status recorded yet.
    last_status: AtomicU32,
    /// Monotonic ms timestamp (relative to `PROCESS_EPOCH`) until which an
    /// ejected upstream stays open before entering half-open recovery.
    ejected_until_ms: AtomicU64,
    last_seen_ms: AtomicU64,
}

impl Default for UpstreamRuntimeState {
    fn default() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            consecutive_failures: AtomicU32::new(0),
            active_connections: Arc::new(AtomicUsize::new(0)),
            total_requests: AtomicU64::new(0),
            last_latency_ms: AtomicU64::new(u64::MAX),
            last_status: AtomicU32::new(0),
            ejected_until_ms: AtomicU64::new(0),
            last_seen_ms: AtomicU64::new(monotonic_now_ms()),
        }
    }
}

impl UpstreamRuntimeState {
    fn is_available(&self, now_ms: u64) -> bool {
        if self.healthy.load(Ordering::Acquire) {
            return true;
        }
        let until = self.ejected_until_ms.load(Ordering::Acquire);
        until > 0 && now_ms >= until
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamHealthSnapshot {
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub active_connections: usize,
    pub total_requests: u64,
    pub last_latency_ms: Option<u64>,
    pub last_status: Option<u16>,
}

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

static ROUTES: LazyLock<RwLock<HashMap<String, Arc<ProxyTarget>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Self-hosted Connect dashboard identity `(dashboard_hostname, connect_zone)`
/// so a misrouted `*.homebody.nexus` hostname hitting a self-hosted box gets a
/// clear 404 instead of silently serving this server's homepage/dashboard.
static SELF_HOST_CONNECT_IDENTITY: LazyLock<RwLock<Option<(String, String)>>> =
    LazyLock::new(|| RwLock::new(None));

/// Optional persisted Cloudflare `dashboard_url` host so custom-hosted
/// control planes always allow their configured dashboard hostname through.
static CONFIGURED_DASHBOARD_HOST: LazyLock<RwLock<Option<String>>> =
    LazyLock::new(|| RwLock::new(None));

pub fn set_self_host_connect_identity(dashboard_url: &str, domain: &str) {
    let dash = cloudflare::hostname_from_url(dashboard_url);
    let zone = domain.trim().trim_matches('.').to_ascii_lowercase();
    let mut guard = SELF_HOST_CONNECT_IDENTITY
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = match dash {
        Some(h) if !zone.is_empty() => Some((h, zone)),
        _ => None,
    };
}

pub fn clear_self_host_connect_identity() {
    *SELF_HOST_CONNECT_IDENTITY
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn set_configured_dashboard_url(url: &str) {
    *CONFIGURED_DASHBOARD_HOST
        .write()
        .unwrap_or_else(|e| e.into_inner()) = cloudflare::hostname_from_url(url);
}

static UPSTREAM_HEALTH: LazyLock<RwLock<HashMap<String, Arc<UpstreamRuntimeState>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn has_any_load_balancer_route() -> bool {
    ROUTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|t| t.is_load_balancer)
}

fn get_or_create_upstream_state(upstream_url: &str) -> Arc<UpstreamRuntimeState> {
    {
        let map = UPSTREAM_HEALTH.read().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get(upstream_url) {
            return Arc::clone(st);
        }
    }
    let mut map = UPSTREAM_HEALTH.write().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_TRACKED_UPSTREAMS {
        let now_ms = monotonic_now_ms();
        map.retain(|_, v| {
            v.active_connections.load(Ordering::Acquire) > 0
                || now_ms.saturating_sub(v.last_seen_ms.load(Ordering::Relaxed)) < 3_600_000
        });
    }
    Arc::clone(
        map.entry(upstream_url.to_string())
            .or_insert_with(|| Arc::new(UpstreamRuntimeState::default())),
    )
}

fn acquire_connection_guard(upstream_url: &str) -> ActiveConnectionGuard {
    let st = get_or_create_upstream_state(upstream_url);
    st.last_seen_ms.store(monotonic_now_ms(), Ordering::Relaxed);
    st.active_connections.fetch_add(1, Ordering::AcqRel);
    st.total_requests.fetch_add(1, Ordering::Relaxed);
    ActiveConnectionGuard(Arc::clone(&st.active_connections))
}

#[cfg(test)]
fn is_upstream_healthy(upstream_url: &str) -> bool {
    let now_ms = monotonic_now_ms();
    let map = UPSTREAM_HEALTH.read().unwrap_or_else(|e| e.into_inner());
    map.get(upstream_url)
        .is_none_or(|st| st.is_available(now_ms))
}

pub fn record_upstream_probe_result(
    upstream_url: &str,
    ok: bool,
    status: Option<u16>,
    latency_ms: Option<u64>,
    unhealthy_threshold: u32,
) {
    let threshold = unhealthy_threshold.clamp(1, 10);
    let key = upstream_url.trim().trim_end_matches('/');
    let st = get_or_create_upstream_state(key);
    let now_ms = monotonic_now_ms();
    st.last_seen_ms.store(now_ms, Ordering::Relaxed);
    if let Some(code) = status {
        st.last_status.store(code as u32, Ordering::Relaxed);
    }
    if let Some(ms) = latency_ms {
        st.last_latency_ms.store(ms, Ordering::Relaxed);
    }
    if ok {
        st.consecutive_failures.store(0, Ordering::Release);
        st.ejected_until_ms.store(0, Ordering::Release);
        st.healthy.store(true, Ordering::Release);
    } else {
        let fails = st.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if fails >= threshold {
            st.ejected_until_ms.store(
                now_ms.saturating_add(CIRCUIT_BREAKER_COOLDOWN_MS),
                Ordering::Release,
            );
            st.healthy.store(false, Ordering::Release);
        }
    }
}

pub fn snapshot_upstream_health(upstream_url: &str) -> UpstreamHealthSnapshot {
    let key = upstream_url.trim().trim_end_matches('/');
    let map = UPSTREAM_HEALTH.read().unwrap_or_else(|e| e.into_inner());
    match map.get(key) {
        Some(st) => {
            let raw_lat = st.last_latency_ms.load(Ordering::Relaxed);
            let raw_status = st.last_status.load(Ordering::Relaxed);
            UpstreamHealthSnapshot {
                healthy: st.healthy.load(Ordering::Acquire),
                consecutive_failures: st.consecutive_failures.load(Ordering::Acquire),
                active_connections: st.active_connections.load(Ordering::Acquire),
                total_requests: st.total_requests.load(Ordering::Relaxed),
                last_latency_ms: (raw_lat != u64::MAX).then_some(raw_lat),
                last_status: (raw_status > 0).then_some(raw_status as u16),
            }
        }
        None => UpstreamHealthSnapshot {
            healthy: true,
            ..Default::default()
        },
    }
}

fn fnv1a_hash(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn sticky_node_token(upstream_url: &str) -> String {
    format!("{:016x}", fnv1a_hash(upstream_url))
}

fn extract_sticky_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some(v) = trimmed.strip_prefix(STICKY_COOKIE_PREFIX) {
                let tok = v.trim();
                if tok.len() == 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(tok.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn match_rule<'a>(rules: &'a [ProxyRouteRule], path: &str) -> Option<&'a ProxyRouteRule> {
    for rule in rules {
        let p = rule.path_prefix.as_str();
        if p == "/" {
            return Some(rule);
        }
        if path == p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Some(rule);
        }
    }
    None
}

fn select_backend_candidates(
    rule: &ProxyRouteRule,
    algorithm: LbAlgorithm,
    sticky_token: Option<&str>,
    client_ip: Option<std::net::IpAddr>,
) -> Vec<ProxyBackend> {
    if rule.backends.is_empty() {
        return Vec::new();
    }
    if rule.backends.len() == 1 {
        return vec![rule.backends[0].clone()];
    }

    // Snapshot health & active connections under a single shared read lock.
    let now_ms = monotonic_now_ms();
    let health_snaps: Vec<(bool, usize)> = {
        let map = UPSTREAM_HEALTH.read().unwrap_or_else(|e| e.into_inner());
        rule.backends
            .iter()
            .map(|b| match map.get(&b.upstream_url) {
                Some(st) => (
                    st.is_available(now_ms),
                    st.active_connections.load(Ordering::Acquire),
                ),
                None => (true, 0),
            })
            .collect()
    };

    let healthy_primary: Vec<usize> = rule
        .backends
        .iter()
        .enumerate()
        .filter(|(i, b)| !b.is_backup && health_snaps[*i].0)
        .map(|(i, _)| i)
        .collect();
    let healthy_backup: Vec<usize> = rule
        .backends
        .iter()
        .enumerate()
        .filter(|(i, b)| b.is_backup && health_snaps[*i].0)
        .map(|(i, _)| i)
        .collect();

    let primary_pool: Vec<usize> = if !healthy_primary.is_empty() {
        healthy_primary
    } else if !healthy_backup.is_empty() {
        healthy_backup
    } else {
        let all_primaries: Vec<usize> = rule
            .backends
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.is_backup)
            .map(|(i, _)| i)
            .collect();
        if !all_primaries.is_empty() {
            all_primaries
        } else {
            (0..rule.backends.len()).collect()
        }
    };

    let chosen_pos = if let Some(tok) = sticky_token
        && let Some(pos) = primary_pool
            .iter()
            .position(|&bi| sticky_node_token(&rule.backends[bi].upstream_url) == tok)
    {
        pos
    } else {
        match algorithm {
            LbAlgorithm::RoundRobin => {
                let tick = rule.rr_counter.fetch_add(1, Ordering::Relaxed);
                (tick as usize) % primary_pool.len()
            }
            LbAlgorithm::LeastConnections => {
                let tick = rule.rr_counter.fetch_add(1, Ordering::Relaxed) as usize;
                let start = tick % primary_pool.len();
                let mut best_pos = start;
                let mut best_conns = health_snaps[primary_pool[start]].1;
                for offset in 1..primary_pool.len() {
                    let pos = (start + offset) % primary_pool.len();
                    let conns = health_snaps[primary_pool[pos]].1;
                    if conns < best_conns {
                        best_conns = conns;
                        best_pos = pos;
                    }
                }
                best_pos
            }
            LbAlgorithm::IpHash => {
                let key = client_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                (fnv1a_hash(&key) as usize) % primary_pool.len()
            }
            LbAlgorithm::Weighted => {
                let total_weight: u64 = primary_pool
                    .iter()
                    .map(|&bi| rule.backends[bi].weight.max(1) as u64)
                    .sum();
                if total_weight == 0 {
                    0
                } else {
                    let tick = rule.rr_counter.fetch_add(1, Ordering::Relaxed);
                    let mut slot = tick % total_weight;
                    let mut picked = 0;
                    for (pos, &bi) in primary_pool.iter().enumerate() {
                        let w = rule.backends[bi].weight.max(1) as u64;
                        if slot < w {
                            picked = pos;
                            break;
                        }
                        slot -= w;
                    }
                    picked
                }
            }
        }
    };

    let mut ordered: Vec<ProxyBackend> = Vec::with_capacity(rule.backends.len());
    ordered.push(rule.backends[primary_pool[chosen_pos]].clone());
    for (pos, &bi) in primary_pool.iter().enumerate() {
        if pos != chosen_pos {
            ordered.push(rule.backends[bi].clone());
        }
    }
    for (bi, b) in rule.backends.iter().enumerate() {
        if health_snaps[bi].0
            && !ordered
                .iter()
                .any(|existing| existing.upstream_url == b.upstream_url)
        {
            ordered.push(b.clone());
        }
    }
    ordered
}

static PROJECT_CDN_CACHING: LazyLock<RwLock<HashMap<PrimaryKey, bool>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Maps `service_id -> homebody-<project>-<env>` Docker bridge network name so
/// `forward_request` can re-attach on the fly if a container network hiccups.
static SERVICE_NETWORKS: LazyLock<RwLock<HashMap<PrimaryKey, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

static PROXY_DB: OnceLock<PgPool> = OnceLock::new();
static WORM_HTTP_CONFIGS: LazyLock<RwLock<Vec<crate::domain::worm_audit::ActiveHttpWormConfig>>> =
    LazyLock::new(|| RwLock::new(Vec::new()));

/// Refreshes the in-memory cache of active WORM vaults that have opt-in HTTP
/// mutation capture enabled.
pub async fn sync_worm_http_configs(db: &PgPool) {
    if let Ok(configs) =
        crate::domain::worm_audit::WormVault::list_active_http_capture_configs(db).await
    {
        *WORM_HTTP_CONFIGS.write().unwrap_or_else(|e| e.into_inner()) = configs;
    }
}

struct WormHttpMutation<'a> {
    environment_id: PrimaryKey,
    service_id: PrimaryKey,
    method: &'a str,
    host: &'a str,
    path: &'a str,
    status_code: u16,
    latency_ms: u64,
    client_ip: Option<std::net::IpAddr>,
}

fn maybe_record_worm_http_mutation(req: WormHttpMutation<'_>) {
    if !matches!(req.method, "POST" | "PUT" | "PATCH" | "DELETE") {
        return;
    }
    let vault_ids: Vec<PrimaryKey> = {
        let guard = WORM_HTTP_CONFIGS.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return;
        }
        guard
            .iter()
            .filter(|cfg| {
                cfg.environment_id == req.environment_id
                    && cfg.matches_request(req.service_id, req.path)
            })
            .map(|cfg| cfg.vault_id)
            .collect()
    };
    if vault_ids.is_empty() {
        return;
    }
    let Some(db) = PROXY_DB.get().cloned() else {
        return;
    };
    let service_id = req.service_id;
    let status_code = req.status_code;
    let latency_ms = req.latency_ms;
    let method_owned = req.method.to_string();
    let host_owned = req.host.to_string();
    let path_owned = req.path.to_string();
    let client_fingerprint = req
        .client_ip
        .map(|ip| {
            crate::domain::worm_audit::sha256_hex(ip.to_string().as_bytes())[..16].to_string()
        })
        .unwrap_or_default();
    tokio::spawn(async move {
        let severity = if status_code >= 500 {
            "warning"
        } else {
            "info"
        };
        let event_type = format!("http.{}", method_owned.to_ascii_lowercase());
        for vault_id in vault_ids {
            let _ = crate::domain::worm_audit::WormEvent::append(
                &db,
                vault_id,
                crate::domain::worm_audit::AppendWormEvent {
                    source: "http".to_string(),
                    event_type: event_type.clone(),
                    severity: severity.to_string(),
                    actor: client_fingerprint.clone(),
                    resource: path_owned.clone(),
                    service_id: Some(service_id),
                    service_name: host_owned.clone(),
                    idempotency_key: None,
                    payload: serde_json::json!({
                        "method": method_owned,
                        "host": host_owned,
                        "path": path_owned,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                    }),
                },
            )
            .await;
        }
    });
}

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

/// True if `host` routes to a local Homebody serverless service (or a Load
/// Balancer whose local targets are all currently sleeping). Used by the uptime
/// monitor so probing a local serverless URL never wakes the container.
pub fn is_host_sleeping(host: &str) -> bool {
    let clean = host.trim().to_ascii_lowercase();
    lookup_target(&clean).is_some_and(|t| {
        if t.is_load_balancer {
            let local_ids: Vec<PrimaryKey> = t
                .rules
                .iter()
                .flat_map(|r| r.backends.iter())
                .filter(|b| b.service_id > 0)
                .map(|b| b.service_id)
                .collect();
            !local_ids.is_empty() && local_ids.iter().all(|&sid| is_service_sleeping(sid))
        } else {
            is_service_sleeping(t.service_id)
        }
    })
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

/// Dedicated SSRF/DNS-rebinding-safe HTTP client for external HTTPS Load
/// Balancer backends: resolves hostnames through [`PublicOnlyDnsResolver`] so
/// private, loopback, Docker bridge, or cloud-metadata IPs are rejected at
/// socket connect time.
static EXTERNAL_PROXY_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(UPSTREAM_READ_TIMEOUT)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .pool_idle_timeout(Some(Duration::from_secs(10)))
        .pool_max_idle_per_host(16)
        .dns_resolver(Arc::new(
            crate::infra::plugins::hooks::PublicOnlyDnsResolver,
        ))
        .build()
        .expect("build external SSRF-guarded reqwest client for app proxy")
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

fn is_valid_lb_upstream_target(raw: &str) -> bool {
    is_valid_upstream_target(raw) || validate_external_backend_url(raw).is_ok()
}

/// Resolves all live HTTP upstreams for proxying a published service (including
/// all active replicas `1..=8`).
pub async fn resolve_upstreams_for_service(
    db: &PgPool,
    service_id: PrimaryKey,
    local_url: &str,
) -> Vec<String> {
    let row = sqlx::query!(
        r#"
        SELECT p.slug AS project_slug,
               e.slug AS env_slug,
               s.slug AS service_slug,
               s.internal_port,
               s.runtime_id,
               s.replicas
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
        let runtime_id = (!r.runtime_id.trim().is_empty()).then_some(r.runtime_id.as_str());
        if node::is_container_mode() {
            let network = format!("homebody-{}-{}", r.project_slug, r.env_slug);
            SERVICE_NETWORKS
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(service_id, network);
            let targets = crate::infra::docker::resolve_container_replica_proxy_targets(
                &r.project_slug,
                &r.env_slug,
                &r.service_slug,
                r.internal_port,
                runtime_id,
            )
            .await;
            if !targets.is_empty() {
                return targets;
            }
        } else if r.replicas > 1 {
            let live_map = crate::infra::docker::batch_inspect_live_loopback_urls().await;
            let urls = crate::infra::docker::collect_service_replica_urls(
                &live_map,
                &r.project_slug,
                &r.env_slug,
                &r.service_slug,
                runtime_id,
            );
            if !urls.is_empty() {
                return urls;
            }
        }
    }
    vec![local_url.to_string()]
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
    resolve_upstreams_for_service(db, service_id, local_url)
        .await
        .into_iter()
        .next()
        .unwrap_or_else(|| local_url.to_string())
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
    register_replica_route(
        public_domain,
        service_id,
        project_id,
        environment_id,
        &[upstream_url.to_string()],
        telemetry_enabled,
    );
}

/// Normalizes a proxy hostname, single-level wildcard (`*.example.com`), or
/// catch-all (`*`) from either a bare hostname or an `http(s)://...` URL.
/// Rejects bare TLDs (`*.com`), nested wildcards (`*.*.example.com`), and
/// loopback hosts.
pub fn normalize_proxy_hostname(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"))
        .unwrap_or(raw.trim());
    let host = stripped
        .split('/')
        .next()?
        .split(':')
        .next()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return None;
    }
    if host == "*" {
        return Some("*".to_string());
    }
    if let Some(rest) = host.strip_prefix("*.") {
        if rest.starts_with('*') || !rest.contains('.') {
            return None;
        }
        let valid_parent = cloudflare::hostname_from_url(rest)?;
        return Some(format!("*.{valid_parent}"));
    }
    cloudflare::hostname_from_url(&host)
}

/// Registers or updates a published multi-replica service route in memory with
/// automatic round-robin pooling across all live replicas.
pub fn register_replica_route(
    public_domain: &str,
    service_id: PrimaryKey,
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    upstream_urls: &[String],
    telemetry_enabled: bool,
) {
    let Some(host) = normalize_proxy_hostname(public_domain) else {
        return;
    };
    let self_proxy = proxy_target_url();
    let mut backends = Vec::new();
    for raw in upstream_urls {
        if !is_valid_upstream_target(raw) {
            continue;
        }
        let clean = raw.trim().trim_end_matches('/').to_string();
        if clean == self_proxy {
            continue;
        }
        if backends
            .iter()
            .any(|b: &ProxyBackend| b.upstream_url == clean)
        {
            continue;
        }
        backends.push(ProxyBackend {
            service_id,
            upstream_url: clean,
            weight: 100,
            is_backup: false,
            label: String::new(),
            region: String::new(),
        });
    }
    let Some(first_url) = backends.first().map(|b| b.upstream_url.clone()) else {
        return;
    };
    let mut map = ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.insert(
        host,
        Arc::new(ProxyTarget {
            service_id,
            project_id,
            environment_id,
            upstream_url: first_url,
            telemetry_enabled,
            is_load_balancer: false,
            algorithm: LbAlgorithm::RoundRobin,
            sticky_sessions: false,
            unhealthy_threshold: 3,
            rules: vec![ProxyRouteRule::new("/".to_string(), backends)],
        }),
    );
}

pub struct LoadBalancerRouteRegistration<'a> {
    pub public_domain: &'a str,
    pub lb_service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub algorithm: LbAlgorithm,
    pub sticky_sessions: bool,
    pub unhealthy_threshold: u32,
    pub rules: Vec<ProxyRouteRule>,
    pub telemetry_enabled: bool,
}

/// Registers or updates a native Load Balancer plugin route with L7
/// path-prefix rules, weighted/least-connections/IP-hash balancing, sticky
/// sessions, and active-passive failover.
pub fn register_load_balancer_route(reg: LoadBalancerRouteRegistration<'_>) {
    let Some(host) = normalize_proxy_hostname(reg.public_domain) else {
        return;
    };
    let self_proxy = proxy_target_url();
    let mut clean_rules: Vec<ProxyRouteRule> = Vec::new();
    for rule in reg.rules {
        let mut clean_backends = Vec::new();
        for mut b in rule.backends {
            if !is_valid_lb_upstream_target(&b.upstream_url) {
                continue;
            }
            let clean = b.upstream_url.trim().trim_end_matches('/').to_string();
            if clean == self_proxy {
                continue;
            }
            b.upstream_url = clean;
            b.weight = b.weight.max(1);
            clean_backends.push(b);
        }
        if !clean_backends.is_empty() {
            clean_rules.push(ProxyRouteRule::new(rule.path_prefix, clean_backends));
        }
    }
    clean_rules.sort_by(|a, b| {
        b.path_prefix
            .len()
            .cmp(&a.path_prefix.len())
            .then_with(|| a.path_prefix.cmp(&b.path_prefix))
    });
    let Some(first_url) = clean_rules
        .first()
        .and_then(|r| r.backends.first())
        .map(|b| b.upstream_url.clone())
    else {
        return;
    };
    let mut map = ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.insert(
        host,
        Arc::new(ProxyTarget {
            service_id: reg.lb_service_id,
            project_id: reg.project_id,
            environment_id: reg.environment_id,
            upstream_url: first_url,
            telemetry_enabled: reg.telemetry_enabled,
            is_load_balancer: true,
            algorithm: reg.algorithm,
            sticky_sessions: reg.sticky_sessions,
            unhealthy_threshold: reg.unhealthy_threshold.clamp(1, 10),
            rules: clean_rules,
        }),
    );
}

/// Removes a published service route from memory.
pub fn remove_route(public_domain: &str) {
    let Some(host) = normalize_proxy_hostname(public_domain) else {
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
        SELECT s.id, s.project_id, s.environment_id, d.url AS domain_url, s.local_url, d.provider
          FROM service_domains d
          JOIN services s ON s.id = d.service_id
         WHERE d.url LIKE 'https://%'
           AND s.local_url LIKE 'http://127.0.0.1:%'
           AND s.scheduled_delete_at IS NULL
        UNION
        SELECT id, project_id, environment_id, public_domain AS domain_url, local_url, 'legacy' AS provider
          FROM services
         WHERE public_domain LIKE 'https://%'
           AND local_url LIKE 'http://127.0.0.1:%'
           AND scheduled_delete_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM service_domains d2
                WHERE d2.service_id = services.id
                  AND d2.url = services.public_domain
           )
        "#
    )
    .fetch_all(db)
    .await
    else {
        return;
    };

    let mut tunnel_sync_domains = Vec::new();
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
        let provider = row.provider.as_deref().unwrap_or("");
        let upstreams = resolve_upstreams_for_service(db, service_id, &local_url).await;
        register_replica_route(
            &domain_url,
            service_id,
            project_id,
            environment_id,
            &upstreams,
            telemetry_attached.contains(&service_id),
        );
        // Never push BYO reverse-proxy (`manual`) domains into Cloudflare Tunnel.
        if matches!(
            provider,
            "cloudflare" | "connect" | "connect_custom" | "legacy"
        ) {
            tunnel_sync_domains.push(domain_url);
        }
    }

    // Hydrate all active native Load Balancer plugin routes after service
    // routes so multi-replica local targets and external HTTPS backends are live.
    crate::infra::load_balancer::sync_all_routes(db).await;

    // Hydrate active WORM audit HTTP mutation capture configs.
    sync_worm_http_configs(db).await;

    // Hydrate control-plane / self-host Connect identity so unrouted domains
    // return a clear 404 instead of silently rendering Homebody's homepage.
    let (connect_row, cf_dash_row) = tokio::join!(
        sqlx::query!("SELECT dashboard_url, domain FROM homebody_connect_client WHERE id = 1")
            .fetch_optional(db),
        sqlx::query_scalar!("SELECT dashboard_url FROM cloudflare_config WHERE id = 1")
            .fetch_optional(db),
    );
    match connect_row {
        Ok(Some(row)) => set_self_host_connect_identity(&row.dashboard_url, &row.domain),
        Ok(None) => clear_self_host_connect_identity(),
        Err(_) => {}
    }
    if let Ok(dash_opt) = cf_dash_row {
        set_configured_dashboard_url(dash_opt.as_deref().unwrap_or(""));
    }

    if !tunnel_sync_domains.is_empty() && !crate::infra::connect::is_relay_enabled() {
        let db = db.clone();
        let target = proxy_target_url();
        tokio::spawn(async move {
            for domain in tunnel_sync_domains {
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
        let mut entries: Vec<(String, bool)> = domains_by_service
            .get(&svc.id)
            .map(|list| {
                list.iter()
                    .map(|d| {
                        (
                            d.url.clone(),
                            matches!(
                                d.provider.as_str(),
                                "cloudflare" | "connect" | "connect_custom"
                            ),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if svc.public_domain.starts_with("https://")
            && !entries.iter().any(|(u, _)| u == &svc.public_domain)
        {
            entries.push((svc.public_domain.clone(), true));
        }
        if entries.is_empty() {
            continue;
        }
        let upstreams = resolve_upstreams_for_service(db, svc.id, &svc.local_url).await;
        for (url, sync_tunnel) in entries {
            register_replica_route(
                &url,
                svc.id,
                svc.project_id,
                svc.environment_id,
                &upstreams,
                attached.contains(&svc.id),
            );
            if sync_tunnel {
                let _ = cloudflare::sync_hostname_target(db, &url, &proxy_target).await;
            }
        }
    }

    crate::infra::load_balancer::sync_environment_routes(db, environment_id).await;
}

fn lookup_exact_target(host: &str) -> Option<Arc<ProxyTarget>> {
    ROUTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(host)
        .cloned()
}

fn lookup_wildcard_target(host: &str) -> Option<Arc<ProxyTarget>> {
    if let Some((_, parent)) = host.split_once('.')
        && parent.contains('.')
    {
        let wildcard = format!("*.{parent}");
        return ROUTES
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&wildcard)
            .cloned();
    }
    None
}

fn lookup_catch_all_target() -> Option<Arc<ProxyTarget>> {
    ROUTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get("*")
        .cloned()
}

fn lookup_target(host: &str) -> Option<Arc<ProxyTarget>> {
    lookup_exact_target(host).or_else(|| {
        if is_protected_dashboard_host(host) {
            return None;
        }
        lookup_wildcard_target(host).or_else(lookup_catch_all_target)
    })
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
        || lower.ends_with(".homebody.internal")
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
        (None, None) => {
            let peer_allows_xfh = request
                .extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .is_none_or(|ci| {
                    crate::infra::api::extract::real_ip::is_trusted_proxy_peer(ci.0.ip())
                });
            if peer_allows_xfh {
                headers
                    .get_all("x-forwarded-host")
                    .iter()
                    .next_back()
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split(',').next_back())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        }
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

fn is_ip_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().is_ok()
}

fn is_control_plane_host(
    host: &str,
    configured_origin_host: Option<&str>,
    connect_url_host: Option<&str>,
    db_public_host: Option<&str>,
    cf_dashboard_host: Option<&str>,
) -> bool {
    if host == "homebody.cloud" || host == "www.homebody.cloud" {
        return true;
    }
    [
        configured_origin_host,
        connect_url_host,
        db_public_host,
        cf_dashboard_host,
    ]
    .into_iter()
    .flatten()
    .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

fn should_reject_unrouted_host_inner(
    host: &str,
    is_relay: bool,
    configured_origin_host: Option<&str>,
    connect_url_host: Option<&str>,
    db_public_host: Option<&str>,
    cf_dashboard_host: Option<&str>,
    self_host_connect: Option<&(String, String)>,
) -> bool {
    if is_ip_host(host) {
        return false;
    }
    if is_relay {
        return !is_control_plane_host(
            host,
            configured_origin_host,
            connect_url_host,
            db_public_host,
            cf_dashboard_host,
        );
    }
    if let Some((dash_host, zone)) = self_host_connect {
        let suffix = format!(".{zone}");
        if host.ends_with(&suffix) && !host.eq_ignore_ascii_case(dash_host) {
            return true;
        }
    }
    false
}

fn should_reject_unrouted_host(host: &str) -> bool {
    let is_relay = crate::infra::connect::is_relay_enabled();
    let configured_origin_host = crate::infra::origin::configured()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let connect_url_host = std::env::var("HOMEBODY_CONNECT_URL")
        .ok()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let db_public_host = crate::infra::capabilities::db_public_server_url()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let cf_dashboard_host = CONFIGURED_DASHBOARD_HOST
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let self_host_connect = SELF_HOST_CONNECT_IDENTITY
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    should_reject_unrouted_host_inner(
        host,
        is_relay,
        configured_origin_host.as_deref(),
        connect_url_host.as_deref(),
        db_public_host.as_deref(),
        cf_dashboard_host.as_deref(),
        self_host_connect.as_ref(),
    )
}

fn is_protected_dashboard_host_inner(
    host: &str,
    is_relay: bool,
    configured_origin_host: Option<&str>,
    connect_url_host: Option<&str>,
    db_public_host: Option<&str>,
    cf_dashboard_host: Option<&str>,
    self_host_connect: Option<&(String, String)>,
) -> bool {
    if is_ip_host(host) {
        return true;
    }
    if is_relay
        && is_control_plane_host(
            host,
            configured_origin_host,
            connect_url_host,
            db_public_host,
            cf_dashboard_host,
        )
    {
        return true;
    }
    if [
        configured_origin_host,
        cf_dashboard_host,
        self_host_connect.map(|(dash, _)| dash.as_str()),
    ]
    .into_iter()
    .flatten()
    .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        return true;
    }
    false
}

fn is_protected_dashboard_host(host: &str) -> bool {
    let is_relay = crate::infra::connect::is_relay_enabled();
    let configured_origin_host = crate::infra::origin::configured()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let connect_url_host = std::env::var("HOMEBODY_CONNECT_URL")
        .ok()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let db_public_host = crate::infra::capabilities::db_public_server_url()
        .as_deref()
        .and_then(cloudflare::hostname_from_url);
    let cf_dashboard_host = CONFIGURED_DASHBOARD_HOST
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let self_host_connect = SELF_HOST_CONNECT_IDENTITY
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    is_protected_dashboard_host_inner(
        host,
        is_relay,
        configured_origin_host.as_deref(),
        connect_url_host.as_deref(),
        db_public_host.as_deref(),
        cf_dashboard_host.as_deref(),
        self_host_connect.as_ref(),
    )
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
    // Precedence: exact local route -> exact Edge Tunnel route -> wildcard local route -> catch-all `*`.
    // Wildcard and catch-all routes never shadow raw IPs or this server's own dashboard hostname.
    let target = if let Some(exact) = lookup_exact_target(&host) {
        exact
    } else if let Some(edge_targets) = crate::infra::edge_tunnel::lookup_route(&host) {
        if has_valid_loop_guard(request.headers()) {
            return (
                StatusCode::LOOP_DETECTED,
                "Proxy loop detected for this service domain.",
            )
                .into_response();
        }
        return Box::pin(crate::infra::edge_tunnel::proxy_edge_request(
            request,
            host,
            edge_targets,
            LOOP_GUARD_HEADER,
            &LOOP_GUARD_TOKEN,
        ))
        .await;
    } else if !is_protected_dashboard_host(&host)
        && let Some(fallback) = lookup_wildcard_target(&host).or_else(lookup_catch_all_target)
    {
        fallback
    } else {
        if should_reject_unrouted_host(&host) {
            let accept = request
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok());
            return branded_404_unrouted_response(&host, accept);
        }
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
    let incoming_ext_hops = request
        .headers()
        .get(EXTERNAL_HOP_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    if incoming_ext_hops >= MAX_EXTERNAL_LB_HOPS {
        return (
            StatusCode::LOOP_DETECTED,
            "Load balancer hop limit exceeded for this domain.",
        )
            .into_response();
    }

    forward_request(request, host, target, incoming_ext_hops).await
}

fn sanitize_cookie_for_external(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(';')
        .map(str::trim)
        .filter(|pair| {
            let lower = pair.to_ascii_lowercase();
            !lower.is_empty()
                && !lower.starts_with(STICKY_COOKIE_PREFIX)
                && !lower.starts_with("auth_token=")
                && !lower.starts_with("csrf_token=")
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("; "))
}

fn is_forbidden_external_set_cookie(raw: &str, lb_host: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with(STICKY_COOKIE_PREFIX)
        || lower.starts_with("auth_token=")
        || lower.starts_with("csrf_token=")
    {
        return true;
    }
    for attr in lower.split(';').skip(1) {
        let a = attr.trim();
        if let Some(dom) = a.strip_prefix("domain=") {
            let d = dom.trim().trim_start_matches('.');
            if !d.is_empty() && !d.eq_ignore_ascii_case(lb_host) {
                return true;
            }
        }
    }
    false
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade_conn = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    let has_ws = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    has_upgrade_conn && has_ws
}

struct WebSocketForwardCtx<'a> {
    parts: axum::http::request::Parts,
    incoming_upgrade: hyper::upgrade::OnUpgrade,
    host: String,
    target: Arc<ProxyTarget>,
    candidates: Vec<ProxyBackend>,
    accept_header: Option<&'a str>,
    client_ip: Option<std::net::IpAddr>,
    forwarded_proto: &'a str,
    forwarded_for: Option<&'a str>,
    started: Instant,
}

async fn forward_websocket_upgrade(ctx: WebSocketForwardCtx<'_>) -> Response {
    let WebSocketForwardCtx {
        parts,
        incoming_upgrade,
        host,
        target,
        candidates,
        accept_header,
        client_ip,
        forwarded_proto,
        forwarded_for,
        started,
    } = ctx;
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_uri: Uri = match path_and_query.parse() {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid request URI.").into_response(),
    };

    let mut nominated: Vec<String> = Vec::new();
    for val in parts.headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() && t != "upgrade" && !nominated.contains(&t) {
                    nominated.push(t);
                }
            }
        }
    }

    for backend in &candidates {
        if backend.upstream_url.starts_with("https://") {
            continue;
        }
        let Ok(parsed) = url::Url::parse(&backend.upstream_url) else {
            continue;
        };
        let Some(up_host) = parsed.host_str() else {
            continue;
        };
        let Some(up_port) = parsed.port_or_known_default() else {
            continue;
        };

        let conn_guard = acquire_connection_guard(&backend.upstream_url);
        let stream = match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect((up_host, up_port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                let latency_ms = started.elapsed().as_millis() as u64;
                record_upstream_probe_result(
                    &backend.upstream_url,
                    false,
                    None,
                    Some(latency_ms),
                    target.unhealthy_threshold,
                );
                continue;
            }
        };
        let _ = stream.set_nodelay(true);

        let Ok(Ok((mut sender, conn))) = tokio::time::timeout(
            Duration::from_secs(5),
            hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(stream)),
        )
        .await
        else {
            let latency_ms = started.elapsed().as_millis() as u64;
            record_upstream_probe_result(
                &backend.upstream_url,
                false,
                None,
                Some(latency_ms),
                target.unhealthy_threshold,
            );
            continue;
        };

        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        let mut req_builder = hyper::Request::builder()
            .method(parts.method.clone())
            .uri(upstream_uri.clone());
        if let Some(out_headers) = req_builder.headers_mut() {
            for (name, value) in &parts.headers {
                let lower = name.as_str().to_ascii_lowercase();
                if (is_hop_by_hop(name) && name != header::CONNECTION && name != header::UPGRADE)
                    || nominated.iter().any(|n| n == &lower)
                    || name == header::HOST
                    || lower == LOOP_GUARD_HEADER
                    || lower == EXTERNAL_HOP_HEADER
                    || lower == "x-forwarded-host"
                    || lower == "x-forwarded-proto"
                    || lower == "x-forwarded-for"
                    || lower == "x-real-ip"
                    || lower == "x-homebody-tls-ask-secret"
                {
                    continue;
                }
                out_headers.append(name.clone(), value.clone());
            }
            out_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            out_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(h_val) = HeaderValue::from_str(&host) {
                out_headers.insert(header::HOST, h_val.clone());
                out_headers.insert(HeaderName::from_static("x-forwarded-host"), h_val);
            }
            if let Ok(proto_val) = HeaderValue::from_str(forwarded_proto) {
                out_headers.insert(HeaderName::from_static("x-forwarded-proto"), proto_val);
            }
            if let Ok(guard_val) = HeaderValue::from_str(LOOP_GUARD_TOKEN.as_str()) {
                out_headers.insert(HeaderName::from_static(LOOP_GUARD_HEADER), guard_val);
            }
            if let Some(ip) = client_ip
                && let Ok(ip_val) = HeaderValue::from_str(&ip.to_string())
            {
                out_headers.insert(HeaderName::from_static("x-real-ip"), ip_val);
            }
            if let Some(xff) = forwarded_for
                && let Ok(xff_val) = HeaderValue::from_str(xff)
            {
                out_headers.insert(HeaderName::from_static("x-forwarded-for"), xff_val);
            }
        }

        let out_req = match req_builder.body(Body::empty()) {
            Ok(r) => r,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to construct upstream WebSocket request.",
                )
                    .into_response();
            }
        };

        let upstream_resp =
            match tokio::time::timeout(Duration::from_secs(15), sender.send_request(out_req)).await
            {
                Ok(Ok(r)) => r,
                _ => {
                    let latency_ms = started.elapsed().as_millis() as u64;
                    record_upstream_probe_result(
                        &backend.upstream_url,
                        false,
                        None,
                        Some(latency_ms),
                        target.unhealthy_threshold,
                    );
                    continue;
                }
            };

        let status = upstream_resp.status();
        let status_u16 = status.as_u16();
        let latency_ms = started.elapsed().as_millis() as u64;
        record_upstream_probe_result(
            &backend.upstream_url,
            status_u16 < 502,
            Some(status_u16),
            Some(latency_ms),
            target.unhealthy_threshold,
        );
        if target.telemetry_enabled {
            project_metrics::record_user_request(
                target.project_id,
                target.environment_id,
                target.service_id,
                status_u16,
                latency_ms,
            );
        }

        if status == StatusCode::SWITCHING_PROTOCOLS {
            let mut resp_builder = Response::builder().status(status);
            if let Some(out_headers) = resp_builder.headers_mut() {
                for (name, value) in upstream_resp.headers() {
                    out_headers.append(name.clone(), value.clone());
                }
            }
            let upstream_upgrade = hyper::upgrade::on(upstream_resp);
            tokio::spawn(async move {
                let _hold_guard = conn_guard;
                if let (Ok(client_io), Ok(upstream_io)) =
                    tokio::join!(incoming_upgrade, upstream_upgrade)
                {
                    let mut c = TokioIo::new(client_io);
                    let mut u = TokioIo::new(upstream_io);
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                }
            });
            return resp_builder
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
        }

        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let mut resp_builder = Response::builder().status(resp_parts.status);
        if let Some(out_headers) = resp_builder.headers_mut() {
            for (name, value) in &resp_parts.headers {
                if is_hop_by_hop(name) {
                    continue;
                }
                out_headers.append(name.clone(), value.clone());
            }
        }
        return resp_builder
            .body(Body::new(resp_body))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    if target.telemetry_enabled {
        project_metrics::record_user_request(
            target.project_id,
            target.environment_id,
            target.service_id,
            StatusCode::BAD_GATEWAY.as_u16(),
            latency_ms,
        );
    }
    branded_502_response(&host, accept_header)
}

async fn forward_request(
    mut request: Request,
    host: String,
    target: Arc<ProxyTarget>,
    incoming_ext_hops: u8,
) -> Response {
    let started = Instant::now();
    let incoming_ws_upgrade =
        is_websocket_upgrade(request.headers()).then(|| hyper::upgrade::on(&mut request));
    let (parts, body) = request.into_parts();

    let accept_header = parts
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let req_method = match reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let req_path = parts.uri.path();

    let peer_ip = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    let peer_is_trusted_proxy =
        peer_ip.is_some_and(crate::infra::api::extract::real_ip::is_trusted_proxy_peer);
    let client_ip = peer_ip
        .map(|ip| crate::infra::api::extract::real_ip::resolve_client_ip(ip, &parts.headers));

    let sticky_token = if target.sticky_sessions {
        extract_sticky_cookie(&parts.headers)
    } else {
        None
    };

    let mut candidates = if let Some(rule) = match_rule(&target.rules, req_path) {
        select_backend_candidates(rule, target.algorithm, sticky_token.as_deref(), client_ip)
    } else if target.is_load_balancer {
        return (
            StatusCode::NOT_FOUND,
            "No load balancer route matched this path.",
        )
            .into_response();
    } else {
        vec![ProxyBackend {
            service_id: target.service_id,
            upstream_url: target.upstream_url.clone(),
            weight: 100,
            is_backup: false,
            label: String::new(),
            region: String::new(),
        }]
    };

    if candidates.is_empty() {
        return branded_502_response(&host, accept_header.as_deref());
    }

    // Transparently wake serverless containers that have scaled to zero.
    let primary_sid = candidates[0].service_id;
    if primary_sid > 0 {
        if is_service_sleeping(primary_sid) {
            if let Some(db) = PROXY_DB.get() {
                match wake_service(db, primary_sid).await {
                    Ok(Some(fresh_upstream)) => {
                        candidates[0].upstream_url = fresh_upstream;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(
                            service_id = primary_sid,
                            host = %host,
                            error = %err,
                            "failed to wake sleeping serverless service"
                        );
                        return branded_waking_response(&host, accept_header.as_deref());
                    }
                }
            }
        } else {
            let needs_stamp = LAST_ACTIVITY
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&primary_sid)
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
            if needs_stamp {
                LAST_ACTIVITY
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(primary_sid, Instant::now());
            }
        }
    }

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
    let is_idempotent_method = matches!(
        req_method,
        reqwest::Method::GET
            | reqwest::Method::HEAD
            | reqwest::Method::OPTIONS
            | reqwest::Method::DELETE
    );
    let can_buffer_for_retry = !is_chunked
        && match content_len {
            Some(len) => len <= MAX_RETRY_BUFFER_BYTES,
            None => !body_bearing_method,
        };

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

    if let Some(incoming_upgrade) = incoming_ws_upgrade {
        return forward_websocket_upgrade(WebSocketForwardCtx {
            parts,
            incoming_upgrade,
            host,
            target,
            candidates,
            accept_header: accept_header.as_deref(),
            client_ip,
            forwarded_proto: &forwarded_proto,
            forwarded_for: forwarded_for.as_deref(),
            started,
        })
        .await;
    }

    let build_base_request = |upstream_base: &str, force_close: bool| {
        let is_external = upstream_base.starts_with("https://");
        let upstream_uri = format!("{upstream_base}{path_and_query}");
        let client = if is_external {
            &*EXTERNAL_PROXY_CLIENT
        } else {
            &*PROXY_CLIENT
        };
        let mut req_builder = client.request(req_method.clone(), &upstream_uri);
        for (name, value) in &parts.headers {
            let lower = name.as_str().to_ascii_lowercase();
            if is_nominated_hop_by_hop(name, &req_nominated_hop)
                || name == header::HOST
                || lower == LOOP_GUARD_HEADER
                || lower == EXTERNAL_HOP_HEADER
                || lower == "x-forwarded-host"
                || lower == "x-forwarded-proto"
                || lower == "x-forwarded-for"
                || lower == "x-real-ip"
                || lower == "x-homebody-tls-ask-secret"
                || (can_buffer_for_retry && name == header::CONTENT_LENGTH)
            {
                continue;
            }
            if is_external {
                if lower.starts_with("cf-access-") {
                    continue;
                }
                if name == header::COOKIE {
                    if let Ok(raw_cookie) = value.to_str()
                        && let Some(clean_cookie) = sanitize_cookie_for_external(raw_cookie)
                    {
                        req_builder = req_builder.header(header::COOKIE, clean_cookie);
                    }
                    continue;
                }
            }
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        if is_external {
            if let Ok(parsed) = url::Url::parse(upstream_base)
                && let Some(ext_host) = parsed.host_str()
            {
                let host_header = match parsed.port() {
                    Some(p) => format!("{ext_host}:{p}"),
                    None => ext_host.to_string(),
                };
                req_builder = req_builder.header(header::HOST, host_header);
            }
            req_builder = req_builder.header(
                EXTERNAL_HOP_HEADER,
                incoming_ext_hops.saturating_add(1).to_string(),
            );
        } else {
            req_builder = req_builder
                .header(header::HOST, &host)
                .header(LOOP_GUARD_HEADER, LOOP_GUARD_TOKEN.as_str());
        }
        req_builder = req_builder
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

    let mut chosen_backend = candidates[0].clone();
    let upstream_resp = if can_buffer_for_retry {
        let body_bytes = match axum::body::to_bytes(body, MAX_RETRY_BUFFER_BYTES).await {
            Ok(b) => b,
            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        };

        let send_buffered = |upstream_base: &str, force_close: bool| {
            let mut rb = build_base_request(upstream_base, force_close);
            if !body_bytes.is_empty() {
                rb = rb.body(body_bytes.clone());
            }
            rb.send()
        };

        let max_attempts = if candidates.len() > 1 {
            candidates.len().min(3)
        } else {
            2
        };
        let mut final_resp: Option<reqwest::Response> = None;
        let mut last_err: Option<reqwest::Error> = None;

        for attempt in 0..max_attempts {
            let mut cand = if attempt < candidates.len() {
                candidates[attempt].clone()
            } else {
                candidates[0].clone()
            };

            if attempt > 0
                && cand.service_id > 0
                && is_service_sleeping(cand.service_id)
                && let Some(db) = PROXY_DB.get()
                && let Ok(Some(fresh)) = wake_service(db, cand.service_id).await
            {
                cand.upstream_url = fresh;
            }

            chosen_backend = cand;
            let force_close = attempt > 0;
            let res = {
                let _conn_guard = acquire_connection_guard(&chosen_backend.upstream_url);
                send_buffered(&chosen_backend.upstream_url, force_close).await
            };
            match res {
                Ok(r) => {
                    let code = r.status().as_u16();
                    if is_idempotent_method
                        && matches!(code, 502 | 503)
                        && attempt + 1 < candidates.len()
                    {
                        record_upstream_probe_result(
                            &chosen_backend.upstream_url,
                            false,
                            Some(code),
                            Some(started.elapsed().as_millis() as u64),
                            target.unhealthy_threshold,
                        );
                        continue;
                    }
                    final_resp = Some(r);
                    break;
                }
                Err(err) => {
                    let ms = started.elapsed().as_millis() as u64;
                    record_upstream_probe_result(
                        &chosen_backend.upstream_url,
                        false,
                        None,
                        Some(ms),
                        target.unhealthy_threshold,
                    );
                    // Only fail over across backends for non-idempotent writes
                    // when the failure was a pure connect error (request never sent).
                    let can_retry_err = if is_idempotent_method {
                        err.is_connect() || err.is_request() || err.is_body()
                    } else {
                        err.is_connect()
                    };
                    if attempt == 0 && node::is_container_mode() && chosen_backend.service_id > 0 {
                        let net = SERVICE_NETWORKS
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&chosen_backend.service_id)
                            .cloned();
                        if let Some(network) = net {
                            crate::infra::docker::attach_self_to_network(&network).await;
                        }
                    }
                    last_err = Some(err);
                    if !can_retry_err || attempt + 1 >= max_attempts {
                        break;
                    }
                    if candidates.len() == 1 {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                }
            }
        }

        match final_resp {
            Some(r) => r,
            None => {
                let latency_ms = started.elapsed().as_millis() as u64;
                if target.telemetry_enabled {
                    project_metrics::record_user_request(
                        target.project_id,
                        target.environment_id,
                        target.service_id,
                        StatusCode::BAD_GATEWAY.as_u16(),
                        latency_ms,
                    );
                }
                if let Some(err) = last_err {
                    warn!(
                        service_id = target.service_id,
                        host = %host,
                        error = %err.without_url(),
                        "upstream app proxy request failed"
                    );
                }
                return branded_502_response(&host, accept_header.as_deref());
            }
        }
    } else {
        // Large or chunked request body (>1 MiB): stream straight to upstream
        // without buffering multi-megabyte uploads in RAM on small hosts.
        let _conn_guard = acquire_connection_guard(&chosen_backend.upstream_url);
        let req_builder = build_base_request(&chosen_backend.upstream_url, false)
            .body(reqwest::Body::wrap_stream(body.into_data_stream()));
        match req_builder.send().await {
            Ok(r) => r,
            Err(err) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                record_upstream_probe_result(
                    &chosen_backend.upstream_url,
                    false,
                    None,
                    Some(latency_ms),
                    target.unhealthy_threshold,
                );
                if target.telemetry_enabled {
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
    let latency_ms = started.elapsed().as_millis() as u64;
    record_upstream_probe_result(
        &chosen_backend.upstream_url,
        status_u16 < 502,
        Some(status_u16),
        Some(latency_ms),
        target.unhealthy_threshold,
    );
    if target.telemetry_enabled {
        project_metrics::record_user_request(
            target.project_id,
            target.environment_id,
            target.service_id,
            status_u16,
            latency_ms,
        );
    }
    maybe_record_worm_http_mutation(WormHttpMutation {
        environment_id: target.environment_id,
        service_id: if chosen_backend.service_id > 0 {
            chosen_backend.service_id
        } else {
            target.service_id
        },
        method: req_method.as_str(),
        host: &host,
        path: req_path,
        status_code: status_u16,
        latency_ms,
        client_ip,
    });

    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY);
    let cdn_caching = is_project_cdn_caching_enabled(target.project_id);
    let resp_nominated_hop = connection_nominated_headers(upstream_resp.headers());
    let chosen_is_external = chosen_backend.upstream_url.starts_with("https://");
    let mut builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        if is_nominated_hop_by_hop(name, &resp_nominated_hop) {
            continue;
        }
        if chosen_is_external
            && name == header::SET_COOKIE
            && value
                .to_str()
                .is_ok_and(|s| is_forbidden_external_set_cookie(s, &host))
        {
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
    if target.sticky_sessions {
        let token = sticky_node_token(&chosen_backend.upstream_url);
        let secure = if forwarded_proto == "https" {
            "; Secure"
        } else {
            ""
        };
        let cookie_val = format!(
            "{STICKY_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600{secure}"
        );
        if let Ok(hval) = axum::http::HeaderValue::from_str(&cookie_val) {
            builder = builder.header(header::SET_COOKIE, hval);
        }
    }
    if !cdn_caching {
        builder = builder
            .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
            .header("cdn-cache-control", "no-store");
    }

    let stream_guard = acquire_connection_guard(&chosen_backend.upstream_url);
    let stream = futures_util::stream::unfold(
        (upstream_resp.bytes_stream(), stream_guard),
        |(mut inner, guard)| async move {
            use futures_util::StreamExt;
            inner.next().await.map(|item| (item, (inner, guard)))
        },
    );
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

fn branded_404_unrouted_html(host: &str) -> String {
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
<title>404 | Domain Not Configured | Homebody</title>
<style>{COZY_STANDALONE_CSS}</style>
</head>
<body>
<main class="wrap">
  <div class="top">
    <a class="brand" href="https://homebody.cloud" rel="noopener noreferrer">
      {COZY_COFFEE_SVG}
      <span>homebody</span>
    </a>
    <span class="pill"><span class="dot" aria-hidden="true"></span>404 &middot; not routed</span>
  </div>
  <h1>No app is routed to this domain</h1>
  <p>This domain reached Homebody, but no active service or server is currently mapped to it. If you just added a custom domain, verify its DNS records in Homebody or check where your wildcard DNS points.</p>
  <div class="host">{safe_host}</div>
  <div class="actions">
    <a class="btn btn-primary" href="">Try Again</a>
    <a class="btn btn-secondary" href="https://homebody.cloud" rel="noopener noreferrer">Open Homebody</a>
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

pub(crate) fn branded_404_unrouted_response(host: &str, accept: Option<&str>) -> Response {
    if prefers_html(accept) {
        (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            branded_404_unrouted_html(host),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (HeaderName::from_static("x-homebody-branded"), "1"),
            ],
            serde_json::json!({
                "error": "No app is routed to this domain. Check your domain and DNS settings in Homebody.",
                "status": 404,
                "host": host,
                "powered_by": "homebody"
            })
            .to_string(),
        )
            .into_response()
    }
}

pub(crate) fn branded_502_response(host: &str, accept: Option<&str>) -> Response {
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
    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return Err(AppError::Forbidden(
            "Local container wake is disabled on Cloud Compute control planes. Deploy to start on Fleet."
                .into(),
        ));
    }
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
    crate::infra::load_balancer::sync_environment_routes(db, r.environment_id).await;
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

            // Reconcile published container ports on startup and every 60s,
            // and sweep any stale fleet deploy jobs stuck >15m.
            if tick_count == 1 || tick_count.is_multiple_of(2) {
                reconcile_published_service_ports(&db).await;
                let _ =
                    crate::domain::fleet::FleetDeployJob::fail_stale_running(&db, None, 900).await;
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

    // 2. Homebody Connect tunnel (`homebody-cloudflared` for legacy tunnels;
    //    Edge Tunnel clients are supervised by `edge_tunnel::start_connect_client_supervisor`).
    let Some(connect_cfg) = connect_cfg else {
        connect_health.reset();
        return;
    };
    if connect_cfg.is_edge_tunnel() {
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
           AND s.scheduled_delete_at IS NULL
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
        let runtime_opt = (!rid.is_empty()).then_some(rid);
        let live_urls = if node::is_container_mode() {
            resolve_upstreams_for_service(db, row.id, &row.local_url).await
        } else {
            crate::infra::docker::collect_service_replica_urls(
                &live_ports_by_ref,
                &row.project_slug,
                &row.env_slug,
                &row.service_slug,
                runtime_opt,
            )
        };
        let Some(primary_live_url) = live_urls.first().cloned() else {
            continue;
        };

        let is_telemetry = telemetry_attached.contains(&row.id);
        let port_changed = !node::is_container_mode() && primary_live_url != row.local_url;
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
                new_url = %primary_live_url,
                "watchdog detected container loopback port change; syncing route"
            );
            let _ = sqlx::query!(
                "UPDATE services SET local_url = $1, updated_at = NOW() WHERE id = $2",
                primary_live_url,
                row.id,
            )
            .execute(db)
            .await;
        }

        let mut sorted_live = live_urls.clone();
        sorted_live.sort();
        let pool_drifted = urls.iter().any(|u| {
            let Some(h) = normalize_proxy_hostname(u) else {
                return false;
            };
            match lookup_exact_target(&h) {
                None => true,
                Some(existing) => {
                    let mut current: Vec<String> = existing
                        .rules
                        .first()
                        .map(|r| r.backends.iter().map(|b| b.upstream_url.clone()).collect())
                        .unwrap_or_default();
                    current.sort();
                    current != sorted_live
                }
            }
        });

        if port_changed || pool_drifted {
            for u in urls {
                register_replica_route(
                    &u,
                    row.id,
                    row.project_id,
                    row.environment_id,
                    &live_urls,
                    is_telemetry,
                );
            }
        }
    }

    // Re-sync Load Balancer plugin routes reusing the already-fetched port map.
    crate::infra::load_balancer::sync_all_routes_with_ports(db, Some(&live_ports_by_ref)).await;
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

        let html404 = branded_404_unrouted_html("bibby<script>.app");
        assert!(html404.contains("No app is routed to this domain"));
        assert!(html404.contains("bibby&lt;script&gt;.app"));
        assert!(!html404.contains("<script>"));
    }

    #[test]
    fn rejects_unrouted_hosts_on_cloud_hub_and_misrouted_connect_subdomains() {
        // Cloud Hub: control plane hosts and raw IPs fall through; everything else 404s.
        assert!(!should_reject_unrouted_host_inner(
            "homebody.cloud",
            true,
            None,
            None,
            None,
            None,
            None,
        ));
        assert!(!should_reject_unrouted_host_inner(
            "www.homebody.cloud",
            true,
            None,
            None,
            None,
            None,
            None,
        ));
        assert!(!should_reject_unrouted_host_inner(
            "cloud.example.com",
            true,
            Some("cloud.example.com"),
            None,
            None,
            None,
            None,
        ));
        assert!(!should_reject_unrouted_host_inner(
            "10.0.0.5", true, None, None, None, None, None,
        ));
        assert!(should_reject_unrouted_host_inner(
            "bibby.app",
            true,
            None,
            None,
            None,
            None,
            None,
        ));
        assert!(should_reject_unrouted_host_inner(
            "bibby.homebody.nexus",
            true,
            None,
            None,
            None,
            None,
            None,
        ));

        // Self-hosted node paired on homebody.nexus: own dashboard and arbitrary
        // custom dashboard domains pass through; other *.homebody.nexus hosts 404.
        let connect_id = (
            "digital-ocean.homebody.nexus".to_string(),
            "homebody.nexus".to_string(),
        );
        assert!(!should_reject_unrouted_host_inner(
            "digital-ocean.homebody.nexus",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
        assert!(!should_reject_unrouted_host_inner(
            "panel.myhome.org",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
        assert!(should_reject_unrouted_host_inner(
            "bibby-s18-us-east-n8.homebody.nexus",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
        assert!(should_reject_unrouted_host_inner(
            "bibby.homebody.nexus",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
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

        let mut req_xfh_public = axum::http::Request::builder()
            .uri("/path")
            .header("x-forwarded-host", "real.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        req_xfh_public
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(
                "203.0.113.9:44321".parse::<std::net::SocketAddr>().unwrap(),
            ));
        assert_eq!(extract_request_host(&req_xfh_public), ExtractedHost::None);

        let mut req_xfh_trusted = axum::http::Request::builder()
            .uri("/path")
            .header("x-forwarded-host", "real.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        req_xfh_trusted
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(
                "127.0.0.1:44321".parse::<std::net::SocketAddr>().unwrap(),
            ));
        assert_eq!(
            extract_request_host(&req_xfh_trusted),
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

    #[test]
    fn load_balancer_matches_longest_path_prefix_cleanly() {
        let mk_rule = |prefix: &str, url: &str| {
            ProxyRouteRule::new(
                prefix.to_string(),
                vec![ProxyBackend {
                    service_id: 1,
                    upstream_url: url.to_string(),
                    weight: 100,
                    is_backup: false,
                    label: prefix.to_string(),
                    region: String::new(),
                }],
            )
        };
        let rules = vec![
            mk_rule("/api/v2", "http://127.0.0.1:40002"),
            mk_rule("/api", "http://127.0.0.1:40001"),
            mk_rule("/", "http://127.0.0.1:40000"),
        ];

        assert_eq!(
            match_rule(&rules, "/api/v2/users").unwrap().path_prefix,
            "/api/v2"
        );
        assert_eq!(
            match_rule(&rules, "/api/health").unwrap().path_prefix,
            "/api"
        );
        // `/apiv2` must NOT match `/api` — only segment boundary or exact match.
        assert_eq!(match_rule(&rules, "/apiv2").unwrap().path_prefix, "/");
        assert_eq!(match_rule(&rules, "/").unwrap().path_prefix, "/");

        // Unmatched path when no `/` rule exists must return None (404), never rules[0].
        let api_only = vec![mk_rule("/api", "http://127.0.0.1:40001")];
        assert!(match_rule(&api_only, "/other").is_none());
    }

    #[test]
    fn load_balancer_supports_weighted_ip_hash_least_conn_and_failover() {
        let mk = |url: &str, weight: u32, is_backup: bool| ProxyBackend {
            service_id: 10,
            upstream_url: url.to_string(),
            weight,
            is_backup,
            label: url.to_string(),
            region: String::new(),
        };
        let u1 = "http://127.0.0.1:41001";
        let u2 = "http://127.0.0.1:41002";
        let ub = "http://127.0.0.1:41003";

        record_upstream_probe_result(u1, true, Some(200), Some(5), 2);
        record_upstream_probe_result(u2, true, Some(200), Some(5), 2);
        record_upstream_probe_result(ub, true, Some(200), Some(5), 2);

        let rule = ProxyRouteRule::new(
            "/".to_string(),
            vec![mk(u1, 9, false), mk(u2, 1, false), mk(ub, 10, true)],
        );

        let mut c1 = 0;
        let mut c2 = 0;
        let mut cb = 0;
        for _ in 0..20 {
            let picked = select_backend_candidates(&rule, LbAlgorithm::Weighted, None, None);
            match picked[0].upstream_url.as_str() {
                x if x == u1 => c1 += 1,
                x if x == u2 => c2 += 1,
                x if x == ub => cb += 1,
                _ => {}
            }
        }
        assert_eq!(c1, 18);
        assert_eq!(c2, 2);
        assert_eq!(cb, 0);

        let ip: std::net::IpAddr = "203.0.113.42".parse().unwrap();
        let first_ip = select_backend_candidates(&rule, LbAlgorithm::IpHash, None, Some(ip))[0]
            .upstream_url
            .clone();
        for _ in 0..5 {
            assert_eq!(
                select_backend_candidates(&rule, LbAlgorithm::IpHash, None, Some(ip))[0]
                    .upstream_url,
                first_ip
            );
        }

        let _busy_guard = acquire_connection_guard(u1);
        let picked_lc = select_backend_candidates(&rule, LbAlgorithm::LeastConnections, None, None);
        assert_eq!(picked_lc[0].upstream_url, u2);
        drop(_busy_guard);

        let tok_u2 = sticky_node_token(u2);
        let picked_sticky =
            select_backend_candidates(&rule, LbAlgorithm::RoundRobin, Some(&tok_u2), None);
        assert_eq!(picked_sticky[0].upstream_url, u2);

        record_upstream_probe_result(u1, false, Some(503), Some(5), 2);
        record_upstream_probe_result(u1, false, Some(503), Some(5), 2);
        record_upstream_probe_result(u2, false, Some(503), Some(5), 2);
        record_upstream_probe_result(u2, false, Some(503), Some(5), 2);
        assert!(!is_upstream_healthy(u1));
        assert!(!is_upstream_healthy(u2));
        let failover = select_backend_candidates(&rule, LbAlgorithm::RoundRobin, None, None);
        assert_eq!(failover[0].upstream_url, ub);

        // External cookie isolation checks
        assert_eq!(
            sanitize_cookie_for_external(
                "session=abc; auth_token=secret; hb_lb_node=1234; csrf_token=xyz"
            ),
            Some("session=abc".to_string())
        );
        assert!(is_forbidden_external_set_cookie(
            "auth_token=pwn; Path=/",
            "lb.example.com"
        ));
        assert!(is_forbidden_external_set_cookie(
            "foo=bar; Domain=.example.com",
            "lb.example.com"
        ));
        assert!(!is_forbidden_external_set_cookie(
            "app_session=ok; Path=/; HttpOnly",
            "lb.example.com"
        ));
    }

    #[test]
    fn supports_direct_wildcard_routes_with_exact_host_precedence() {
        assert_eq!(
            normalize_proxy_hostname("https://*.Homebody.Nexus/").as_deref(),
            Some("*.homebody.nexus")
        );
        assert_eq!(normalize_proxy_hostname("*").as_deref(), Some("*"));
        assert_eq!(normalize_proxy_hostname("https://*").as_deref(), Some("*"));
        assert_eq!(
            normalize_proxy_hostname("homebody.cloud").as_deref(),
            Some("homebody.cloud")
        );
        assert_eq!(normalize_proxy_hostname("*.com"), None);
        assert_eq!(normalize_proxy_hostname("*.*.homebody.nexus"), None);
        assert_eq!(normalize_proxy_hostname("localhost"), None);

        register_route("https://*", 700, 1, 1, "http://127.0.0.1:49100", false);
        register_route(
            "https://*.wildcard-test.homebody.test",
            701,
            1,
            1,
            "http://127.0.0.1:49101",
            false,
        );
        register_route(
            "https://exact.wildcard-test.homebody.test",
            702,
            1,
            1,
            "http://127.0.0.1:49102",
            false,
        );

        let matched_wild = lookup_target("any-app.wildcard-test.homebody.test").unwrap();
        assert_eq!(matched_wild.service_id, 701);
        assert_eq!(matched_wild.upstream_url, "http://127.0.0.1:49101");

        let matched_exact = lookup_target("exact.wildcard-test.homebody.test").unwrap();
        assert_eq!(matched_exact.service_id, 702);
        assert_eq!(matched_exact.upstream_url, "http://127.0.0.1:49102");

        // Unmatched external hosts fall back to catch-all `*`.
        let matched_catch_all = lookup_target("bibby.app").unwrap();
        assert_eq!(matched_catch_all.service_id, 700);
        assert_eq!(matched_catch_all.upstream_url, "http://127.0.0.1:49100");

        // Raw IPs and the host's own dashboard hostname are never shadowed by `*` or `*.zone`.
        assert!(lookup_target("10.0.0.5").is_none());
        let connect_id = (
            "digital-ocean.homebody.nexus".to_string(),
            "homebody.nexus".to_string(),
        );
        assert!(is_protected_dashboard_host_inner(
            "digital-ocean.homebody.nexus",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
        assert!(!is_protected_dashboard_host_inner(
            "bibby.app",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));
        assert!(!is_protected_dashboard_host_inner(
            "bibby.homebody.nexus",
            false,
            None,
            None,
            None,
            None,
            Some(&connect_id),
        ));

        remove_route("https://*");
        // Without catch-all `*`, apex does not match `*.wildcard-test.homebody.test`.
        assert!(lookup_target("wildcard-test.homebody.test").is_none());

        remove_route("https://*.wildcard-test.homebody.test");
        remove_route("https://exact.wildcard-test.homebody.test");
        assert!(lookup_target("any-app.wildcard-test.homebody.test").is_none());
        assert!(lookup_target("bibby.app").is_none());
    }

    #[tokio::test]
    async fn proxies_websocket_upgrades_bidirectionally_with_auth_headers() {
        use axum::extract::ws::{Message as WsMsg, WebSocketUpgrade};
        use axum::routing::get;
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as TungMsg;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        // 1. Upstream WebSocket app that verifies Authorization + X-Forwarded-Host and echoes frames.
        let upstream_app = axum::Router::new().route(
            "/ws/tunnel",
            get(|headers: HeaderMap, ws: WebSocketUpgrade| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let xf_host = headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                ws.on_upgrade(move |mut socket| async move {
                    while let Some(Ok(WsMsg::Text(txt))) = socket.recv().await {
                        let reply = format!("{auth}|{xf_host}|{txt}");
                        if socket.send(WsMsg::Text(reply.into())).await.is_err() {
                            break;
                        }
                    }
                })
            }),
        );
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let _ = axum::serve(up_listener, upstream_app).await;
        });

        // 2. Front-door Axum server with `app_proxy::middleware`.
        let test_host = "ws-proxy-test.homebody.test";
        register_route(
            &format!("https://{test_host}"),
            901,
            1,
            1,
            &format!("http://127.0.0.1:{}", up_addr.port()),
            false,
        );
        let proxy_app = axum::Router::new()
            .route("/", get(|| async { "fallback" }))
            .layer(axum::middleware::from_fn(middleware));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        // 3. Connect a real WebSocket client through `app_proxy::middleware`.
        let mut req = format!("ws://{proxy_addr}/ws/tunnel")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert(header::HOST, HeaderValue::from_static(test_host));
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer hb_test_ws"),
        );

        let (mut ws_client, resp) = tokio_tungstenite::connect_async(req)
            .await
            .expect("WebSocket upgrade through app_proxy should succeed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        ws_client
            .send(TungMsg::Text("hello-ws".into()))
            .await
            .unwrap();
        let echoed = ws_client.next().await.unwrap().unwrap();
        assert_eq!(
            echoed,
            TungMsg::Text(format!("Bearer hb_test_ws|{test_host}|hello-ws").into())
        );

        let _ = ws_client.close(None).await;
        remove_route(&format!("https://{test_host}"));
        proxy_task.abort();
        up_task.abort();
    }
}
