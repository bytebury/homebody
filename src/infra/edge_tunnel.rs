//! Homebody Edge Tunnel (`*.homebody.nexus`): zero-DNS-limit, zero-Cloudflare-Tunnel
//! reverse HTTP/WebSocket tunnel multiplexer.
//!
//! Architecture:
//! - A single wildcard DNS record (`*.homebody.nexus` -> Homebody Edge origin,
//!   proxied by Cloudflare for free wildcard TLS & DDoS protection) serves
//!   unlimited Cloud Compute services and self-hosted Homebody Connect nodes
//!   with zero per-app Cloudflare DNS records and zero per-node Cloudflare Tunnels.
//! - Each remote Fleet compute node (`TunnelKey::Fleet(id)`) and each self-hosted
//!   Connect server (`TunnelKey::Connect(id)`) opens one persistent outbound WSS
//!   connection to `/api/fleet/agent/tunnel` or `/api/connect/node/tunnel`
//!   authenticated with its existing SHA-256 hashed Bearer token.
//! - Concurrent HTTP/1.1, SSE, and WebSocket streams are multiplexed over that
//!   single connection via `yamux`. Every stream starts with a 4-byte binary
//!   header (`b"HB"` + big-endian `u16` loopback port), and the remote agent
//!   strictly dials `127.0.0.1:<port>` (SSRF-proof by construction).

use crate::prelude::*;
use axum::body::Body;
use axum::extract::Request;
use axum::extract::ws::{Message as AxumWsMessage, WebSocket as AxumWebSocket};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use futures_util::io::{AsyncRead as FuturesAsyncRead, AsyncWrite as FuturesAsyncWrite};
use futures_util::{Sink, Stream};
use hyper_util::rt::TokioIo;
use sqlx::PgPool;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Sentinel stored in `homebody_connect_client.tunnel_token_encrypted` and
/// returned by the Connect relay when a node uses the built-in Edge Tunnel
/// instead of a legacy `cloudflared` sidecar.
pub const EDGE_TUNNEL_TOKEN_SENTINEL: &str = "edge";

const STREAM_HEADER_MAGIC: [u8; 2] = *b"HB";
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_STREAMS_PER_TUNNEL: usize = 512;
const MAX_TUNNEL_RECEIVE_WINDOW_BYTES: usize = 128 * 1024 * 1024;
const WS_WRITE_CHUNK_MAX: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelKey {
    Fleet(PrimaryKey),
    Connect(PrimaryKey),
}

impl TunnelKey {
    pub fn label(self) -> String {
        match self {
            Self::Fleet(id) => format!("fleet-{id}"),
            Self::Connect(id) => format!("connect-{id}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRouteTarget {
    pub tunnel: TunnelKey,
    pub local_port: u16,
    pub service_id: Option<PrimaryKey>,
}

type StreamOpenReq = oneshot::Sender<std::result::Result<yamux::Stream, yamux::ConnectionError>>;

struct ActiveTunnel {
    conn_id: u64,
    open_tx: mpsc::Sender<StreamOpenReq>,
    connected_at: Instant,
}

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
static RR_COUNTER: AtomicUsize = AtomicUsize::new(0);
static CONNECT_CLIENT_CONNECTED: AtomicBool = AtomicBool::new(false);

static ACTIVE_TUNNELS: LazyLock<RwLock<HashMap<TunnelKey, ActiveTunnel>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

static EDGE_ROUTES: LazyLock<RwLock<HashMap<String, Vec<EdgeRouteTarget>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn is_edge_tunnel_id(tunnel_id: &str) -> bool {
    let t = tunnel_id.trim();
    t.starts_with("edge-") || t.eq_ignore_ascii_case("edge")
}

pub fn is_edge_tunnel_token(token: &str) -> bool {
    token
        .trim()
        .eq_ignore_ascii_case(EDGE_TUNNEL_TOKEN_SENTINEL)
}

/// Returns true when this Homebody hub should provision new Fleet & Connect
/// routes over the built-in wildcard Edge Tunnel (zero per-app DNS records,
/// zero Cloudflare Tunnels). Disable explicitly with `HOMEBODY_EDGE_TUNNEL=0`.
pub fn is_edge_hub_enabled() -> bool {
    match std::env::var("HOMEBODY_EDGE_TUNNEL") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

/// Optional shared DNS-only edge CNAME target for free unlimited On-Demand
/// Let's Encrypt custom domains (e.g. `HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME=edge.homebody.nexus`).
/// When set, Homebody Cloud skips Cloudflare for SaaS (avoiding the 100-domain
/// paid cap), requires per-service `_homebody-verify` TXT ownership proofs, and
/// delegates automatic TLS issuance to the edge Caddy/ACME reverse proxy via
/// `/api/edge/tls-ask`.
pub fn custom_domain_edge_cname() -> Option<String> {
    let raw = std::env::var("HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME").ok()?;
    let cleaned = normalize_domain(&raw);
    if cleaned.is_empty() || !crate::infra::cloudflare::is_valid_dns_name(&cleaned) {
        return None;
    }
    Some(cleaned)
}

fn is_tls_domain_candidate(
    host: &str,
    edge_cname: Option<&str>,
    configured_origin_host: Option<&str>,
) -> bool {
    if host.is_empty()
        || host.starts_with("*.")
        || host.parse::<std::net::IpAddr>().is_ok()
        || !crate::infra::cloudflare::is_valid_dns_name(host)
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "homebody.cloud"
        || host == "www.homebody.cloud"
    {
        return false;
    }
    if edge_cname.is_some_and(|c| host.eq_ignore_ascii_case(c)) {
        return false;
    }
    if configured_origin_host.is_some_and(|o| host.eq_ignore_ascii_case(o)) {
        return false;
    }
    true
}

/// Returns `true` when `raw_domain` is an actively routed or verified custom
/// domain that the edge TLS terminator (e.g. Caddy On-Demand TLS) is permitted
/// to issue a Let's Encrypt certificate for.
pub async fn is_tls_allowed_domain(db: &PgPool, raw_domain: &str) -> bool {
    let host = normalize_hostname(raw_domain);
    let edge_cname = custom_domain_edge_cname();
    let configured_origin = crate::infra::origin::configured()
        .as_deref()
        .and_then(crate::infra::cloudflare::hostname_from_url);
    if !is_tls_domain_candidate(&host, edge_cname.as_deref(), configured_origin.as_deref()) {
        return false;
    }
    if lookup_route(&host).is_some() {
        return true;
    }
    sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1
              FROM service_domains
             WHERE LOWER(hostname) = $1
               AND provider IN ('fleet_custom', 'connect_custom', 'edge', 'fleet_named', 'fleet')
               AND verification_status IN ('verifying_ssl', 'active')
        ) AS "exists!"
        "#,
        host,
    )
    .fetch_one(db)
    .await
    .unwrap_or(false)
}

/// Resolves the wildcard domain used for Edge Tunnel subdomains
/// (`HOMEBODY_EDGE_DOMAIN` -> `HOMEBODY_CONNECT_DOMAIN` -> BYO Cloudflare
/// default zone -> `homebody.nexus`).
pub async fn edge_domain(db: &PgPool) -> String {
    if let Ok(raw) = std::env::var("HOMEBODY_EDGE_DOMAIN") {
        let cleaned = normalize_domain(&raw);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if let Ok(raw) = std::env::var("HOMEBODY_CONNECT_DOMAIN") {
        let cleaned = normalize_domain(&raw);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if let Ok(Some(cf)) = crate::infra::cloudflare::load_config(db).await {
        let cleaned = normalize_domain(&cf.default_zone_name);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    crate::infra::connect::DEFAULT_CONNECT_DOMAIN.to_string()
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase()
}

pub fn normalize_hostname(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_part = without_scheme.split('/').next().unwrap_or("");
    let no_port = if host_part.starts_with('[') {
        host_part
    } else {
        host_part.split(':').next().unwrap_or("")
    };
    no_port.trim_end_matches('.').to_string()
}

/// Strictly parses a loopback HTTP URL (`http://127.0.0.1:<port>` or
/// `http://localhost:<port>`) and returns its port. Rejects all non-loopback
/// targets so remote agents can never be instructed to dial LAN/metadata IPs.
pub fn parse_loopback_port(target: &str) -> Option<u16> {
    let parsed = url::Url::parse(target.trim()).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    let host = parsed.host_str()?;
    if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
        return None;
    }
    let port = parsed.port()?;
    (port > 0).then_some(port)
}

static CONNECT_CLIENT_WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

pub fn is_connect_client_connected() -> bool {
    CONNECT_CLIENT_CONNECTED.load(Ordering::Acquire)
}

/// Wakes the Connect Edge Tunnel supervisor immediately after pairing or
/// clicking Restart Tunnel instead of waiting for the next poll interval.
pub fn notify_connect_client_supervisor() {
    CONNECT_CLIENT_WAKE.notify_one();
}

pub fn is_tunnel_connected(key: TunnelKey) -> bool {
    ACTIVE_TUNNELS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&key)
}

pub fn tunnel_uptime_secs(key: TunnelKey) -> Option<u64> {
    ACTIVE_TUNNELS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .map(|t| t.connected_at.elapsed().as_secs())
}

pub fn active_tunnel_counts() -> (usize, usize) {
    let map = ACTIVE_TUNNELS.read().unwrap_or_else(|e| e.into_inner());
    let mut fleet = 0usize;
    let mut connect = 0usize;
    for k in map.keys() {
        match k {
            TunnelKey::Fleet(_) => fleet += 1,
            TunnelKey::Connect(_) => connect += 1,
        }
    }
    (fleet, connect)
}

pub fn close_tunnel(key: TunnelKey) {
    let mut map = ACTIVE_TUNNELS.write().unwrap_or_else(|e| e.into_inner());
    map.remove(&key);
}

pub fn set_route(hostname: &str, targets: Vec<EdgeRouteTarget>) {
    let host = normalize_hostname(hostname);
    if host.is_empty() {
        return;
    }
    let mut map = EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner());
    if targets.is_empty() {
        map.remove(&host);
    } else {
        map.insert(host, targets);
    }
}

pub fn set_route_target(hostname: &str, target: EdgeRouteTarget) {
    let host = normalize_hostname(hostname);
    if host.is_empty() || target.local_port == 0 {
        return;
    }
    let mut map = EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.insert(host, vec![target]);
}

pub fn upsert_route_target(hostname: &str, target: EdgeRouteTarget) {
    let host = normalize_hostname(hostname);
    if host.is_empty() || target.local_port == 0 {
        return;
    }
    let mut map = EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(host).or_default();
    if let Some(existing) = entry.iter_mut().find(|t| t.tunnel == target.tunnel) {
        *existing = target;
    } else {
        entry.push(target);
    }
}

pub fn remove_route(hostname: &str) {
    let host = normalize_hostname(hostname);
    if host.is_empty() {
        return;
    }
    EDGE_ROUTES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&host);
}

pub fn remove_route_for_tunnel(hostname: &str, tunnel: TunnelKey) {
    let host = normalize_hostname(hostname);
    if host.is_empty() {
        return;
    }
    let mut map = EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner());
    if let Some(list) = map.get_mut(&host) {
        list.retain(|t| t.tunnel != tunnel);
        if list.is_empty() {
            map.remove(&host);
        }
    }
}

pub fn remove_all_routes_for_tunnel(tunnel: TunnelKey) {
    let mut map = EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, list| {
        list.retain(|t| t.tunnel != tunnel);
        !list.is_empty()
    });
}

pub fn lookup_route(hostname: &str) -> Option<Vec<EdgeRouteTarget>> {
    let host = normalize_hostname(hostname);
    if host.is_empty() {
        return None;
    }
    EDGE_ROUTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&host)
        .filter(|list| !list.is_empty())
        .cloned()
}

/// Syncs all routes belonging to a single Connect node into `EDGE_ROUTES`
/// without disturbing routes belonging to other nodes (or active Fleet failover).
pub fn sync_connect_node_routes(
    node_id: PrimaryKey,
    dashboard_hostname: &str,
    local_port: i32,
    routes: &[crate::infra::connect::NodeRoute],
) {
    let tunnel = TunnelKey::Connect(node_id);
    remove_all_routes_for_tunnel(tunnel);
    if let Ok(port) = u16::try_from(local_port)
        && port > 0
        && !dashboard_hostname.trim().is_empty()
    {
        upsert_route_target(
            dashboard_hostname,
            EdgeRouteTarget {
                tunnel,
                local_port: port,
                service_id: None,
            },
        );
    }
    for r in routes {
        if let Some(port) = parse_loopback_port(&r.local_target) {
            upsert_route_target(
                &r.hostname,
                EdgeRouteTarget {
                    tunnel,
                    local_port: port,
                    service_id: None,
                },
            );
        }
    }
}

/// Hydrates `EDGE_ROUTES` from Postgres at startup so every Cloud Compute Fleet
/// route and self-hosted Connect route is immediately routable as soon as its
/// node reconnects.
pub async fn hydrate_routes_from_db(db: &PgPool) {
    let mut hydrated: HashMap<String, Vec<EdgeRouteTarget>> = HashMap::new();

    // 1. Self-hosted Connect nodes (dashboard + published app routes).
    if let Ok(connect_rows) = sqlx::query!(
        r#"
        SELECT id, dashboard_hostname, routes_json, local_port, failover_state
          FROM connect_nodes
        "#
    )
    .fetch_all(db)
    .await
    {
        for row in connect_rows {
            // Skip Connect app routes when Cloud Failover is actively serving
            // them on a Fleet node (Fleet targets below take ownership).
            let failed_over = row.failover_state.eq_ignore_ascii_case("active");
            let tunnel = TunnelKey::Connect(row.id);
            if let Ok(port) = u16::try_from(row.local_port)
                && port > 0
            {
                let host = normalize_hostname(&row.dashboard_hostname);
                if !host.is_empty() {
                    hydrated.entry(host).or_default().push(EdgeRouteTarget {
                        tunnel,
                        local_port: port,
                        service_id: None,
                    });
                }
            }
            if !failed_over {
                let routes: Vec<crate::infra::connect::NodeRoute> =
                    serde_json::from_str(&row.routes_json).unwrap_or_default();
                for r in routes {
                    if let Some(port) = parse_loopback_port(&r.local_target) {
                        let host = normalize_hostname(&r.hostname);
                        if !host.is_empty() {
                            hydrated.entry(host).or_default().push(EdgeRouteTarget {
                                tunnel,
                                local_port: port,
                                service_id: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Cloud Compute Fleet service targets + named/custom service domains.
    if let Ok(fleet_targets) = sqlx::query!(
        r#"
        SELECT sft.service_id,
               sft.fleet_node_id,
               sft.local_port,
               sft.public_url
          FROM service_fleet_targets sft
          JOIN fleet_nodes fn ON fn.id = sft.fleet_node_id
          JOIN services s ON s.id = sft.service_id
         WHERE sft.local_port > 0
           AND s.scheduled_delete_at IS NULL
        "#
    )
    .fetch_all(db)
    .await
    {
        let mut by_service: HashMap<PrimaryKey, Vec<(PrimaryKey, u16)>> = HashMap::new();
        for t in &fleet_targets {
            let Ok(port) = u16::try_from(t.local_port) else {
                continue;
            };
            by_service
                .entry(t.service_id)
                .or_default()
                .push((t.fleet_node_id, port));

            let host = normalize_hostname(&t.public_url);
            if !host.is_empty() {
                let list = hydrated.entry(host).or_default();
                let target = EdgeRouteTarget {
                    tunnel: TunnelKey::Fleet(t.fleet_node_id),
                    local_port: port,
                    service_id: Some(t.service_id),
                };
                if !list.iter().any(|e| e.tunnel == target.tunnel) {
                    list.push(target);
                }
            }
        }

        if let Ok(domains) = sqlx::query!(
            r#"
            SELECT service_id, hostname
              FROM service_domains
             WHERE provider IN ('fleet_named', 'fleet_custom', 'edge')
               AND verification_status IN ('verifying_ssl', 'active')
            "#
        )
        .fetch_all(db)
        .await
        {
            for dom in domains {
                let Some(targets) = by_service.get(&dom.service_id) else {
                    continue;
                };
                let host = normalize_hostname(&dom.hostname);
                if host.is_empty() {
                    continue;
                }
                let list = hydrated.entry(host).or_default();
                for &(node_id, port) in targets {
                    let target = EdgeRouteTarget {
                        tunnel: TunnelKey::Fleet(node_id),
                        local_port: port,
                        service_id: Some(dom.service_id),
                    };
                    if !list.iter().any(|e| e.tunnel == target.tunnel) {
                        list.push(target);
                    }
                }
            }
        }
    }

    let count = hydrated.len();
    *EDGE_ROUTES.write().unwrap_or_else(|e| e.into_inner()) = hydrated;
    tracing::info!(edge_routes = count, "hydrated Homebody Edge Tunnel routes");
}

// ---------------------------------------------------------------------------
// WebSocket <-> futures::io::{AsyncRead, AsyncWrite} bridge
// ---------------------------------------------------------------------------

trait WsFrameAdapter: Unpin + Send + 'static {
    fn poll_recv_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<WsEvent>>>;
    fn poll_send_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn start_send_binary(self: Pin<&mut Self>, data: Vec<u8>) -> io::Result<()>;
    fn start_send_ping(self: Pin<&mut Self>) -> io::Result<()>;
    fn poll_send_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_send_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

enum WsEvent {
    Binary(Vec<u8>),
    Ignore,
    Closed,
}

struct AxumWsAdapter(AxumWebSocket);

impl WsFrameAdapter for AxumWsAdapter {
    fn poll_recv_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<WsEvent>>> {
        match Pin::new(&mut self.0).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(AxumWsMessage::Binary(b)))) => {
                Poll::Ready(Some(Ok(WsEvent::Binary(b.to_vec()))))
            }
            Poll::Ready(Some(Ok(AxumWsMessage::Close(_)))) => {
                Poll::Ready(Some(Ok(WsEvent::Closed)))
            }
            Poll::Ready(Some(Ok(_))) => Poll::Ready(Some(Ok(WsEvent::Ignore))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(io::Error::other(err)))),
        }
    }

    fn poll_send_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_ready(cx)
            .map_err(io::Error::other)
    }

    fn start_send_binary(mut self: Pin<&mut Self>, data: Vec<u8>) -> io::Result<()> {
        Pin::new(&mut self.0)
            .start_send(AxumWsMessage::Binary(data.into()))
            .map_err(io::Error::other)
    }

    fn start_send_ping(mut self: Pin<&mut Self>) -> io::Result<()> {
        Pin::new(&mut self.0)
            .start_send(AxumWsMessage::Ping(Vec::new().into()))
            .map_err(io::Error::other)
    }

    fn poll_send_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_send_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

struct TungsteniteWsAdapter<S>(tokio_tungstenite::WebSocketStream<S>);

impl<S> WsFrameAdapter for TungsteniteWsAdapter<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn poll_recv_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<WsEvent>>> {
        match Pin::new(&mut self.0).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(TungMessage::Binary(b)))) => {
                Poll::Ready(Some(Ok(WsEvent::Binary(b.to_vec()))))
            }
            Poll::Ready(Some(Ok(TungMessage::Close(_)))) => Poll::Ready(Some(Ok(WsEvent::Closed))),
            Poll::Ready(Some(Ok(_))) => Poll::Ready(Some(Ok(WsEvent::Ignore))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(io::Error::other(err)))),
        }
    }

    fn poll_send_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_ready(cx)
            .map_err(io::Error::other)
    }

    fn start_send_binary(mut self: Pin<&mut Self>, data: Vec<u8>) -> io::Result<()> {
        Pin::new(&mut self.0)
            .start_send(TungMessage::Binary(data.into()))
            .map_err(io::Error::other)
    }

    fn start_send_ping(mut self: Pin<&mut Self>) -> io::Result<()> {
        Pin::new(&mut self.0)
            .start_send(TungMessage::Ping(Vec::new().into()))
            .map_err(io::Error::other)
    }

    fn poll_send_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_send_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

const WS_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(75);
const UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

struct WsByteStream<W> {
    ws: W,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    keepalive: tokio::time::Interval,
    pending_ping: bool,
    last_activity: Instant,
}

impl<W: WsFrameAdapter> WsByteStream<W> {
    fn new(ws: W) -> Self {
        let mut keepalive = tokio::time::interval(WS_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            keepalive,
            pending_ping: false,
            last_activity: Instant::now(),
        }
    }

    fn poll_keepalive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.keepalive.poll_tick(cx).is_ready() {
            if self.last_activity.elapsed() > WS_KEEPALIVE_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "edge tunnel keepalive pong timeout",
                ));
            }
            self.pending_ping = true;
        }
        if self.pending_ping && Pin::new(&mut self.ws).poll_send_ready(cx)?.is_ready() {
            Pin::new(&mut self.ws).start_send_ping()?;
            self.pending_ping = false;
            let _ = Pin::new(&mut self.ws).poll_send_flush(cx)?;
        }
        Ok(())
    }
}

impl<W: WsFrameAdapter> FuturesAsyncRead for WsByteStream<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(err) = self.poll_keepalive(cx) {
            return Poll::Ready(Err(err));
        }
        loop {
            if self.read_pos < self.read_buf.len() {
                let avail = &self.read_buf[self.read_pos..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.read_pos += n;
                if self.read_pos >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(n));
            }
            if self.eof {
                return Poll::Ready(Ok(0));
            }
            match Pin::new(&mut self.ws).poll_recv_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) | Poll::Ready(Some(Ok(WsEvent::Closed))) => {
                    self.eof = true;
                    return Poll::Ready(Ok(0));
                }
                Poll::Ready(Some(Ok(WsEvent::Ignore))) => {
                    self.last_activity = Instant::now();
                    continue;
                }
                Poll::Ready(Some(Ok(WsEvent::Binary(data)))) => {
                    self.last_activity = Instant::now();
                    if data.is_empty() {
                        continue;
                    }
                    self.read_buf = data;
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl<W: WsFrameAdapter> FuturesAsyncWrite for WsByteStream<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_send_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(WS_WRITE_CHUNK_MAX);
                Pin::new(&mut self.ws).start_send_binary(buf[..n].to_vec())?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws).poll_send_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws).poll_send_close(cx)
    }
}

fn yamux_config() -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(MAX_CONCURRENT_STREAMS_PER_TUNNEL);
    cfg.set_max_connection_receive_window(Some(MAX_TUNNEL_RECEIVE_WINDOW_BYTES));
    cfg
}

// ---------------------------------------------------------------------------
// Hub side (runs inside `homebody-server`)
// ---------------------------------------------------------------------------

/// Serves an authenticated WebSocket tunnel connection from either a Fleet
/// compute node or a self-hosted Connect server, registering it in
/// `ACTIVE_TUNNELS` until it closes or is superseded by a newer reconnect.
pub async fn handle_hub_tunnel_ws(key: TunnelKey, ws: AxumWebSocket) {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (open_tx, mut open_rx) = mpsc::channel::<StreamOpenReq>(128);

    {
        let mut map = ACTIVE_TUNNELS.write().unwrap_or_else(|e| e.into_inner());
        map.insert(
            key,
            ActiveTunnel {
                conn_id,
                open_tx,
                connected_at: Instant::now(),
            },
        );
    }
    tracing::info!(tunnel = %key.label(), conn_id, "Homebody Edge Tunnel connected");

    let io = WsByteStream::new(AxumWsAdapter(ws));
    let mut conn = yamux::Connection::new(io, yamux_config(), yamux::Mode::Client);
    let mut pending_opens: VecDeque<StreamOpenReq> = VecDeque::new();

    let driver_res = futures_util::future::poll_fn(|cx| {
        // 1. Drain incoming outbound stream open requests. If `open_tx` was
        // dropped (superseded by a reconnect or closed on node teardown),
        // exit cleanly immediately instead of leaking a zombie task.
        loop {
            match open_rx.poll_recv(cx) {
                Poll::Ready(Some(waiter)) => {
                    if !waiter.is_closed() {
                        pending_opens.push_back(waiter);
                    }
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => break,
            }
        }

        // 2. Satisfy queued outbound stream requests using `poll_new_outbound`.
        while let Some(front) = pending_opens.front() {
            if front.is_closed() {
                pending_opens.pop_front();
                continue;
            }
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    if let Some(waiter) = pending_opens.pop_front() {
                        let _ = waiter.send(Ok(stream));
                    }
                }
                Poll::Ready(Err(err)) => {
                    let msg = err.to_string();
                    if let Some(waiter) = pending_opens.pop_front() {
                        let _ = waiter.send(Err(err));
                    }
                    return Poll::Ready(Err(msg));
                }
                Poll::Pending => break,
            }
        }

        // 3. Drive inbound yamux framing, flow-control window updates, and EOF.
        loop {
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(_unexpected_inbound))) => {
                    // Hub only opens outbound streams; drop unexpected inbound cleanly.
                    continue;
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err.to_string())),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => break,
            }
        }

        Poll::Pending
    })
    .await;

    // Only unregister if we haven't already been replaced by a newer reconnect.
    {
        let mut map = ACTIVE_TUNNELS.write().unwrap_or_else(|e| e.into_inner());
        if map.get(&key).is_some_and(|t| t.conn_id == conn_id) {
            map.remove(&key);
        }
    }

    match driver_res {
        Ok(()) => tracing::info!(tunnel = %key.label(), conn_id, "Homebody Edge Tunnel closed"),
        Err(err) => tracing::debug!(
            tunnel = %key.label(),
            conn_id,
            error = %err,
            "Homebody Edge Tunnel disconnected"
        ),
    }
}

async fn open_tunnel_stream(
    key: TunnelKey,
    local_port: u16,
) -> std::result::Result<tokio_util::compat::Compat<yamux::Stream>, &'static str> {
    let open_tx = {
        let map = ACTIVE_TUNNELS.read().unwrap_or_else(|e| e.into_inner());
        map.get(&key).map(|t| t.open_tx.clone())
    }
    .ok_or("tunnel_offline")?;

    let (tx, rx) = oneshot::channel();
    tokio::time::timeout(STREAM_OPEN_TIMEOUT, open_tx.send(tx))
        .await
        .map_err(|_| "tunnel_timeout")?
        .map_err(|_| "tunnel_offline")?;

    let stream = tokio::time::timeout(STREAM_OPEN_TIMEOUT, rx)
        .await
        .map_err(|_| "tunnel_timeout")?
        .map_err(|_| "tunnel_closed")?
        .map_err(|_| "tunnel_stream_error")?;

    let mut compat = stream.compat();
    let header = [
        STREAM_HEADER_MAGIC[0],
        STREAM_HEADER_MAGIC[1],
        (local_port >> 8) as u8,
        (local_port & 0xff) as u8,
    ];
    compat
        .write_all(&header)
        .await
        .map_err(|_| "tunnel_write_failed")?;
    compat.flush().await.map_err(|_| "tunnel_write_failed")?;
    Ok(compat)
}

fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_websocket_upgrade(headers: &axum::http::HeaderMap) -> bool {
    let has_upgrade_conn = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    let has_ws = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    has_upgrade_conn && has_ws
}

/// Forwards an incoming HTTP/1.1, SSE, or WebSocket request arriving on a
/// wildcard `*.homebody.nexus` hostname over the target node's active Edge
/// Tunnel. Returns a crisp 502/503 if the tunnel or upstream is unavailable.
pub async fn proxy_edge_request(
    mut request: Request,
    host: String,
    targets: Vec<EdgeRouteTarget>,
    loop_guard_header: &'static str,
    loop_guard_token: &str,
) -> Response {
    let started = Instant::now();
    let accept_header = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if targets.is_empty() {
        return crate::infra::app_proxy::branded_502_response(&host, accept_header.as_deref());
    }

    // Prefer connected tunnels and round-robin across multiple healthy replicas.
    let connected_indices: Vec<usize> = targets
        .iter()
        .enumerate()
        .filter(|(_, t)| is_tunnel_connected(t.tunnel))
        .map(|(i, _)| i)
        .collect();

    if connected_indices.is_empty() {
        return crate::infra::app_proxy::branded_502_response(&host, accept_header.as_deref());
    }

    let start_idx = RR_COUNTER.fetch_add(1, Ordering::Relaxed) % connected_indices.len();

    let is_ws = is_websocket_upgrade(request.headers());
    let incoming_upgrade = if is_ws {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };

    let (parts, body) = request.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_uri: Uri = match path_and_query.parse() {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid request URI.").into_response(),
    };

    let peer_ip = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = peer_ip
        .map(|ip| crate::infra::api::extract::real_ip::resolve_client_ip(ip, &parts.headers));

    // Try connected replicas in round-robin order until a stream + HTTP/1.1
    // handshake succeeds (before consuming the request body).
    let mut connected_pair = None;
    let mut chosen = &targets[connected_indices[start_idx]];
    for offset in 0..connected_indices.len() {
        let candidate = &targets[connected_indices[(start_idx + offset) % connected_indices.len()]];
        let Ok(tunnel_stream) = open_tunnel_stream(candidate.tunnel, candidate.local_port).await
        else {
            tracing::debug!(
                host = %host,
                tunnel = %candidate.tunnel.label(),
                "edge tunnel stream open failed; trying next replica if any"
            );
            continue;
        };
        let io = TokioIo::new(tunnel_stream);
        if let Ok(Ok(pair)) = tokio::time::timeout(
            UPSTREAM_HANDSHAKE_TIMEOUT,
            hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(io),
        )
        .await
        {
            chosen = candidate;
            connected_pair = Some(pair);
            break;
        }
    }

    let Some((mut sender, conn)) = connected_pair else {
        return crate::infra::app_proxy::branded_502_response(&host, accept_header.as_deref());
    };

    tokio::spawn(async move {
        if is_ws {
            let _ = conn.with_upgrades().await;
        } else {
            let _ = conn.await;
        }
    });

    let mut connection_nominated: Vec<String> = Vec::new();
    for val in parts.headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() && (!is_ws || t != "upgrade") {
                    connection_nominated.push(t);
                }
            }
        }
    }

    let mut out_req_builder = hyper::Request::builder()
        .method(parts.method)
        .uri(upstream_uri);

    if let Some(out_headers) = out_req_builder.headers_mut() {
        for (name, value) in &parts.headers {
            let n = name.as_str();
            if is_ws {
                if is_hop_by_hop_header(name)
                    && name != header::CONNECTION
                    && name != header::UPGRADE
                {
                    continue;
                }
            } else if is_hop_by_hop_header(name) {
                continue;
            }
            if connection_nominated.iter().any(|c| c == n) {
                continue;
            }
            // Strip client-spoofable forwarding/loop headers unconditionally
            // before inserting trusted values below.
            if name == header::HOST
                || n == "forwarded"
                || n == "x-forwarded-for"
                || n == "x-real-ip"
                || n == "x-forwarded-host"
                || n == "x-forwarded-proto"
                || n == "x-homebody-tls-ask-secret"
                || n == loop_guard_header
            {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }
        if let Ok(h_val) = HeaderValue::from_str(&host) {
            out_headers.insert(header::HOST, h_val.clone());
            out_headers.insert(HeaderName::from_static("x-forwarded-host"), h_val);
        }
        out_headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("https"),
        );
        if let Some(ip) = client_ip
            && let Ok(ip_val) = HeaderValue::from_str(&ip.to_string())
        {
            out_headers.insert(HeaderName::from_static("x-forwarded-for"), ip_val.clone());
            out_headers.insert(HeaderName::from_static("x-real-ip"), ip_val);
        }
        if let Ok(guard_val) = HeaderValue::from_str(loop_guard_token) {
            out_headers.insert(HeaderName::from_static(loop_guard_header), guard_val);
        }
    }

    let out_req = match out_req_builder.body(body) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to construct upstream request.",
            )
                .into_response();
        }
    };

    let upstream_resp =
        match tokio::time::timeout(UPSTREAM_RESPONSE_TIMEOUT, sender.send_request(out_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                tracing::debug!(
                    host = %host,
                    tunnel = %chosen.tunnel.label(),
                    error = %err,
                    "edge tunnel upstream request failed"
                );
                return crate::infra::app_proxy::branded_502_response(
                    &host,
                    accept_header.as_deref(),
                );
            }
            Err(_) => {
                tracing::debug!(
                    host = %host,
                    tunnel = %chosen.tunnel.label(),
                    "edge tunnel upstream response headers timed out"
                );
                return crate::infra::app_proxy::branded_502_response(
                    &host,
                    accept_header.as_deref(),
                );
            }
        };

    let status = upstream_resp.status();
    let _elapsed_ms = started.elapsed().as_millis() as u64;

    // Handle 101 Switching Protocols (WebSocket upgrade) bidirectionally.
    if status == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_upgrade) = incoming_upgrade
    {
        let mut resp_builder = Response::builder().status(status);
        if let Some(out_headers) = resp_builder.headers_mut() {
            for (name, value) in upstream_resp.headers() {
                out_headers.append(name.clone(), value.clone());
            }
        }
        let upstream_upgrade = hyper::upgrade::on(upstream_resp);
        tokio::spawn(async move {
            if let (Ok(client_io), Ok(upstream_io)) = tokio::join!(client_upgrade, upstream_upgrade)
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
    let mut builder = Response::builder().status(resp_parts.status);
    if let Some(out_headers) = builder.headers_mut() {
        for (name, value) in &resp_parts.headers {
            if is_hop_by_hop_header(name) {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }
    }
    builder
        .body(Body::new(resp_body))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

// ---------------------------------------------------------------------------
// Remote Agent / Connect Client side (outbound WSS -> yamux -> 127.0.0.1:port)
// ---------------------------------------------------------------------------

/// Converts an HTTP(S) server URL (`https://homebody.cloud`) and path
/// (`/api/fleet/agent/tunnel`) into a WebSocket URL (`wss://homebody.cloud/...`).
pub fn build_tunnel_ws_url(server_url: &str, path: &str) -> Result<String> {
    let trimmed = server_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(AppError::BadRequest(
            "Server URL must start with https:// or http://.".into(),
        ));
    };
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Ok(format!("{ws_base}{clean_path}"))
}

/// Runs a single authenticated outbound Edge Tunnel client session until the
/// socket closes, forwarding every multiplexed stream strictly to `127.0.0.1:<port>`.
pub async fn run_client_session(
    ws_url: &str,
    bearer_token: &str,
    on_connected: Option<&AtomicBool>,
) -> std::result::Result<(), String> {
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| format!("invalid tunnel URL: {e}"))?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {}", bearer_token.trim()))
        .map_err(|e| format!("invalid bearer token: {e}"))?;
    req.headers_mut().insert(header::AUTHORIZATION, auth_val);

    let (ws_stream, _) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async(req),
    )
    .await
    .map_err(|_| "tunnel connect timed out".to_string())?
    .map_err(|e| format!("tunnel websocket connect failed: {e}"))?;

    if let Some(flag) = on_connected {
        flag.store(true, Ordering::Release);
    }

    let io = WsByteStream::new(TungsteniteWsAdapter(ws_stream));
    let mut conn = yamux::Connection::new(io, yamux_config(), yamux::Mode::Server);

    let res = loop {
        match futures_util::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            Some(Ok(stream)) => {
                tokio::spawn(handle_agent_inbound_stream(stream));
            }
            Some(Err(err)) => break Err(err.to_string()),
            None => break Ok(()),
        }
    };

    if let Some(flag) = on_connected {
        flag.store(false, Ordering::Release);
    }
    res
}

async fn handle_agent_inbound_stream(stream: yamux::Stream) {
    let mut compat = stream.compat();
    let mut header = [0u8; 4];
    if tokio::time::timeout(Duration::from_secs(5), compat.read_exact(&mut header))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return;
    }
    if header[0] != STREAM_HEADER_MAGIC[0] || header[1] != STREAM_HEADER_MAGIC[1] {
        return;
    }
    let mut port = u16::from_be_bytes([header[2], header[3]]);
    if port == 0 {
        return;
    }
    // When the Connect Edge Tunnel client runs inside Homebody's own Docker
    // container and HOMEBODY_HOST_PORT != PORT, remap host_port -> configured_port
    // so dashboard traffic reaches Homebody's in-container listener.
    if crate::infra::node::is_container_mode()
        && let (Ok(host_port), Ok(inner_port)) = (
            crate::infra::node::host_port().parse::<u16>(),
            crate::infra::node::configured_port().parse::<u16>(),
        )
        && port == host_port
        && host_port != inner_port
    {
        port = inner_port;
    }
    // Security: strictly dial IPv4 loopback only so a remote peer can never
    // pivot onto LAN or cloud metadata addresses.
    let target = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(mut local_tcp)) =
        tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target)).await
    else {
        return;
    };
    let _ = local_tcp.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut compat, &mut local_tcp).await;
}

/// Long-running reconnecting client loop used by `homebody node-agent` on
/// Fleet compute nodes.
pub async fn run_fleet_agent_tunnel_loop(server_url: String, bearer_token: String) {
    let Ok(ws_url) = build_tunnel_ws_url(&server_url, "/api/fleet/agent/tunnel") else {
        return;
    };
    let mut backoff_secs = 1u64;
    loop {
        let started = Instant::now();
        match run_client_session(&ws_url, &bearer_token, None).await {
            Ok(()) => {
                tracing::debug!("fleet edge tunnel closed cleanly; reconnecting");
            }
            Err(err) => {
                tracing::debug!(error = %err, "fleet edge tunnel disconnected; retrying");
            }
        }
        if started.elapsed() >= Duration::from_secs(30) {
            backoff_secs = 1;
        } else {
            backoff_secs = (backoff_secs * 2).min(15);
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
    }
}

/// Long-running supervisor on self-hosted Homebody servers paired via Homebody
/// Connect with an Edge Tunnel (`tunnel_token == "edge"`). Automatically
/// connects, reconnects, and tears down cleanly when disconnected.
pub fn start_connect_client_supervisor(db: Arc<PgPool>) {
    tokio::spawn(async move {
        let mut backoff_secs = 2u64;
        loop {
            let client_cfg = match crate::infra::connect::load_client(db.as_ref()).await {
                Ok(Some(cfg)) if cfg.is_edge_tunnel() => cfg,
                _ => {
                    CONNECT_CLIENT_CONNECTED.store(false, Ordering::Release);
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(10)) => {}
                        () = CONNECT_CLIENT_WAKE.notified() => {}
                    }
                    backoff_secs = 2;
                    continue;
                }
            };
            let Ok(ws_url) = build_tunnel_ws_url(&client_cfg.relay_url, "/api/connect/node/tunnel")
            else {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(15)) => {}
                    () = CONNECT_CLIENT_WAKE.notified() => {}
                }
                continue;
            };
            let started = Instant::now();
            tokio::select! {
                res = run_client_session(
                    &ws_url,
                    &client_cfg.node_token,
                    Some(&CONNECT_CLIENT_CONNECTED),
                ) => {
                    match res {
                        Ok(()) => tracing::info!("Homebody Connect Edge Tunnel closed; reconnecting"),
                        Err(err) => tracing::warn!(
                            error = %err,
                            "Homebody Connect Edge Tunnel disconnected; retrying"
                        ),
                    }
                }
                () = CONNECT_CLIENT_WAKE.notified() => {
                    CONNECT_CLIENT_CONNECTED.store(false, Ordering::Release);
                    tracing::info!("Homebody Connect Edge Tunnel woken for reconfigure/disconnect");
                    backoff_secs = 1;
                    continue;
                }
            }
            if started.elapsed() >= Duration::from_secs(30) {
                backoff_secs = 2;
            } else {
                backoff_secs = (backoff_secs * 2).min(20);
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                () = CONNECT_CLIENT_WAKE.notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::ws::WebSocketUpgrade;
    use axum::routing::get;

    #[test]
    fn parses_strict_loopback_ports_and_rejects_external_hosts() {
        assert_eq!(parse_loopback_port("http://127.0.0.1:8080"), Some(8080));
        assert_eq!(parse_loopback_port("http://localhost:3000/"), Some(3000));
        assert_eq!(parse_loopback_port("http://169.254.169.254:80"), None);
        assert_eq!(parse_loopback_port("http://10.0.0.5:8080"), None);
        assert_eq!(parse_loopback_port("https://127.0.0.1:8080"), None);
        assert_eq!(parse_loopback_port("http://127.0.0.1:0"), None);
    }

    #[test]
    fn builds_tunnel_ws_urls_and_normalizes_hostnames() {
        assert_eq!(
            build_tunnel_ws_url("https://homebody.cloud/", "/api/fleet/agent/tunnel").unwrap(),
            "wss://homebody.cloud/api/fleet/agent/tunnel"
        );
        assert_eq!(
            build_tunnel_ws_url("http://127.0.0.1:3000", "api/connect/node/tunnel").unwrap(),
            "ws://127.0.0.1:3000/api/connect/node/tunnel"
        );
        assert_eq!(
            normalize_hostname("https://MyApp.Homebody.Nexus:443/path"),
            "myapp.homebody.nexus"
        );
    }

    #[tokio::test]
    async fn end_to_end_http_and_websocket_over_yamux_edge_tunnel() {
        // 1. Spin up a local "customer container" HTTP + WebSocket server on 127.0.0.1:0.
        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_port = app_listener.local_addr().unwrap().port();
        let customer_app = Router::new()
            .route(
                "/hello",
                get(|headers: axum::http::HeaderMap| async move {
                    let host = headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    format!("hello-from-container host={host}")
                }),
            )
            .route(
                "/ws-echo",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        while let Some(Ok(msg)) = socket.recv().await {
                            if let AxumWsMessage::Text(txt) = msg {
                                let _ = socket
                                    .send(AxumWsMessage::Text(format!("echo:{txt}").into()))
                                    .await;
                                break;
                            }
                        }
                    })
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(app_listener, customer_app).await;
        });

        // 2. Spin up a mock Homebody Edge Hub accepting `/tunnel` + proxying Host traffic.
        let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = hub_listener.local_addr().unwrap();
        let tunnel_key = TunnelKey::Fleet(999_001);
        let test_host = "edge-e2e-test.homebody.nexus";
        set_route(
            test_host,
            vec![EdgeRouteTarget {
                tunnel: tunnel_key,
                local_port: app_port,
                service_id: None,
            }],
        );

        let hub_app = Router::new()
            .route(
                "/api/fleet/agent/tunnel",
                get(move |ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(move |socket| handle_hub_tunnel_ws(tunnel_key, socket))
                }),
            )
            .fallback(move |req: Request| async move {
                let host = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(normalize_hostname)
                    .unwrap_or_default();
                if let Some(targets) = lookup_route(&host) {
                    proxy_edge_request(req, host, targets, "x-homebody-proxy", "test-guard").await
                } else {
                    (StatusCode::NOT_FOUND, "not found").into_response()
                }
            });
        tokio::spawn(async move {
            let _ = axum::serve(hub_listener, hub_app).await;
        });

        // 3. Connect the outbound Edge Tunnel client from the "remote node".
        let ws_url = format!("ws://{hub_addr}/api/fleet/agent/tunnel");
        let agent_task = tokio::spawn(async move {
            let _ = run_client_session(&ws_url, "hb_node_test_token", None).await;
        });

        // Wait until hub registers the active tunnel.
        for _ in 0..50 {
            if is_tunnel_connected(tunnel_key) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(is_tunnel_connected(tunnel_key));

        // 4. Send a standard HTTP request through the Hub using the wildcard Host header.
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{hub_addr}/hello"))
            .header("Host", test_host)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, format!("hello-from-container host={test_host}"));

        // 5. Send a WebSocket upgrade through the Hub -> yamux -> customer app and echo a message!
        let mut ws_req = format!("ws://{hub_addr}/ws-echo")
            .into_client_request()
            .unwrap();
        ws_req
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_str(test_host).unwrap());
        let (mut ws_client, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
        use futures_util::{SinkExt, StreamExt};
        ws_client
            .send(TungMessage::Text("ping-edge".into()))
            .await
            .unwrap();
        let reply = ws_client.next().await.unwrap().unwrap();
        assert_eq!(reply, TungMessage::Text("echo:ping-edge".into()));

        remove_route(test_host);
        agent_task.abort();
    }

    #[sqlx::test]
    async fn edge_connect_node_lifecycle_requires_zero_cloudflare_calls_and_hydrates_from_db(
        pool: PgPool,
    ) {
        use crate::infra::connect;

        // Provision a Connect node with `prefer_edge_tunnel = true` (zero Cloudflare API calls!).
        let reg = connect::relay_register_anonymous_node(&pool, "my-homelab", 8080, true)
            .await
            .expect("edge connect registration should succeed without Cloudflare");
        assert!(is_edge_tunnel_token(&reg.tunnel_token));
        let node = connect::relay_authenticate_node(&pool, &reg.node_token)
            .await
            .expect("authenticate edge connect node");
        assert!(is_edge_tunnel_id(&node.tunnel_id));

        // Dashboard route is immediately registered in EDGE_ROUTES.
        let dash_targets = lookup_route(&node.dashboard_hostname).expect("dashboard route");
        assert_eq!(dash_targets.len(), 1);
        assert_eq!(dash_targets[0].tunnel, TunnelKey::Connect(node.id));
        assert_eq!(dash_targets[0].local_port, 8080);

        // Publishing an app route updates DB + EDGE_ROUTES with zero Cloudflare calls.
        let pub_route = connect::relay_upsert_node_route(
            &pool,
            &node,
            "edge-demo-app",
            "http://127.0.0.1:4123",
        )
        .await
        .expect("publish app route on edge tunnel");
        let app_targets = lookup_route(&pub_route.hostname).expect("app route");
        assert_eq!(app_targets[0].local_port, 4123);

        // Renaming dashboard subdomain swaps EDGE_ROUTES cleanly.
        let renamed = connect::relay_rename_node(&pool, &node, "my-edge-box")
            .await
            .expect("rename edge node");
        let new_dash = format!("{}.{}", renamed.node_slug, renamed.domain);
        assert!(lookup_route(&node.dashboard_hostname).is_none());
        assert!(lookup_route(&new_dash).is_some());

        // Startup DB hydration restores both dashboard and app routes.
        remove_all_routes_for_tunnel(TunnelKey::Connect(node.id));
        assert!(lookup_route(&pub_route.hostname).is_none());
        hydrate_routes_from_db(&pool).await;
        assert_eq!(
            lookup_route(&pub_route.hostname).expect("hydrated app")[0].local_port,
            4123
        );
        assert_eq!(
            lookup_route(&new_dash).expect("hydrated dash")[0].local_port,
            8080
        );

        // Teardown removes all routes and deletes the DB row.
        let refreshed = connect::relay_find_node_by_id(&pool, node.id)
            .await
            .unwrap();
        connect::relay_teardown_node(&pool, &refreshed)
            .await
            .expect("teardown edge node");
        assert!(lookup_route(&pub_route.hostname).is_none());
        assert!(lookup_route(&new_dash).is_none());
    }

    #[test]
    fn tls_domain_candidate_blocks_control_plane_internal_and_edge_cname_hosts() {
        assert!(is_tls_domain_candidate(
            "bibby.app",
            Some("edge.homebody.nexus"),
            Some("cloud.example.com"),
        ));
        assert!(is_tls_domain_candidate(
            "app.customer.io",
            Some("edge.homebody.nexus"),
            None,
        ));
        for blocked in [
            "",
            "localhost",
            "app.localhost",
            "svc.local",
            "homebody.homebody.internal",
            "127.0.0.1",
            "107.170.63.113",
            "*.bibby.app",
            "homebody.cloud",
            "www.homebody.cloud",
            "edge.homebody.nexus",
            "cloud.example.com",
        ] {
            assert!(
                !is_tls_domain_candidate(
                    blocked,
                    Some("edge.homebody.nexus"),
                    Some("cloud.example.com"),
                ),
                "{blocked} should be rejected as a TLS candidate"
            );
        }
    }
}
