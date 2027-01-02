//! Homebody Connect (`*.homebody.nexus`): zero-config managed Cloudflare Tunnels.
//!
//! One binary supports both sides cleanly:
//! - **Relay side** (active automatically on `homebody.cloud` when
//!   `HOMEBODY_CONNECT_CF_API_TOKEN` is set): authenticates users, enforces node
//!   quotas, provisions per-node Cloudflare Tunnels + proxied CNAMEs on
//!   `*.homebody.nexus`, and returns only a scoped tunnel connector token + node
//!   bearer token (never exposing Cloudflare credentials to client hosts).
//! - **Host client side** (the 1-click default on every self-hosted home server):
//!   runs a device-approval handshake against `HOMEBODY_CONNECT_URL` (default
//!   `https://homebody.cloud`), stores encrypted node/tunnel tokens in Postgres,
//!   launches `homebody-cloudflared`, and publishes/syncs 1-click HTTPS routes
//!   for both the Homebody dashboard and deployed apps.

use crate::domain::team::{SyncedCloudTeam, Team};
use crate::domain::user::User;
use crate::infra::cloudflare;
use crate::infra::encryption;
use crate::infra::node::{self, ActionInput, ActionOutcome, NodeAction};
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;
use tokio::sync::OnceCell;

pub const DEFAULT_RELAY_URL: &str = "https://homebody.cloud";
pub const DEFAULT_CONNECT_DOMAIN: &str = "homebody.nexus";
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const CHALLENGE_TTL_SECONDS: i64 = 600;
const MAX_ROUTES_PER_NODE: usize = 50;
const EDGE_ERROR_WORKER_NAME: &str = "homebody-edge-errors";
const EDGE_ERROR_WORKER_SCRIPT: &str = include_str!("../../cloudflare/edge-error-worker.js");

const RESERVED_SUBDOMAINS: &[&str] = &[
    "www",
    "api",
    "connect",
    "relay",
    "app",
    "apps",
    "mail",
    "smtp",
    "imap",
    "pop",
    "admin",
    "status",
    "docs",
    "cdn",
    "static",
    "assets",
    "auth",
    "login",
    "signin",
    "signup",
    "billing",
    "stripe",
    "webhooks",
    "ns1",
    "ns2",
    "ftp",
    "ssh",
    "vpn",
    "homebody",
    "nexus",
    "cloud",
    "dashboard",
    "portal",
    "support",
    "help",
    "blog",
    "dev",
    "staging",
    "prod",
    "test",
];

const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

static RELAY_CF_CACHE: OnceCell<RelayCloudflare> = OnceCell::const_new();

#[derive(Debug, Clone)]
struct RelayCloudflare {
    api_token: String,
    account_id: String,
    zone_id: String,
    domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRoute {
    pub hostname: String,
    pub local_target: String,
}

#[derive(Debug, Clone)]
pub struct ConnectNodeRow {
    pub id: PrimaryKey,
    pub user_id: Option<PrimaryKey>,
    pub team_id: Option<PrimaryKey>,
    pub slug: String,
    pub name: String,
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub dashboard_hostname: String,
    pub routes_json: String,
    pub local_port: i32,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl ConnectNodeRow {
    pub fn routes(&self) -> Vec<NodeRoute> {
        serde_json::from_str(&self.routes_json).unwrap_or_default()
    }

    pub fn summary(&self) -> ConnectNodeSummary {
        self.summary_for(true, true, None)
    }

    pub fn summary_for(
        &self,
        is_owner: bool,
        can_manage: bool,
        team_name: Option<String>,
    ) -> ConnectNodeSummary {
        let routes = self.routes();
        ConnectNodeSummary {
            id: self.id,
            slug: self.slug.clone(),
            name: self.name.clone(),
            dashboard_url: format!("https://{}", self.dashboard_hostname),
            dashboard_hostname: self.dashboard_hostname.clone(),
            route_count: routes.len(),
            routes,
            team_id: self.team_id,
            team_name,
            is_owner,
            can_manage,
            last_seen_at: self.last_seen_at,
            created_at: self.created_at,
            failover: crate::domain::failover::NodeFailoverSummary::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectNodeSummary {
    pub id: PrimaryKey,
    pub slug: String,
    pub name: String,
    pub dashboard_url: String,
    pub dashboard_hostname: String,
    pub route_count: usize,
    pub routes: Vec<NodeRoute>,
    #[serde(default)]
    pub team_id: Option<PrimaryKey>,
    #[serde(default)]
    pub team_name: Option<String>,
    #[serde(default)]
    pub is_owner: bool,
    #[serde(default)]
    pub can_manage: bool,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub failover: crate::domain::failover::NodeFailoverSummary,
}

impl ConnectNodeSummary {
    pub fn is_shared_with(&self, team_id: &PrimaryKey) -> bool {
        self.team_id == Some(*team_id)
    }
}

#[derive(Debug, Clone)]
pub struct PendingChallengeInfo {
    pub user_code: String,
    pub node_name: String,
    pub local_port: i32,
    pub suggested_slug: String,
    pub domain: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub interval_seconds: u64,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePollResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<PrimaryKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dashboard_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstantConnectResponse {
    pub node_id: PrimaryKey,
    pub node_slug: String,
    pub domain: String,
    pub dashboard_url: String,
    pub node_token: String,
    pub tunnel_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayRenameResponse {
    pub node_slug: String,
    pub domain: String,
    pub dashboard_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedConnectRoute {
    pub hostname: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimStartResponse {
    pub claim_code: String,
    pub claim_url: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoUserPayload {
    pub email: String,
    pub first_name: String,
    pub last_name: Option<String>,
    pub full_name: String,
    pub image_url: String,
    #[serde(default)]
    pub auth_provider: String,
    #[serde(default)]
    pub is_node_owner: bool,
    #[serde(default)]
    pub teams: Vec<SyncedCloudTeam>,
    #[serde(default)]
    pub shared_team_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeTeamsResponse {
    #[serde(default)]
    pub shared_team_name: Option<String>,
    #[serde(default)]
    pub teams: Vec<SyncedCloudTeam>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatusResponse {
    pub linked_email: Option<String>,
    #[serde(default)]
    pub node_slug: Option<String>,
    #[serde(default)]
    pub dashboard_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ConnectClientConfig {
    pub relay_url: String,
    pub domain: String,
    pub node_id: PrimaryKey,
    pub node_slug: String,
    pub dashboard_url: String,
    pub linked_account_email: String,
    pub(crate) node_token: String,
    tunnel_token: String,
}

impl ConnectClientConfig {
    pub fn is_linked_to_cloud(&self) -> bool {
        !self.linked_account_email.trim().is_empty()
    }
    /// Suggested single-level subdomain for a deployed service on `*.homebody.nexus`
    /// (keeps hostnames 1 level deep so Cloudflare Universal SSL is always $0).
    pub fn default_app_subdomain(&self, service_slug: &str) -> String {
        let base = sanitize_label_fragment(service_slug);
        let node = sanitize_label_fragment(&self.node_slug);
        if base.is_empty() {
            return node;
        }
        let combined = format!("{base}-{node}");
        truncate_label(&combined, 48)
    }

    /// True if `hostname` belongs to this Homebody Connect managed zone.
    pub fn owns_zone_hostname(&self, hostname: &str) -> bool {
        let lower = hostname.trim().to_ascii_lowercase();
        let suffix = format!(".{}", self.domain.to_ascii_lowercase());
        lower.ends_with(&suffix) && lower.len() > suffix.len()
    }

    /// True when this Connect client uses Homebody's built-in Edge Tunnel
    /// instead of a legacy `homebody-cloudflared` sidecar container.
    pub fn is_edge_tunnel(&self) -> bool {
        crate::infra::edge_tunnel::is_edge_tunnel_token(&self.tunnel_token)
    }
}

/// Base URL of the Homebody Connect relay (defaults to `https://homebody.cloud`).
pub fn relay_url() -> String {
    env::var("HOMEBODY_CONNECT_URL")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_URL.to_string())
}

/// Public tunnel zone domain managed by the relay (defaults to `homebody.nexus`).
pub fn relay_domain() -> String {
    env::var("HOMEBODY_CONNECT_DOMAIN")
        .ok()
        .map(|v| v.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_CONNECT_DOMAIN.to_string())
}

fn parse_optional_bool(raw: Option<&str>) -> Option<bool> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn non_local_host(raw_url: &str) -> Option<String> {
    let parsed = url::Url::parse(raw_url.trim()).ok()?;
    let host = parsed
        .host_str()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]"
    {
        return None;
    }
    Some(host)
}

struct RelayDetectionInputs<'a> {
    explicit_override: Option<&'a str>,
    has_cf_token: bool,
    env_cloud_compute: Option<&'a str>,
    db_cloud_compute: Option<bool>,
    edge_hub_enabled: bool,
    relay_url: &'a str,
    configured_urls: &'a [Option<&'a str>],
}

fn resolve_relay_enabled_inner(inputs: &RelayDetectionInputs<'_>) -> bool {
    if let Some(explicit) = parse_optional_bool(inputs.explicit_override) {
        return explicit;
    }
    if inputs.has_cf_token {
        return true;
    }
    let cloud_compute = parse_optional_bool(inputs.env_cloud_compute).unwrap_or(false)
        || inputs.db_cloud_compute.unwrap_or(false);
    if cloud_compute && inputs.edge_hub_enabled {
        return true;
    }
    if let Some(relay_host) = non_local_host(inputs.relay_url)
        && inputs
            .configured_urls
            .iter()
            .flatten()
            .filter_map(|raw| non_local_host(raw))
            .any(|host| host == relay_host)
    {
        return true;
    }
    false
}

/// Evaluates whether this instance serves as the hosted `homebody.cloud` hub
/// using explicit Postgres capability overrides (avoiding `ENV_BASE` recursion).
pub(crate) fn is_relay_enabled_for_overrides(
    db_cloud_compute: Option<bool>,
    db_public_url: Option<&str>,
) -> bool {
    let explicit_override = env::var("HOMEBODY_CLOUD_HUB")
        .or_else(|_| env::var("HOMEBODY_CONNECT_RELAY"))
        .ok();
    let has_cf_token = env::var("HOMEBODY_CONNECT_CF_API_TOKEN")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let env_cloud_compute = env::var("HOMEBODY_CLOUD_COMPUTE").ok();
    let edge_hub_enabled = crate::infra::edge_tunnel::is_edge_hub_enabled();
    let relay = relay_url();
    let configured_origin = crate::infra::origin::configured();
    let google_callback = env::var("GOOGLE_CALLBACK_URL").ok();
    let github_callback = env::var("GITHUB_CALLBACK_URL").ok();
    let configured_urls = [
        configured_origin.as_deref(),
        google_callback.as_deref(),
        github_callback.as_deref(),
        db_public_url,
    ];
    resolve_relay_enabled_inner(&RelayDetectionInputs {
        explicit_override: explicit_override.as_deref(),
        has_cf_token,
        env_cloud_compute: env_cloud_compute.as_deref(),
        db_cloud_compute,
        edge_hub_enabled,
        relay_url: &relay,
        configured_urls: &configured_urls,
    })
}

/// True when this instance is configured to serve as the Homebody Connect relay
/// (the hosted `homebody.cloud` hub).
pub fn is_relay_enabled() -> bool {
    let db_cloud_compute = crate::infra::capabilities::db_cloud_compute_enabled();
    let db_public_url = crate::infra::capabilities::db_public_server_url();
    is_relay_enabled_for_overrides(db_cloud_compute, db_public_url.as_deref())
}

/// Maximum number of connected home servers allowed for `user`.
pub fn max_nodes_for_user(user: &User) -> i64 {
    if user.is_admin() {
        100
    } else if user.is_pro() {
        20
    } else {
        3
    }
}

static CONNECT_HTTP_CLIENT: std::sync::LazyLock<Client> = std::sync::LazyLock::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("homebody-connect/0.1")
        .build()
        .expect("Homebody Connect HTTP client init")
});

static CLOUDFLARE_HTTP_CLIENT: std::sync::LazyLock<Client> = std::sync::LazyLock::new(|| {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .user_agent("homebody-connect/0.1")
        .build()
        .expect("Homebody Cloudflare HTTP client init")
});

fn cf_api_url(segments: &[&str]) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(CF_API_BASE)
        .map_err(|e| AppError::Internal(format!("Invalid Cloudflare API base URL: {e}")))?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| AppError::Internal("Cloudflare API URL cannot be a base".into()))?;
        for seg in segments {
            if seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(AppError::BadRequest(
                    "Invalid Cloudflare API path segment.".into(),
                ));
            }
            path.push(seg);
        }
    }
    if url.scheme() != "https" || url.host_str() != Some("api.cloudflare.com") {
        return Err(AppError::Internal(
            "Refusing non-HTTPS Cloudflare API request.".into(),
        ));
    }
    Ok(url)
}

static LINK_STATUS_SYNC_AT: std::sync::LazyLock<tokio::sync::Mutex<Option<std::time::Instant>>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(None));
type TeamSyncCacheEntry = (std::time::Instant, Option<String>);
static TEAM_SYNC_CACHE: std::sync::LazyLock<tokio::sync::Mutex<Option<TeamSyncCacheEntry>>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(None));
const RELAY_SYNC_TTL: Duration = Duration::from_secs(60);

fn http_client() -> Result<Client> {
    Ok(CONNECT_HTTP_CLIENT.clone())
}

/// Non-blocking refresh of link status (throttled to once every 60s) so
/// `GET /node` never stalls on an outbound HTTPS round-trip to `homebody.cloud`.
pub fn maybe_sync_client_link_status_bg(db: crate::infra::db::SharedDatabase) {
    tokio::spawn(async move {
        {
            let mut last = LINK_STATUS_SYNC_AT.lock().await;
            if last.is_some_and(|at| at.elapsed() < RELAY_SYNC_TTL) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        let _ = sync_client_link_status(db.as_ref()).await;
    });
}

/// Returns the cached shared-team name immediately (0ms) and triggers a
/// throttled (60s) background sync with `homebody.cloud` so `GET /teams`
/// never stalls on outbound HTTPS.
pub async fn sync_client_teams_cached(
    db: crate::infra::db::SharedDatabase,
    user: &User,
) -> Option<String> {
    if is_relay_enabled() {
        return None;
    }
    let (cached_name, needs_refresh) = {
        let guard = TEAM_SYNC_CACHE.lock().await;
        match guard.as_ref() {
            Some((at, name)) if at.elapsed() < RELAY_SYNC_TTL => (name.clone(), false),
            Some((_, name)) => (name.clone(), true),
            None => (None, true),
        }
    };
    if needs_refresh {
        let user_cloned = user.clone();
        tokio::spawn(async move {
            let shared_name = sync_client_teams(db.as_ref(), &user_cloned)
                .await
                .and_then(|r| r.shared_team_name);
            *TEAM_SYNC_CACHE.lock().await = Some((std::time::Instant::now(), shared_name));
        });
    }
    cached_name
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn random_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn random_slug_suffix(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut bytes = vec![0u8; len];
    rand::rng().fill(bytes.as_mut_slice());
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn generate_user_code() -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill(&mut bytes);
    let chars: String = bytes
        .iter()
        .map(|b| USER_CODE_ALPHABET[(*b as usize) % USER_CODE_ALPHABET.len()] as char)
        .collect();
    format!("HB-{}-{}", &chars[..4], &chars[4..])
}

/// Normalizes a user approval code (case-insensitive, tolerates missing prefix/dashes).
pub fn normalize_user_code(raw: &str) -> String {
    let alnum: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let stripped = alnum.strip_prefix("HB").unwrap_or(&alnum);
    if stripped.len() == 8 {
        format!("HB-{}-{}", &stripped[..4], &stripped[4..])
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

fn sanitize_label_fragment(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn truncate_label(raw: &str, max_len: usize) -> String {
    raw.chars()
        .take(max_len)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// Validates a single-level DNS subdomain label for `*.homebody.nexus`.
///
/// Single-level labels (`my-home.homebody.nexus`, `app-my-home.homebody.nexus`)
/// are covered automatically by Cloudflare's free Universal SSL wildcard cert.
pub fn validate_single_level_label(raw: &str) -> Result<String> {
    let label = raw.trim().trim_matches('.').to_ascii_lowercase();
    if label.contains('.') {
        return Err(AppError::BadRequest(
            "Use a single-level subdomain without dots (e.g. my-app) so automatic HTTPS works."
                .to_string(),
        ));
    }
    if label.len() < 3 || label.len() > 48 {
        return Err(AppError::BadRequest(
            "Subdomain must be between 3 and 48 characters.".to_string(),
        ));
    }
    if label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AppError::BadRequest(
            "Subdomain may only contain lowercase letters, numbers, and hyphens.".to_string(),
        ));
    }
    if RESERVED_SUBDOMAINS.contains(&label.as_str()) {
        return Err(AppError::BadRequest(format!(
            "`{label}` is a reserved subdomain. Pick a different name."
        )));
    }
    Ok(label)
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 2];
    rand::rng().fill(&mut bytes);
    format!("{:02x}{:02x}", bytes[0], bytes[1])
}

/// Generates a friendly, valid default slug from a host's name.
pub fn default_slug_from_name(node_name: &str) -> String {
    let clean = truncate_label(&sanitize_label_fragment(node_name), 32);
    if clean.len() >= 3 && validate_single_level_label(&clean).is_ok() {
        clean
    } else if !clean.is_empty() {
        format!("{}-{}", clean, random_suffix())
    } else {
        format!("node-{}", random_suffix())
    }
}

/// Detects a friendly default name for the current host machine.
pub fn detect_host_name() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(48).collect();
        }
    }
    if let Ok(raw) = env::var("HOSTNAME") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(48).collect();
        }
    }
    "home-server".to_string()
}

// ============================================================================
// Relay Cloudflare API Helpers (owned by homebody.nexus)
// ============================================================================

async fn relay_cloudflare() -> Result<&'static RelayCloudflare> {
    RELAY_CF_CACHE
        .get_or_try_init(|| async {
            let api_token = env::var("HOMEBODY_CONNECT_CF_API_TOKEN")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Homebody Connect relay is not enabled on this server (missing HOMEBODY_CONNECT_CF_API_TOKEN)."
                            .to_string(),
                    )
                })?;
            let domain = relay_domain();
            let explicit_account = env::var("HOMEBODY_CONNECT_CF_ACCOUNT_ID")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let explicit_zone = env::var("HOMEBODY_CONNECT_CF_ZONE_ID")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());

            if let (Some(account_id), Some(zone_id)) = (explicit_account.clone(), explicit_zone.clone()) {
                return Ok(RelayCloudflare {
                    api_token,
                    account_id,
                    zone_id,
                    domain,
                });
            }

            let client = http_client()?;
            let zone_path = format!(
                "/zones?name={}&status=active",
                url::form_urlencoded::byte_serialize(domain.as_bytes()).collect::<String>()
            );
            let zones_resp = cf_request(&client, &api_token, reqwest::Method::GET, &zone_path, None).await?;
            let zone = zones_resp
                .get("result")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .ok_or_else(|| {
                    AppError::Internal(format!(
                        "Cloudflare zone `{domain}` was not found on HOMEBODY_CONNECT_CF_API_TOKEN."
                    ))
                })?;

            let zone_id = explicit_zone
                .or_else(|| zone.get("id").and_then(|v| v.as_str()).map(String::from))
                .ok_or_else(|| AppError::Internal("Could not resolve Cloudflare zone ID.".to_string()))?;
            let account_id = explicit_account
                .or_else(|| {
                    zone.get("account")
                        .and_then(|a| a.get("id"))
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .ok_or_else(|| AppError::Internal("Could not resolve Cloudflare account ID.".to_string()))?;

            Ok(RelayCloudflare {
                api_token,
                account_id,
                zone_id,
                domain,
            })
        })
        .await
}

async fn cf_request(
    client: &Client,
    token: &str,
    method: reqwest::Method,
    path: &str,
    payload: Option<&Value>,
) -> Result<Value> {
    let url = format!("{CF_API_BASE}{path}");
    let mut req = client.request(method, &url).bearer_auth(token);
    if let Some(body) = payload {
        req = req.json(body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Invalid Cloudflare API response: {e}")))?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        let msg = body
            .get("errors")
            .and_then(|e| e.as_array())
            .and_then(|arr| arr.first())
            .and_then(|err| err.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("Cloudflare API rejected the request.");
        return Err(AppError::BadRequest(msg.to_string()));
    }
    Ok(body)
}

async fn cf_push_node_ingress(
    client: &Client,
    cf: &RelayCloudflare,
    tunnel_id: &str,
    dashboard_hostname: &str,
    local_port: i32,
    routes: &[NodeRoute],
) -> Result<()> {
    let mut ingress = Vec::with_capacity(routes.len() + 2);
    ingress.push(json!({
        "hostname": dashboard_hostname,
        "service": format!("http://127.0.0.1:{local_port}")
    }));
    for route in routes {
        ingress.push(json!({
            "hostname": route.hostname,
            "service": route.local_target
        }));
    }
    ingress.push(json!({ "service": "http_status:404" }));

    let cfg_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/configurations",
        cf.account_id
    );
    cf_request(
        client,
        &cf.api_token,
        reqwest::Method::PUT,
        &cfg_path,
        Some(&json!({ "config": { "ingress": ingress } })),
    )
    .await?;
    Ok(())
}

async fn cf_upsert_cname(
    client: &Client,
    cf: &RelayCloudflare,
    hostname: &str,
    tunnel_id: &str,
) -> Result<()> {
    let cname_target = format!("{tunnel_id}.cfargotunnel.com");
    let lookup_path = format!(
        "/zones/{}/dns_records?name={}",
        cf.zone_id,
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    let existing = cf_request(
        client,
        &cf.api_token,
        reqwest::Method::GET,
        &lookup_path,
        None,
    )
    .await?;
    let existing_rec = existing
        .get("result")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first());
    let existing_id = existing_rec
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .map(String::from);

    if let Some(rec) = existing_rec {
        let rec_type = rec.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let rec_content = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
        if !rec_type.eq_ignore_ascii_case("CNAME")
            || !rec_content.eq_ignore_ascii_case(&cname_target)
        {
            return Err(AppError::BadRequest(format!(
                "Hostname `{hostname}` is already claimed by another tunnel or DNS record."
            )));
        }
    }

    let payload = json!({
        "type": "CNAME",
        "name": hostname,
        "content": cname_target,
        "ttl": 1,
        "proxied": true,
        "comment": "Managed by Homebody Connect"
    });

    if let Some(rec_id) = existing_id {
        let put_path = format!("/zones/{}/dns_records/{rec_id}", cf.zone_id);
        cf_request(
            client,
            &cf.api_token,
            reqwest::Method::PUT,
            &put_path,
            Some(&payload),
        )
        .await?;
    } else {
        let post_path = format!("/zones/{}/dns_records", cf.zone_id);
        cf_request(
            client,
            &cf.api_token,
            reqwest::Method::POST,
            &post_path,
            Some(&payload),
        )
        .await?;
    }
    Ok(())
}

async fn cf_delete_cname(
    client: &Client,
    cf: &RelayCloudflare,
    hostname: &str,
    tunnel_id: &str,
) -> Result<()> {
    let cname_target = format!("{tunnel_id}.cfargotunnel.com");
    let lookup_path = format!(
        "/zones/{}/dns_records?type=CNAME&name={}",
        cf.zone_id,
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    let records = cf_request(
        client,
        &cf.api_token,
        reqwest::Method::GET,
        &lookup_path,
        None,
    )
    .await?;
    if let Some(arr) = records.get("result").and_then(|v| v.as_array()) {
        for rec in arr {
            let matches_tunnel = rec
                .get("content")
                .and_then(|v| v.as_str())
                .is_some_and(|c| c.eq_ignore_ascii_case(&cname_target));
            if matches_tunnel && let Some(rec_id) = rec.get("id").and_then(|v| v.as_str()) {
                let del_path = format!("/zones/{}/dns_records/{rec_id}", cf.zone_id);
                let _ = cf_request(
                    client,
                    &cf.api_token,
                    reqwest::Method::DELETE,
                    &del_path,
                    None,
                )
                .await;
            }
        }
    }
    Ok(())
}

async fn cf_fetch_tunnel_token(
    client: &Client,
    cf: &RelayCloudflare,
    tunnel_id: &str,
) -> Result<String> {
    let path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}/token", cf.account_id);
    let resp = cf_request(client, &cf.api_token, reqwest::Method::GET, &path, None).await?;
    let token = resp
        .get("result")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::Internal("Cloudflare did not return a tunnel connector token.".to_string())
        })?;
    Ok(token.to_string())
}

// ============================================================================
// Relay-Side Database & Provisioning Flows
// ============================================================================

pub async fn is_hostname_claimed_by_connect(db: &PgPool, hostname: &str) -> Result<bool> {
    is_hostname_taken(db, hostname, None).await
}

async fn is_hostname_taken(
    db: &PgPool,
    hostname: &str,
    exclude_node_id: Option<PrimaryKey>,
) -> Result<bool> {
    let lower = hostname.to_ascii_lowercase();
    let taken = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1
              FROM connect_nodes
             WHERE ($2::INT4 IS NULL OR id <> $2)
               AND (
                   LOWER(dashboard_hostname) = $1
                   OR (
                       routes_json LIKE '[%'
                       AND EXISTS (
                           SELECT 1
                             FROM jsonb_array_elements(routes_json::jsonb) AS r
                            WHERE LOWER(COALESCE(r->>'hostname', '')) = $1
                       )
                   )
               )
        )
        OR EXISTS(
            SELECT 1
              FROM service_domains
             WHERE LOWER(hostname) = $1
        )
        "#,
        lower,
        exclude_node_id,
    )
    .fetch_one(db)
    .await?
    .unwrap_or(false);
    Ok(taken)
}

async fn suggest_available_slug(db: &PgPool, node_name: &str, domain: &str) -> Result<String> {
    let base = default_slug_from_name(node_name);
    let candidate_host = format!("{base}.{domain}");
    if !is_hostname_taken(db, &candidate_host, None).await? {
        return Ok(base);
    }
    for _ in 0..8 {
        let candidate = truncate_label(&format!("{base}-{}", random_suffix()), 48);
        let host = format!("{candidate}.{domain}");
        if validate_single_level_label(&candidate).is_ok()
            && !is_hostname_taken(db, &host, None).await?
        {
            return Ok(candidate);
        }
    }
    Ok(format!("node-{}{}", random_suffix(), random_suffix()))
}

pub async fn relay_start_device_challenge(
    db: &PgPool,
    node_name: &str,
    local_port: i32,
    relay_origin: &str,
) -> Result<DeviceStartResponse> {
    if !is_relay_enabled() {
        return Err(AppError::NotFound(
            "Homebody Connect relay is not enabled on this server.".to_string(),
        ));
    }
    if !(1..=65535).contains(&local_port) {
        return Err(AppError::BadRequest("Invalid local port.".to_string()));
    }

    // Best-effort sweep of expired challenges so the table stays compact.
    let _ = sqlx::query!("DELETE FROM connect_device_challenges WHERE expires_at < NOW()")
        .execute(db)
        .await;

    let clean_name: String = node_name.trim().chars().take(64).collect();
    let final_name = if clean_name.is_empty() {
        "home-server".to_string()
    } else {
        clean_name
    };

    let device_code = random_token("hbd_");
    let device_code_hash = sha256_hex(&device_code);
    let user_code = generate_user_code();
    let expires_at = Utc::now() + chrono::Duration::seconds(CHALLENGE_TTL_SECONDS);

    sqlx::query!(
        r#"
        INSERT INTO connect_device_challenges (
            device_code_hash, user_code, node_name, local_port, status, expires_at
        )
        VALUES ($1, $2, $3, $4, 'pending', $5)
        "#,
        device_code_hash,
        user_code,
        final_name,
        local_port,
        expires_at,
    )
    .execute(db)
    .await?;

    let origin = relay_origin.trim_end_matches('/');
    let verification_url = format!("{origin}/connect/approve?code={user_code}");
    Ok(DeviceStartResponse {
        device_code,
        user_code,
        verification_url,
        interval_seconds: 2,
        expires_in: CHALLENGE_TTL_SECONDS,
    })
}

pub async fn relay_lookup_pending_challenge(
    db: &PgPool,
    raw_user_code: &str,
) -> Result<Option<PendingChallengeInfo>> {
    let normalized = normalize_user_code(raw_user_code);
    if normalized.is_empty() {
        return Ok(None);
    }
    let row = sqlx::query!(
        r#"
        SELECT user_code, node_name, local_port, expires_at
        FROM connect_device_challenges
        WHERE user_code = $1 AND status = 'pending' AND expires_at > NOW()
        "#,
        normalized
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let domain = relay_domain();
    let suggested_slug = suggest_available_slug(db, &r.node_name, &domain).await?;
    Ok(Some(PendingChallengeInfo {
        user_code: r.user_code,
        node_name: r.node_name,
        local_port: r.local_port,
        suggested_slug,
        domain,
        expires_at: r.expires_at,
    }))
}

pub async fn relay_approve_challenge(
    db: &PgPool,
    user: &User,
    raw_user_code: &str,
    desired_slug: &str,
) -> Result<ConnectNodeSummary> {
    let cf = relay_cloudflare().await?;
    let normalized = normalize_user_code(raw_user_code);

    let challenge = sqlx::query!(
        r#"
        SELECT id, node_name, local_port
        FROM connect_device_challenges
        WHERE user_code = $1 AND status = 'pending' AND expires_at > NOW()
        "#,
        normalized
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| {
        AppError::BadRequest(
            "This connect code is invalid or expired. Click Connect again on your home server."
                .to_string(),
        )
    })?;

    let existing_count = sqlx::query_scalar!(
        "SELECT COUNT(*) FROM connect_nodes WHERE user_id = $1",
        user.id
    )
    .fetch_one(db)
    .await?
    .unwrap_or(0);

    let quota = max_nodes_for_user(user);
    if existing_count >= quota {
        return Err(AppError::BadRequest(format!(
            "You have reached your limit of {quota} connected nodes. Disconnect an old node on /connect first."
        )));
    }

    let slug = if desired_slug.trim().is_empty() {
        suggest_available_slug(db, &challenge.node_name, &cf.domain).await?
    } else {
        validate_single_level_label(desired_slug)?
    };
    let dashboard_hostname = format!("{slug}.{}", cf.domain);

    if is_hostname_taken(db, &dashboard_hostname, None).await? {
        return Err(AppError::BadRequest(format!(
            "`{dashboard_hostname}` is already taken. Pick a different subdomain."
        )));
    }

    // 1. Provision Cloudflare Tunnel + ingress + proxied CNAME on homebody.nexus
    let client = http_client()?;
    let tunnel_name = format!("hb-{slug}");
    let create_path = format!("/accounts/{}/cfd_tunnel", cf.account_id);
    let created = cf_request(
        &client,
        &cf.api_token,
        reqwest::Method::POST,
        &create_path,
        Some(&json!({
            "name": tunnel_name,
            "config_src": "cloudflare"
        })),
    )
    .await?;

    let tunnel_id = created
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Internal("Cloudflare did not return a tunnel ID.".to_string()))?
        .to_string();

    if let Err(err) = cf_push_node_ingress(
        &client,
        cf,
        &tunnel_id,
        &dashboard_hostname,
        challenge.local_port,
        &[],
    )
    .await
    {
        let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &del_path,
            None,
        )
        .await;
        return Err(err);
    }

    if let Err(err) = cf_upsert_cname(&client, cf, &dashboard_hostname, &tunnel_id).await {
        let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &del_path,
            None,
        )
        .await;
        return Err(err);
    }

    // 2. Persist node + encrypted one-time bearer token for the polling host
    let node_token = random_token("hbn_");
    let token_hash = sha256_hex(&node_token);
    let token_encrypted = encryption::encrypt(&node_token)?;

    let row = match sqlx::query_as!(
        ConnectNodeRow,
        r#"
        INSERT INTO connect_nodes (
            user_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, token_hash, routes_json, local_port
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, '[]', $8)
        RETURNING
            id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, routes_json, local_port, last_seen_at, created_at
        "#,
        user.id,
        slug,
        challenge.node_name,
        tunnel_id,
        tunnel_name,
        dashboard_hostname,
        token_hash,
        challenge.local_port,
    )
    .fetch_one(db)
    .await
    {
        Ok(r) => r,
        Err(err) => {
            let _ = cf_delete_cname(&client, cf, &dashboard_hostname, &tunnel_id).await;
            let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
            let _ = cf_request(
                &client,
                &cf.api_token,
                reqwest::Method::DELETE,
                &del_path,
                None,
            )
            .await;
            return Err(err.into());
        }
    };

    let updated = sqlx::query!(
        r#"
        UPDATE connect_device_challenges
        SET status = 'approved',
            approved_by_user_id = $1,
            node_id = $2,
            issued_node_token_encrypted = $3
        WHERE id = $4 AND status = 'pending'
        "#,
        user.id,
        row.id,
        token_encrypted,
        challenge.id,
    )
    .execute(db)
    .await?;

    if updated.rows_affected() == 0 {
        let _ = relay_teardown_node(db, &row).await;
        return Err(AppError::BadRequest(
            "This connect code was already used.".to_string(),
        ));
    }

    info!(
        user_id = user.id,
        node_id = row.id,
        "approved Homebody Connect node"
    );
    Ok(row.summary())
}

/// Provisions a zero-account Homebody Connect tunnel in one shot so a home
/// server can click "Connect Home Server" and go live on `*.homebody.nexus`
/// immediately without creating an account on `homebody.cloud`.
pub async fn relay_register_anonymous_node(
    db: &PgPool,
    node_name: &str,
    local_port: i32,
    _prefer_edge_tunnel: bool,
) -> Result<InstantConnectResponse> {
    // Always use built-in Edge Tunnel whenever the hub supports it so
    // unauthenticated callers cannot exhaust Cloudflare's 1,000-tunnel quota.
    let use_edge = crate::infra::edge_tunnel::is_edge_hub_enabled();
    let domain = if use_edge {
        relay_domain()
    } else {
        relay_cloudflare().await?.domain.clone()
    };
    let trimmed: String = node_name.trim().chars().take(64).collect();
    let clean_name = if trimmed.is_empty() {
        "home-server".to_string()
    } else {
        trimmed
    };
    let port = local_port.clamp(1, 65535);

    let base = sanitize_label_fragment(&clean_name);
    let prefix = if base.len() < 2 {
        "home".to_string()
    } else if base.len() > 24 {
        base[..24].trim_end_matches('-').to_string()
    } else {
        base
    };

    let mut chosen_slug = None;
    for _ in 0..8 {
        let suffix = random_slug_suffix(4);
        let candidate = format!("{prefix}-{suffix}");
        let hostname = format!("{candidate}.{domain}");
        if validate_single_level_label(&candidate).is_ok()
            && !is_hostname_taken(db, &hostname, None).await?
        {
            chosen_slug = Some(candidate);
            break;
        }
    }
    let slug = chosen_slug.ok_or_else(|| {
        AppError::Internal("Could not allocate an available subdomain right now.".to_string())
    })?;
    let dashboard_hostname = format!("{slug}.{domain}");

    if use_edge {
        let tunnel_id = format!("edge-{slug}");
        let tunnel_name = "homebody-edge".to_string();
        let node_token = random_token("hbn_");
        let token_hash = sha256_hex(&node_token);

        let row = sqlx::query_as!(
            ConnectNodeRow,
            r#"
            INSERT INTO connect_nodes (
                user_id, slug, name, tunnel_id, tunnel_name,
                dashboard_hostname, token_hash, routes_json, local_port
            )
            VALUES (NULL, $1, $2, $3, $4, $5, $6, '[]', $7)
            RETURNING
                id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
                dashboard_hostname, routes_json, local_port, last_seen_at, created_at
            "#,
            slug,
            clean_name,
            tunnel_id,
            tunnel_name,
            dashboard_hostname,
            token_hash,
            port,
        )
        .fetch_one(db)
        .await?;

        crate::infra::edge_tunnel::sync_connect_node_routes(
            row.id,
            &row.dashboard_hostname,
            row.local_port,
            &[],
        );

        info!(
            node_id = row.id,
            hostname = %row.dashboard_hostname,
            "provisioned instant Homebody Connect node on wildcard Edge Tunnel"
        );

        return Ok(InstantConnectResponse {
            node_id: row.id,
            node_slug: row.slug,
            domain,
            dashboard_url: format!("https://{}", row.dashboard_hostname),
            node_token,
            tunnel_token: crate::infra::edge_tunnel::EDGE_TUNNEL_TOKEN_SENTINEL.to_string(),
        });
    }

    let cf = relay_cloudflare().await?;
    let client = http_client()?;
    let tunnel_name = format!("hb-{slug}");
    let create_path = format!("/accounts/{}/cfd_tunnel", cf.account_id);
    let created = cf_request(
        &client,
        &cf.api_token,
        reqwest::Method::POST,
        &create_path,
        Some(&json!({
            "name": tunnel_name,
            "config_src": "cloudflare"
        })),
    )
    .await?;

    let tunnel_id = created
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Internal("Cloudflare did not return a tunnel ID.".to_string()))?
        .to_string();

    if let Err(err) =
        cf_push_node_ingress(&client, cf, &tunnel_id, &dashboard_hostname, port, &[]).await
    {
        let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &del_path,
            None,
        )
        .await;
        return Err(err);
    }

    if let Err(err) = cf_upsert_cname(&client, cf, &dashboard_hostname, &tunnel_id).await {
        let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &del_path,
            None,
        )
        .await;
        return Err(err);
    }

    let tunnel_token = match cf_fetch_tunnel_token(&client, cf, &tunnel_id).await {
        Ok(t) => t,
        Err(err) => {
            let _ = cf_delete_cname(&client, cf, &dashboard_hostname, &tunnel_id).await;
            let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
            let _ = cf_request(
                &client,
                &cf.api_token,
                reqwest::Method::DELETE,
                &del_path,
                None,
            )
            .await;
            return Err(err);
        }
    };

    let node_token = random_token("hbn_");
    let token_hash = sha256_hex(&node_token);

    let row = match sqlx::query_as!(
        ConnectNodeRow,
        r#"
        INSERT INTO connect_nodes (
            user_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, token_hash, routes_json, local_port
        )
        VALUES (NULL, $1, $2, $3, $4, $5, $6, '[]', $7)
        RETURNING
            id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, routes_json, local_port, last_seen_at, created_at
        "#,
        slug,
        clean_name,
        tunnel_id,
        tunnel_name,
        dashboard_hostname,
        token_hash,
        port,
    )
    .fetch_one(db)
    .await
    {
        Ok(r) => r,
        Err(err) => {
            let _ = cf_delete_cname(&client, cf, &dashboard_hostname, &tunnel_id).await;
            let del_path = format!("/accounts/{}/cfd_tunnel/{tunnel_id}", cf.account_id);
            let _ = cf_request(
                &client,
                &cf.api_token,
                reqwest::Method::DELETE,
                &del_path,
                None,
            )
            .await;
            return Err(err.into());
        }
    };

    info!(
        node_id = row.id,
        hostname = %row.dashboard_hostname,
        "provisioned instant zero-account Homebody Connect node"
    );

    Ok(InstantConnectResponse {
        node_id: row.id,
        node_slug: row.slug,
        domain: cf.domain.clone(),
        dashboard_url: format!("https://{}", row.dashboard_hostname),
        node_token,
        tunnel_token,
    })
}

static RELAY_NODE_LOCKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PrimaryKey, std::sync::Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn relay_node_lock(node_id: PrimaryKey) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let mut map = RELAY_NODE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 256 {
        map.retain(|_, v| std::sync::Arc::strong_count(v) > 1);
    }
    map.entry(node_id)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Live-renames a connected node's `*.homebody.nexus` dashboard subdomain
/// without restarting `cloudflared` (creates new CNAME, pushes remote tunnel
/// ingress keeping all app routes, updates Postgres, then deletes old CNAME).
pub async fn relay_rename_node(
    db: &PgPool,
    node: &ConnectNodeRow,
    desired_subdomain: &str,
) -> Result<RelayRenameResponse> {
    let new_slug = validate_single_level_label(desired_subdomain)?;

    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;

    let fresh = sqlx::query!(
        "SELECT slug, dashboard_hostname, routes_json, local_port, tunnel_id FROM connect_nodes WHERE id = $1",
        node.id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))?;

    let is_edge = crate::infra::edge_tunnel::is_edge_tunnel_id(&fresh.tunnel_id);
    let domain = if is_edge {
        relay_domain()
    } else {
        relay_cloudflare().await?.domain.clone()
    };
    let new_hostname = format!("{new_slug}.{domain}");

    if new_hostname.eq_ignore_ascii_case(&fresh.dashboard_hostname) {
        return Ok(RelayRenameResponse {
            node_slug: fresh.slug,
            domain,
            dashboard_url: format!("https://{}", fresh.dashboard_hostname),
        });
    }

    if is_hostname_taken(db, &new_hostname, Some(node.id)).await? {
        return Err(AppError::BadRequest(format!(
            "`{new_hostname}` is already taken. Try a different subdomain."
        )));
    }

    let routes: Vec<NodeRoute> = serde_json::from_str(&fresh.routes_json).unwrap_or_default();
    if is_edge {
        sqlx::query!(
            r#"
            UPDATE connect_nodes
            SET slug = $1,
                dashboard_hostname = $2,
                updated_at = NOW(),
                last_seen_at = NOW()
            WHERE id = $3
            "#,
            new_slug,
            new_hostname,
            node.id,
        )
        .execute(db)
        .await?;

        crate::infra::edge_tunnel::sync_connect_node_routes(
            node.id,
            &new_hostname,
            fresh.local_port,
            &routes,
        );

        info!(
            node_id = node.id,
            old = %fresh.dashboard_hostname,
            new = %new_hostname,
            "renamed Edge Tunnel Homebody Connect node subdomain"
        );

        return Ok(RelayRenameResponse {
            node_slug: new_slug,
            domain,
            dashboard_url: format!("https://{new_hostname}"),
        });
    }

    let cf = relay_cloudflare().await?;
    let client = http_client()?;
    cf_upsert_cname(&client, cf, &new_hostname, &fresh.tunnel_id).await?;
    if let Err(err) = cf_push_node_ingress(
        &client,
        cf,
        &fresh.tunnel_id,
        &new_hostname,
        fresh.local_port,
        &routes,
    )
    .await
    {
        let _ = cf_delete_cname(&client, cf, &new_hostname, &fresh.tunnel_id).await;
        return Err(err);
    }

    // Commit Postgres BEFORE deleting the old CNAME so a DB error cannot leave
    // the live node without its existing DNS record.
    if let Err(err) = sqlx::query!(
        r#"
        UPDATE connect_nodes
        SET slug = $1,
            dashboard_hostname = $2,
            updated_at = NOW(),
            last_seen_at = NOW()
        WHERE id = $3
        "#,
        new_slug,
        new_hostname,
        node.id,
    )
    .execute(db)
    .await
    {
        let _ = cf_push_node_ingress(
            &client,
            cf,
            &fresh.tunnel_id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        )
        .await;
        let _ = cf_delete_cname(&client, cf, &new_hostname, &fresh.tunnel_id).await;
        return Err(err.into());
    }

    let _ = cf_delete_cname(&client, cf, &fresh.dashboard_hostname, &fresh.tunnel_id).await;
    crate::infra::edge_tunnel::sync_connect_node_routes(
        node.id,
        &new_hostname,
        fresh.local_port,
        &routes,
    );

    info!(
        node_id = node.id,
        old = %fresh.dashboard_hostname,
        new = %new_hostname,
        "renamed Homebody Connect node subdomain"
    );

    Ok(RelayRenameResponse {
        node_slug: new_slug,
        domain: cf.domain.clone(),
        dashboard_url: format!("https://{new_hostname}"),
    })
}

pub async fn relay_poll_device_challenge(
    db: &PgPool,
    device_code: &str,
) -> Result<DevicePollResponse> {
    if !is_relay_enabled() {
        return Err(AppError::NotFound(
            "Homebody Connect relay is not enabled on this server.".to_string(),
        ));
    }
    let hash = sha256_hex(device_code.trim());
    let row = sqlx::query!(
        r#"
        SELECT id, status, node_id, issued_node_token_encrypted, expires_at
        FROM connect_device_challenges
        WHERE device_code_hash = $1
        "#,
        hash
    )
    .fetch_optional(db)
    .await?;

    let Some(ch) = row else {
        return Ok(DevicePollResponse {
            status: "expired".to_string(),
            node_id: None,
            node_slug: None,
            domain: None,
            dashboard_url: None,
            node_token: None,
            tunnel_token: None,
        });
    };

    if ch.expires_at <= Utc::now() {
        return Ok(DevicePollResponse {
            status: "expired".to_string(),
            node_id: None,
            node_slug: None,
            domain: None,
            dashboard_url: None,
            node_token: None,
            tunnel_token: None,
        });
    }

    if ch.status == "pending" {
        return Ok(DevicePollResponse {
            status: "pending".to_string(),
            node_id: None,
            node_slug: None,
            domain: None,
            dashboard_url: None,
            node_token: None,
            tunnel_token: None,
        });
    }

    if ch.status != "approved" {
        return Ok(DevicePollResponse {
            status: "expired".to_string(),
            node_id: None,
            node_slug: None,
            domain: None,
            dashboard_url: None,
            node_token: None,
            tunnel_token: None,
        });
    }

    // Consume atomically so the one-time node token is delivered exactly once.
    let consumed = sqlx::query!(
        r#"
        UPDATE connect_device_challenges
        SET status = 'consumed', issued_node_token_encrypted = ''
        WHERE id = $1 AND status = 'approved'
        "#,
        ch.id
    )
    .execute(db)
    .await?;

    if consumed.rows_affected() == 0 {
        return Ok(DevicePollResponse {
            status: "expired".to_string(),
            node_id: None,
            node_slug: None,
            domain: None,
            dashboard_url: None,
            node_token: None,
            tunnel_token: None,
        });
    }

    let node_id = ch
        .node_id
        .ok_or_else(|| AppError::Internal("Approved challenge is missing node_id.".to_string()))?;
    let node_token = encryption::decrypt(&ch.issued_node_token_encrypted)?;
    let node = relay_find_node_by_id(db, node_id).await?;
    let (domain, tunnel_token) = if crate::infra::edge_tunnel::is_edge_tunnel_id(&node.tunnel_id) {
        (
            relay_domain(),
            crate::infra::edge_tunnel::EDGE_TUNNEL_TOKEN_SENTINEL.to_string(),
        )
    } else {
        let cf = relay_cloudflare().await?;
        let client = http_client()?;
        let tok = cf_fetch_tunnel_token(&client, cf, &node.tunnel_id).await?;
        (cf.domain.clone(), tok)
    };

    Ok(DevicePollResponse {
        status: "approved".to_string(),
        node_id: Some(node.id),
        node_slug: Some(node.slug),
        domain: Some(domain),
        dashboard_url: Some(format!("https://{}", node.dashboard_hostname)),
        node_token: Some(node_token),
        tunnel_token: Some(tunnel_token),
    })
}

pub async fn relay_authenticate_node(db: &PgPool, raw_token: &str) -> Result<ConnectNodeRow> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let hash = sha256_hex(trimmed);
    let node = sqlx::query_as!(
        ConnectNodeRow,
        r#"
        UPDATE connect_nodes
        SET last_seen_at = NOW()
        WHERE token_hash = $1
        RETURNING
            id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, routes_json, local_port, last_seen_at, created_at
        "#,
        hash
    )
    .fetch_optional(db)
    .await?
    .ok_or(AppError::Unauthorized)?;

    Ok(node)
}

pub async fn relay_find_node_by_id(db: &PgPool, id: PrimaryKey) -> Result<ConnectNodeRow> {
    sqlx::query_as!(
        ConnectNodeRow,
        r#"
        SELECT
            id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, routes_json, local_port, last_seen_at, created_at
        FROM connect_nodes
        WHERE id = $1
        "#,
        id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))
}

pub async fn relay_user_can_access_node(
    db: &PgPool,
    user: &User,
    node: &ConnectNodeRow,
) -> Result<bool> {
    if node.user_id == Some(user.id) {
        return Ok(true);
    }
    if let Some(team_id) = node.team_id {
        return Team::is_member(db, team_id, user).await;
    }
    Ok(false)
}

pub async fn relay_user_can_manage_node(
    db: &PgPool,
    user: &User,
    node: &ConnectNodeRow,
) -> Result<bool> {
    if node.user_id == Some(user.id) || user.is_admin() {
        return Ok(true);
    }
    if let Some(team_id) = node.team_id
        && let Ok(team) = Team::find_by_id(db, team_id).await
    {
        return Team::can_manage(db, &team, user).await;
    }
    Ok(false)
}

/// Renames a linked server's friendly display name and/or its
/// `*.homebody.nexus` dashboard subdomain from `/connect`.
pub async fn relay_rename_node_details(
    db: &PgPool,
    user: &User,
    node_id: PrimaryKey,
    raw_name: &str,
    raw_subdomain: &str,
) -> Result<ConnectNodeSummary> {
    let node = relay_find_node_by_id(db, node_id).await?;
    if !relay_user_can_manage_node(db, user, &node).await? {
        return Err(AppError::Forbidden(
            "Only the server owner or a team admin can rename this server.".into(),
        ));
    }

    let clean_name = raw_name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > 64 {
        return Err(AppError::BadRequest(
            "Server name must be between 1 and 64 characters.".into(),
        ));
    }

    let desired_sub = raw_subdomain.trim();
    if !desired_sub.is_empty() && !desired_sub.eq_ignore_ascii_case(&node.slug) {
        relay_rename_node(db, &node, desired_sub).await?;
    }

    if clean_name != node.name {
        sqlx::query!(
            "UPDATE connect_nodes SET name = $1, updated_at = NOW() WHERE id = $2",
            clean_name,
            node.id,
        )
        .execute(db)
        .await?;
    }

    let refreshed = relay_find_node_by_id(db, node.id).await?;
    let is_owner = refreshed.user_id == Some(user.id);
    let team_name = match refreshed.team_id {
        Some(tid) => Team::find_by_id(db, tid).await.ok().map(|t| t.name),
        None => None,
    };
    Ok(refreshed.summary_for(is_owner, true, team_name))
}

pub async fn relay_list_user_nodes(db: &PgPool, user: &User) -> Result<Vec<ConnectNodeSummary>> {
    let email_hash = encryption::email_hash(&user.email);
    let rows = sqlx::query!(
        r#"
        SELECT
            n.id, n.user_id, n.team_id, n.slug, n.name, n.tunnel_id, n.tunnel_name,
            n.dashboard_hostname, n.routes_json, n.local_port, n.last_seen_at, n.created_at,
            n.failover_enabled, n.failover_grace_secs, n.failover_snapshot_interval_mins,
            n.failover_auto_failback, n.failover_state, n.failover_status_message,
            n.failover_last_error, n.failover_manifest_encrypted,
            n.failover_manifest_synced_at, n.failover_activated_at,
            t.name AS "team_name?",
            CASE WHEN t.cloud_team_id IS NULL THEN t.owner_user_id ELSE NULL END AS "team_owner_user_id?",
            BOOL_OR(
                (m.user_id = $1 OR m.email_hash = $2)
                AND LOWER(m.role) IN ('owner', 'admin')
            ) AS "is_team_manager"
        FROM connect_nodes n
        LEFT JOIN teams t ON t.id = n.team_id
        LEFT JOIN team_members m
               ON m.team_id = n.team_id
              AND (m.user_id = $1 OR m.email_hash = $2)
        WHERE n.user_id = $1
           OR (t.cloud_team_id IS NULL AND t.owner_user_id = $1)
           OR m.id IS NOT NULL
        GROUP BY n.id, t.name, t.cloud_team_id, t.owner_user_id
        ORDER BY n.created_at DESC
        "#,
        user.id,
        email_hash,
    )
    .fetch_all(db)
    .await?;

    let node_ids: Vec<PrimaryKey> = rows.iter().map(|r| r.id).collect();
    let snap_stats =
        crate::domain::failover::FailoverSnapshot::standby_stats_for_nodes(db, &node_ids)
            .await
            .unwrap_or_default();

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let is_owner = r.user_id == Some(user.id);
        let can_manage = is_owner
            || user.is_admin()
            || r.team_owner_user_id == Some(user.id)
            || r.is_team_manager.unwrap_or(false);
        let (synced_service_count, synced_db_count) =
            if !r.failover_manifest_encrypted.trim().is_empty() {
                let manifest = crate::domain::failover::FailoverManifest::decrypt(
                    &r.failover_manifest_encrypted,
                )
                .unwrap_or_default();
                let dbs = manifest.services.iter().filter(|s| s.is_database).count();
                (manifest.services.len(), dbs)
            } else {
                (0, 0)
            };
        let (snapshot_count, snapshot_total_bytes) =
            snap_stats.get(&r.id).copied().unwrap_or((0, 0));
        let failover = crate::domain::failover::NodeFailoverSummary {
            enabled: r.failover_enabled,
            grace_secs: r.failover_grace_secs,
            snapshot_interval_mins: r.failover_snapshot_interval_mins,
            auto_failback: r.failover_auto_failback,
            state: crate::domain::failover::FailoverState::parse(&r.failover_state),
            status_message: r.failover_status_message,
            last_error: r.failover_last_error,
            synced_service_count,
            synced_db_count,
            snapshot_count,
            snapshot_total_bytes,
            manifest_synced_at: r.failover_manifest_synced_at,
            activated_at: r.failover_activated_at,
        };
        let node = ConnectNodeRow {
            id: r.id,
            user_id: r.user_id,
            team_id: r.team_id,
            slug: r.slug,
            name: r.name,
            tunnel_id: r.tunnel_id,
            tunnel_name: r.tunnel_name,
            dashboard_hostname: r.dashboard_hostname,
            routes_json: r.routes_json,
            local_port: r.local_port,
            last_seen_at: r.last_seen_at,
            created_at: r.created_at,
        };
        let mut summary = node.summary_for(is_owner, can_manage, r.team_name);
        summary.failover = failover;
        out.push(summary);
    }
    Ok(out)
}

/// Shares (or unshares) a linked home server with a `homebody.cloud` team so
/// all teammates see it on `/connect` and get 1-click SSO access.
pub async fn relay_share_node_with_team(
    db: &PgPool,
    user: &User,
    node_id: PrimaryKey,
    team_id: Option<PrimaryKey>,
) -> Result<()> {
    let node = relay_find_node_by_id(db, node_id).await?;
    if node.user_id != Some(user.id) && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only the owner of this home server can change its team sharing.".into(),
        ));
    }
    if let Some(tid) = team_id {
        let is_member = Team::is_member(db, tid, user).await?;
        if !is_member {
            return Err(AppError::Forbidden(
                "You can only share a server with a team you belong to.".into(),
            ));
        }
    }
    sqlx::query!(
        "UPDATE connect_nodes SET team_id = $1, updated_at = NOW() WHERE id = $2",
        team_id,
        node.id,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Returns the teams visible to a linked self-hosted node (its owner's teams
/// plus the shared team, if any) so `/teams` stays synced with `homebody.cloud`.
pub async fn relay_node_teams(db: &PgPool, node: &ConnectNodeRow) -> Result<NodeTeamsResponse> {
    let shared_team_name = match node.team_id {
        Some(tid) => Team::find_by_id(db, tid).await.ok().map(|t| t.name),
        None => None,
    };
    let mut teams = Vec::new();
    if let Some(owner_id) = node.user_id
        && let Ok(owner) = User::find_by_id(db, owner_id).await
    {
        teams = Team::list_for_user(db, &owner).await.unwrap_or_default();
    }
    if let Some(tid) = node.team_id
        && !teams.iter().any(|t| t.id == tid)
        && let Ok(team) = Team::find_by_id(db, tid).await
    {
        teams.push(team);
    }
    let synced = Team::build_sync_payload_for_teams(db, teams).await?;
    Ok(NodeTeamsResponse {
        shared_team_name,
        teams: synced,
    })
}

/// Starts an optional 10-minute claim so an already-connected home server can
/// be linked to a `homebody.cloud` account for 1-click dashboard access & SSO.
pub async fn relay_start_node_claim(
    db: &PgPool,
    node: &ConnectNodeRow,
    relay_origin: &str,
) -> Result<ClaimStartResponse> {
    if !is_relay_enabled() {
        return Err(AppError::NotFound(
            "Homebody Connect relay is not enabled on this server.".to_string(),
        ));
    }

    let _ =
        sqlx::query!("DELETE FROM connect_node_claims WHERE expires_at < NOW() OR consumed = TRUE")
            .execute(db)
            .await;

    let claim_code = generate_user_code();
    let expires_at = Utc::now() + chrono::Duration::seconds(CHALLENGE_TTL_SECONDS);

    sqlx::query!(
        r#"
        INSERT INTO connect_node_claims (claim_code, node_id, expires_at)
        VALUES ($1, $2, $3)
        "#,
        claim_code,
        node.id,
        expires_at,
    )
    .execute(db)
    .await?;

    let origin = relay_origin.trim_end_matches('/');
    Ok(ClaimStartResponse {
        claim_url: format!("{origin}/connect/claim?code={claim_code}"),
        claim_code,
        expires_in: CHALLENGE_TTL_SECONDS,
    })
}

pub async fn relay_lookup_node_claim(
    db: &PgPool,
    code: &str,
) -> Result<Option<(ConnectNodeRow, DateTime<Utc>)>> {
    let norm = normalize_user_code(code);
    if norm.is_empty() {
        return Ok(None);
    }
    let claim = sqlx::query!(
        r#"
        SELECT node_id, expires_at
        FROM connect_node_claims
        WHERE claim_code = $1 AND consumed = FALSE AND expires_at > NOW()
        "#,
        norm
    )
    .fetch_optional(db)
    .await?;

    let Some(c) = claim else {
        return Ok(None);
    };
    let node = relay_find_node_by_id(db, c.node_id).await?;
    Ok(Some((node, c.expires_at)))
}

pub async fn relay_complete_node_claim(
    db: &PgPool,
    user: &User,
    code: &str,
) -> Result<ConnectNodeSummary> {
    let norm = normalize_user_code(code);
    let mut tx = db.begin().await?;

    // Serialize concurrent claims by the same user so the linked-node quota
    // cannot be bypassed by parallel requests.
    let _ = sqlx::query_scalar!("SELECT id FROM users WHERE id = $1 FOR UPDATE", user.id)
        .fetch_optional(&mut *tx)
        .await?;

    let claim = sqlx::query!(
        r#"
        SELECT id, node_id
        FROM connect_node_claims
        WHERE claim_code = $1 AND consumed = FALSE AND expires_at > NOW()
        FOR UPDATE
        "#,
        norm
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        AppError::BadRequest(
            "This link code is invalid or expired. Click Link to homebody.cloud again on your home server."
                .to_string(),
        )
    })?;

    let node_owner: Option<PrimaryKey> = sqlx::query_scalar!(
        "SELECT user_id FROM connect_nodes WHERE id = $1 FOR UPDATE",
        claim.node_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::NotFound("Connect node not found.".into()))?;

    if node_owner != Some(user.id) {
        let existing_count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM connect_nodes WHERE user_id = $1",
            user.id
        )
        .fetch_one(&mut *tx)
        .await?
        .unwrap_or(0);
        let quota = max_nodes_for_user(user);
        if existing_count >= quota {
            return Err(AppError::BadRequest(format!(
                "You have reached your limit of {quota} linked home servers. Unlink or disconnect one first."
            )));
        }
    }

    let consumed = sqlx::query!(
        "UPDATE connect_node_claims SET consumed = TRUE WHERE id = $1 AND consumed = FALSE",
        claim.id
    )
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() == 0 {
        return Err(AppError::BadRequest(
            "This link code was already used.".into(),
        ));
    }

    let updated = sqlx::query_as!(
        ConnectNodeRow,
        r#"
        UPDATE connect_nodes
        SET user_id = $1,
            team_id = CASE WHEN user_id IS DISTINCT FROM $1 THEN NULL ELSE team_id END,
            updated_at = NOW(),
            last_seen_at = NOW()
        WHERE id = $2
        RETURNING
            id, user_id, team_id, slug, name, tunnel_id, tunnel_name,
            dashboard_hostname, routes_json, local_port, last_seen_at, created_at
        "#,
        user.id,
        claim.node_id,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    info!(
        user_id = user.id,
        node_id = updated.id,
        hostname = %updated.dashboard_hostname,
        "linked Homebody Connect node to homebody.cloud account"
    );
    Ok(updated.summary())
}

pub async fn relay_unlink_node(db: &PgPool, node: &ConnectNodeRow) -> Result<()> {
    let _ = crate::infra::failover::purge_node_failover_snapshots(db, node.id).await;
    sqlx::query!(
        r#"
        UPDATE connect_nodes
           SET user_id = NULL,
               team_id = NULL,
               failover_enabled = FALSE,
               failover_manifest_encrypted = '',
               failover_manifest_synced_at = NULL,
               updated_at = NOW()
         WHERE id = $1
        "#,
        node.id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn relay_node_linked_email(db: &PgPool, node: &ConnectNodeRow) -> Result<Option<String>> {
    let Some(uid) = node.user_id else {
        return Ok(None);
    };
    match User::find_by_id(db, uid).await {
        Ok(u) => Ok(Some(u.email)),
        Err(_) => Ok(None),
    }
}

/// Verified loopback return target (`http://localhost:<port>` or
/// `http://127.0.0.1:<port>`) passed by a self-hosted Homebody box when a user
/// starts "Sign in with homebody.cloud" from localhost. The SSO token is still
/// bound to `node_id` + `node_token`, and returning to localhost lets first-time
/// setup sign the user in immediately without waiting for `cloudflared` or DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalReturnTarget {
    pub host: &'static str,
    pub port: u16,
}

impl LocalReturnTarget {
    pub fn parse(host: Option<&str>, port: Option<u16>) -> Option<Self> {
        let port = port.filter(|&p| p > 0)?;
        let normalized = match host?.trim().to_ascii_lowercase().as_str() {
            "localhost" => "localhost",
            "127.0.0.1" => "127.0.0.1",
            _ => return None,
        };
        Some(Self {
            host: normalized,
            port,
        })
    }
}

/// Mints a single-use 60-second federated SSO token allowing the owner of
/// `node_id` on `homebody.cloud` to jump straight into their linked home server
/// dashboard without needing Google OAuth or an email mailer at home.
pub async fn relay_create_sso_handoff(
    db: &PgPool,
    user: &User,
    node_id: PrimaryKey,
    local_return: Option<LocalReturnTarget>,
) -> Result<String> {
    let node = relay_find_node_by_id(db, node_id).await?;
    if !relay_user_can_access_node(db, user, &node).await? {
        return Err(AppError::Forbidden(
            "Only the linked owner or a member of its shared team can open this home server via homebody.cloud."
                .into(),
        ));
    }

    let _ =
        sqlx::query!("DELETE FROM connect_sso_tokens WHERE expires_at < NOW() OR consumed = TRUE")
            .execute(db)
            .await;

    let raw_token = random_token("hbsso_");
    if let Some(target) = &local_return
        && i32::from(target.port) != node.local_port
    {
        return Err(AppError::BadRequest(
            "Local return port does not match this home server's registered port.".into(),
        ));
    }

    let token_hash = sha256_hex(&raw_token);
    let expires_at = Utc::now() + chrono::Duration::seconds(60);

    sqlx::query!(
        r#"
        INSERT INTO connect_sso_tokens (token_hash, node_id, user_id, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
        token_hash,
        node.id,
        user.id,
        expires_at,
    )
    .execute(db)
    .await?;

    if let Some(target) = local_return {
        return Ok(format!(
            "http://{}:{}/auth/cloud-sso?token={}",
            target.host, target.port, raw_token
        ));
    }

    Ok(format!(
        "https://{}/auth/cloud-sso?token={}",
        node.dashboard_hostname, raw_token
    ))
}

/// Verifies and atomically consumes a single-use 60-second SSO token when
/// called by the matching home server (`Bearer <node_token>`).
pub async fn relay_verify_sso_token(
    db: &PgPool,
    node: &ConnectNodeRow,
    raw_token: &str,
) -> Result<SsoUserPayload> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Missing SSO token.".into()));
    }
    let hash = sha256_hex(trimmed);
    let row = sqlx::query!(
        r#"
        UPDATE connect_sso_tokens
        SET consumed = TRUE
        WHERE token_hash = $1
          AND node_id = $2
          AND consumed = FALSE
          AND expires_at > NOW()
        RETURNING user_id
        "#,
        hash,
        node.id,
    )
    .fetch_optional(db)
    .await?
    .ok_or(AppError::Unauthorized)?;

    let user = User::find_by_id(db, row.user_id).await?;
    if user.locked || !user.verified {
        return Err(AppError::Forbidden(
            "This homebody.cloud account is locked or unverified.".into(),
        ));
    }
    if !relay_user_can_access_node(db, &user, node).await? {
        return Err(AppError::Forbidden(
            "You no longer have access to this home server on homebody.cloud.".into(),
        ));
    }

    let auth_provider = match user.auth_provider {
        crate::domain::user::AuthProvider::Google => "google",
        crate::domain::user::AuthProvider::Github => "github",
        crate::domain::user::AuthProvider::Email => "email",
    }
    .to_string();
    let teams = Team::build_cloud_sync_payload(db, &user)
        .await
        .unwrap_or_default();
    let shared_team_name = match node.team_id {
        Some(tid) => Team::find_by_id(db, tid).await.ok().map(|t| t.name),
        None => None,
    };
    let is_node_owner = node.user_id == Some(user.id);
    Ok(SsoUserPayload {
        email: user.email,
        first_name: user.first_name,
        last_name: user.last_name,
        full_name: user.full_name,
        image_url: user.image_url,
        auth_provider,
        is_node_owner,
        teams,
        shared_team_name,
    })
}

pub async fn relay_upsert_node_route(
    db: &PgPool,
    node: &ConnectNodeRow,
    subdomain: &str,
    local_target: &str,
) -> Result<PublishedConnectRoute> {
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Route target must be a loopback URL (http://127.0.0.1:<port>).".to_string(),
        ));
    }
    let label = validate_single_level_label(subdomain)?;

    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;

    let fresh = sqlx::query!(
        "SELECT dashboard_hostname, routes_json, local_port, tunnel_id, failover_state FROM connect_nodes WHERE id = $1",
        node.id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))?;

    let domain = if crate::infra::edge_tunnel::is_edge_tunnel_id(&fresh.tunnel_id) {
        relay_domain()
    } else {
        relay_cloudflare().await?.domain.clone()
    };
    let hostname = format!("{label}.{domain}");

    if hostname.eq_ignore_ascii_case(&fresh.dashboard_hostname) {
        return Err(AppError::BadRequest(format!(
            "`{hostname}` is already reserved for your Homebody dashboard."
        )));
    }

    // Acquire a hostname-scoped Postgres advisory lock inside a transaction so
    // two nodes can never concurrently claim the same subdomain and split
    // traffic across tenants in `EDGE_ROUTES`.
    let mut tx = db.begin().await?;
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtext($1))", hostname)
        .execute(&mut *tx)
        .await?;

    let taken_by_other = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM connect_nodes
             WHERE id <> $2
               AND (
                   LOWER(dashboard_hostname) = LOWER($1)
                   OR LOWER(routes_json) LIKE '%' || LOWER($1) || '%'
               )
        ) AS "exists!"
        "#,
        hostname,
        node.id,
    )
    .fetch_one(&mut *tx)
    .await?;
    let taken_by_service = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM service_domains WHERE LOWER(hostname) = LOWER($1)
        ) AS "exists!"
        "#,
        hostname,
    )
    .fetch_one(&mut *tx)
    .await?;
    if taken_by_other || taken_by_service {
        return Err(AppError::BadRequest(format!(
            "`{hostname}` is already in use. Pick a different subdomain."
        )));
    }

    let current_routes_json = sqlx::query_scalar!(
        "SELECT routes_json FROM connect_nodes WHERE id = $1 FOR UPDATE",
        node.id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))?;

    let mut routes: Vec<NodeRoute> = serde_json::from_str(&current_routes_json).unwrap_or_default();
    let existing = routes
        .iter_mut()
        .find(|r| r.hostname.eq_ignore_ascii_case(&hostname));
    if let Some(route) = existing {
        route.local_target = local_target.to_string();
    } else {
        if routes.len() >= MAX_ROUTES_PER_NODE {
            return Err(AppError::BadRequest(format!(
                "Maximum of {MAX_ROUTES_PER_NODE} published app domains per node reached."
            )));
        }
        routes.push(NodeRoute {
            hostname: hostname.clone(),
            local_target: local_target.to_string(),
        });
    }

    if !crate::infra::edge_tunnel::is_edge_tunnel_id(&fresh.tunnel_id) {
        let cf = relay_cloudflare().await?;
        let client = http_client()?;
        cf_push_node_ingress(
            &client,
            cf,
            &fresh.tunnel_id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        )
        .await?;
        cf_upsert_cname(&client, cf, &hostname, &fresh.tunnel_id).await?;
    }

    let routes_json = serde_json::to_string(&routes).unwrap_or_else(|_| "[]".to_string());
    sqlx::query!(
        "UPDATE connect_nodes SET routes_json = $1, updated_at = NOW(), last_seen_at = NOW() WHERE id = $2",
        routes_json,
        node.id,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if fresh.failover_state != "active" {
        crate::infra::edge_tunnel::sync_connect_node_routes(
            node.id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        );
    }

    Ok(PublishedConnectRoute {
        url: format!("https://{hostname}"),
        hostname,
    })
}

pub async fn relay_sync_node_route(
    db: &PgPool,
    node: &ConnectNodeRow,
    hostname: &str,
    local_target: &str,
) -> Result<bool> {
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Ok(false);
    }
    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;

    let Some(fresh) = sqlx::query!(
        "SELECT dashboard_hostname, routes_json, local_port, tunnel_id FROM connect_nodes WHERE id = $1",
        node.id
    )
    .fetch_optional(db)
    .await?
    else {
        return Ok(false);
    };

    let mut routes: Vec<NodeRoute> = serde_json::from_str(&fresh.routes_json).unwrap_or_default();
    let Some(route) = routes
        .iter_mut()
        .find(|r| r.hostname.eq_ignore_ascii_case(hostname))
    else {
        return Ok(false);
    };
    if route.local_target == local_target {
        let _ = sqlx::query!(
            "UPDATE connect_nodes SET last_seen_at = NOW() WHERE id = $1",
            node.id,
        )
        .execute(db)
        .await;
        return Ok(true);
    }
    route.local_target = local_target.to_string();

    if !crate::infra::edge_tunnel::is_edge_tunnel_id(&fresh.tunnel_id) {
        let cf = relay_cloudflare().await?;
        let client = http_client()?;
        cf_push_node_ingress(
            &client,
            cf,
            &fresh.tunnel_id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        )
        .await?;
    }

    let routes_json = serde_json::to_string(&routes).unwrap_or_else(|_| "[]".to_string());
    sqlx::query!(
        "UPDATE connect_nodes SET routes_json = $1, updated_at = NOW(), last_seen_at = NOW() WHERE id = $2",
        routes_json,
        node.id,
    )
    .execute(db)
    .await?;

    crate::infra::edge_tunnel::sync_connect_node_routes(
        node.id,
        &fresh.dashboard_hostname,
        fresh.local_port,
        &routes,
    );
    Ok(true)
}

pub async fn relay_remove_node_route(
    db: &PgPool,
    node: &ConnectNodeRow,
    hostname: &str,
) -> Result<()> {
    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;

    let Some(fresh) = sqlx::query!(
        "SELECT dashboard_hostname, routes_json, local_port, tunnel_id FROM connect_nodes WHERE id = $1",
        node.id
    )
    .fetch_optional(db)
    .await?
    else {
        return Ok(());
    };

    let mut routes: Vec<NodeRoute> = serde_json::from_str(&fresh.routes_json).unwrap_or_default();
    let before = routes.len();
    routes.retain(|r| !r.hostname.eq_ignore_ascii_case(hostname));
    if routes.len() == before {
        return Ok(());
    }

    if !crate::infra::edge_tunnel::is_edge_tunnel_id(&fresh.tunnel_id) {
        let cf = relay_cloudflare().await?;
        let client = http_client()?;
        cf_push_node_ingress(
            &client,
            cf,
            &fresh.tunnel_id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        )
        .await?;
        let _ = cf_delete_cname(&client, cf, hostname, &fresh.tunnel_id).await;
    }

    let routes_json = serde_json::to_string(&routes).unwrap_or_else(|_| "[]".to_string());
    sqlx::query!(
        "UPDATE connect_nodes SET routes_json = $1, updated_at = NOW(), last_seen_at = NOW() WHERE id = $2",
        routes_json,
        node.id,
    )
    .execute(db)
    .await?;

    crate::infra::edge_tunnel::sync_connect_node_routes(
        node.id,
        &fresh.dashboard_hostname,
        fresh.local_port,
        &routes,
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectCustomDomainStatus {
    pub status: String,
    pub ssl_status: String,
    pub cf_custom_hostname_id: String,
    pub zone_id: String,
    pub diagnostic: String,
}

/// Verifies DNS ownership and provisions automatic Edge Tunnel + Cloudflare for
/// SaaS TLS on `homebody.cloud` for a custom domain attached to a paired
/// Homebody Connect home server (zero open router ports, zero user Cloudflare
/// Tunnel required).
pub async fn relay_verify_node_custom_domain(
    db: &PgPool,
    node: &ConnectNodeRow,
    raw_hostname: &str,
    local_target: &str,
    requested_cname_target: &str,
    txt_name: &str,
    txt_value: &str,
) -> Result<ConnectCustomDomainStatus> {
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Route target must be a loopback URL (http://127.0.0.1:<port>).".to_string(),
        ));
    }
    let hostname = cloudflare::validate_custom_domain_hostname(raw_hostname)?;

    let cf = cloudflare::load_config(db).await?;
    let is_platform_zone = hostname.eq_ignore_ascii_case("homebody.nexus")
        || hostname.ends_with(".homebody.nexus")
        || hostname.eq_ignore_ascii_case("homebody.cloud")
        || hostname.ends_with(".homebody.cloud")
        || cf.as_ref().is_some_and(|c| {
            c.zones.iter().any(|z| {
                hostname.eq_ignore_ascii_case(&z.name)
                    || hostname.ends_with(&format!(".{}", z.name.to_ascii_lowercase()))
            })
        });
    if is_platform_zone {
        return Err(AppError::BadRequest(
            "Platform domains cannot be attached as external custom domains.".to_string(),
        ));
    }

    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;

    let fresh = sqlx::query!(
        "SELECT dashboard_hostname, routes_json, local_port, tunnel_id, failover_state FROM connect_nodes WHERE id = $1",
        node.id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))?;

    let existing_routes: Vec<NodeRoute> =
        serde_json::from_str(&fresh.routes_json).unwrap_or_default();

    // Only accept a CNAME target that actually belongs to this authenticated
    // Connect node (prevents spoofing another tenant's `.homebody.nexus` target).
    let req_cname = requested_cname_target
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let shared_edge_cname = crate::infra::edge_tunnel::custom_domain_edge_cname();
    let effective_cname = if let Some(ref edge_cname) = shared_edge_cname {
        edge_cname.clone()
    } else if !req_cname.is_empty()
        && (req_cname.eq_ignore_ascii_case(&fresh.dashboard_hostname)
            || existing_routes
                .iter()
                .any(|r| r.hostname.eq_ignore_ascii_case(&req_cname)))
    {
        req_cname
    } else {
        fresh.dashboard_hostname.to_ascii_lowercase()
    };

    let already_routed_here = existing_routes
        .iter()
        .any(|r| r.hostname.eq_ignore_ascii_case(&hostname));

    if !already_routed_here {
        let check = crate::infra::domain_verify::verify_cloud_domain_ownership_with_policy(
            &hostname,
            txt_name,
            txt_value,
            &effective_cname,
            shared_edge_cname.is_some(),
        )
        .await;
        if !check.verified {
            return Ok(ConnectCustomDomainStatus {
                status: "pending".to_string(),
                ssl_status: "pending".to_string(),
                cf_custom_hostname_id: String::new(),
                zone_id: String::new(),
                diagnostic: check.diagnostic,
            });
        }
    }

    let mut tx = db.begin().await?;
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtext($1))", hostname)
        .execute(&mut *tx)
        .await?;

    let taken_by_other = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM connect_nodes
             WHERE id <> $2
               AND (
                   LOWER(dashboard_hostname) = LOWER($1)
                   OR LOWER(routes_json) LIKE '%' || LOWER($1) || '%'
               )
        ) AS "exists!"
        "#,
        hostname,
        node.id,
    )
    .fetch_one(&mut *tx)
    .await?;
    let taken_by_service = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM service_domains
             WHERE LOWER(hostname) = LOWER($1)
               AND verification_status IN ('verifying_ssl', 'active')
        ) AS "exists!"
        "#,
        hostname,
    )
    .fetch_one(&mut *tx)
    .await?;
    if taken_by_other || taken_by_service {
        return Err(AppError::Conflict(format!(
            "`{hostname}` is already verified on another server or service."
        )));
    }

    let current_routes_json = sqlx::query_scalar!(
        "SELECT routes_json FROM connect_nodes WHERE id = $1 FOR UPDATE",
        node.id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::NotFound("Connected node not found.".to_string()))?;

    let mut routes: Vec<NodeRoute> = serde_json::from_str(&current_routes_json).unwrap_or_default();
    if let Some(existing) = routes
        .iter_mut()
        .find(|r| r.hostname.eq_ignore_ascii_case(&hostname))
    {
        existing.local_target = local_target.to_string();
    } else {
        if routes.len() >= MAX_ROUTES_PER_NODE {
            return Err(AppError::BadRequest(format!(
                "Maximum of {MAX_ROUTES_PER_NODE} published app domains per node reached."
            )));
        }
        routes.push(NodeRoute {
            hostname: hostname.clone(),
            local_target: local_target.to_string(),
        });
    }

    let routes_json = serde_json::to_string(&routes).unwrap_or_else(|_| "[]".to_string());
    sqlx::query!(
        "UPDATE connect_nodes SET routes_json = $1, updated_at = NOW(), last_seen_at = NOW() WHERE id = $2",
        routes_json,
        node.id,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if fresh.failover_state != "active" {
        crate::infra::edge_tunnel::sync_connect_node_routes(
            node.id,
            &fresh.dashboard_hostname,
            fresh.local_port,
            &routes,
        );
    }

    // Provision or poll Cloudflare for SaaS Custom Hostname on the relay zone
    // only when not using free On-Demand Let's Encrypt edge TLS.
    if shared_edge_cname.is_none()
        && let Some(ref cf_cfg) = cf
        && !cf_cfg.default_zone_id.is_empty()
    {
        let zone_id = cf_cfg.default_zone_id.clone();
        match cloudflare::ensure_saas_custom_hostname(cf_cfg, &zone_id, &hostname, None).await {
            Ok(info) => {
                if info.is_active() {
                    return Ok(ConnectCustomDomainStatus {
                        status: "active".to_string(),
                        ssl_status: "active".to_string(),
                        cf_custom_hostname_id: info.id,
                        zone_id,
                        diagnostic: String::new(),
                    });
                }
                let ssl_state = if info.ssl_status.is_empty() {
                    "pending_validation".to_string()
                } else {
                    info.ssl_status
                };
                let diag = if !info.verification_errors.is_empty() {
                    format!(
                        "Ownership verified. SSL is pending ({ssl_state}): {}",
                        info.verification_errors.join("; ")
                    )
                } else {
                    format!(
                        "Ownership verified. Automatic SSL certificate is provisioning ({ssl_state}). Ensure CNAME points to {effective_cname}."
                    )
                };
                return Ok(ConnectCustomDomainStatus {
                    status: "verifying_ssl".to_string(),
                    ssl_status: ssl_state,
                    cf_custom_hostname_id: info.id,
                    zone_id,
                    diagnostic: diag,
                });
            }
            Err(err) => {
                warn!(
                    zone_id = %zone_id,
                    error = %err,
                    "Connect custom domain SaaS hostname registration failed"
                );
            }
        }
    }

    match crate::infra::domain_verify::probe_https_endpoint(&hostname).await {
        crate::infra::domain_verify::HttpsProbeOutcome::Reachable { .. } => {
            Ok(ConnectCustomDomainStatus {
                status: "active".to_string(),
                ssl_status: "active".to_string(),
                cf_custom_hostname_id: String::new(),
                zone_id: String::new(),
                diagnostic: String::new(),
            })
        }
        crate::infra::domain_verify::HttpsProbeOutcome::TlsError(msg)
        | crate::infra::domain_verify::HttpsProbeOutcome::Unreachable(msg) => {
            Ok(ConnectCustomDomainStatus {
                status: "verifying_ssl".to_string(),
                ssl_status: "pending_validation".to_string(),
                cf_custom_hostname_id: String::new(),
                zone_id: String::new(),
                diagnostic: format!(
                    "Ownership verified and tunnel route active. {msg} Ensure CNAME points to {effective_cname}."
                ),
            })
        }
    }
}

/// Removes an external custom domain from a Connect node's Edge Tunnel routes
/// and deletes its Cloudflare for SaaS Custom Hostname on the relay zone.
pub async fn relay_remove_node_custom_domain(
    db: &PgPool,
    node: &ConnectNodeRow,
    hostname: &str,
) -> Result<()> {
    let clean = hostname.trim().trim_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Ok(());
    }
    relay_remove_node_route(db, node, &clean).await?;
    if let Ok(Some(cf)) = cloudflare::load_config(db).await
        && !cf.default_zone_id.is_empty()
    {
        let _ =
            cloudflare::delete_saas_custom_hostname(&cf, &cf.default_zone_id, &clean, None).await;
    }
    Ok(())
}

pub async fn relay_teardown_node(db: &PgPool, node: &ConnectNodeRow) -> Result<()> {
    let lock = relay_node_lock(node.id);
    let _guard = lock.lock().await;
    let tunnel_key = crate::infra::edge_tunnel::TunnelKey::Connect(node.id);
    crate::infra::edge_tunnel::close_tunnel(tunnel_key);
    crate::infra::edge_tunnel::remove_all_routes_for_tunnel(tunnel_key);
    if !crate::infra::edge_tunnel::is_edge_tunnel_id(&node.tunnel_id)
        && let Ok(cf) = relay_cloudflare().await
        && let Ok(client) = http_client()
    {
        // Delete CNAME records BEFORE tunnel connections and the tunnel itself.
        let _ = cf_delete_cname(&client, cf, &node.dashboard_hostname, &node.tunnel_id).await;
        for route in node.routes() {
            let _ = cf_delete_cname(&client, cf, &route.hostname, &node.tunnel_id).await;
        }
        let conn_path = format!(
            "/accounts/{}/cfd_tunnel/{}/connections",
            cf.account_id, node.tunnel_id
        );
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &conn_path,
            None,
        )
        .await;
        let del_path = format!("/accounts/{}/cfd_tunnel/{}", cf.account_id, node.tunnel_id);
        let _ = cf_request(
            &client,
            &cf.api_token,
            reqwest::Method::DELETE,
            &del_path,
            None,
        )
        .await;
    }

    let _ = crate::infra::failover::purge_node_failover_snapshots(db, node.id).await;
    sqlx::query!("DELETE FROM connect_nodes WHERE id = $1", node.id)
        .execute(db)
        .await?;
    info!(
        user_id = node.user_id.unwrap_or(0),
        node_id = node.id,
        "disconnected Homebody Connect node"
    );
    Ok(())
}

/// Derives a read-only, non-enumerable lookup key for resolving a node's
/// current `dashboard_url` from the Connect relay when its subdomain is
/// renamed. Never reveals `node_token` or `token_hash`.
pub fn derive_node_lookup_key_from_hash(node_id: PrimaryKey, token_hash: &str) -> String {
    sha256_hex(&format!("hb-node-resolve:v1:{node_id}:{token_hash}"))
}

/// Client-side variant using the plaintext `node_token` stored on the home server.
pub fn derive_node_lookup_key(node_id: PrimaryKey, node_token: &str) -> String {
    let token_hash = sha256_hex(node_token);
    derive_node_lookup_key_from_hash(node_id, &token_hash)
}

impl ConnectClientConfig {
    /// Returns the read-only lookup key for resolving this node's current
    /// `dashboard_url` after a subdomain rename without exposing `node_token`.
    pub fn lookup_key(&self) -> String {
        derive_node_lookup_key(self.node_id, &self.node_token)
    }
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Relay-side lookup: verifies `(node_id, lookup_key)` in constant time and
/// returns the node's current `https://{dashboard_hostname}` so paired Build
/// Machines automatically follow subdomain renames.
pub async fn relay_resolve_node_dashboard_url(
    db: &PgPool,
    node_id: PrimaryKey,
    lookup_key: &str,
) -> Result<String> {
    if !is_relay_enabled() {
        return Err(AppError::NotFound("Node not found.".into()));
    }
    let clean_key = lookup_key.trim();
    if clean_key.len() != 64 || !clean_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::NotFound("Node not found.".into()));
    }

    let row = sqlx::query!(
        "SELECT dashboard_hostname, token_hash FROM connect_nodes WHERE id = $1",
        node_id
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        return Err(AppError::NotFound("Node not found.".into()));
    };

    let expected = derive_node_lookup_key_from_hash(node_id, &r.token_hash);
    if !constant_time_eq_bytes(
        expected.as_bytes(),
        clean_key.to_ascii_lowercase().as_bytes(),
    ) {
        return Err(AppError::NotFound("Node not found.".into()));
    }

    Ok(format!("https://{}", r.dashboard_hostname))
}

// ============================================================================
// Host Client-Side Flows (runs on user's home server)
// ============================================================================

pub async fn load_client(db: &PgPool) -> Result<Option<ConnectClientConfig>> {
    let row = sqlx::query!(
        r#"
        SELECT relay_url, domain, node_id, node_slug, dashboard_url,
               linked_account_email, node_token_encrypted, tunnel_token_encrypted
        FROM homebody_connect_client
        WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let node_token = encryption::decrypt(&r.node_token_encrypted)?;
    let tunnel_token = encryption::decrypt(&r.tunnel_token_encrypted)?;
    let linked_account_email = if r.linked_account_email.is_empty() {
        String::new()
    } else {
        encryption::decrypt(&r.linked_account_email)?
    };
    Ok(Some(ConnectClientConfig {
        relay_url: r.relay_url,
        domain: r.domain,
        node_id: r.node_id,
        node_slug: r.node_slug,
        dashboard_url: r.dashboard_url,
        linked_account_email,
        node_token,
        tunnel_token,
    }))
}

fn parse_relay_error(status: reqwest::StatusCode, body: &str, fallback: &str) -> AppError {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v
            .get("error")
            .or_else(|| v.get("message"))
            .and_then(|m| m.as_str())
            .filter(|s| !s.is_empty())
    {
        return AppError::BadRequest(msg.to_string());
    }
    AppError::BadRequest(format!("{fallback} (HTTP {})", status.as_u16()))
}

pub async fn instant_client_connect(
    db: &PgPool,
    relay_override: Option<&str>,
    name_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<(ConnectClientConfig, Option<String>)> {
    let relay = relay_override
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(relay_url);
    let node_name = name_override
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(detect_host_name);
    let local_port = port_override
        .map(i32::from)
        .unwrap_or_else(|| node::host_port().parse::<i32>().unwrap_or(8080));

    let client = http_client()?;
    let resp = client
        .post(format!("{relay}/api/connect/register"))
        .json(&json!({
            "node_name": node_name,
            "local_port": local_port,
            "edge_tunnel": true,
        }))
        .send()
        .await
        .map_err(|e| {
            AppError::BadRequest(format!(
                "Could not reach Homebody Connect relay at {relay}: {e}"
            ))
        })?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Failed to connect to Homebody Connect",
        ));
    }

    let reg: InstantConnectResponse = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))?;

    let node_token_enc = encryption::encrypt(&reg.node_token)?;
    let tunnel_token_enc = encryption::encrypt(&reg.tunnel_token)?;

    sqlx::query!(
        r#"
        INSERT INTO homebody_connect_client (
            id, relay_url, domain, node_id, node_slug, dashboard_url,
            node_token_encrypted, tunnel_token_encrypted, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, $7, NOW())
        ON CONFLICT (id) DO UPDATE SET
            relay_url = EXCLUDED.relay_url,
            domain = EXCLUDED.domain,
            node_id = EXCLUDED.node_id,
            node_slug = EXCLUDED.node_slug,
            dashboard_url = EXCLUDED.dashboard_url,
            node_token_encrypted = EXCLUDED.node_token_encrypted,
            tunnel_token_encrypted = EXCLUDED.tunnel_token_encrypted,
            updated_at = NOW()
        "#,
        relay,
        reg.domain,
        reg.node_id,
        reg.node_slug,
        reg.dashboard_url,
        node_token_enc,
        tunnel_token_enc,
    )
    .execute(db)
    .await?;

    crate::infra::app_proxy::set_self_host_connect_identity(&reg.dashboard_url, &reg.domain);
    crate::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(db).await;

    let tunnel_warning = if crate::infra::edge_tunnel::is_edge_tunnel_token(&reg.tunnel_token) {
        // Built-in Homebody Edge Tunnel supervisor maintains the outbound WSS
        // connection directly with zero `cloudflared` sidecar container.
        crate::infra::edge_tunnel::notify_connect_client_supervisor();
        None
    } else {
        match node::execute_action(
            NodeAction::StartCloudflareTunnel,
            ActionInput {
                sudo_password: None,
                tunnel_token: Some(&reg.tunnel_token),
                wg_host: None,
            },
        )
        .await
        {
            ActionOutcome::Succeeded(_) | ActionOutcome::OpenLoginUrl { .. } => None,
            ActionOutcome::NeedsPassword => Some(
                "Tunnel registered, but Docker needs permission to start homebody-cloudflared. Click Restart Tunnel below once Docker is ready."
                    .to_string(),
            ),
            ActionOutcome::Failed(msg) => {
                Some(format!("Tunnel registered, but failed to start locally: {msg}"))
            }
        }
    };

    Ok((
        ConnectClientConfig {
            relay_url: relay,
            domain: reg.domain,
            node_id: reg.node_id,
            node_slug: reg.node_slug,
            dashboard_url: reg.dashboard_url,
            linked_account_email: String::new(),
            node_token: reg.node_token,
            tunnel_token: reg.tunnel_token,
        },
        tunnel_warning,
    ))
}

pub async fn restart_client_tunnel(db: &PgPool) -> Result<()> {
    let config = load_client(db)
        .await?
        .ok_or_else(|| AppError::BadRequest("Homebody Connect is not connected yet.".into()))?;
    if crate::infra::edge_tunnel::is_edge_tunnel_token(&config.tunnel_token) {
        crate::infra::edge_tunnel::notify_connect_client_supervisor();
        return Ok(());
    }
    match node::execute_action(
        NodeAction::StartCloudflareTunnel,
        ActionInput {
            sudo_password: None,
            tunnel_token: Some(&config.tunnel_token),
            wg_host: None,
        },
    )
    .await
    {
        ActionOutcome::Succeeded(_) => Ok(()),
        ActionOutcome::Failed(msg) => Err(AppError::BadRequest(msg)),
        ActionOutcome::NeedsPassword => Err(AppError::BadRequest(
            "Docker permission required to launch homebody-cloudflared. Click Fix Docker first."
                .to_string(),
        )),
        ActionOutcome::OpenLoginUrl { .. } => Ok(()),
    }
}

pub async fn publish_app_route(db: &PgPool, subdomain: &str, local_target: &str) -> Result<String> {
    let config = load_client(db)
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect this node to Homebody Cloud first.".into()))?;
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Deploy this service first so it has a running local port to route to.".to_string(),
        ));
    }

    let client = http_client()?;
    let resp = client
        .put(format!("{}/api/connect/node/routes", config.relay_url))
        .bearer_auth(&config.node_token)
        .json(&json!({
            "subdomain": subdomain.trim(),
            "local_target": local_target,
        }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Could not publish app domain",
        ));
    }
    let published: PublishedConnectRoute = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))?;
    Ok(published.url)
}

pub async fn sync_app_route(
    db: &PgPool,
    public_domain: &str,
    new_local_target: &str,
) -> Result<bool> {
    if !public_domain.starts_with("https://")
        || !cloudflare::is_valid_loopback_target(new_local_target)
    {
        return Ok(false);
    }
    let Some(hostname) = cloudflare::hostname_from_url(public_domain) else {
        return Ok(false);
    };
    let Some(config) = load_client(db).await? else {
        return Ok(false);
    };
    let is_connect_custom = if config.owns_zone_hostname(&hostname) {
        false
    } else {
        sqlx::query_scalar!(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM service_domains
                 WHERE LOWER(hostname) = LOWER($1)
                   AND provider = 'connect_custom'
                   AND verification_status IN ('verifying_ssl', 'active')
            ) AS "exists!"
            "#,
            hostname
        )
        .fetch_one(db)
        .await
        .unwrap_or(false)
    };
    if !config.owns_zone_hostname(&hostname) && !is_connect_custom {
        return Ok(false);
    }

    let client = http_client()?;
    let resp = client
        .post(format!("{}/api/connect/node/routes/sync", config.relay_url))
        .bearer_auth(&config.node_token)
        .json(&json!({
            "hostname": hostname,
            "local_target": new_local_target,
        }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect sync failed: {e}")))?;

    Ok(resp.status().is_success())
}

pub async fn rename_client_subdomain(
    db: &PgPool,
    new_subdomain: &str,
) -> Result<ConnectClientConfig> {
    let mut config = load_client(db)
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect Home Server first.".into()))?;
    let clean = validate_single_level_label(new_subdomain)?;

    let client = http_client()?;
    let resp = client
        .put(format!("{}/api/connect/node/subdomain", config.relay_url))
        .bearer_auth(&config.node_token)
        .json(&json!({ "subdomain": clean }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Could not rename Homebody Connect URL",
        ));
    }

    let renamed: RelayRenameResponse = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))?;

    sqlx::query!(
        r#"
        UPDATE homebody_connect_client
        SET node_slug = $1,
            dashboard_url = $2,
            updated_at = NOW()
        WHERE id = 1
        "#,
        renamed.node_slug,
        renamed.dashboard_url,
    )
    .execute(db)
    .await?;

    config.node_slug = renamed.node_slug;
    config.dashboard_url = renamed.dashboard_url;
    crate::infra::app_proxy::set_self_host_connect_identity(&config.dashboard_url, &config.domain);
    Ok(config)
}

pub async fn start_client_link(db: &PgPool) -> Result<ClaimStartResponse> {
    let config = load_client(db)
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect Home Server first.".into()))?;
    let client = http_client()?;
    let resp = client
        .post(format!("{}/api/connect/node/claim/start", config.relay_url))
        .bearer_auth(&config.node_token)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Could not start homebody.cloud link",
        ));
    }
    serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))
}

pub async fn sync_client_link_status(db: &PgPool) -> Result<Option<String>> {
    let Some(config) = load_client(db).await? else {
        return Ok(None);
    };
    let client = http_client()?;
    let resp = client
        .get(format!("{}/api/connect/node/status", config.relay_url))
        .bearer_auth(&config.node_token)
        .send()
        .await;
    let Ok(resp) = resp else {
        return Ok(if config.linked_account_email.is_empty() {
            None
        } else {
            Some(config.linked_account_email)
        });
    };
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        // The tunnel/node was explicitly disconnected from homebody.cloud:
        // tear down the dead local cloudflared container and clear stale config
        // so /node immediately reflects the disconnected state.
        warn!(
            node_id = config.node_id,
            "Homebody Connect node was disconnected remotely; cleaning up local tunnel"
        );
        let _ = node::execute_action(
            NodeAction::StopCloudflareTunnel,
            ActionInput {
                sudo_password: None,
                tunnel_token: None,
                wg_host: None,
            },
        )
        .await;
        let _ = sqlx::query!("DELETE FROM homebody_connect_client WHERE id = 1")
            .execute(db)
            .await;
        let _ = crate::domain::service::Service::clear_domains_for_zone(db, &config.domain).await;
        crate::infra::app_proxy::clear_zone(&config.domain);
        crate::infra::app_proxy::clear_self_host_connect_identity();
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Ok(if config.linked_account_email.is_empty() {
            None
        } else {
            Some(config.linked_account_email)
        });
    }
    if let Ok(parsed) = resp.json::<NodeStatusResponse>().await {
        let email = parsed.linked_email.unwrap_or_default();
        let new_slug = parsed
            .node_slug
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| config.node_slug.clone());
        let new_dashboard_url = parsed
            .dashboard_url
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| config.dashboard_url.clone());

        if email != config.linked_account_email
            || new_slug != config.node_slug
            || new_dashboard_url != config.dashboard_url
        {
            let stored_email = if email.is_empty() {
                String::new()
            } else {
                encryption::encrypt(&email)?
            };
            let _ = sqlx::query!(
                r#"
                UPDATE homebody_connect_client
                   SET linked_account_email = $1,
                       node_slug = $2,
                       dashboard_url = $3,
                       updated_at = NOW()
                 WHERE id = 1
                "#,
                stored_email,
                new_slug,
                new_dashboard_url,
            )
            .execute(db)
            .await;
            crate::infra::app_proxy::set_self_host_connect_identity(
                &new_dashboard_url,
                &config.domain,
            );
        }
        return Ok(if email.is_empty() { None } else { Some(email) });
    }
    Ok(None)
}

pub async fn unlink_client_account(db: &PgPool) -> Result<()> {
    let Some(config) = load_client(db).await? else {
        return Ok(());
    };
    let client = http_client()?;
    let _ = client
        .post(format!("{}/api/connect/node/unlink", config.relay_url))
        .bearer_auth(&config.node_token)
        .send()
        .await;
    sqlx::query!(
        "UPDATE homebody_connect_client SET linked_account_email = '', updated_at = NOW() WHERE id = 1"
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn verify_client_sso_token(db: &PgPool, raw_token: &str) -> Result<SsoUserPayload> {
    let config = load_client(db).await?.ok_or_else(|| {
        AppError::BadRequest("This home server is not connected to Homebody Connect.".into())
    })?;
    let client = http_client()?;
    let resp = client
        .post(format!("{}/api/connect/sso/verify", config.relay_url))
        .bearer_auth(&config.node_token)
        .json(&json!({ "token": raw_token }))
        .send()
        .await
        .map_err(|e| {
            AppError::BadRequest(format!("Could not verify homebody.cloud sign-in: {e}"))
        })?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Sign-in link expired or invalid. Try opening your server again from homebody.cloud.",
        ));
    }
    let payload: SsoUserPayload = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid SSO verification response: {e}")))?;

    let stored_email = if payload.email.trim().is_empty() {
        String::new()
    } else {
        encryption::encrypt(payload.email.trim())?
    };
    let _ = sqlx::query!(
        "UPDATE homebody_connect_client SET linked_account_email = $1, updated_at = NOW() WHERE id = 1",
        stored_email
    )
    .execute(db)
    .await;

    Ok(payload)
}

pub async fn remove_app_route(db: &PgPool, hostname: &str) -> Result<()> {
    let Some(config) = load_client(db).await? else {
        return Ok(());
    };
    if !config.owns_zone_hostname(hostname) {
        return Ok(());
    }
    let client = http_client()?;
    let resp = client
        .delete(format!("{}/api/connect/node/routes", config.relay_url))
        .bearer_auth(&config.node_token)
        .json(&json!({ "hostname": hostname }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(parse_relay_error(
            status,
            &text,
            "Could not remove app domain",
        ));
    }
    Ok(())
}

pub async fn verify_custom_domain_route(
    db: &PgPool,
    hostname: &str,
    local_target: &str,
    cname_target: &str,
    txt_name: &str,
    txt_value: &str,
) -> Result<ConnectCustomDomainStatus> {
    let config = load_client(db).await?.ok_or_else(|| {
        AppError::BadRequest("Connect this server to Homebody Cloud first.".into())
    })?;
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Deploy this service first so it has a running local port.".into(),
        ));
    }
    let client = http_client()?;
    let resp = client
        .post(format!(
            "{}/api/connect/node/custom-domains/verify",
            config.relay_url
        ))
        .bearer_auth(&config.node_token)
        .json(&json!({
            "hostname": hostname,
            "local_target": local_target,
            "cname_target": cname_target,
            "txt_name": txt_name,
            "txt_value": txt_value,
        }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Could not verify custom domain on Homebody Cloud",
        ));
    }
    serde_json::from_str::<ConnectCustomDomainStatus>(&text).map_err(|_| {
        AppError::BadRequest("Invalid response from Homebody Connect relay.".to_string())
    })
}

pub async fn remove_custom_domain_route(db: &PgPool, hostname: &str) -> Result<()> {
    let Some(config) = load_client(db).await? else {
        return Ok(());
    };
    let client = http_client()?;
    let resp = client
        .delete(format!(
            "{}/api/connect/node/custom-domains",
            config.relay_url
        ))
        .bearer_auth(&config.node_token)
        .json(&json!({ "hostname": hostname }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect request failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(parse_relay_error(
            status,
            &text,
            "Could not remove custom domain from Homebody Cloud",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FleetConnectTunnel {
    pub node_slug: String,
    pub domain: String,
    pub node_token: String,
    pub tunnel_token: String,
}

/// Provisions an instant `*.homebody.nexus` Cloudflare Tunnel via the Homebody
/// Connect relay for a paired regional Fleet server (zero open ports, zero DNS
/// setup).
pub async fn register_fleet_tunnel(
    relay_url: &str,
    node_name: &str,
    region: &str,
) -> Result<FleetConnectTunnel> {
    let relay = relay_url.trim().trim_end_matches('/');
    let label = format!("{region}-{node_name}");
    let client = http_client()?;
    let resp = client
        .post(format!("{relay}/api/connect/register"))
        .json(&json!({
            "node_name": label,
            "local_port": 8080,
        }))
        .send()
        .await
        .map_err(|e| {
            AppError::BadRequest(format!(
                "Could not reach Homebody Connect relay at {relay}: {e}"
            ))
        })?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Failed to provision fleet tunnel via Homebody Connect",
        ));
    }
    let reg: InstantConnectResponse = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))?;
    Ok(FleetConnectTunnel {
        node_slug: reg.node_slug,
        domain: reg.domain,
        node_token: reg.node_token,
        tunnel_token: reg.tunnel_token,
    })
}

/// Publishes a regional service route (`https://<subdomain>.<domain>`) on a
/// Fleet node's Homebody Connect tunnel pointing to `http://127.0.0.1:<port>`.
pub async fn publish_fleet_route(
    relay_url: &str,
    node_token: &str,
    subdomain: &str,
    local_target: &str,
) -> Result<String> {
    if !cloudflare::is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Invalid loopback target for fleet tunnel route.".to_string(),
        ));
    }
    let relay = relay_url.trim().trim_end_matches('/');
    let client = http_client()?;
    let resp = client
        .put(format!("{relay}/api/connect/node/routes"))
        .bearer_auth(node_token)
        .json(&json!({
            "subdomain": subdomain.trim(),
            "local_target": local_target,
        }))
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Homebody Connect fleet route failed: {e}")))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(parse_relay_error(
            status,
            &text,
            "Could not publish fleet service route",
        ));
    }
    let published: PublishedConnectRoute = serde_json::from_str(&text)
        .map_err(|e| AppError::BadRequest(format!("Invalid relay response: {e}")))?;
    Ok(published.url)
}

/// Removes a published route from a Fleet node's Homebody Connect tunnel.
pub async fn remove_fleet_route(relay_url: &str, node_token: &str, hostname: &str) -> Result<()> {
    let relay = relay_url.trim().trim_end_matches('/');
    let client = http_client()?;
    let _ = client
        .delete(format!("{relay}/api/connect/node/routes"))
        .bearer_auth(node_token)
        .json(&json!({ "hostname": hostname }))
        .send()
        .await;
    Ok(())
}

/// Tears down a Fleet node's Homebody Connect tunnel when the node is deleted.
pub async fn teardown_fleet_tunnel(relay_url: &str, node_token: &str) -> Result<()> {
    let relay = relay_url.trim().trim_end_matches('/');
    let client = http_client()?;
    let _ = client
        .delete(format!("{relay}/api/connect/node"))
        .bearer_auth(node_token)
        .send()
        .await;
    Ok(())
}

pub async fn disconnect_client(db: &PgPool) -> Result<()> {
    let existing = load_client(db).await?;
    if let Some(ref config) = existing
        && let Ok(client) = http_client()
    {
        let _ = client
            .delete(format!("{}/api/connect/node", config.relay_url))
            .bearer_auth(&config.node_token)
            .send()
            .await;
    }

    let _ = node::execute_action(
        NodeAction::StopCloudflareTunnel,
        ActionInput {
            sudo_password: None,
            tunnel_token: None,
            wg_host: None,
        },
    )
    .await;

    sqlx::query!("DELETE FROM homebody_connect_client WHERE id = 1")
        .execute(db)
        .await?;
    crate::infra::edge_tunnel::notify_connect_client_supervisor();
    if let Some(config) = existing {
        let _ = crate::domain::service::Service::clear_domains_for_zone(db, &config.domain).await;
        crate::infra::app_proxy::clear_zone(&config.domain);
    }
    crate::infra::app_proxy::clear_self_host_connect_identity();
    crate::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(db).await;
    Ok(())
}

/// Pulls the latest `homebody.cloud` teams and server-sharing status for this
/// connected self-hosted node and mirrors them into local Postgres.
pub async fn sync_client_teams(db: &PgPool, user: &User) -> Option<NodeTeamsResponse> {
    if is_relay_enabled() {
        return None;
    }
    let config = load_client(db).await.ok().flatten()?;
    if config.node_token.trim().is_empty() {
        return None;
    }
    let resp = CONNECT_HTTP_CLIENT
        .get(format!("{}/api/connect/node/teams", config.relay_url))
        .timeout(Duration::from_secs(4))
        .bearer_auth(&config.node_token)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let payload: NodeTeamsResponse = resp.json().await.ok()?;
    if !payload.teams.is_empty() {
        let _ = Team::sync_from_cloud(db, user, &payload.teams).await;
    }
    Some(payload)
}

/// Deploys (or updates) the Cloudflare Edge Error Worker on `*.homebody.nexus/*`
/// so Cloudflare Tunnel offline errors (`Error 1033` / HTTP 530) and origin
/// unreachable errors (`502`/`52x`) render Homebody's dark branded page right at
/// Cloudflare's edge — even when the home server is completely powered off.
pub async fn ensure_edge_error_worker() {
    if !is_relay_enabled() {
        return;
    }
    let cf = match relay_cloudflare().await {
        Ok(cf) => cf,
        Err(err) => {
            warn!(%err, "skipping Cloudflare edge error worker sync");
            return;
        }
    };
    let client = CLOUDFLARE_HTTP_CLIENT.clone();
    let upload_url = match cf_api_url(&[
        "accounts",
        &cf.account_id,
        "workers",
        "scripts",
        EDGE_ERROR_WORKER_NAME,
    ]) {
        Ok(url) => url,
        Err(_) => {
            warn!("skipping Cloudflare edge error worker sync: invalid account ID");
            return;
        }
    };

    let boundary = "----HomebodyEdgeWorkerBoundary7MA4YWxkTrZu0gW";
    let metadata = json!({
        "main_module": "worker.js",
        "compatibility_date": "2026-01-01"
    });
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"metadata\"; filename=\"metadata.json\"\r\n\
         Content-Type: application/json\r\n\r\n\
         {metadata}\r\n\
         --{boundary}\r\n\
         Content-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\n\
         Content-Type: application/javascript+module\r\n\r\n\
         {EDGE_ERROR_WORKER_SCRIPT}\r\n\
         --{boundary}--\r\n"
    );

    match client
        .put(upload_url)
        .bearer_auth(&cf.api_token)
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(multipart_body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            warn!(
                %status,
                body = %text,
                "could not auto-deploy Homebody edge error worker (add Account: Workers Scripts: Edit + Zone: Workers Routes: Edit to HOMEBODY_CONNECT_CF_API_TOKEN to enable automatic Error 1033 branding)"
            );
            return;
        }
        Err(err) => {
            warn!(%err, "failed contacting Cloudflare Workers API");
            return;
        }
    }

    let nexus_route = format!("*.{}/*", cf.domain);
    bind_edge_error_worker_route(&client, &cf.api_token, &cf.zone_id, &nexus_route).await;

    // Also bind the branded edge error worker to the cloud hub's own domain
    // (e.g. `homebody.cloud/*` and `www.homebody.cloud/*`) whenever the
    // Cloudflare API token has access to that zone, so hub redeploys or blips
    // never fall back to Cloudflare's default white 502 page.
    let hub_origin = crate::infra::origin::resolve(None);
    if let Ok(parsed) = url::Url::parse(&hub_origin)
        && let Some(hub_host) = parsed.host_str().map(str::to_ascii_lowercase)
        && hub_host.contains('.')
        && !hub_host.ends_with(&format!(".{}", cf.domain))
        && hub_host != cf.domain
    {
        let hub_zone_id = resolve_hub_cloudflare_zone_id(&client, &cf.api_token, &hub_host).await;
        if let Some(zone_id) = hub_zone_id {
            let root_route = format!("{hub_host}/*");
            bind_edge_error_worker_route(&client, &cf.api_token, &zone_id, &root_route).await;
            if hub_host.split('.').count() == 2 {
                let www_route = format!("www.{hub_host}/*");
                bind_edge_error_worker_route(&client, &cf.api_token, &zone_id, &www_route).await;
            }
        }
    }
}

async fn resolve_hub_cloudflare_zone_id(
    client: &reqwest::Client,
    api_token: &str,
    hub_host: &str,
) -> Option<String> {
    if let Ok(explicit) = env::var("HOMEBODY_HUB_CF_ZONE_ID") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    // Try exact host first, then apex domain (last 2 labels).
    let mut candidates = vec![hub_host.to_string()];
    let labels: Vec<&str> = hub_host.split('.').collect();
    if labels.len() > 2 {
        candidates.push(format!(
            "{}.{}",
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ));
    }
    for name in candidates {
        let path = format!("/zones?name={name}&status=active");
        if let Ok(resp) = cf_request(client, api_token, reqwest::Method::GET, &path, None).await
            && let Some(id) = resp
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|z| z.get("id"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        {
            return Some(id.to_string());
        }
    }
    None
}

async fn bind_edge_error_worker_route(
    client: &reqwest::Client,
    api_token: &str,
    zone_id: &str,
    route_pattern: &str,
) {
    let routes_path = format!("/zones/{zone_id}/workers/routes");
    let existing = cf_request(client, api_token, reqwest::Method::GET, &routes_path, None).await;
    let already_bound = existing
        .ok()
        .and_then(|v| v.get("result").and_then(|r| r.as_array()).cloned())
        .unwrap_or_default()
        .iter()
        .any(|r| {
            r.get("pattern")
                .and_then(|p| p.as_str())
                .is_some_and(|p| p.eq_ignore_ascii_case(route_pattern))
                && r.get("script")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| s == EDGE_ERROR_WORKER_NAME)
        });

    if !already_bound {
        let payload = json!({
            "pattern": route_pattern,
            "script": EDGE_ERROR_WORKER_NAME,
        });
        match cf_request(
            client,
            api_token,
            reqwest::Method::POST,
            &routes_path,
            Some(&payload),
        )
        .await
        {
            Ok(_) => {
                info!(
                    pattern = %route_pattern,
                    worker = EDGE_ERROR_WORKER_NAME,
                    "bound Homebody branded edge error worker to zone route"
                );
            }
            Err(err) => {
                warn!(
                    %err,
                    pattern = %route_pattern,
                    "uploaded Homebody edge error worker but could not bind zone route (needs Zone: Workers Routes: Edit)"
                );
            }
        }
    } else {
        info!(
            pattern = %route_pattern,
            worker = EDGE_ERROR_WORKER_NAME,
            "updated Homebody branded edge error worker"
        );
    }
}

/// Non-blocking startup hook on `homebody.cloud` to keep the Cloudflare Edge
/// Error Worker deployed on `*.homebody.nexus/*`.
pub fn spawn_edge_error_worker_sync() {
    if !is_relay_enabled() {
        return;
    }
    tokio::spawn(async {
        ensure_edge_error_worker().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_single_level_labels_and_blocks_reserved() {
        assert_eq!(validate_single_level_label("My-Home").unwrap(), "my-home");
        assert!(validate_single_level_label("a.b").is_err());
        assert!(validate_single_level_label("www").is_err());
        assert!(validate_single_level_label("connect").is_err());
        assert!(validate_single_level_label("ab").is_err());
        assert!(validate_single_level_label("-bad").is_err());
    }

    #[test]
    fn normalizes_user_codes() {
        assert_eq!(normalize_user_code("hb-7k4m-9p2q"), "HB-7K4M-9P2Q");
        assert_eq!(normalize_user_code("7k4m9p2q"), "HB-7K4M-9P2Q");
        assert_eq!(normalize_user_code("  HB 7K4M 9P2Q "), "HB-7K4M-9P2Q");
    }

    #[test]
    fn local_return_target_only_allows_loopback_hosts_and_valid_ports() {
        assert_eq!(
            LocalReturnTarget::parse(Some("localhost"), Some(8080)),
            Some(LocalReturnTarget {
                host: "localhost",
                port: 8080
            })
        );
        assert_eq!(
            LocalReturnTarget::parse(Some("127.0.0.1"), Some(9090)),
            Some(LocalReturnTarget {
                host: "127.0.0.1",
                port: 9090
            })
        );
        assert_eq!(LocalReturnTarget::parse(Some("evil.com"), Some(8080)), None);
        assert_eq!(
            LocalReturnTarget::parse(Some("localhost.evil.com"), Some(8080)),
            None
        );
        assert_eq!(LocalReturnTarget::parse(Some("localhost"), Some(0)), None);
        assert_eq!(LocalReturnTarget::parse(None, Some(8080)), None);
    }

    #[test]
    fn builds_single_level_app_subdomains() {
        let cfg = ConnectClientConfig {
            relay_url: DEFAULT_RELAY_URL.to_string(),
            domain: DEFAULT_CONNECT_DOMAIN.to_string(),
            node_id: 1,
            node_slug: "marcello".to_string(),
            dashboard_url: "https://marcello.homebody.nexus".to_string(),
            linked_account_email: String::new(),
            node_token: String::new(),
            tunnel_token: String::new(),
        };
        assert_eq!(cfg.default_app_subdomain("api"), "api-marcello");
        assert!(cfg.owns_zone_hostname("api-marcello.homebody.nexus"));
        assert!(!cfg.owns_zone_hostname("api.example.com"));
    }

    #[test]
    fn detects_cloud_hub_from_env_db_and_configured_origin_without_cf_token() {
        // Default self-hosted server has no CF token, no cloud compute, and no matching origin.
        assert!(!resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: None,
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: None,
            edge_hub_enabled: true,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[Some("https://home.example.com")],
        }));

        // Loopback origins never trigger hub mode even if relay_url is also localhost.
        assert!(!resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: None,
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: None,
            edge_hub_enabled: true,
            relay_url: "http://localhost:8080",
            configured_urls: &[Some("http://localhost:8080")],
        }));

        // Cloud Compute configured via Postgres (/admin/cloud) enables hub mode with Edge Tunnel.
        assert!(resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: None,
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: Some(true),
            edge_hub_enabled: true,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[],
        }));

        // Configured origin or OAuth callback matching homebody.cloud enables hub mode.
        assert!(resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: None,
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: None,
            edge_hub_enabled: true,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[Some("https://homebody.cloud")],
        }));
        assert!(resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: None,
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: None,
            edge_hub_enabled: true,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[Some("https://homebody.cloud/auth/google/callback")],
        }));

        // Explicit HOMEBODY_CLOUD_HUB / HOMEBODY_CONNECT_RELAY takes precedence both ways.
        assert!(resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: Some("true"),
            has_cf_token: false,
            env_cloud_compute: None,
            db_cloud_compute: None,
            edge_hub_enabled: false,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[],
        }));
        assert!(!resolve_relay_enabled_inner(&RelayDetectionInputs {
            explicit_override: Some("false"),
            has_cf_token: true,
            env_cloud_compute: Some("true"),
            db_cloud_compute: Some(true),
            edge_hub_enabled: true,
            relay_url: DEFAULT_RELAY_URL,
            configured_urls: &[Some("https://homebody.cloud")],
        }));
    }
}
