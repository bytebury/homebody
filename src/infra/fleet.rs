//! Phase 2 Multi-Server / Multi-Region Fleet Control Plane, Node Agent CLI,
//! and $0 Cloudflare Edge Geo-Routing Worker deployer.
//!
//! Zero open ports and zero SSH keys required:
//! - Remote regional servers run `homebody node-agent` (1-line Docker command)
//! - The agent connects outbound over HTTPS with a SHA-256 hashed `hb_node_...`
//!   bearer token, polls for deploy/stop jobs, runs blue/green Docker rollouts
//!   locally on its own architecture, and reports status back.
//! - When an environment has a Load Balancer plugin and a Cloudflare custom
//!   domain, admins can enable $0 Cloudflare Edge Geo-Routing in one click.

use crate::domain::deployment::Deployment;
use crate::domain::environment::Environment;
use crate::domain::fleet::{
    EnrollFleetNodeInput, FinishFleetJobInput, FleetDeployJob, FleetEnrollmentConfig,
    FleetHeartbeatInput, FleetNode, ServiceFleetTarget, SetFleetTunnelInput, infer_homebody_region,
};
use crate::domain::load_balancer::{
    CreateLoadBalancerBackend, LoadBalancerBackend, LoadBalancerConfig,
    validate_external_backend_url,
};
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::{ServiceSourceKind, ServiceStatus};
use crate::infra::cloudflare;
use crate::infra::connect;
use crate::infra::docker::{DeploySpec, DockerDriver};
use crate::infra::encryption;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

const FLEET_AGENT_IMAGE: &str = "ghcr.io/bytebury/homebody:latest";
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const EDGE_GEO_WORKER_TEMPLATE: &str = include_str!("../../cloudflare/edge-geo-router-worker.js");
const TUNNEL_PROVISION_RETRY_COOLDOWN: Duration = Duration::from_secs(300);
const MAX_REPORTED_RUNNING_PORTS: usize = 256;

static CLOUDFLARE_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .expect("Homebody Fleet Cloudflare HTTP client init")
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

/// Per-node async locks so concurrent polls/deploys can never race and create
/// duplicate Cloudflare/Connect tunnels for the same fleet node.
static FLEET_TUNNEL_LOCKS: LazyLock<Mutex<HashMap<PrimaryKey, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Per-node cooldown after a skipped/failed auto-provision attempt so 4-second
/// agent polls never hammer the DB or external Cloudflare/Connect APIs.
static FLEET_TUNNEL_RETRY_AFTER: LazyLock<Mutex<HashMap<PrimaryKey, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Last `running_ports` snapshot seen per fleet node (in-memory O(1) short
/// circuit so 4-second polls do zero DB work unless a container port actually
/// changed after a reboot or restart).
static FLEET_LAST_REPORTED_PORTS: LazyLock<Mutex<HashMap<PrimaryKey, BTreeMap<String, u16>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Looks up the most recently reported ephemeral loopback port for a running
/// container on `node_id` from the in-memory heartbeat cache.
pub(crate) fn lookup_reported_port(node_id: PrimaryKey, runtime_ref: &str) -> u16 {
    let key = runtime_ref.trim();
    if key.is_empty() {
        return 0;
    }
    FLEET_LAST_REPORTED_PORTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&node_id)
        .and_then(|ports| ports.get(key).copied())
        .unwrap_or(0)
}

fn fleet_tunnel_lock(node_id: PrimaryKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = FLEET_TUNNEL_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        map.entry(node_id)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

#[derive(Debug, Clone)]
pub struct CreatedFleetPairing {
    pub node: FleetNode,
    pub token: String,
    pub install_command: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetJobSpec {
    #[serde(default)]
    pub project_id: PrimaryKey,
    #[serde(default)]
    pub environment_id: PrimaryKey,
    #[serde(default)]
    pub service_id: PrimaryKey,
    pub project_slug: String,
    pub env_slug: String,
    pub service_slug: String,
    pub service_name: String,
    pub source_kind: String,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub replicas: i32,
    #[serde(default)]
    pub cpu_limit_millicores: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    #[serde(default)]
    pub pids_limit: Option<i32>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub github_token: Option<String>,
    #[serde(default)]
    pub registry_auth: Option<crate::infra::docker::RegistryPullAuth>,
    #[serde(default)]
    pub runtime_ref: String,
    #[serde(default)]
    pub log_tail: usize,
    #[serde(default)]
    pub db_kind: String,
    #[serde(default)]
    pub db_query: String,
    #[serde(default)]
    pub db_read_only: bool,
    #[serde(default = "default_true")]
    pub expose_loopback: bool,
    #[serde(default)]
    pub reuse_cached_image: bool,
    #[serde(default)]
    pub volumes: Vec<String>,
    /// Database/volume backup engine (`postgres` | `sqlite` | `redis` | `volume`)
    /// used for Cloud Failover `db_restore` and `db_dump` jobs.
    #[serde(default)]
    pub backup_engine: String,
    /// Snapshot row ID in `connect_failover_snapshots` for `db_restore`.
    #[serde(default)]
    pub failover_snapshot_id: Option<PrimaryKey>,
    /// Linked `connect_nodes.id` owning the failover snapshot (`db_dump`/`db_restore`).
    #[serde(default)]
    pub failover_node_id: Option<PrimaryKey>,
    /// Source service key (`{project}/{env}/{service}`) for `db_dump`.
    #[serde(default)]
    pub failover_service_key: String,
    /// `service_backups.id` when `db_dump` / `db_restore` is running for a
    /// standard Homebody Backups snapshot (as opposed to Cloud Failover).
    #[serde(default)]
    pub service_backup_id: Option<PrimaryKey>,
    /// Non-empty random token when `db_dump` / `db_restore` transfers an
    /// ephemeral in-browser SQL dump or import payload rather than a persisted
    /// backup or failover blob.
    #[serde(default)]
    pub ephemeral_blob_token: String,
    /// Output format for ephemeral `db_dump` (`"sql"` | `"sql_gz"`).
    #[serde(default)]
    pub db_dump_format: String,
    /// Whether an ephemeral `db_restore` import should reset the schema first.
    #[serde(default)]
    pub db_import_reset_schema: bool,
}

/// Server-side minimum cadence guard (`(node_id, service_id) -> last_ingested_at`)
/// preventing duplicate/replayed Fleet usage ticks from inflating billing.
static FLEET_USAGE_LAST_INGEST: LazyLock<Mutex<HashMap<(PrimaryKey, PrimaryKey), Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

const FLEET_USAGE_MIN_CADENCE: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUsageSample {
    pub runtime_ref: String,
    #[serde(default)]
    pub container_id: String,
    #[serde(default)]
    pub elapsed_secs: i64,
    #[serde(default)]
    pub vcpu_millis_seconds: i64,
    #[serde(default)]
    pub memory_mib_seconds: i64,
    #[serde(default)]
    pub disk_mib_seconds: i64,
    #[serde(default)]
    pub egress_bytes: i64,
    #[serde(default)]
    pub ingress_bytes: i64,
    #[serde(default)]
    pub cpu_pct: f64,
    #[serde(default)]
    pub mem_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentPollRequest {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub cpu_cores: i32,
    #[serde(default)]
    pub ram_mib: i64,
    #[serde(default)]
    pub docker_version: String,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub availability_zone: String,
    #[serde(default)]
    pub free_ram_mib: i64,
    #[serde(default)]
    pub free_disk_mib: i64,
    #[serde(default)]
    pub active_containers: i32,
    #[serde(default)]
    pub container_runtime: String,
    #[serde(default)]
    pub strict_isolation: bool,
    /// Map of running `hb-*` container names to their current loopback host
    /// port, used to automatically re-sync tunnel ingress after host reboots.
    #[serde(default)]
    pub running_ports: BTreeMap<String, u16>,
    /// Periodic (60s) container resource usage ticks reported by remote compute
    /// nodes to feed the control plane's `usage_buckets` ledger.
    #[serde(default)]
    pub usage_reports: Vec<AgentUsageSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedFleetJobPayload {
    pub id: PrimaryKey,
    pub action: String,
    pub spec: FleetJobSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCompleteRequest {
    pub succeeded: bool,
    #[serde(default)]
    pub logs: String,
    #[serde(default)]
    pub runtime_ref: String,
    #[serde(default)]
    pub access_url: String,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub error_message: String,
    /// Actual local Git build seconds measured on the Fleet node (0 for
    /// prebuilt images or AWS CodeBuild deploys so build time is never
    /// double-billed or inflated by queue wait).
    #[serde(default)]
    pub build_secs: i64,
    /// True when a blue/green rollout failed its readiness check and rolled
    /// back automatically, keeping the previously healthy slot live.
    #[serde(default)]
    pub preserve_existing_on_failure: bool,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[derive(Debug, Clone)]
pub struct FleetEnrollmentView {
    pub enabled: bool,
    pub token_prefix: String,
    pub token: String,
    pub default_region: String,
    pub max_nodes: i32,
    pub strict_isolation: bool,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AgentEnrollRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub availability_zone: String,
    #[serde(default)]
    pub instance_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEnrollResponse {
    pub node_id: PrimaryKey,
    pub node_token: String,
    pub name: String,
    pub region: String,
    pub strict_isolation: bool,
}

fn generate_enrollment_token_triple() -> Result<(String, String, String, String)> {
    let mut raw_bytes = [0u8; 32];
    rand::rng().fill(&mut raw_bytes);
    let token = format!("hb_enroll_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
    let token_hash = sha256_hex(&token);
    let token_prefix: String = token.chars().take(18).collect();
    let token_encrypted = encryption::encrypt(&token)?;
    Ok((token, token_hash, token_prefix, token_encrypted))
}

pub async fn load_enrollment_view(db: &PgPool) -> FleetEnrollmentView {
    let cfg = FleetEnrollmentConfig::load(db).await.unwrap_or_default();
    let token = if cfg.token_encrypted.is_empty() {
        String::new()
    } else {
        encryption::decrypt(&cfg.token_encrypted).unwrap_or_default()
    };
    FleetEnrollmentView {
        enabled: cfg.enabled,
        token_prefix: cfg.token_prefix,
        token,
        default_region: cfg.default_region,
        max_nodes: cfg.max_nodes,
        strict_isolation: cfg.strict_isolation,
        updated_at: cfg.updated_at,
    }
}

pub async fn save_enrollment_settings(
    db: &PgPool,
    enabled: bool,
    default_region: &str,
    max_nodes: i32,
    strict_isolation: bool,
    rotate_token: bool,
) -> Result<FleetEnrollmentConfig> {
    let existing = FleetEnrollmentConfig::load(db).await.unwrap_or_default();
    let needs_new_token = rotate_token || (enabled && existing.token_hash.is_empty());
    let (token_hash, token_prefix, token_encrypted) = if needs_new_token {
        let (_, hash, prefix, enc) = generate_enrollment_token_triple()?;
        (hash, prefix, enc)
    } else {
        (
            existing.token_hash,
            existing.token_prefix,
            existing.token_encrypted,
        )
    };
    FleetEnrollmentConfig::save(
        db,
        &FleetEnrollmentConfig {
            enabled,
            token_hash,
            token_prefix,
            token_encrypted,
            default_region: default_region.to_string(),
            max_nodes,
            strict_isolation,
            updated_at: None,
        },
    )
    .await
}

/// Authenticates a cluster enrollment bearer token (`hb_enroll_...`) and
/// enrolls (or idempotently reissues credentials for) a cloud Fleet node.
pub async fn enroll_node_with_bearer(
    db: &PgPool,
    auth_header: &str,
    req: &AgentEnrollRequest,
) -> Result<AgentEnrollResponse> {
    let enroll_token = auth_header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.trim().strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("hb_enroll_") && t.len() >= 32)
        .ok_or(AppError::Unauthorized)?;
    let enroll_hash = sha256_hex(enroll_token);
    let cfg = FleetEnrollmentConfig::find_active_by_token_hash(db, &enroll_hash)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let mut raw_bytes = [0u8; 32];
    rand::rng().fill(&mut raw_bytes);
    let node_token = format!("hb_node_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
    let token_hash = sha256_hex(&node_token);
    let token_prefix: String = node_token.chars().take(16).collect();

    let region = infer_homebody_region(&req.region, &req.availability_zone, &cfg.default_region);
    let node = FleetNode::enroll_or_reissue(
        db,
        EnrollFleetNodeInput {
            name: &req.name,
            region: &region,
            provider: &req.provider,
            availability_zone: &req.availability_zone,
            hostname: &req.hostname,
            external_instance_id: &req.instance_id,
            strict_isolation: cfg.strict_isolation,
            max_nodes: cfg.max_nodes.max(1) as usize,
            token_hash: &token_hash,
            token_prefix: &token_prefix,
        },
    )
    .await?;

    let node = ensure_node_tunnel(db, &node, false).await;
    Ok(AgentEnrollResponse {
        node_id: node.id,
        node_token,
        name: node.name,
        region: node.region,
        strict_isolation: node.strict_isolation,
    })
}

pub async fn create_node_pairing(
    db: &PgPool,
    name: &str,
    region: &str,
    public_url: &str,
    server_url: &str,
) -> Result<CreatedFleetPairing> {
    let mut raw_bytes = [0u8; 32];
    rand::rng().fill(&mut raw_bytes);
    let token = format!("hb_node_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
    let token_hash = sha256_hex(&token);
    let token_prefix: String = token.chars().take(16).collect();

    let node = FleetNode::create(db, name, region, public_url, &token_hash, &token_prefix).await?;
    let node = ensure_node_tunnel(db, &node, true).await;

    let clean_server = server_url.trim().trim_end_matches('/');
    let caps = crate::infra::capabilities::current();
    let mut env_args = format!(
        "HOMEBODY_SERVER_URL={} HOMEBODY_NODE_TOKEN={}",
        shell_single_quote(clean_server),
        shell_single_quote(&token),
    );
    let strict_mode = caps.cloud_compute_enabled || caps.strict_isolation;
    if strict_mode {
        env_args.push_str(" HOMEBODY_STRICT_ISOLATION=true");
    }
    if !node.public_url.is_empty() {
        env_args.push_str(&format!(
            " HOMEBODY_NODE_PUBLIC_URL={}",
            shell_single_quote(&node.public_url)
        ));
    }
    let sh_prefix = if strict_mode { "sudo " } else { "" };
    let install_command = format!(
        "curl -fsSL {}/api/fleet/agent.sh | {sh_prefix}{env_args} sh",
        shell_single_quote(clean_server)
    );

    Ok(CreatedFleetPairing {
        node,
        token,
        install_command,
    })
}

/// Ensures `node` has an auto-provisioned Cloudflare or Homebody Connect tunnel
/// so deployed regional services automatically get HTTPS URLs with zero manual
/// DNS or URL entry. Serialized per-node (prevents duplicate tunnels) with a
/// 5-minute cooldown when `force == false` so agent polling never hammers APIs.
pub async fn ensure_node_tunnel(db: &PgPool, node: &FleetNode, force: bool) -> FleetNode {
    if node.has_tunnel() {
        return node.clone();
    }

    if !force {
        let now = Instant::now();
        let cooling_down = FLEET_TUNNEL_RETRY_AFTER
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node.id)
            .is_some_and(|until| now < *until);
        if cooling_down {
            return node.clone();
        }
    }

    let lock = fleet_tunnel_lock(node.id);
    let _guard = lock.lock().await;

    // Re-check persisted state inside the lock so concurrent requests never
    // create a duplicate Cloudflare/Connect tunnel.
    let fresh = match FleetNode::find_by_id(db, node.id).await {
        Ok(Some(n)) => n,
        _ => return node.clone(),
    };
    if fresh.has_tunnel() {
        return fresh;
    }

    // 0. On Cloud Compute with Homebody Edge Tunnel enabled, provision a
    //    zero-DNS-limit wildcard Edge tunnel (`provider = "edge"`) so new
    //    compute nodes need zero Cloudflare Tunnels and zero per-app DNS CNAMEs.
    if crate::infra::capabilities::current().cloud_compute_enabled
        && crate::infra::edge_tunnel::is_edge_hub_enabled()
    {
        let edge_dom = crate::infra::edge_tunnel::edge_domain(db).await;
        let edge_tid = format!("edge-fleet-{}", fresh.id);
        if let Ok(updated) = FleetNode::set_tunnel(
            db,
            fresh.id,
            SetFleetTunnelInput {
                provider: "edge",
                tunnel_id: &edge_tid,
                tunnel_domain: &edge_dom,
                tunnel_zone_id: "edge",
                tunnel_token_encrypted: "",
                tunnel_api_token_encrypted: "",
            },
        )
        .await
        {
            FLEET_TUNNEL_RETRY_AFTER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&fresh.id);
            return updated;
        }
    }

    // 1. Prefer BYO Cloudflare when connected so routes live on the user's own zone.
    if let Ok(Some(cf)) = cloudflare::load_config(db).await
        && !cf.default_zone_id.is_empty()
        && !cf.default_zone_name.is_empty()
    {
        match cloudflare::create_fleet_tunnel(&cf, fresh.id, &fresh.region).await {
            Ok((tunnel_id, run_token)) => {
                if let Ok(token_enc) = encryption::encrypt(&run_token)
                    && let Ok(updated) = FleetNode::set_tunnel(
                        db,
                        fresh.id,
                        SetFleetTunnelInput {
                            provider: "cloudflare",
                            tunnel_id: &tunnel_id,
                            tunnel_domain: &cf.default_zone_name,
                            tunnel_zone_id: &cf.default_zone_id,
                            tunnel_token_encrypted: &token_enc,
                            tunnel_api_token_encrypted: "",
                        },
                    )
                    .await
                {
                    FLEET_TUNNEL_RETRY_AFTER
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&fresh.id);
                    return updated;
                }
            }
            Err(err) => {
                warn!(
                    fleet_node_id = fresh.id,
                    error = %err,
                    "could not auto-provision Cloudflare tunnel for fleet node"
                );
            }
        }
    }

    // 2. Otherwise fall back to Homebody Connect (`*.homebody.nexus`) when paired.
    if let Ok(Some(hc)) = connect::load_client(db).await {
        match connect::register_fleet_tunnel(&hc.relay_url, &fresh.name, &fresh.region).await {
            Ok(tunnel) => {
                if let (Ok(tunnel_enc), Ok(api_enc)) = (
                    encryption::encrypt(&tunnel.tunnel_token),
                    encryption::encrypt(&tunnel.node_token),
                ) && let Ok(updated) = FleetNode::set_tunnel(
                    db,
                    fresh.id,
                    SetFleetTunnelInput {
                        provider: "connect",
                        tunnel_id: &tunnel.node_slug,
                        tunnel_domain: &tunnel.domain,
                        tunnel_zone_id: &hc.relay_url,
                        tunnel_token_encrypted: &tunnel_enc,
                        tunnel_api_token_encrypted: &api_enc,
                    },
                )
                .await
                {
                    FLEET_TUNNEL_RETRY_AFTER
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&fresh.id);
                    return updated;
                }
            }
            Err(err) => {
                warn!(
                    fleet_node_id = fresh.id,
                    error = %err,
                    "could not auto-provision Homebody Connect tunnel for fleet node"
                );
            }
        }
    }

    FLEET_TUNNEL_RETRY_AFTER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(fresh.id, Instant::now() + TUNNEL_PROVISION_RETRY_COOLDOWN);
    fresh
}

/// Self-heals a Fleet node whose persisted Cloudflare tunnel ID no longer
/// exists in Cloudflare (`Tunnel not found`). On Cloud Compute with Homebody
/// Edge Tunnel enabled, migrates the node seamlessly to `"edge"` and cleans up
/// any stale per-app CNAMEs pointing at the dead tunnel. Otherwise provisions a
/// replacement Cloudflare tunnel.
async fn recover_missing_node_tunnel(db: &PgPool, node: &FleetNode) -> Option<FleetNode> {
    let prefer_edge = crate::infra::capabilities::current().cloud_compute_enabled
        && crate::infra::edge_tunnel::is_edge_hub_enabled();
    recover_missing_node_tunnel_with_edge(db, node, prefer_edge).await
}

async fn recover_missing_node_tunnel_with_edge(
    db: &PgPool,
    node: &FleetNode,
    prefer_edge: bool,
) -> Option<FleetNode> {
    let lock = fleet_tunnel_lock(node.id);
    let _guard = lock.lock().await;

    let fresh = FleetNode::find_by_id(db, node.id).await.ok().flatten()?;
    // Another concurrent caller already recovered or migrated this node.
    if fresh.tunnel_provider != "cloudflare" || fresh.tunnel_id != node.tunnel_id {
        return Some(fresh);
    }

    let old_tunnel_id = fresh.tunnel_id.clone();
    let old_zone_id = fresh.tunnel_zone_id.clone();
    let cf_opt = cloudflare::load_config(db).await.ok().flatten();

    if prefer_edge {
        let edge_dom = crate::infra::edge_tunnel::edge_domain(db).await;
        let edge_tid = format!("edge-fleet-{}", fresh.id);
        let updated = FleetNode::set_tunnel(
            db,
            fresh.id,
            SetFleetTunnelInput {
                provider: "edge",
                tunnel_id: &edge_tid,
                tunnel_domain: &edge_dom,
                tunnel_zone_id: "edge",
                tunnel_token_encrypted: "",
                tunnel_api_token_encrypted: "",
            },
        )
        .await
        .ok()?;
        FLEET_TUNNEL_RETRY_AFTER
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fresh.id);
        crate::infra::edge_tunnel::hydrate_routes_from_db(db).await;
        if let Some(cf) = cf_opt {
            let zone_id = if !old_zone_id.is_empty() && old_zone_id != "edge" {
                old_zone_id
            } else {
                cf.default_zone_id.clone()
            };
            tokio::spawn(async move {
                cloudflare::delete_stale_tunnel_cnames(&cf, &zone_id, &old_tunnel_id).await;
            });
        }
        warn!(
            fleet_node_id = fresh.id,
            "migrated fleet node from missing Cloudflare tunnel to Homebody Edge Tunnel"
        );
        return Some(updated);
    }

    let cf = cf_opt?;
    if cf.default_zone_id.is_empty() || cf.default_zone_name.is_empty() {
        return None;
    }
    let (tunnel_id, run_token) =
        match cloudflare::create_fleet_tunnel(&cf, fresh.id, &fresh.region).await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(
                    fleet_node_id = fresh.id,
                    error = %err,
                    "failed to re-provision missing Cloudflare tunnel for fleet node"
                );
                return None;
            }
        };
    let token_enc = encryption::encrypt(&run_token).ok()?;
    let updated = FleetNode::set_tunnel(
        db,
        fresh.id,
        SetFleetTunnelInput {
            provider: "cloudflare",
            tunnel_id: &tunnel_id,
            tunnel_domain: &cf.default_zone_name,
            tunnel_zone_id: &cf.default_zone_id,
            tunnel_token_encrypted: &token_enc,
            tunnel_api_token_encrypted: "",
        },
    )
    .await
    .ok()?;
    FLEET_TUNNEL_RETRY_AFTER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&fresh.id);
    let zone_id = if !old_zone_id.is_empty() && old_zone_id != "edge" {
        old_zone_id
    } else {
        cf.default_zone_id.clone()
    };
    tokio::spawn(async move {
        cloudflare::delete_stale_tunnel_cnames(&cf, &zone_id, &old_tunnel_id).await;
    });
    warn!(
        fleet_node_id = fresh.id,
        "re-provisioned missing Cloudflare tunnel for fleet node"
    );
    Some(updated)
}

/// Decrypts the fleet node's auto-provisioned `cloudflared` connector token so
/// the authenticated `node-agent` can keep its tunnel container running.
pub fn decrypt_node_tunnel_token(node: &FleetNode) -> Option<String> {
    if !node.has_tunnel() {
        return None;
    }
    encryption::decrypt(&node.tunnel_token_encrypted)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Builds a deterministic, collision-free single DNS subdomain label (`<= 63`
/// chars) for a service deployed onto a specific fleet node.
///
/// On shared `*.homebody.nexus` (Homebody Connect), incorporates a deterministic
/// 6-char hash of the globally unique relay `tunnel_id` so two independent
/// Homebody users with `node.id == 1` never collide. On private BYO Cloudflare
/// zones, uses a concise `-n{node_id}` suffix.
pub fn fleet_service_subdomain(
    service_slug: &str,
    env_slug: &str,
    region: &str,
    node_id: PrimaryKey,
    tunnel_provider: &str,
    tunnel_id: &str,
) -> String {
    let sanitize = |raw: &str| -> String {
        let mut out = String::new();
        let mut last_dash = true;
        for ch in raw.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_lowercase());
                last_dash = false;
            } else if !last_dash {
                out.push('-');
                last_dash = true;
            }
        }
        out.trim_matches('-').to_string()
    };
    let svc = sanitize(service_slug);
    let env = sanitize(env_slug);
    let reg = sanitize(region);
    let suffix = if tunnel_provider == "connect" && !tunnel_id.trim().is_empty() {
        let digest = sha256_hex(&format!("{}:{node_id}", tunnel_id.trim()));
        format!("-{}", &digest[..6])
    } else {
        format!("-n{node_id}")
    };
    let mut base = if env.is_empty() || env == "production" {
        format!("{svc}-{reg}")
    } else {
        format!("{svc}-{env}-{reg}")
    };
    base = base.trim_matches('-').to_string();
    if base.is_empty() {
        base = "app".to_string();
    }
    let max_base = 63usize.saturating_sub(suffix.len());
    if base.len() > max_base {
        base.truncate(max_base);
        base = base.trim_end_matches('-').to_string();
    }
    format!("{base}{suffix}")
}

async fn publish_fleet_service_route(
    db: &PgPool,
    node: &FleetNode,
    service: &Service,
    env: &Environment,
    local_port: u16,
) -> Option<String> {
    if local_port == 0 {
        return None;
    }
    let node = ensure_node_tunnel(db, node, true).await;
    if !node.has_tunnel() {
        return None;
    }
    let (url, tunnel_missing) =
        publish_fleet_service_route_once(db, &node, service, env, local_port).await;
    if url.is_some() || !tunnel_missing {
        return url;
    }
    let recovered = recover_missing_node_tunnel(db, &node).await?;
    publish_fleet_service_route_once(db, &recovered, service, env, local_port)
        .await
        .0
}

async fn publish_fleet_service_route_once(
    db: &PgPool,
    node: &FleetNode,
    service: &Service,
    env: &Environment,
    local_port: u16,
) -> (Option<String>, bool) {
    // Security: always force loopback target from the numeric port so a remote
    // agent can never inject an external host or metadata IP into a tunnel rule.
    let local_target = format!("http://127.0.0.1:{local_port}");
    let scoped_service_slug = if crate::infra::capabilities::current().cloud_compute_enabled {
        format!("{}-s{}", service.slug.as_str(), service.id)
    } else {
        service.slug.to_string()
    };
    let subdomain = fleet_service_subdomain(
        &scoped_service_slug,
        env.slug.as_str(),
        &node.region,
        node.id,
        &node.tunnel_provider,
        &node.tunnel_id,
    );

    match node.tunnel_provider.as_str() {
        "edge" => {
            let domain = if node.tunnel_domain.trim().is_empty() {
                crate::infra::edge_tunnel::edge_domain(db).await
            } else {
                node.tunnel_domain.trim().to_ascii_lowercase()
            };
            let hostname = format!("{subdomain}.{domain}");
            crate::infra::edge_tunnel::upsert_route_target(
                &hostname,
                crate::infra::edge_tunnel::EdgeRouteTarget {
                    tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
                    local_port,
                    service_id: Some(service.id),
                },
            );
            (Some(format!("https://{hostname}")), false)
        }
        "cloudflare" => {
            let Some(cf) = cloudflare::load_config(db).await.ok().flatten() else {
                let can_migrate_edge = crate::infra::capabilities::current().cloud_compute_enabled
                    && crate::infra::edge_tunnel::is_edge_hub_enabled();
                return (None, can_migrate_edge);
            };
            let Some(hostname) = cloudflare::build_hostname(&subdomain, &node.tunnel_domain).ok()
            else {
                return (None, false);
            };
            match cloudflare::publish_hostname_on_tunnel(
                &cf,
                &node.tunnel_id,
                &node.tunnel_zone_id,
                &hostname,
                &local_target,
            )
            .await
            {
                Ok(url) => (Some(url), false),
                Err(err) => {
                    let missing = cloudflare::is_tunnel_not_found_error(&err);
                    warn!(
                        fleet_node_id = node.id,
                        service_id = service.id,
                        error = %err,
                        "failed to publish Cloudflare fleet route"
                    );
                    (None, missing)
                }
            }
        }
        "connect" => {
            let Some(node_token) = encryption::decrypt(&node.tunnel_api_token_encrypted).ok()
            else {
                return (None, false);
            };
            match connect::publish_fleet_route(
                &node.tunnel_zone_id,
                &node_token,
                &subdomain,
                &local_target,
            )
            .await
            {
                Ok(url) => (Some(url), false),
                Err(err) => {
                    warn!(
                        fleet_node_id = node.id,
                        service_id = service.id,
                        error = %err,
                        "failed to publish Homebody Connect fleet route"
                    );
                    (None, false)
                }
            }
        }
        _ => (None, false),
    }
}

/// Removes a published service route from a fleet node's auto-provisioned
/// tunnel and cleans up any Load Balancer backend pointing at it.
pub async fn cleanup_fleet_target_route(db: &PgPool, node: &FleetNode, public_url: &str) {
    let clean = public_url.trim().trim_end_matches('/');
    if clean.is_empty() {
        return;
    }
    cleanup_removed_fleet_node_backends(db, clean).await;

    let Some(hostname) = cloudflare::hostname_from_url(clean) else {
        return;
    };
    let domain = node.tunnel_domain.trim().to_ascii_lowercase();
    let belongs_to_tunnel = !domain.is_empty()
        && (hostname.eq_ignore_ascii_case(&domain) || hostname.ends_with(&format!(".{domain}")));
    if !belongs_to_tunnel {
        return;
    }
    match node.tunnel_provider.as_str() {
        "edge" => {
            crate::infra::edge_tunnel::remove_route_for_tunnel(
                &hostname,
                crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
            );
        }
        "cloudflare" => {
            if let Ok(Some(cf)) = cloudflare::load_config(db).await {
                let _ =
                    cloudflare::remove_hostname_on_tunnel(&cf, &node.tunnel_id, &hostname).await;
            }
        }
        "connect" => {
            if let Ok(node_token) = encryption::decrypt(&node.tunnel_api_token_encrypted) {
                let _ =
                    connect::remove_fleet_route(&node.tunnel_zone_id, &node_token, &hostname).await;
            }
        }
        _ => {}
    }
}

/// Cleans up Load Balancer backends and fleet tunnel DNS/ingress routes for
/// every fleet target assigned to a service before that service is deleted.
pub async fn cleanup_service_fleet_routes(db: &PgPool, service_id: PrimaryKey) {
    let targets = ServiceFleetTarget::list_for_service(db, service_id)
        .await
        .unwrap_or_default();
    if targets.is_empty() {
        return;
    }
    let nodes = FleetNode::list_all(db).await.unwrap_or_default();
    cleanup_removed_service_targets(db, &targets, &nodes).await;

    // Also remove any user-named `.homebody.nexus` (`fleet_named`) or custom
    // external (`fleet_custom`) domains attached to this service's Fleet node.
    if let Ok(domains) = Service::list_domains(db, service_id).await {
        let cf = cloudflare::load_config(db).await.ok().flatten();
        for target in &targets {
            let Some(node) = nodes.iter().find(|n| n.id == target.fleet_node_id) else {
                continue;
            };
            for dom in &domains {
                if matches!(dom.provider.as_str(), "fleet_named" | "fleet_custom") {
                    crate::infra::edge_tunnel::remove_route_for_tunnel(
                        &dom.hostname,
                        crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
                    );
                }
            }
            let Some(ref cf) = cf else {
                continue;
            };
            if node.tunnel_provider == "edge" {
                for dom in &domains {
                    if dom.provider == "fleet_custom" {
                        let zone_id = if !dom.zone_id.is_empty() && dom.zone_id != "edge" {
                            dom.zone_id.as_str()
                        } else if !cf.default_zone_id.is_empty() {
                            cf.default_zone_id.as_str()
                        } else {
                            node.tunnel_zone_id.as_str()
                        };
                        let ch_id = (!dom.cf_custom_hostname_id.is_empty())
                            .then_some(dom.cf_custom_hostname_id.as_str());
                        let _ = cloudflare::delete_saas_custom_hostname(
                            cf,
                            zone_id,
                            &dom.hostname,
                            ch_id,
                        )
                        .await;
                    }
                }
                continue;
            }
            if node.tunnel_provider != "cloudflare" || !node.has_tunnel() {
                continue;
            }
            for dom in &domains {
                match dom.provider.as_str() {
                    "fleet_named" => {
                        let _ = cloudflare::remove_hostname_on_tunnel(
                            cf,
                            &node.tunnel_id,
                            &dom.hostname,
                        )
                        .await;
                    }
                    "fleet_custom" => {
                        let zone_id = if !dom.zone_id.is_empty() && dom.zone_id != "edge" {
                            dom.zone_id.as_str()
                        } else {
                            node.tunnel_zone_id.as_str()
                        };
                        let _ = cloudflare::remove_custom_hostname_on_tunnel(
                            cf,
                            &node.tunnel_id,
                            zone_id,
                            &dom.hostname,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        }
    }
}

fn is_reserved_cloud_subdomain(label: &str) -> bool {
    matches!(
        label,
        "www"
            | "api"
            | "app"
            | "admin"
            | "auth"
            | "mail"
            | "status"
            | "docs"
            | "cdn"
            | "connect"
            | "relay"
            | "dashboard"
            | "homebody"
            | "billing"
            | "mcp"
            | "git"
            | "registry"
            | "build"
            | "builds"
            | "cloud"
            | "fleet"
            | "web"
            | "edge"
            | "ns1"
            | "ns2"
            | "smtp"
            | "imap"
            | "pop"
            | "ftp"
            | "ssh"
            | "vpn"
            | "proxy"
            | "static"
            | "assets"
            | "blog"
            | "support"
            | "help"
            | "staging"
            | "dev"
            | "prod"
            | "internal"
            | "localhost"
            | "fallback"
    )
}

async fn resolve_service_fleet_route_context(
    db: &PgPool,
    service_id: PrimaryKey,
) -> Result<(ServiceFleetTarget, FleetNode, u16)> {
    let targets = ServiceFleetTarget::list_for_service(db, service_id).await?;
    let all_nodes = FleetNode::list_all(db).await?;
    let (target, node) = targets
        .into_iter()
        .find_map(|t| {
            let n = all_nodes
                .iter()
                .find(|n| n.id == t.fleet_node_id && n.is_online() && n.has_tunnel())?
                .clone();
            (t.status == "running" && !t.runtime_ref.trim().is_empty()).then_some((t, n))
        })
        .ok_or_else(|| {
            AppError::Conflict("Deploy this service first before attaching a domain.".into())
        })?;

    let mut local_port = FLEET_LAST_REPORTED_PORTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&node.id)
        .and_then(|ports| ports.get(target.runtime_ref.trim()).copied())
        .unwrap_or(0);

    if local_port == 0 && target.local_port > 0 {
        local_port = u16::try_from(target.local_port).unwrap_or(0);
    }

    if local_port == 0
        && node.tunnel_provider == "cloudflare"
        && let Ok(Some(cf)) = cloudflare::load_config(db).await
        && let Some(existing_host) = cloudflare::hostname_from_url(&target.public_url)
    {
        local_port = cloudflare::lookup_tunnel_ingress_port(&cf, &node.tunnel_id, &existing_host)
            .await
            .unwrap_or(0);
    }

    if local_port == 0 {
        return Err(AppError::Conflict(
            "Service container port is still syncing. Retry in a few seconds or redeploy.".into(),
        ));
    }

    Ok((target, node, local_port))
}

async fn ensure_fleet_cname_target(
    db: &PgPool,
    service: &Service,
    target: &ServiceFleetTarget,
    node: &FleetNode,
    local_port: u16,
) -> String {
    if let Some(host) = cloudflare::hostname_from_url(&target.public_url) {
        if target.public_url.trim().starts_with("https://") {
            let has_fleet_row = Service::list_domains(db, service.id)
                .await
                .map(|list| {
                    list.iter()
                        .any(|d| d.provider == "fleet" && d.hostname.eq_ignore_ascii_case(&host))
                })
                .unwrap_or(false);
            if !has_fleet_row {
                let _ =
                    Service::replace_fleet_domain(db, service.id, &host, &target.public_url).await;
            }
        }
        return host;
    }

    if let Ok(domains) = Service::list_domains(db, service.id).await
        && let Some(existing) = domains
            .iter()
            .find(|d| d.provider == "fleet")
            .or_else(|| domains.iter().find(|d| d.provider == "fleet_named"))
    {
        return existing.hostname.clone();
    }

    if let Ok(env) = Environment::find_by_id(db, service.environment_id).await
        && let Some(url) = publish_fleet_service_route(db, node, service, &env, local_port).await
        && let Some(host) = cloudflare::hostname_from_url(&url)
    {
        let _ = ServiceFleetTarget::mark_result(
            db,
            service.id,
            node.id,
            &target.status,
            &target.runtime_ref,
            &url,
            "",
        )
        .await;
        if url.starts_with("https://") {
            let _ = Service::replace_fleet_domain(db, service.id, &host, &url).await;
        }
        return host;
    }

    String::new()
}

/// Resolves (and self-heals if missing) the Cloud Compute CNAME target hostname
/// for a running service so custom domain DNS instructions and 1-click DNS
/// setup always have a concrete target.
pub async fn resolve_or_ensure_fleet_cname_target(db: &PgPool, service: &Service) -> String {
    if let Ok(domains) = Service::list_domains(db, service.id).await
        && let Some(existing) = domains
            .iter()
            .find(|d| d.provider == "fleet")
            .or_else(|| domains.iter().find(|d| d.provider == "fleet_named"))
    {
        return existing.hostname.clone();
    }

    if let Ok(targets) = ServiceFleetTarget::list_for_service(db, service.id).await {
        for target in &targets {
            if let Some(host) = cloudflare::hostname_from_url(&target.public_url) {
                if target.public_url.trim().starts_with("https://") {
                    let _ =
                        Service::replace_fleet_domain(db, service.id, &host, &target.public_url)
                            .await;
                }
                return host;
            }
        }
    }

    if let Ok((target, node, local_port)) =
        resolve_service_fleet_route_context(db, service.id).await
    {
        return ensure_fleet_cname_target(db, service, &target, &node, local_port).await;
    }

    String::new()
}

/// Publishes a user-chosen `*.homebody.nexus` (or configured zone) subdomain
/// on the service's Cloud Compute Fleet node tunnel (`provider = 'fleet_named'`).
pub async fn publish_custom_fleet_subdomain(
    db: &PgPool,
    service: &Service,
    raw_subdomain: &str,
) -> Result<String> {
    if service.source_kind == ServiceSourceKind::Plugin {
        return Err(AppError::BadRequest(
            "Database and plugin services stay private on the internal network.".into(),
        ));
    }
    let sub = raw_subdomain.trim().trim_matches('.').to_ascii_lowercase();
    if sub.len() < 2
        || sub.len() > 63
        || sub.starts_with('-')
        || sub.ends_with('-')
        || sub.contains('.')
        || !sub.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(AppError::BadRequest(
            "Subdomain must be 2 to 63 lowercase letters, digits, or hyphens (no dots).".into(),
        ));
    }
    if is_reserved_cloud_subdomain(&sub) {
        return Err(AppError::BadRequest(format!(
            "Subdomain '{sub}' is reserved. Choose a different name."
        )));
    }

    let (_target, node, local_port) = resolve_service_fleet_route_context(db, service.id).await?;
    match publish_named_subdomain_on_node(db, &node, service, &sub, local_port).await {
        Ok(url) => Ok(url),
        Err(err)
            if node.tunnel_provider == "cloudflare"
                && (cloudflare::is_tunnel_not_found_error(&err)
                    || (crate::infra::capabilities::current().cloud_compute_enabled
                        && crate::infra::edge_tunnel::is_edge_hub_enabled()
                        && matches!(&err, AppError::Conflict(_)))) =>
        {
            let Some(recovered) = recover_missing_node_tunnel(db, &node).await else {
                return Err(err);
            };
            publish_named_subdomain_on_node(db, &recovered, service, &sub, local_port).await
        }
        Err(err) => Err(err),
    }
}

async fn publish_named_subdomain_on_node(
    db: &PgPool,
    node: &FleetNode,
    service: &Service,
    sub: &str,
    local_port: u16,
) -> Result<String> {
    let local_target = format!("http://127.0.0.1:{local_port}");

    let (hostname, https_url, zone_id) = match node.tunnel_provider.as_str() {
        "edge" => {
            let domain = if node.tunnel_domain.trim().is_empty() {
                crate::infra::edge_tunnel::edge_domain(db).await
            } else {
                node.tunnel_domain.trim().to_ascii_lowercase()
            };
            let hostname = format!("{sub}.{domain}");
            if let Some(owner_id) = Service::find_domain_owner(db, &hostname).await?
                && owner_id != service.id
            {
                return Err(AppError::Conflict(format!(
                    "Domain '{hostname}' is already claimed by another service."
                )));
            }
            if crate::infra::connect::is_hostname_claimed_by_connect(db, &hostname).await? {
                return Err(AppError::Conflict(format!(
                    "Domain '{hostname}' is already claimed by a Homebody Connect server."
                )));
            }
            let url = format!("https://{hostname}");
            Service::upsert_domain(db, service.id, &hostname, &url, "fleet_named", "edge").await?;
            crate::infra::edge_tunnel::set_route_target(
                &hostname,
                crate::infra::edge_tunnel::EdgeRouteTarget {
                    tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
                    local_port,
                    service_id: Some(service.id),
                },
            );
            return Ok(url);
        }
        "cloudflare" => {
            let cf = cloudflare::load_config(db)
                .await?
                .ok_or_else(|| AppError::Conflict("Cloud routing is not configured yet.".into()))?;
            let zone_domain = if cf.default_zone_name.is_empty() {
                node.tunnel_domain.as_str()
            } else {
                cf.default_zone_name.as_str()
            };
            let zone_id = if cf.default_zone_id.is_empty() {
                node.tunnel_zone_id.clone()
            } else {
                cf.default_zone_id.clone()
            };
            let hostname = cloudflare::build_hostname(sub, zone_domain)?;
            if let Some(owner_id) = Service::find_domain_owner(db, &hostname).await?
                && owner_id != service.id
            {
                return Err(AppError::Conflict(format!(
                    "Domain '{hostname}' is already claimed by another service."
                )));
            }
            if cloudflare::hostname_from_url(&cf.dashboard_url)
                .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
            {
                return Err(AppError::Conflict(format!(
                    "Domain '{hostname}' is reserved."
                )));
            }
            let url = cloudflare::publish_hostname_on_tunnel(
                &cf,
                &node.tunnel_id,
                &zone_id,
                &hostname,
                &local_target,
            )
            .await?;
            (hostname, url, zone_id)
        }
        "connect" => {
            let hostname = format!("{sub}.{}", node.tunnel_domain.to_ascii_lowercase());
            if let Some(owner_id) = Service::find_domain_owner(db, &hostname).await?
                && owner_id != service.id
            {
                return Err(AppError::Conflict(format!(
                    "Domain '{hostname}' is already claimed by another service."
                )));
            }
            let node_token = encryption::decrypt(&node.tunnel_api_token_encrypted)?;
            let url =
                connect::publish_fleet_route(&node.tunnel_zone_id, &node_token, sub, &local_target)
                    .await?;
            (hostname, url, node.tunnel_zone_id.clone())
        }
        _ => {
            return Err(AppError::Conflict(
                "Compute server tunnel is not ready yet.".into(),
            ));
        }
    };

    Service::upsert_domain(
        db,
        service.id,
        &hostname,
        &https_url,
        "fleet_named",
        &zone_id,
    )
    .await?;
    Ok(https_url)
}

/// Publishes an external user custom domain (e.g. `app.yourdomain.com`) on the
/// service's Cloud Compute Fleet node tunnel (`provider = 'fleet_custom'`).
pub async fn publish_custom_fleet_external_domain(
    db: &PgPool,
    is_admin: bool,
    service: &Service,
    raw_domain: &str,
) -> Result<String> {
    if service.source_kind == ServiceSourceKind::Plugin {
        return Err(AppError::BadRequest(
            "Database and plugin services stay private on the internal network.".into(),
        ));
    }
    let hostname = cloudflare::validate_custom_domain_hostname(raw_domain)?;
    let (target, node, local_port) = resolve_service_fleet_route_context(db, service.id).await?;
    let cf = cloudflare::load_config(db).await?;
    if node.tunnel_provider != "edge" && cf.is_none() {
        return Err(AppError::Conflict(
            "Cloud routing is not configured yet.".into(),
        ));
    }

    // Prevent non-admin Cloud Compute users from claiming any platform-owned
    // zone (e.g. `*.homebody.nexus`, `*.homebody.cloud`, or admin Cloudflare zones).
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
    if is_platform_zone && !is_admin {
        return Err(AppError::BadRequest(
            "Use the subdomain form above for .homebody.nexus domains, or enter your own external domain."
                .into(),
        ));
    }

    if let Some(owner_id) = Service::find_domain_owner(db, &hostname).await?
        && owner_id != service.id
    {
        return Err(AppError::Conflict(format!(
            "Domain '{hostname}' is already attached to another service."
        )));
    }
    if crate::infra::connect::is_hostname_claimed_by_connect(db, &hostname).await? {
        return Err(AppError::Conflict(format!(
            "Domain '{hostname}' is already claimed by a Homebody Connect server."
        )));
    }
    if cf
        .as_ref()
        .and_then(|c| cloudflare::hostname_from_url(&c.dashboard_url))
        .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
    {
        return Err(AppError::Conflict(format!(
            "Domain '{hostname}' is reserved."
        )));
    }

    let https_url = format!("https://{hostname}");
    let zone_id = if node.tunnel_provider == "edge" {
        cf.as_ref()
            .map(|c| c.default_zone_id.as_str())
            .filter(|z| !z.is_empty())
            .unwrap_or("edge")
    } else {
        let cf_ref = cf
            .as_ref()
            .ok_or_else(|| AppError::Conflict("Cloud routing is not configured yet.".into()))?;
        if node.tunnel_provider != "cloudflare" {
            return Err(AppError::Conflict(
                "Custom external domains require a Cloudflare or Edge-backed compute server."
                    .into(),
            ));
        }
        if cf_ref.default_zone_id.is_empty() {
            node.tunnel_zone_id.as_str()
        } else {
            cf_ref.default_zone_id.as_str()
        }
    };

    // Create the claim in `pending` state first so an unverified user can never
    // hijack `EDGE_ROUTES` or squat a domain before proving DNS ownership.
    let _ = ensure_fleet_cname_target(db, service, &target, &node, local_port).await;
    let token = crate::infra::domain_verify::generate_verification_token();
    let txt_name = crate::infra::domain_verify::ownership_txt_name(&hostname);
    let txt_value = crate::infra::domain_verify::ownership_txt_value(&token);
    Service::upsert_pending_domain(
        db,
        service.id,
        crate::domain::service::PendingDomainInput {
            hostname: &hostname,
            url: &https_url,
            provider: "fleet_custom",
            zone_id,
            verification_token: &token,
            ownership_txt_name: &txt_name,
            ownership_txt_value: &txt_value,
            last_error: "",
        },
    )
    .await?;

    // Best-effort immediate check in case DNS records were already configured.
    let _ = verify_fleet_custom_domain(db, service, &hostname).await;

    Ok(https_url)
}

/// Verifies DNS ownership and provisions/polls automatic edge SSL for a
/// `fleet_custom` domain on Homebody Cloud.
pub async fn verify_fleet_custom_domain(
    db: &PgPool,
    service: &Service,
    hostname: &str,
) -> Result<crate::domain::service::ServiceDomain> {
    let clean_host = hostname.trim().to_ascii_lowercase();
    let Some(dom) = Service::find_service_domain(db, service.id, &clean_host).await? else {
        return Err(AppError::NotFound(
            "Custom domain not found on this service.".into(),
        ));
    };
    if dom.provider != "fleet_custom" {
        return Err(AppError::BadRequest(
            "Only custom domains require DNS verification.".into(),
        ));
    }

    let (target, mut node, local_port) =
        resolve_service_fleet_route_context(db, service.id).await?;
    let service_cname_target =
        ensure_fleet_cname_target(db, service, &target, &node, local_port).await;
    let shared_edge_cname = crate::infra::edge_tunnel::custom_domain_edge_cname();
    let cname_target = shared_edge_cname
        .clone()
        .unwrap_or_else(|| service_cname_target.clone());
    if let Ok(Some(refreshed)) = FleetNode::find_by_id(db, node.id).await {
        node = refreshed;
    }
    let txt_name = dom.verification_txt_host();
    let txt_value = dom.verification_txt_value();

    // Step 1: Verify DNS ownership before activating any route or TLS cert.
    // Shared edge CNAMEs (`edge.homebody.nexus`) strictly require TXT proof so
    // dangling CNAMEs can never be hijacked across tenants.
    if !dom.is_routing_active() {
        let check = crate::infra::domain_verify::verify_cloud_domain_ownership_with_policy(
            &dom.hostname,
            &txt_name,
            &txt_value,
            &cname_target,
            shared_edge_cname.is_some(),
        )
        .await;
        if !check.verified {
            Service::update_domain_verification(
                db,
                service.id,
                &dom.hostname,
                crate::domain::service::DomainVerificationUpdate {
                    verification_status: "pending",
                    zone_id: None,
                    cf_custom_hostname_id: None,
                    ownership_txt_name: None,
                    ownership_txt_value: None,
                    ssl_status: "pending",
                    last_error: &check.diagnostic,
                },
            )
            .await?;
            return Service::find_service_domain(db, service.id, &dom.hostname)
                .await?
                .ok_or_else(|| AppError::NotFound("Custom domain not found.".into()));
        }
    }

    // Step 2: Ownership is verified! Activate routing and ensure automatic TLS.
    let cf = cloudflare::load_config(db).await?;
    let resolved_zone_id = if !dom.zone_id.is_empty() && dom.zone_id != "edge" {
        dom.zone_id.clone()
    } else if let Some(ref c) = cf
        && !c.default_zone_id.is_empty()
    {
        c.default_zone_id.clone()
    } else {
        node.tunnel_zone_id.clone()
    };

    if node.tunnel_provider == "cloudflare" {
        if let Some(ref cf_cfg) = cf {
            let local_target = format!("http://127.0.0.1:{local_port}");
            if let Err(err) = cloudflare::publish_custom_hostname_on_tunnel(
                cf_cfg,
                &node.tunnel_id,
                &resolved_zone_id,
                &dom.hostname,
                &local_target,
                &cname_target,
            )
            .await
            {
                if cloudflare::is_tunnel_not_found_error(&err)
                    && let Some(recovered) = recover_missing_node_tunnel(db, &node).await
                {
                    node = recovered;
                    if node.tunnel_provider == "cloudflare" {
                        cloudflare::publish_custom_hostname_on_tunnel(
                            cf_cfg,
                            &node.tunnel_id,
                            &resolved_zone_id,
                            &dom.hostname,
                            &local_target,
                            &cname_target,
                        )
                        .await?;
                    }
                } else {
                    return Err(err);
                }
            }
        } else if crate::infra::capabilities::current().cloud_compute_enabled
            && crate::infra::edge_tunnel::is_edge_hub_enabled()
            && let Some(recovered) = recover_missing_node_tunnel(db, &node).await
        {
            node = recovered;
        } else {
            return Err(AppError::Conflict(
                "Cloud routing is not configured yet.".into(),
            ));
        }

        if node.tunnel_provider == "cloudflare"
            && let Some(ref cf_cfg) = cf
        {
            let info = cloudflare::get_saas_custom_hostname(
                cf_cfg,
                &resolved_zone_id,
                &dom.hostname,
                (!dom.cf_custom_hostname_id.is_empty())
                    .then_some(dom.cf_custom_hostname_id.as_str()),
            )
            .await
            .ok()
            .flatten();

            if let Some(ch) = info {
                if ch.is_active() {
                    Service::update_domain_verification(
                        db,
                        service.id,
                        &dom.hostname,
                        crate::domain::service::DomainVerificationUpdate {
                            verification_status: "active",
                            zone_id: Some(&resolved_zone_id),
                            cf_custom_hostname_id: Some(&ch.id),
                            ownership_txt_name: None,
                            ownership_txt_value: None,
                            ssl_status: "active",
                            last_error: "",
                        },
                    )
                    .await?;
                } else {
                    let ssl_state = if ch.ssl_status.is_empty() {
                        "pending_validation"
                    } else {
                        ch.ssl_status.as_str()
                    };
                    let diag = format!(
                        "Ownership verified. SSL certificate is provisioning ({ssl_state}). Ensure CNAME points to {cname_target}."
                    );
                    Service::update_domain_verification(
                        db,
                        service.id,
                        &dom.hostname,
                        crate::domain::service::DomainVerificationUpdate {
                            verification_status: "verifying_ssl",
                            zone_id: Some(&resolved_zone_id),
                            cf_custom_hostname_id: Some(&ch.id),
                            ownership_txt_name: None,
                            ownership_txt_value: None,
                            ssl_status: ssl_state,
                            last_error: &diag,
                        },
                    )
                    .await?;
                }
            } else {
                Service::update_domain_verification(
                    db,
                    service.id,
                    &dom.hostname,
                    crate::domain::service::DomainVerificationUpdate {
                        verification_status: "active",
                        zone_id: Some(&resolved_zone_id),
                        cf_custom_hostname_id: None,
                        ownership_txt_name: None,
                        ownership_txt_value: None,
                        ssl_status: "active",
                        last_error: "",
                    },
                )
                .await?;
            }
        }
    }

    if node.tunnel_provider == "edge" {
        crate::infra::edge_tunnel::set_route_target(
            &dom.hostname,
            crate::infra::edge_tunnel::EdgeRouteTarget {
                tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
                local_port,
                service_id: Some(service.id),
            },
        );

        // When `HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME` is configured (free unlimited
        // On-Demand Let's Encrypt via Caddy/ACME), mark the domain as routing-active
        // so `/api/edge/tls-ask` authorizes cert issuance during the HTTPS probe
        // below, and skip Cloudflare for SaaS completely.
        if shared_edge_cname.is_some() {
            if !dom.is_routing_active() {
                let _ = Service::update_domain_verification(
                    db,
                    service.id,
                    &dom.hostname,
                    crate::domain::service::DomainVerificationUpdate {
                        verification_status: "verifying_ssl",
                        zone_id: Some("edge"),
                        cf_custom_hostname_id: None,
                        ownership_txt_name: None,
                        ownership_txt_value: None,
                        ssl_status: "pending_validation",
                        last_error: "",
                    },
                )
                .await;
            }
        } else if let Some(ref cf_cfg) = cf
            && !resolved_zone_id.is_empty()
            && resolved_zone_id != "edge"
        {
            let ch_res = if !dom.cf_custom_hostname_id.is_empty() {
                match cloudflare::get_saas_custom_hostname(
                    cf_cfg,
                    &resolved_zone_id,
                    &dom.hostname,
                    Some(&dom.cf_custom_hostname_id),
                )
                .await
                {
                    Ok(Some(info)) => Ok(info),
                    _ => {
                        cloudflare::ensure_saas_custom_hostname(
                            cf_cfg,
                            &resolved_zone_id,
                            &dom.hostname,
                            None,
                        )
                        .await
                    }
                }
            } else {
                cloudflare::ensure_saas_custom_hostname(
                    cf_cfg,
                    &resolved_zone_id,
                    &dom.hostname,
                    None,
                )
                .await
            };

            match ch_res {
                Ok(info) => {
                    if info.is_active() {
                        Service::update_domain_verification(
                            db,
                            service.id,
                            &dom.hostname,
                            crate::domain::service::DomainVerificationUpdate {
                                verification_status: "active",
                                zone_id: Some(&resolved_zone_id),
                                cf_custom_hostname_id: Some(&info.id),
                                ownership_txt_name: None,
                                ownership_txt_value: None,
                                ssl_status: "active",
                                last_error: "",
                            },
                        )
                        .await?;
                    } else {
                        let ssl_state = if info.ssl_status.is_empty() {
                            "pending_validation"
                        } else {
                            info.ssl_status.as_str()
                        };
                        let diag = if !info.verification_errors.is_empty() {
                            format!(
                                "Ownership verified. SSL is pending ({}): {}",
                                ssl_state,
                                info.verification_errors.join("; ")
                            )
                        } else {
                            format!(
                                "Ownership verified. Automatic SSL certificate is provisioning ({ssl_state}) and usually finishes within 60 seconds. Ensure CNAME points to {cname_target}."
                            )
                        };
                        Service::update_domain_verification(
                            db,
                            service.id,
                            &dom.hostname,
                            crate::domain::service::DomainVerificationUpdate {
                                verification_status: "verifying_ssl",
                                zone_id: Some(&resolved_zone_id),
                                cf_custom_hostname_id: Some(&info.id),
                                ownership_txt_name: None,
                                ownership_txt_value: None,
                                ssl_status: ssl_state,
                                last_error: &diag,
                            },
                        )
                        .await?;
                    }
                    return Service::find_service_domain(db, service.id, &dom.hostname)
                        .await?
                        .ok_or_else(|| AppError::NotFound("Custom domain not found.".into()));
                }
                Err(err) => {
                    warn!(
                        zone_id = %resolved_zone_id,
                        error = %err,
                        "Cloudflare for SaaS custom hostname registration failed; falling back to direct HTTPS probe"
                    );
                }
            }
        }

        // Fallback when platform Cloudflare for SaaS is not configured (e.g.
        // self-managed hub behind Caddy/Nginx): probe HTTPS directly.
        match crate::infra::domain_verify::probe_https_endpoint(&dom.hostname).await {
            crate::infra::domain_verify::HttpsProbeOutcome::Reachable { .. } => {
                Service::update_domain_verification(
                    db,
                    service.id,
                    &dom.hostname,
                    crate::domain::service::DomainVerificationUpdate {
                        verification_status: "active",
                        zone_id: Some(&resolved_zone_id),
                        cf_custom_hostname_id: None,
                        ownership_txt_name: None,
                        ownership_txt_value: None,
                        ssl_status: "active",
                        last_error: "",
                    },
                )
                .await?;
            }
            crate::infra::domain_verify::HttpsProbeOutcome::TlsError(msg)
            | crate::infra::domain_verify::HttpsProbeOutcome::Unreachable(msg) => {
                let diag = format!(
                    "Ownership verified and route activated. {msg} Ensure your CNAME points to {cname_target}."
                );
                Service::update_domain_verification(
                    db,
                    service.id,
                    &dom.hostname,
                    crate::domain::service::DomainVerificationUpdate {
                        verification_status: "verifying_ssl",
                        zone_id: Some(&resolved_zone_id),
                        cf_custom_hostname_id: None,
                        ownership_txt_name: None,
                        ownership_txt_value: None,
                        ssl_status: "pending_validation",
                        last_error: &diag,
                    },
                )
                .await?;
            }
        }
    }

    Service::find_service_domain(db, service.id, &dom.hostname)
        .await?
        .ok_or_else(|| AppError::NotFound("Custom domain not found.".into()))
}

/// Removes a user-added Cloud Compute domain (`fleet_named` or `fleet_custom`)
/// from the service's Fleet node tunnel and database.
pub async fn remove_fleet_service_domain(
    db: &PgPool,
    service: &Service,
    hostname: &str,
) -> Result<()> {
    let domains = Service::list_domains(db, service.id).await?;
    let Some(dom) = domains
        .iter()
        .find(|d| d.hostname.eq_ignore_ascii_case(hostname))
    else {
        return Err(AppError::NotFound(
            "Domain not found on this service.".into(),
        ));
    };
    if !matches!(dom.provider.as_str(), "fleet_named" | "fleet_custom") {
        return Err(AppError::Forbidden(
            "The default Cloud Compute URL is managed automatically and cannot be removed.".into(),
        ));
    }

    let targets = ServiceFleetTarget::list_for_service(db, service.id)
        .await
        .unwrap_or_default();
    let all_nodes = FleetNode::list_all(db).await.unwrap_or_default();
    for target in &targets {
        crate::infra::edge_tunnel::remove_route_for_tunnel(
            &dom.hostname,
            crate::infra::edge_tunnel::TunnelKey::Fleet(target.fleet_node_id),
        );
    }
    if let Ok(Some(cf)) = cloudflare::load_config(db).await {
        if dom.provider == "fleet_custom" {
            let zone_id = if !dom.zone_id.is_empty() && dom.zone_id != "edge" {
                dom.zone_id.as_str()
            } else {
                cf.default_zone_id.as_str()
            };
            let ch_id = (!dom.cf_custom_hostname_id.is_empty())
                .then_some(dom.cf_custom_hostname_id.as_str());
            let _ =
                cloudflare::delete_saas_custom_hostname(&cf, zone_id, &dom.hostname, ch_id).await;
        }
        for target in &targets {
            let Some(node) = all_nodes.iter().find(|n| n.id == target.fleet_node_id) else {
                continue;
            };
            if node.tunnel_provider != "cloudflare" || !node.has_tunnel() {
                continue;
            }
            if dom.provider == "fleet_custom" {
                let zone_id = if !dom.zone_id.is_empty() && dom.zone_id != "edge" {
                    dom.zone_id.as_str()
                } else {
                    node.tunnel_zone_id.as_str()
                };
                let _ = cloudflare::remove_custom_hostname_on_tunnel(
                    &cf,
                    &node.tunnel_id,
                    zone_id,
                    &dom.hostname,
                )
                .await;
            } else {
                let _ = cloudflare::remove_hostname_on_tunnel(&cf, &node.tunnel_id, &dom.hostname)
                    .await;
            }
        }
    }

    Service::remove_domain(db, service.id, &dom.hostname).await
}

/// Re-syncs any user-named `.homebody.nexus` (`fleet_named`) and custom
/// external (`fleet_custom`) domains for `service_id` onto the container's new
/// ephemeral loopback port after a redeploy or host reboot.
async fn sync_extra_fleet_domains_for_service(
    db: &PgPool,
    node: &FleetNode,
    service_id: PrimaryKey,
    local_port: u16,
    fallback_url: &str,
) {
    if local_port == 0 || !node.has_tunnel() {
        return;
    }
    let Ok(domains) = Service::list_domains(db, service_id).await else {
        return;
    };
    let extra: Vec<_> = domains
        .into_iter()
        .filter(|d| {
            d.provider == "fleet_named" || (d.provider == "fleet_custom" && d.is_routing_active())
        })
        .collect();
    if extra.is_empty() {
        return;
    }
    if node.tunnel_provider == "edge" {
        for dom in &extra {
            crate::infra::edge_tunnel::upsert_route_target(
                &dom.hostname,
                crate::infra::edge_tunnel::EdgeRouteTarget {
                    tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(node.id),
                    local_port,
                    service_id: Some(service_id),
                },
            );
        }
        return;
    }
    let mut active_node = node.clone();
    if active_node.tunnel_provider != "cloudflare" {
        return;
    }
    let Ok(Some(cf)) = cloudflare::load_config(db).await else {
        if crate::infra::capabilities::current().cloud_compute_enabled
            && crate::infra::edge_tunnel::is_edge_hub_enabled()
            && let Some(recovered) = recover_missing_node_tunnel(db, &active_node).await
            && recovered.tunnel_provider == "edge"
        {
            for dom in &extra {
                crate::infra::edge_tunnel::upsert_route_target(
                    &dom.hostname,
                    crate::infra::edge_tunnel::EdgeRouteTarget {
                        tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(recovered.id),
                        local_port,
                        service_id: Some(service_id),
                    },
                );
            }
        }
        return;
    };
    let local_target = format!("http://127.0.0.1:{local_port}");
    let fallback_origin = cloudflare::hostname_from_url(fallback_url).unwrap_or_default();
    let mut recovered_once = false;
    for dom in &extra {
        let zone_id = if !dom.zone_id.is_empty() {
            dom.zone_id.as_str()
        } else if !cf.default_zone_id.is_empty() {
            cf.default_zone_id.as_str()
        } else {
            active_node.tunnel_zone_id.as_str()
        };
        let res = if dom.provider == "fleet_custom" {
            cloudflare::publish_custom_hostname_on_tunnel(
                &cf,
                &active_node.tunnel_id,
                zone_id,
                &dom.hostname,
                &local_target,
                &fallback_origin,
            )
            .await
        } else {
            cloudflare::publish_hostname_on_tunnel(
                &cf,
                &active_node.tunnel_id,
                zone_id,
                &dom.hostname,
                &local_target,
            )
            .await
        };
        if let Err(err) = res
            && !recovered_once
            && cloudflare::is_tunnel_not_found_error(&err)
            && let Some(recovered) = recover_missing_node_tunnel(db, &active_node).await
        {
            recovered_once = true;
            active_node = recovered;
            if active_node.tunnel_provider == "edge" {
                for edge_dom in &extra {
                    crate::infra::edge_tunnel::upsert_route_target(
                        &edge_dom.hostname,
                        crate::infra::edge_tunnel::EdgeRouteTarget {
                            tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(active_node.id),
                            local_port,
                            service_id: Some(service_id),
                        },
                    );
                }
                return;
            }
            if active_node.tunnel_provider == "cloudflare" {
                let retry_zone_id = if !dom.zone_id.is_empty() {
                    dom.zone_id.as_str()
                } else if !cf.default_zone_id.is_empty() {
                    cf.default_zone_id.as_str()
                } else {
                    active_node.tunnel_zone_id.as_str()
                };
                if dom.provider == "fleet_custom" {
                    let _ = cloudflare::publish_custom_hostname_on_tunnel(
                        &cf,
                        &active_node.tunnel_id,
                        retry_zone_id,
                        &dom.hostname,
                        &local_target,
                        &fallback_origin,
                    )
                    .await;
                } else {
                    let _ = cloudflare::publish_hostname_on_tunnel(
                        &cf,
                        &active_node.tunnel_id,
                        retry_zone_id,
                        &dom.hostname,
                        &local_target,
                    )
                    .await;
                }
            }
        }
    }
}

/// Cleans up Load Balancer backends and fleet tunnel DNS/ingress routes for an
/// explicit list of removed fleet targets (used during rescheduling off
/// offline/drained nodes).
pub async fn cleanup_removed_service_targets(
    db: &PgPool,
    targets: &[ServiceFleetTarget],
    nodes: &[FleetNode],
) {
    for target in targets {
        if target.public_url.is_empty() {
            continue;
        }
        if let Some(node) = nodes.iter().find(|n| n.id == target.fleet_node_id) {
            cleanup_fleet_target_route(db, node, &target.public_url).await;
        } else {
            cleanup_removed_fleet_node_backends(db, &target.public_url).await;
        }
    }
}

/// Cleans up Load Balancer backends, DNS routes, and the auto-provisioned
/// tunnel belonging to a deleted Fleet node.
pub async fn cleanup_deleted_fleet_node(
    db: &PgPool,
    node: &FleetNode,
    target_public_urls: &[String],
) {
    let tunnel_key = crate::infra::edge_tunnel::TunnelKey::Fleet(node.id);
    crate::infra::edge_tunnel::close_tunnel(tunnel_key);
    crate::infra::edge_tunnel::remove_all_routes_for_tunnel(tunnel_key);
    FLEET_TUNNEL_RETRY_AFTER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&node.id);
    FLEET_LAST_REPORTED_PORTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&node.id);
    FLEET_TUNNEL_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&node.id);

    // If this was an auto-enrolled AWS EC2 Fleet node (`aws-i-...`), tell the
    // Auto Scaling Group to terminate it (with ShouldDecrementDesiredCapacity=false)
    // so AWS doesn't leave an orphaned 401-looping EC2 instance running and
    // automatically spins up a fresh replacement node.
    if node.provider.eq_ignore_ascii_case("aws")
        && let Some(instance_id) = node.name.strip_prefix("aws-")
        && instance_id.starts_with("i-")
    {
        crate::infra::aws::terminate_asg_instance_for_deleted_node(db, instance_id).await;
    }

    let mut urls: HashSet<String> = target_public_urls
        .iter()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect();
    if !node.public_url.trim().is_empty() {
        urls.insert(node.public_url.trim().trim_end_matches('/').to_string());
    }
    for url in &urls {
        cleanup_fleet_target_route(db, node, url).await;
    }
    if !urls.is_empty() {
        let url_list: Vec<String> = urls.iter().cloned().collect();
        let _ = Service::clear_fleet_domains_by_urls(db, &url_list).await;
    }
    match node.tunnel_provider.as_str() {
        "cloudflare" => {
            if let Ok(Some(cf)) = cloudflare::load_config(db).await {
                let _ = cloudflare::delete_fleet_tunnel(&cf, &node.tunnel_id).await;
            }
        }
        "connect" => {
            if let Ok(node_token) = encryption::decrypt(&node.tunnel_api_token_encrypted) {
                let _ = connect::teardown_fleet_tunnel(&node.tunnel_zone_id, &node_token).await;
            }
        }
        _ => {}
    }
}

pub async fn authenticate_node_bearer(db: &PgPool, auth_header: &str) -> Result<FleetNode> {
    let token = auth_header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.trim().strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("hb_node_") && t.len() >= 32)
        .ok_or(AppError::Unauthorized)?;
    let hash = sha256_hex(token);
    FleetNode::find_by_token_hash(db, &hash)
        .await?
        .ok_or(AppError::Unauthorized)
}

pub fn render_agent_install_script() -> String {
    format!(
        r#"#!/bin/sh
set -eu

if [ -z "${{HOMEBODY_SERVER_URL:-}}" ]; then
  echo "Error: HOMEBODY_SERVER_URL must be set." >&2
  exit 1
fi
if [ -z "${{HOMEBODY_NODE_TOKEN:-}}" ] && [ -z "${{HOMEBODY_ENROLL_TOKEN:-}}" ]; then
  echo "Error: set either HOMEBODY_NODE_TOKEN (single node) or HOMEBODY_ENROLL_TOKEN (auto-enrollment)." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ] && command -v curl >/dev/null 2>&1; then
    echo "==> Docker not found; installing Docker automatically..."
    curl -fsSL https://get.docker.com | sh
    if command -v systemctl >/dev/null 2>&1; then
      systemctl enable --now docker >/dev/null 2>&1 || true
    fi
  elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null && command -v curl >/dev/null 2>&1; then
    echo "==> Docker not found; installing Docker automatically..."
    curl -fsSL https://get.docker.com | sudo sh
    if command -v systemctl >/dev/null 2>&1; then
      sudo systemctl enable --now docker >/dev/null 2>&1 || true
    fi
  else
    echo "Error: Docker is required on this fleet server. Install Docker first or run as root for automatic installation." >&2
    exit 1
  fi
fi

STRICT="${{HOMEBODY_STRICT_ISOLATION:-false}}"
PROVIDER="${{HOMEBODY_NODE_PROVIDER:-}}"
AZ="${{HOMEBODY_NODE_AZ:-}}"
INSTANCE_ID="${{HOMEBODY_INSTANCE_ID:-}}"
RUNTIME="${{HOMEBODY_CONTAINER_RUNTIME:-}}"

# Auto-detect cloud provider, availability zone & instance ID (AWS EC2 IMDSv2,
# Hetzner, DO, GCP) before locking down container access to instance metadata.
if command -v curl >/dev/null 2>&1; then
  IMDS_TOKEN="$(curl -fsS --max-time 1 -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null || true)"
  if [ -n "${{IMDS_TOKEN}}" ]; then
    [ -z "${{PROVIDER}}" ] && PROVIDER="aws"
    if [ -z "${{AZ}}" ]; then
      AZ="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: ${{IMDS_TOKEN}}" \
        "http://169.254.169.254/latest/meta-data/placement/availability-zone" 2>/dev/null || true)"
    fi
    if [ -z "${{INSTANCE_ID}}" ]; then
      INSTANCE_ID="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: ${{IMDS_TOKEN}}" \
        "http://169.254.169.254/latest/meta-data/instance-id" 2>/dev/null || true)"
    fi
  elif [ -z "${{PROVIDER}}" ]; then
    HETZNER_AZ="$(curl -fsS --max-time 1 "http://169.254.169.254/hetzner/v1/metadata/availability-zone" 2>/dev/null || true)"
    if [ -n "${{HETZNER_AZ}}" ]; then
      PROVIDER="hetzner"
      [ -z "${{AZ}}" ] && AZ="${{HETZNER_AZ}}"
      [ -z "${{INSTANCE_ID}}" ] && INSTANCE_ID="$(curl -fsS --max-time 1 "http://169.254.169.254/hetzner/v1/metadata/instance-id" 2>/dev/null || true)"
    else
      GCP_ZONE="$(curl -fsS --max-time 1 -H "Metadata-Flavor: Google" \
        "http://169.254.169.254/computeMetadata/v1/instance/zone" 2>/dev/null || true)"
      if [ -n "${{GCP_ZONE}}" ]; then
        PROVIDER="gcp"
        [ -z "${{AZ}}" ] && AZ="${{GCP_ZONE##*/}}"
        [ -z "${{INSTANCE_ID}}" ] && INSTANCE_ID="$(curl -fsS --max-time 1 -H "Metadata-Flavor: Google" \
          "http://169.254.169.254/computeMetadata/v1/instance/id" 2>/dev/null || true)"
      else
        DO_REGION="$(curl -fsS --max-time 1 "http://169.254.169.254/metadata/v1/region" 2>/dev/null || true)"
        if [ -n "${{DO_REGION}}" ]; then
          PROVIDER="digitalocean"
          [ -z "${{AZ}}" ] && AZ="${{DO_REGION}}"
          [ -z "${{INSTANCE_ID}}" ] && INSTANCE_ID="$(curl -fsS --max-time 1 "http://169.254.169.254/metadata/v1/id" 2>/dev/null || true)"
        fi
      fi
    fi
  fi
fi

# Cluster auto-enrollment: exchange HOMEBODY_ENROLL_TOKEN for a dedicated
# per-node HOMEBODY_NODE_TOKEN (idempotent per cloud instance ID).
if [ -z "${{HOMEBODY_NODE_TOKEN:-}}" ] && [ -n "${{HOMEBODY_ENROLL_TOKEN:-}}" ]; then
  HOST_VAL="$(hostname 2>/dev/null || echo 'fleet-node')"
  CLEAN_URL="${{HOMEBODY_SERVER_URL%/}}"
  ENROLL_BODY="$(printf '{{"hostname":"%s","region":"%s","provider":"%s","availability_zone":"%s","instance_id":"%s"}}' \
    "$(printf '%s' "${{HOST_VAL}}" | tr -cd 'A-Za-z0-9._-')" \
    "$(printf '%s' "${{HOMEBODY_NODE_REGION:-}}" | tr -cd 'A-Za-z0-9._-')" \
    "$(printf '%s' "${{PROVIDER}}" | tr -cd 'A-Za-z0-9._-')" \
    "$(printf '%s' "${{AZ}}" | tr -cd 'A-Za-z0-9._-')" \
    "$(printf '%s' "${{INSTANCE_ID}}" | tr -cd 'A-Za-z0-9._-')")"
  echo "==> Enrolling compute node with ${{CLEAN_URL}} (provider=${{PROVIDER:-custom}}, az=${{AZ:-auto}}, instance=${{INSTANCE_ID:-host}})..."
  ENROLL_RESP="$(curl -fsS --retry 5 --retry-delay 5 -X POST "${{CLEAN_URL}}/api/fleet/enroll" \
    -H "Authorization: Bearer ${{HOMEBODY_ENROLL_TOKEN}}" \
    -H "Content-Type: application/json" \
    -d "${{ENROLL_BODY}}")"
  HOMEBODY_NODE_TOKEN="$(printf '%s' "${{ENROLL_RESP}}" | sed -n 's/.*"node_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  if [ -z "${{HOMEBODY_NODE_TOKEN}}" ]; then
    echo "Error: Fleet auto-enrollment did not return a node_token." >&2
    exit 1
  fi
  if printf '%s' "${{ENROLL_RESP}}" | grep -q '"strict_isolation"[[:space:]]*:[[:space:]]*true'; then
    STRICT="true"
  fi
  echo "==> Enrolled cleanly! Starting Homebody Fleet Node Agent..."
fi

# Optional automatic gVisor (runsc) installation & registration with Docker.
# Defaults to enabled when STRICT=true on Linux x86_64/aarch64; set
# HOMEBODY_INSTALL_GVISOR=false to opt out.
INSTALL_GVISOR="${{HOMEBODY_INSTALL_GVISOR:-}}"
if [ -z "${{INSTALL_GVISOR}}" ]; then
  if [ "${{STRICT}}" = "true" ] || [ "${{STRICT}}" = "1" ]; then
    INSTALL_GVISOR="true"
  else
    INSTALL_GVISOR="false"
  fi
fi
if [ "${{INSTALL_GVISOR}}" = "true" ] || [ "${{INSTALL_GVISOR}}" = "1" ]; then
  if ! docker info --format '{{{{json .Runtimes}}}}' 2>/dev/null | grep -q '"runsc"'; then
    ARCH="$(uname -m 2>/dev/null || echo '')"
    if [ "${{ARCH}}" = "x86_64" ] || [ "${{ARCH}}" = "aarch64" ]; then
      if command -v curl >/dev/null 2>&1 && command -v sha512sum >/dev/null 2>&1; then
        GVISOR_SUDO=""
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
          GVISOR_SUDO="sudo"
        fi
        if [ "$(id -u)" -eq 0 ] || [ -n "${{GVISOR_SUDO}}" ]; then
          echo "==> Installing gVisor (runsc) sandboxed runtime for ${{ARCH}}..."
          GVISOR_TMP="$(mktemp -d)"
          GVISOR_URL="https://storage.googleapis.com/gvisor/releases/release/latest/${{ARCH}}"
          if (
            cd "${{GVISOR_TMP}}"
            curl -fsSL --retry 3 "${{GVISOR_URL}}/runsc" -o runsc
            curl -fsSL --retry 3 "${{GVISOR_URL}}/runsc.sha512" -o runsc.sha512
            curl -fsSL --retry 3 "${{GVISOR_URL}}/containerd-shim-runsc-v1" -o containerd-shim-runsc-v1
            curl -fsSL --retry 3 "${{GVISOR_URL}}/containerd-shim-runsc-v1.sha512" -o containerd-shim-runsc-v1.sha512
            sha512sum -c runsc.sha512 >/dev/null
            sha512sum -c containerd-shim-runsc-v1.sha512 >/dev/null
          ); then
            ${{GVISOR_SUDO}} install -m 0755 "${{GVISOR_TMP}}/runsc" /usr/local/bin/runsc
            ${{GVISOR_SUDO}} install -m 0755 "${{GVISOR_TMP}}/containerd-shim-runsc-v1" /usr/local/bin/containerd-shim-runsc-v1
            ${{GVISOR_SUDO}} /usr/local/bin/runsc install >/dev/null
            if command -v systemctl >/dev/null 2>&1; then
              ${{GVISOR_SUDO}} systemctl reload docker >/dev/null 2>&1 || ${{GVISOR_SUDO}} systemctl restart docker >/dev/null 2>&1 || true
            fi
            echo "==> gVisor (runsc) installed (SHA-512 verified) and registered with Docker."
          else
            echo "Warning: gVisor download or SHA-512 verification failed; continuing with default runtime." >&2
          fi
          rm -rf "${{GVISOR_TMP}}"
        fi
      fi
    fi
  fi
fi

# Auto-detect gVisor (runsc) in Docker when strict isolation or gVisor install is enabled.
if [ "${{STRICT}}" = "true" ] || [ "${{STRICT}}" = "1" ] || [ "${{INSTALL_GVISOR}}" = "true" ] || [ "${{INSTALL_GVISOR}}" = "1" ]; then
  if [ -z "${{RUNTIME}}" ] && docker info --format '{{{{json .Runtimes}}}}' 2>/dev/null | grep -q '"runsc"'; then
    RUNTIME="runsc"
    echo "==> Detected gVisor (runsc) runtime in Docker; enabling sandboxed containers."
  fi
fi

# Optional host UFW lockdown: Fleet workers need zero open web ports (all traffic
# uses the outbound Edge Tunnel), so only SSH is permitted inbound. Defaults to
# enabled when STRICT=true; set HOMEBODY_LOCKDOWN_UFW=false to opt out.
LOCKDOWN_UFW="${{HOMEBODY_LOCKDOWN_UFW:-}}"
if [ -z "${{LOCKDOWN_UFW}}" ]; then
  if [ "${{STRICT}}" = "true" ] || [ "${{STRICT}}" = "1" ]; then
    LOCKDOWN_UFW="true"
  else
    LOCKDOWN_UFW="false"
  fi
fi
if [ "${{LOCKDOWN_UFW}}" = "true" ] || [ "${{LOCKDOWN_UFW}}" = "1" ]; then
  UFW_SUDO=""
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    UFW_SUDO="sudo"
  fi
  if [ "$(id -u)" -eq 0 ] || [ -n "${{UFW_SUDO}}" ]; then
    if ! command -v ufw >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
      echo "==> Installing UFW host firewall..."
      ${{UFW_SUDO}} env DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
      ${{UFW_SUDO}} env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >/dev/null 2>&1 || true
    fi
    if command -v ufw >/dev/null 2>&1; then
      SSH_PORT="$(printf '%s' "${{HOMEBODY_SSH_PORT:-22}}" | tr -cd '0-9')"
      [ -z "${{SSH_PORT}}" ] && SSH_PORT="22"
      echo "==> Locking down UFW firewall (SSH :${{SSH_PORT}}/tcp only; zero public web ports)..."
      ${{UFW_SUDO}} ufw default deny incoming >/dev/null
      ${{UFW_SUDO}} ufw default allow outgoing >/dev/null
      ${{UFW_SUDO}} ufw allow "${{SSH_PORT}}/tcp" comment "SSH" >/dev/null
      ${{UFW_SUDO}} ufw --force enable >/dev/null
    fi
  fi
fi

# Apply idempotent DOCKER-USER hardening rules in strict multi-tenant mode.
if [ "${{STRICT}}" = "true" ] || [ "${{STRICT}}" = "1" ]; then
  # Apply idempotent DOCKER-USER hardening rules (block container IMDS, SMTP 25,
  # and cross-tenant Docker bridge routing) and persist them across reboots.
  # Fail-closed in strict mode so an unhardened multi-tenant node can never join.
  IPT=""
  IPT6=""
  SUDO_CMD=""
  if [ "$(id -u)" -eq 0 ] && command -v iptables >/dev/null 2>&1; then
    IPT="iptables"
    command -v ip6tables >/dev/null 2>&1 && IPT6="ip6tables"
  elif command -v sudo >/dev/null 2>&1 && sudo -n iptables -L DOCKER-USER >/dev/null 2>&1; then
    IPT="sudo iptables"
    SUDO_CMD="sudo"
    command -v ip6tables >/dev/null 2>&1 && IPT6="sudo ip6tables"
  fi
  if [ -z "${{IPT}}" ] || ! ${{IPT}} -L DOCKER-USER >/dev/null 2>&1; then
    echo "Error: strict multi-tenant isolation requires root/sudo privileges and iptables (DOCKER-USER chain). Re-run with sudo so host firewall hardening cannot be skipped." >&2
    exit 1
  fi

  echo "==> Applying mandatory multi-tenant DOCKER-USER firewall rules..."
  # Remove legacy wildcard rule that dropped same-bridge container traffic on br_netfilter hosts.
  ${{IPT}} -D DOCKER-USER -i br-+ -o br-+ -j DROP 2>/dev/null || true
  # Insert bottom-to-top with `-I DOCKER-USER 1` so top rules evaluate first:
  # 1. IMDS, link-local, & SMTP drops (always enforced)
  # 2. ESTABLISHED,RELATED return
  # 3. Block tenant containers on br-+ from reaching private RFC1918 VPC ranges
  #    and isolate default docker0 from project bridges (Docker's built-in
  #    DOCKER-ISOLATION-STAGE-1/2 isolates separate br-* bridges while keeping
  #    same-bridge `.homebody.internal` traffic working).
  ${{IPT}} -C DOCKER-USER -i br-+ ! -o br-+ -d 192.168.0.0/16 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 192.168.0.0/16 -j DROP
  ${{IPT}} -C DOCKER-USER -i br-+ ! -o br-+ -d 172.16.0.0/12 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 172.16.0.0/12 -j DROP
  ${{IPT}} -C DOCKER-USER -i br-+ ! -o br-+ -d 10.0.0.0/8 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 10.0.0.0/8 -j DROP
  ${{IPT}} -C DOCKER-USER -i br-+ -o docker0 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -i br-+ -o docker0 -j DROP
  ${{IPT}} -C DOCKER-USER -i docker0 -o br-+ -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -i docker0 -o br-+ -j DROP
  ${{IPT}} -C DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  ${{IPT}} -C DOCKER-USER --protocol tcp --dport 25 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 --protocol tcp --dport 25 -j DROP
  ${{IPT}} -C DOCKER-USER -d 169.254.0.0/16 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -d 169.254.0.0/16 -j DROP
  ${{IPT}} -C DOCKER-USER -d 169.254.170.2/32 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -d 169.254.170.2/32 -j DROP
  ${{IPT}} -C DOCKER-USER -d 169.254.169.254/32 -j DROP 2>/dev/null || \
    ${{IPT}} -I DOCKER-USER 1 -d 169.254.169.254/32 -j DROP
  if [ -n "${{IPT6}}" ] && ${{IPT6}} -L DOCKER-USER >/dev/null 2>&1; then
    ${{IPT6}} -C DOCKER-USER --protocol tcp --dport 25 -j DROP 2>/dev/null || \
      ${{IPT6}} -I DOCKER-USER 1 --protocol tcp --dport 25 -j DROP
    ${{IPT6}} -C DOCKER-USER -d fd00:ec2::254/128 -j DROP 2>/dev/null || \
      ${{IPT6}} -I DOCKER-USER 1 -d fd00:ec2::254/128 -j DROP
  fi

  # Persist DOCKER-USER hardening across reboots automatically.
  if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
    ${{SUDO_CMD}} sh -c 'cat > /usr/local/sbin/homebody-harden-docker.sh <<'\''EOF'\''
#!/bin/sh
set -eu
iptables -D DOCKER-USER -i br-+ -o br-+ -j DROP 2>/dev/null || true
iptables -C DOCKER-USER -i br-+ ! -o br-+ -d 192.168.0.0/16 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 192.168.0.0/16 -j DROP
iptables -C DOCKER-USER -i br-+ ! -o br-+ -d 172.16.0.0/12 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 172.16.0.0/12 -j DROP
iptables -C DOCKER-USER -i br-+ ! -o br-+ -d 10.0.0.0/8 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -i br-+ ! -o br-+ -d 10.0.0.0/8 -j DROP
iptables -C DOCKER-USER -i br-+ -o docker0 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -i br-+ -o docker0 -j DROP
iptables -C DOCKER-USER -i docker0 -o br-+ -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -i docker0 -o br-+ -j DROP
iptables -C DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || iptables -I DOCKER-USER 1 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -C DOCKER-USER --protocol tcp --dport 25 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 --protocol tcp --dport 25 -j DROP
iptables -C DOCKER-USER -d 169.254.0.0/16 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -d 169.254.0.0/16 -j DROP
iptables -C DOCKER-USER -d 169.254.170.2/32 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -d 169.254.170.2/32 -j DROP
iptables -C DOCKER-USER -d 169.254.169.254/32 -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -d 169.254.169.254/32 -j DROP
if command -v ip6tables >/dev/null 2>&1 && ip6tables -L DOCKER-USER >/dev/null 2>&1; then
  ip6tables -C DOCKER-USER --protocol tcp --dport 25 -j DROP 2>/dev/null || ip6tables -I DOCKER-USER 1 --protocol tcp --dport 25 -j DROP
  ip6tables -C DOCKER-USER -d fd00:ec2::254/128 -j DROP 2>/dev/null || ip6tables -I DOCKER-USER 1 -d fd00:ec2::254/128 -j DROP
fi
EOF
chmod 0755 /usr/local/sbin/homebody-harden-docker.sh
cat > /etc/systemd/system/homebody-harden-docker.service <<'\''EOF'\''
[Unit]
Description=Homebody Multi-Tenant Docker Firewall Hardening
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/homebody-harden-docker.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable homebody-harden-docker.service >/dev/null 2>&1 || true'
    echo "==> Installed homebody-harden-docker.service (firewall rules persist across reboots)."
  elif command -v netfilter-persistent >/dev/null 2>&1; then
    ${{SUDO_CMD}} netfilter-persistent save >/dev/null 2>&1 || true
  fi
fi

IMAGE="${{HOMEBODY_AGENT_IMAGE:-{FLEET_AGENT_IMAGE}}}"
CONTAINER="homebody-node-agent"

DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || echo 0)"
GROUP_FLAG=""
if [ "${{DOCKER_GID}}" != "0" ] && [ -n "${{DOCKER_GID}}" ]; then
  GROUP_FLAG="--group-add ${{DOCKER_GID}}"
fi

echo "==> Pulling ${{IMAGE}}..."
docker pull "${{IMAGE}}"

docker rm -f "${{CONTAINER}}" >/dev/null 2>&1 || true

echo "==> Starting ${{CONTAINER}} (provider=${{PROVIDER:-default}}, az=${{AZ:-none}}, runtime=${{RUNTIME:-runc}}, strict=${{STRICT}})..."
# Host networking lets the outbound Edge Tunnel reach tenant containers bound to
# 127.0.0.1:<ephemeral_port> without opening any inbound ports on the host.
# shellcheck disable=SC2086
docker run -d \
  --name "${{CONTAINER}}" \
  --restart unless-stopped \
  --network host \
  --oom-score-adj -500 \
  --security-opt no-new-privileges:true \
  ${{GROUP_FLAG}} \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e HOMEBODY_SERVER_URL="${{HOMEBODY_SERVER_URL}}" \
  -e HOMEBODY_NODE_TOKEN="${{HOMEBODY_NODE_TOKEN}}" \
  -e HOMEBODY_NODE_PUBLIC_URL="${{HOMEBODY_NODE_PUBLIC_URL:-}}" \
  -e HOMEBODY_STRICT_ISOLATION="${{STRICT}}" \
  -e HOMEBODY_CONTAINER_RUNTIME="${{RUNTIME}}" \
  -e HOMEBODY_NODE_PROVIDER="${{PROVIDER}}" \
  -e HOMEBODY_NODE_AZ="${{AZ}}" \
  -e HOMEBODY_DEFAULT_CPU_MILLICORES="${{HOMEBODY_DEFAULT_CPU_MILLICORES:-}}" \
  -e HOMEBODY_DEFAULT_MEMORY_MB="${{HOMEBODY_DEFAULT_MEMORY_MB:-}}" \
  -e HOMEBODY_DEFAULT_PIDS_LIMIT="${{HOMEBODY_DEFAULT_PIDS_LIMIT:-}}" \
  "${{IMAGE}}" \
  ./app node-agent

if command -v systemctl >/dev/null 2>&1; then
  if ! systemctl is-enabled --quiet docker 2>/dev/null; then
    echo "Note: run 'sudo systemctl enable docker' so Docker and your Fleet containers auto-start after power loss."
  fi
fi

echo "==> Homebody Fleet Node Agent is running! Check /node on your primary server."
"#
    )
}

/// Enqueues encrypted deploy jobs for every regional fleet node assigned to
/// `service`. Returns the number of remote nodes queued.
#[derive(Debug, Clone, Default)]
pub struct FleetDeployOptions {
    pub github_token: Option<String>,
    pub reuse_cached_image: bool,
}

pub async fn enqueue_service_deploy(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    deployment_id: Option<PrimaryKey>,
    resolved_env: &BTreeMap<String, String>,
    github_token: Option<String>,
) -> usize {
    enqueue_service_deploy_with_options(
        db,
        project,
        env,
        service,
        deployment_id,
        resolved_env,
        FleetDeployOptions {
            github_token,
            reuse_cached_image: false,
        },
    )
    .await
}

pub async fn enqueue_service_deploy_with_options(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    deployment_id: Option<PrimaryKey>,
    resolved_env: &BTreeMap<String, String>,
    options: FleetDeployOptions,
) -> usize {
    let FleetDeployOptions {
        github_token,
        reuse_cached_image,
    } = options;
    if service.is_native_builtin_plugin() || service.build_only {
        return 0;
    }
    let targets = match ServiceFleetTarget::list_for_service(db, service.id).await {
        Ok(list) if !list.is_empty() => list,
        _ => return 0,
    };
    let all_nodes = FleetNode::list_all(db).await.unwrap_or_default();
    let online_targets: Vec<_> = targets
        .iter()
        .filter(|t| {
            all_nodes
                .iter()
                .any(|n| n.id == t.fleet_node_id && n.is_online())
        })
        .cloned()
        .collect();
    let targets = if !online_targets.is_empty() {
        online_targets
    } else {
        targets
    };

    let source_kind = match service.source_kind {
        ServiceSourceKind::Git => "git",
        ServiceSourceKind::Image => "image",
        ServiceSourceKind::Plugin => "plugin",
    };
    let expose_loopback = service.source_kind != ServiceSourceKind::Plugin;
    let volumes = if let Some(pid) = service.plugin_id {
        crate::domain::plugin::Plugin::find_by_id(db, pid)
            .await
            .ok()
            .and_then(|p| p.parsed_manifest().ok())
            .and_then(|m| m.runtime)
            .map(|rt| rt.volumes)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let caps = crate::infra::capabilities::current();
    let owner_is_pro = if caps.cloud_compute_enabled {
        crate::domain::user::User::find_by_id(db, project.user_id)
            .await
            .map(|u| u.is_pro() || u.is_admin())
            .unwrap_or(false)
    } else {
        true
    };
    let effective_limits = caps.effective_limits_for_plan(service.resource_limits(), owner_is_pro);
    let max_replicas = if caps.cloud_compute_enabled {
        if owner_is_pro { 4 } else { 1 }
    } else {
        crate::domain::service::MAX_SERVICE_REPLICAS
    };
    // Only mint platform AWS ECR pull auth for images built for this specific
    // service (`-s{id}-` / `-s{id}:`), preventing cross-tenant ECR pulls.
    let owns_ecr_image = !service.image.trim().is_empty()
        && (service.image.contains(&format!("-s{}-", service.id))
            || service.image.contains(&format!("-s{}:", service.id)));
    let mut registry_auth = if owns_ecr_image {
        crate::infra::aws::resolve_ecr_pull_auth_for_image(db, &service.image).await
    } else {
        None
    };
    if registry_auth.is_none()
        && service
            .image
            .trim()
            .to_ascii_lowercase()
            .starts_with("ghcr.io/")
        && let Some(token) = github_token.as_ref().filter(|t| !t.trim().is_empty())
    {
        registry_auth = Some(crate::infra::docker::RegistryPullAuth {
            host: "ghcr.io".to_string(),
            username: "x-access-token".to_string(),
            password: token.clone(),
        });
    }

    let (fleet_project_slug, fleet_env_slug, fleet_service_slug) =
        namespaced_fleet_slugs(project, env, service);

    let mut queued = 0usize;
    for target in targets {
        let replicas = if service.supports_replicas() {
            target.replicas.clamp(1, max_replicas)
        } else {
            1
        };
        let spec = FleetJobSpec {
            project_id: project.id,
            environment_id: env.id,
            service_id: service.id,
            project_slug: fleet_project_slug.clone(),
            env_slug: fleet_env_slug.clone(),
            service_slug: fleet_service_slug.clone(),
            service_name: service.name.clone(),
            source_kind: source_kind.to_string(),
            image: service.image.clone(),
            git_repo: service.git_repo.clone(),
            git_branch: service.git_branch.clone(),
            start_command: service.start_command.clone(),
            internal_port: service.internal_port,
            replicas,
            cpu_limit_millicores: effective_limits.cpu_limit_millicores,
            memory_limit_mb: effective_limits.memory_limit_mb,
            pids_limit: effective_limits.pids_limit,
            env_vars: resolved_env.clone(),
            github_token: github_token.clone(),
            registry_auth: registry_auth.clone(),
            expose_loopback,
            reuse_cached_image,
            volumes: volumes.clone(),
            ..Default::default()
        };
        let Ok(raw_json) = serde_json::to_string(&spec) else {
            continue;
        };
        let Ok(encrypted) = encryption::encrypt(&raw_json) else {
            continue;
        };
        if FleetDeployJob::enqueue(
            db,
            target.fleet_node_id,
            service.id,
            deployment_id,
            "deploy",
            &encrypted,
        )
        .await
        .is_ok()
        {
            let _ = ServiceFleetTarget::mark_result(
                db,
                service.id,
                target.fleet_node_id,
                "deploying",
                &target.runtime_ref,
                &target.public_url,
                "",
            )
            .await;
            queued += 1;
        }
    }
    queued
}

/// Enqueues remote container stop jobs for assigned (or removed) fleet nodes.
pub async fn enqueue_service_stop(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    only_node_ids: Option<&[PrimaryKey]>,
) {
    let existing_targets = ServiceFleetTarget::list_for_service(db, service.id)
        .await
        .unwrap_or_default();
    let node_ids: Vec<PrimaryKey> = match only_node_ids {
        Some(list) => list.to_vec(),
        None => existing_targets.iter().map(|t| t.fleet_node_id).collect(),
    };
    if node_ids.is_empty() {
        return;
    }

    let (fleet_project_slug, fleet_env_slug, fleet_service_slug) =
        namespaced_fleet_slugs(project, env, service);

    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: fleet_project_slug,
        env_slug: fleet_env_slug,
        service_slug: fleet_service_slug,
        service_name: service.name.clone(),
        source_kind: "image".to_string(),
        image: String::new(),
        git_repo: String::new(),
        git_branch: String::new(),
        start_command: String::new(),
        internal_port: service.internal_port,
        replicas: 1,
        cpu_limit_millicores: None,
        memory_limit_mb: None,
        pids_limit: None,
        env_vars: BTreeMap::new(),
        github_token: None,
        registry_auth: None,
        ..Default::default()
    };
    for nid in node_ids {
        let target_ref = existing_targets
            .iter()
            .find(|t| t.fleet_node_id == nid)
            .map(|t| t.runtime_ref.as_str())
            .filter(|r| !r.trim().is_empty())
            .unwrap_or(service.runtime_id.as_str());
        let mut node_spec = spec.clone();
        node_spec.runtime_ref = target_ref.to_string();
        let Ok(raw_json) = serde_json::to_string(&node_spec) else {
            continue;
        };
        let Ok(encrypted) = encryption::encrypt(&raw_json) else {
            continue;
        };
        let _ = FleetDeployJob::enqueue(db, nid, service.id, None, "stop", &encrypted).await;
        if only_node_ids.is_none() {
            let _ =
                ServiceFleetTarget::mark_result(db, service.id, nid, "stopped", "", "", "").await;
            if let Some(target) = existing_targets.iter().find(|t| t.fleet_node_id == nid)
                && !target.public_url.is_empty()
            {
                cleanup_removed_fleet_node_backends(db, &target.public_url).await;
            }
        }
    }
}

/// Returns true when `service_id` is assigned to one or more Fleet compute
/// nodes (used to route on-demand backups/restores over Fleet instead of local
/// Docker).
pub async fn has_fleet_targets_for_service(db: &PgPool, service_id: PrimaryKey) -> bool {
    ServiceFleetTarget::list_for_service(db, service_id)
        .await
        .map(|targets| !targets.is_empty())
        .unwrap_or(false)
}

/// Picks an online Fleet node currently running `service_id` (returning
/// `(fleet_node_id, runtime_ref)`), used for remote zero-port log & DB inspection.
async fn find_active_fleet_target_for_service(
    db: &PgPool,
    service_id: PrimaryKey,
) -> Result<(PrimaryKey, String)> {
    let targets = ServiceFleetTarget::list_for_service(db, service_id).await?;
    if targets.is_empty() {
        return Err(AppError::BadRequest(
            "This service is not running yet. Deploy it first.".into(),
        ));
    }
    let nodes = FleetNode::list_all(db).await?;
    for t in &targets {
        if let Some(node) = nodes
            .iter()
            .find(|n| n.id == t.fleet_node_id && n.is_online())
        {
            return Ok((node.id, t.runtime_ref.clone()));
        }
    }
    Err(AppError::BadRequest(
        "The host running this service is currently offline. Please retry shortly.".into(),
    ))
}

/// Namespaces project and environment slugs by ID on Cloud Compute so each
/// tenant environment has a globally unique Docker bridge network while keeping
/// `service.slug` intact for private `<slug>.homebody.internal` DNS resolution.
fn namespaced_fleet_slugs(
    project: &Project,
    env: &Environment,
    service: &Service,
) -> (String, String, String) {
    if crate::infra::capabilities::current().cloud_compute_enabled {
        (
            format!("p{}-{}", project.id, project.slug),
            format!("e{}-{}", env.id, env.slug),
            service.slug.to_string(),
        )
    } else {
        (
            project.slug.to_string(),
            env.slug.to_string(),
            service.slug.to_string(),
        )
    }
}

/// Enqueues an encrypted ephemeral Fleet job (`logs` or `db_query`), waits up
/// to `timeout` for the Fleet node-agent to finish, decrypts the returned
/// output, and immediately wipes `logs` / `error_message` from Postgres so
/// customer runtime logs and DB rows never linger on the control plane.
static EPHEMERAL_JOB_WAITERS: LazyLock<
    std::sync::Mutex<std::collections::HashMap<PrimaryKey, Arc<tokio::sync::Notify>>>,
> = LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn notify_ephemeral_job(job_id: PrimaryKey) {
    if let Some(notify) = EPHEMERAL_JOB_WAITERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&job_id)
    {
        notify.notify_waiters();
    }
}

async fn dispatch_ephemeral_fleet_job(
    db: &PgPool,
    node_id: PrimaryKey,
    service_id: PrimaryKey,
    action: &str,
    spec: &FleetJobSpec,
    timeout: Duration,
) -> Result<String> {
    let raw_json = serde_json::to_string(spec)
        .map_err(|_| AppError::Internal("Failed to serialize remote Fleet command.".into()))?;
    let encrypted = encryption::encrypt(&raw_json)?;
    let job = FleetDeployJob::enqueue(db, node_id, service_id, None, action, &encrypted).await?;

    let waiter = Arc::new(tokio::sync::Notify::new());
    EPHEMERAL_JOB_WAITERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(job.id, Arc::clone(&waiter));
    struct WaiterGuard(PrimaryKey);
    impl Drop for WaiterGuard {
        fn drop(&mut self) {
            EPHEMERAL_JOB_WAITERS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.0);
        }
    }
    let _waiter_guard = WaiterGuard(job.id);

    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait_step = remaining.min(Duration::from_secs(2));
        if !wait_step.is_zero() {
            let _ = tokio::time::timeout(wait_step, waiter.notified()).await;
        }
        let Some(cur) = FleetDeployJob::find_by_id(db, job.id).await? else {
            return Err(AppError::Internal("Remote Fleet job disappeared.".into()));
        };
        if matches!(cur.status.as_str(), "succeeded" | "failed" | "cancelled") {
            FleetDeployJob::wipe_ephemeral_output(db, job.id).await;
            if cur.status != "succeeded" {
                let msg = if cur.error_message.trim().is_empty() {
                    format!("Remote Fleet {action} failed.")
                } else {
                    cur.error_message
                };
                return Err(AppError::BadRequest(msg));
            }
            if cur.logs.is_empty() {
                return Ok(String::new());
            }
            return encryption::decrypt(&cur.logs);
        }
        if Instant::now() >= deadline {
            let _ = sqlx::query!(
                "UPDATE fleet_deploy_jobs SET status = 'cancelled', spec_json_encrypted = '', logs = '', error_message = '' WHERE id = $1 AND status IN ('queued', 'running')",
                job.id,
            )
            .execute(db)
            .await;
            return Err(AppError::BadRequest(
                "Timed out waiting for the Fleet node to respond. Check that the node is online."
                    .into(),
            ));
        }
    }
}

/// Fetches recent runtime container logs from the remote Fleet node hosting
/// `service` (encrypted end-to-end, zero open ports, wiped immediately after read).
pub async fn run_remote_service_logs(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    tail: usize,
) -> Result<String> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };
    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        runtime_ref,
        log_tail: tail.clamp(10, 400),
        ..Default::default()
    };
    dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "logs",
        &spec,
        Duration::from_secs(20),
    )
    .await
}

pub struct RemoteDbSnapshotTarget<'a> {
    pub project: &'a Project,
    pub env: &'a Environment,
    pub service: &'a Service,
    pub env_vars: &'a BTreeMap<String, String>,
    pub engine: &'a str,
    pub failover_node_id: PrimaryKey,
}

/// Restores a Cloud Failover standby snapshot (`connect_failover_snapshots.id`)
/// into a running database container on a remote Fleet compute node.
pub async fn run_remote_db_restore(
    db: &PgPool,
    target: &RemoteDbSnapshotTarget<'_>,
    snapshot_id: PrimaryKey,
) -> Result<()> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, target.service.id).await?;
    let (p_slug, e_slug, s_slug) =
        namespaced_fleet_slugs(target.project, target.env, target.service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        target.service.runtime_id.clone()
    };
    let spec = FleetJobSpec {
        project_id: target.project.id,
        environment_id: target.env.id,
        service_id: target.service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: target.service.name.clone(),
        runtime_ref,
        env_vars: target.env_vars.clone(),
        backup_engine: target.engine.to_string(),
        failover_node_id: Some(target.failover_node_id),
        failover_snapshot_id: Some(snapshot_id),
        ..Default::default()
    };
    let _ = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        target.service.id,
        "db_restore",
        &spec,
        Duration::from_secs(180),
    )
    .await?;
    Ok(())
}

/// Dumps a running Cloud Failover database container on a remote Fleet compute
/// node and stores it as a `direction = 'failback'` encrypted snapshot ready
/// for the recovered home server to download and restore.
pub async fn run_remote_db_dump(
    db: &PgPool,
    target: &RemoteDbSnapshotTarget<'_>,
    source_service_key: &str,
) -> Result<()> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, target.service.id).await?;
    let (p_slug, e_slug, s_slug) =
        namespaced_fleet_slugs(target.project, target.env, target.service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        target.service.runtime_id.clone()
    };
    let spec = FleetJobSpec {
        project_id: target.project.id,
        environment_id: target.env.id,
        service_id: target.service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: target.service.name.clone(),
        runtime_ref,
        env_vars: target.env_vars.clone(),
        backup_engine: target.engine.to_string(),
        failover_node_id: Some(target.failover_node_id),
        failover_service_key: source_service_key.to_string(),
        ..Default::default()
    };
    let _ = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        target.service.id,
        "db_dump",
        &spec,
        Duration::from_secs(180),
    )
    .await?;
    Ok(())
}

fn non_secret_db_hints(service: &Service) -> BTreeMap<String, String> {
    let mut db_hints = BTreeMap::new();
    for key in [
        "POSTGRES_USER",
        "POSTGRES_DB",
        "SQLITE_DB_PATH",
        "SQLITE_PATH",
    ] {
        if let Some(val) = service.env_vars.get(key)
            && !val.trim().is_empty()
        {
            db_hints.insert(key.to_string(), val.clone());
        }
    }
    db_hints
}

/// Dumps a running database/volume container on a remote Fleet compute node and
/// stores the encrypted snapshot for `service_backups.id == backup_id`.
pub async fn run_remote_service_backup_dump(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    engine: crate::infra::backups::BackupEngine,
    backup_id: PrimaryKey,
) -> Result<String> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };
    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        runtime_ref,
        env_vars: non_secret_db_hints(service),
        backup_engine: engine.as_str().to_string(),
        service_backup_id: Some(backup_id),
        ..Default::default()
    };
    dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "db_dump",
        &spec,
        Duration::from_secs(240),
    )
    .await
}

/// Restores a Homebody Backups snapshot (`service_backups.id == backup_id`)
/// into a running database/volume container on a remote Fleet compute node.
pub async fn run_remote_service_backup_restore(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    engine: crate::infra::backups::BackupEngine,
    backup_id: PrimaryKey,
) -> Result<()> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };
    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        runtime_ref,
        env_vars: non_secret_db_hints(service),
        backup_engine: engine.as_str().to_string(),
        service_backup_id: Some(backup_id),
        ..Default::default()
    };
    let _ = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "db_restore",
        &spec,
        Duration::from_secs(240),
    )
    .await?;
    Ok(())
}

/// Ephemeral, process-local blob transfer slot for in-browser SQL dumps and
/// imports over Fleet. Backed by an immediately-unlinked `0o600` temp file so
/// large transfers never sit in Postgres or linger on disk after drop.
struct EphemeralFleetBlobSlot {
    file: std::fs::File,
    transferred: bool,
}

static EPHEMERAL_FLEET_BLOBS: LazyLock<
    Mutex<HashMap<(PrimaryKey, String), EphemeralFleetBlobSlot>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

struct EphemeralBlobGuard {
    key: (PrimaryKey, String),
}

impl Drop for EphemeralBlobGuard {
    fn drop(&mut self) {
        EPHEMERAL_FLEET_BLOBS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

fn create_unlinked_private_tempfile(prefix: &str) -> Result<std::fs::File> {
    let tmp_path = std::env::temp_dir().join(format!("{prefix}-{}.tmp", uuid::Uuid::new_v4()));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let file = open_opts
        .open(&tmp_path)
        .map_err(|e| AppError::Internal(format!("Failed creating temporary transfer file: {e}")))?;
    let _ = std::fs::remove_file(&tmp_path);
    Ok(file)
}

/// Captures a portable SQL dump (`.sql` or `.sql.gz`) from a running database
/// container on a paired Fleet compute node and returns an unlinked temp file
/// positioned at byte 0 ready to stream to the caller.
pub async fn run_remote_db_sql_dump(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    kind: crate::infra::db_viewer::DatabaseKind,
    gzip: bool,
) -> Result<tokio::fs::File> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };

    let blob_token = uuid::Uuid::new_v4().to_string();
    let file = create_unlinked_private_tempfile("hb-fleet-dump")?;
    let key = (service.id, blob_token.clone());
    EPHEMERAL_FLEET_BLOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            key.clone(),
            EphemeralFleetBlobSlot {
                file,
                transferred: false,
            },
        );
    let _guard = EphemeralBlobGuard { key: key.clone() };

    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        runtime_ref,
        env_vars: non_secret_db_hints(service),
        db_kind: kind.as_str().to_string(),
        backup_engine: kind.as_str().to_string(),
        ephemeral_blob_token: blob_token,
        db_dump_format: if gzip { "sql_gz" } else { "sql" }.to_string(),
        ..Default::default()
    };

    let _ = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "db_dump",
        &spec,
        Duration::from_secs(180),
    )
    .await?;

    let slot = EPHEMERAL_FLEET_BLOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key)
        .ok_or_else(|| AppError::Internal("Database dump transfer slot disappeared.".into()))?;
    if !slot.transferred {
        return Err(AppError::Internal(
            "Fleet node completed the dump job without uploading dump data.".into(),
        ));
    }

    let mut async_file = tokio::fs::File::from_std(slot.file);
    tokio::io::AsyncSeekExt::seek(&mut async_file, std::io::SeekFrom::Start(0))
        .await
        .map_err(|e| AppError::Internal(format!("Failed seeking dump transfer file: {e}")))?;
    Ok(async_file)
}

/// Imports a `.sql`, `.sql.gz`, `.dump`, or `.db` payload into a running
/// database container hosted on a paired Fleet compute node.
pub async fn run_remote_db_import(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    kind: crate::infra::db_viewer::DatabaseKind,
    payload: &[u8],
    reset_schema: bool,
) -> Result<()> {
    use std::io::Write;

    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };

    let blob_token = uuid::Uuid::new_v4().to_string();
    let mut file = create_unlinked_private_tempfile("hb-fleet-import")?;
    file.write_all(payload)
        .map_err(|e| AppError::Internal(format!("Failed staging import payload: {e}")))?;
    let key = (service.id, blob_token.clone());
    EPHEMERAL_FLEET_BLOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            key.clone(),
            EphemeralFleetBlobSlot {
                file,
                transferred: false,
            },
        );
    let _guard = EphemeralBlobGuard { key };

    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        runtime_ref,
        env_vars: non_secret_db_hints(service),
        db_kind: kind.as_str().to_string(),
        backup_engine: kind.as_str().to_string(),
        ephemeral_blob_token: blob_token,
        db_import_reset_schema: reset_schema,
        ..Default::default()
    };

    let _ = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "db_restore",
        &spec,
        Duration::from_secs(240),
    )
    .await?;
    Ok(())
}

/// Streams a standby failover DB snapshot, Homebody Backups snapshot, or
/// ephemeral in-browser import payload to an authenticated Fleet node agent
/// actively executing a `db_restore` job.
pub async fn fetch_job_failover_blob(
    db: &PgPool,
    node: &FleetNode,
    job_id: PrimaryKey,
) -> Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};

    let Some(job) = FleetDeployJob::find_by_id(db, job_id).await? else {
        return Err(AppError::NotFound("Fleet job not found.".into()));
    };
    if job.fleet_node_id != node.id || job.status != "running" || job.action != "db_restore" {
        return Err(AppError::Forbidden(
            "Fleet job is not an active db_restore for this node.".into(),
        ));
    }
    let raw = encryption::decrypt(&job.spec_json_encrypted)?;
    let spec: FleetJobSpec = serde_json::from_str(&raw)
        .map_err(|_| AppError::Internal("Invalid Fleet job spec.".into()))?;
    if !spec.ephemeral_blob_token.is_empty() {
        let key = (job.service_id, spec.ephemeral_blob_token);
        let mut guard = EPHEMERAL_FLEET_BLOBS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(slot) = guard.get_mut(&key) else {
            return Err(AppError::NotFound(
                "Ephemeral import payload is no longer available.".into(),
            ));
        };
        if slot.transferred {
            return Err(AppError::Forbidden(
                "Ephemeral import payload was already fetched.".into(),
            ));
        }
        slot.transferred = true;
        let mut cloned = slot
            .file
            .try_clone()
            .map_err(|e| AppError::Internal(format!("Failed reading import payload: {e}")))?;
        drop(guard);
        cloned
            .seek(SeekFrom::Start(0))
            .map_err(|e| AppError::Internal(format!("Failed seeking import payload: {e}")))?;
        let mut buf = Vec::new();
        cloned
            .read_to_end(&mut buf)
            .map_err(|e| AppError::Internal(format!("Failed reading import payload: {e}")))?;
        return Ok(buf);
    }
    if let Some(backup_id) = spec.service_backup_id {
        let backup = crate::infra::backups::ServiceBackup::find_by_id(db, backup_id).await?;
        let engine_matches = crate::infra::backups::BackupEngine::parse(&backup.engine)
            == crate::infra::backups::BackupEngine::parse(&spec.backup_engine);
        if backup.project_id != Some(spec.project_id)
            || backup.status != "succeeded"
            || (backup.service_id != Some(job.service_id) && !engine_matches)
        {
            return Err(AppError::Forbidden(
                "Backup snapshot does not belong to this active restore job.".into(),
            ));
        }
        let (_, bytes) = crate::infra::backups::download_backup_bytes(db, &backup).await?;
        return Ok(bytes);
    }
    let (Some(connect_node_id), Some(snapshot_id)) =
        (spec.failover_node_id, spec.failover_snapshot_id)
    else {
        return Err(AppError::BadRequest(
            "Missing failover snapshot metadata on db_restore job.".into(),
        ));
    };
    let Some(snap) = crate::domain::failover::FailoverSnapshot::find_by_id_for_node(
        db,
        snapshot_id,
        connect_node_id,
    )
    .await?
    else {
        return Err(AppError::NotFound("Failover snapshot not found.".into()));
    };
    let backend = crate::infra::backups::BackupStorageBackend::parse(&snap.storage_backend);
    crate::infra::backups::read_failover_blob(db, backend, &snap.storage_key).await
}

/// Stores an uploaded `db_dump` blob from an authenticated Fleet node agent
/// actively executing a Cloud Failover failback dump or a Homebody Backups
/// snapshot (`job_id`).
pub async fn store_job_failback_blob(
    db: &PgPool,
    node: &FleetNode,
    job_id: PrimaryKey,
    bytes: &[u8],
) -> Result<()> {
    let Some(job) = FleetDeployJob::find_by_id(db, job_id).await? else {
        return Err(AppError::NotFound("Fleet job not found.".into()));
    };
    if job.fleet_node_id != node.id || job.status != "running" || job.action != "db_dump" {
        return Err(AppError::Forbidden(
            "Fleet job is not an active db_dump for this node.".into(),
        ));
    }
    let raw = encryption::decrypt(&job.spec_json_encrypted)?;
    let spec: FleetJobSpec = serde_json::from_str(&raw)
        .map_err(|_| AppError::Internal("Invalid Fleet job spec.".into()))?;
    if !spec.ephemeral_blob_token.is_empty() {
        use std::io::Write;
        let key = (job.service_id, spec.ephemeral_blob_token);
        let mut guard = EPHEMERAL_FLEET_BLOBS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(slot) = guard.get_mut(&key) else {
            return Err(AppError::NotFound(
                "Ephemeral dump transfer slot is no longer active.".into(),
            ));
        };
        if slot.transferred {
            return Err(AppError::Forbidden(
                "Ephemeral dump blob was already uploaded.".into(),
            ));
        }
        slot.transferred = true;
        let mut cloned = slot
            .file
            .try_clone()
            .map_err(|e| AppError::Internal(format!("Failed writing dump blob: {e}")))?;
        drop(guard);
        cloned
            .write_all(bytes)
            .map_err(|e| AppError::Internal(format!("Failed writing dump blob: {e}")))?;
        return Ok(());
    }
    if let Some(backup_id) = spec.service_backup_id {
        let engine = crate::infra::backups::BackupEngine::parse(&spec.backup_engine);
        return crate::infra::backups::store_remote_service_backup_bytes(
            db,
            backup_id,
            spec.project_id,
            spec.environment_id,
            job.service_id,
            &spec.service_slug,
            engine,
            bytes,
        )
        .await;
    }
    let Some(connect_node_id) = spec.failover_node_id else {
        return Err(AppError::BadRequest(
            "Missing failover_node_id on db_dump job.".into(),
        ));
    };
    let service_key = spec.failover_service_key.trim();
    if service_key.is_empty() {
        return Err(AppError::BadRequest(
            "Missing failover_service_key on db_dump job.".into(),
        ));
    }
    let engine = crate::infra::backups::BackupEngine::parse(&spec.backup_engine);
    let safe_slug: String = service_key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let blob_key = format!(
        "failover/node-{connect_node_id}/failback-{safe_slug}.{}.enc",
        engine.file_ext()
    );
    let (backend, key) = crate::infra::backups::write_failover_blob(db, &blob_key, bytes).await?;
    let sha256_hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let _ = crate::domain::failover::FailoverSnapshot::upsert_latest(
        db,
        crate::domain::failover::UpsertFailoverSnapshot {
            connect_node_id,
            source_service_key: service_key,
            engine: engine.as_str(),
            storage_backend: backend.as_str(),
            storage_key: &key,
            size_bytes: bytes.len() as i64,
            sha256_hex: &sha256_hex,
            direction: "failback",
        },
    )
    .await?;
    Ok(())
}

/// Runs a database query (`PostgreSQL`, `SQLite`, or `Redis`) on the remote
/// Fleet node hosting `service` (encrypted end-to-end, zero open DB ports,
/// wiped from Postgres immediately after read).
pub async fn run_remote_db_query(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    kind: crate::infra::db_viewer::DatabaseKind,
    query: &str,
    read_only: bool,
) -> Result<crate::infra::db_viewer::QueryResult> {
    let (node_id, target_ref) = find_active_fleet_target_for_service(db, service.id).await?;
    let (p_slug, e_slug, s_slug) = namespaced_fleet_slugs(project, env, service);
    let runtime_ref = if !target_ref.trim().is_empty() {
        target_ref
    } else {
        service.runtime_id.clone()
    };
    // Only pass the non-secret DB selector hints needed by `psql`/`sqlite3`
    // (`POSTGRES_USER`, `POSTGRES_DB`, `SQLITE_DB_PATH`, `SQLITE_PATH`).
    // Passwords are ALWAYS read from inside the container environment itself.
    let mut db_hints = BTreeMap::new();
    for key in [
        "POSTGRES_USER",
        "POSTGRES_DB",
        "SQLITE_DB_PATH",
        "SQLITE_PATH",
    ] {
        if let Some(val) = service.env_vars.get(key)
            && !val.trim().is_empty()
        {
            db_hints.insert(key.to_string(), val.clone());
        }
    }
    let spec = FleetJobSpec {
        project_id: project.id,
        environment_id: env.id,
        service_id: service.id,
        project_slug: p_slug,
        env_slug: e_slug,
        service_slug: s_slug,
        service_name: service.name.clone(),
        env_vars: db_hints,
        runtime_ref,
        db_kind: kind.as_str().to_string(),
        db_query: query.to_string(),
        db_read_only: read_only,
        ..Default::default()
    };
    let decrypted_json = dispatch_ephemeral_fleet_job(
        db,
        node_id,
        service.id,
        "db_query",
        &spec,
        Duration::from_secs(25),
    )
    .await?;
    serde_json::from_str::<crate::infra::db_viewer::QueryResult>(&decrypted_json)
        .map_err(|_| AppError::Internal("Malformed remote database query response.".into()))
}

pub async fn record_heartbeat(db: &PgPool, node: &FleetNode, req: &AgentPollRequest) -> Result<()> {
    record_heartbeat_inner(db, node, req, false).await
}

async fn record_heartbeat_inner(
    db: &PgPool,
    node: &FleetNode,
    req: &AgentPollRequest,
    allow_usage_ingest: bool,
) -> Result<()> {
    FleetNode::update_heartbeat(
        db,
        node.id,
        FleetHeartbeatInput {
            hostname: &req.hostname,
            arch: &req.arch,
            cpu_cores: req.cpu_cores,
            ram_mib: req.ram_mib,
            docker_version: &req.docker_version,
            reported_public_url: None,
            provider: &req.provider,
            availability_zone: &req.availability_zone,
            free_ram_mib: req.free_ram_mib,
            free_disk_mib: req.free_disk_mib,
            active_containers: req.active_containers,
            container_runtime: &req.container_runtime,
            strict_isolation: req.strict_isolation,
        },
    )
    .await?;

    if allow_usage_ingest && !req.usage_reports.is_empty() {
        let bg_db = db.clone();
        let bg_node = node.clone();
        let reports = req.usage_reports.clone();
        tokio::spawn(async move {
            ingest_fleet_usage_reports(&bg_db, &bg_node, &reports).await;
        });
    }

    // Reconcile drifted ephemeral loopback ports after a remote host reboot or
    // container restart without blocking the 4-second poll hot path. Only
    // reconcile keys whose port actually changed since the last heartbeat.
    if node.has_tunnel() && !req.running_ports.is_empty() {
        let sanitized: BTreeMap<String, u16> = req
            .running_ports
            .iter()
            .filter(|(k, v)| is_valid_reported_container_key(k) && **v > 0)
            .take(MAX_REPORTED_RUNNING_PORTS)
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        if !sanitized.is_empty() {
            let delta: BTreeMap<String, u16> = {
                let mut cache = FLEET_LAST_REPORTED_PORTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let prev = cache.get(&node.id);
                let diff: BTreeMap<String, u16> = sanitized
                    .iter()
                    .filter(|(k, v)| prev.and_then(|m| m.get(*k)) != Some(*v))
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                if !diff.is_empty() || prev != Some(&sanitized) {
                    cache.insert(node.id, sanitized);
                }
                diff
            };
            if !delta.is_empty() {
                let bg_db = db.clone();
                let bg_node = node.clone();
                tokio::spawn(async move {
                    reconcile_reported_fleet_ports(&bg_db, &bg_node, &delta).await;
                });
            }
        }
    }
    Ok(())
}

fn is_valid_reported_container_key(k: &str) -> bool {
    let len = k.len();
    if k.starts_with("hb-") && len <= 128 {
        return true;
    }
    (12..=64).contains(&len) && k.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Records remote fleet container usage into `usage_buckets`, strictly scoped
/// to services actually assigned to `node.id`, deduplicated against sub-45s
/// replays, clamped to the node's real hardware capacity, and loaded in a
/// single batched SQL query (zero N+1 queries or env decryptions).
async fn ingest_fleet_usage_reports(db: &PgPool, node: &FleetNode, reports: &[AgentUsageSample]) {
    const MAX_REPORTS_PER_POLL: usize = 128;
    const MAX_DISK_MIB_SECS: i64 = 1_048_576 * 120;
    const MAX_NET_BYTES_PER_TICK: i64 = 10 * 1024 * 1024 * 1024;

    let max_vcpu_millis_secs = i64::from(node.cpu_cores.clamp(1, 128)) * 1_000 * 120;
    let max_mem_mib_secs = node.ram_mib.clamp(512, 524_288) * 120;

    let Ok(targets) = ServiceFleetTarget::list_for_node(db, node.id).await else {
        return;
    };
    if targets.is_empty() {
        return;
    }

    let mut by_ref: HashMap<&str, PrimaryKey> = HashMap::with_capacity(targets.len());
    let mut assigned_service_ids: HashSet<PrimaryKey> = HashSet::with_capacity(targets.len());
    for t in &targets {
        assigned_service_ids.insert(t.service_id);
        let rt = t.runtime_ref.trim();
        if !rt.is_empty() {
            by_ref.insert(rt, t.service_id);
        }
    }

    // Match each report to its assigned `service_id` by exact container_id,
    // exact runtime_ref, or strict Cloud Compute `-e{env_id}-s{service_id}-`
    // segment (never matching arbitrary user slugs containing `-s12-`).
    let now_inst = Instant::now();
    let mut matched: Vec<(PrimaryKey, &AgentUsageSample)> = Vec::new();
    let mut seen_services = HashSet::new();
    for r in reports.iter().take(MAX_REPORTS_PER_POLL) {
        let rt = r.runtime_ref.trim();
        let cid = r.container_id.trim();
        let sid = by_ref
            .get(cid)
            .or_else(|| by_ref.get(rt))
            .copied()
            .or_else(|| {
                let parts: Vec<&str> = rt.split('-').collect();
                parts
                    .windows(2)
                    .find_map(|pair| {
                        let is_env = pair[0].strip_prefix('e').is_some_and(|n| {
                            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                        });
                        if !is_env {
                            return None;
                        }
                        pair[1]
                            .strip_prefix('s')
                            .and_then(|n| n.parse::<PrimaryKey>().ok())
                    })
                    .filter(|id| assigned_service_ids.contains(id))
            });
        let Some(service_id) = sid else {
            continue;
        };
        if !seen_services.insert(service_id) {
            continue;
        }
        // Check cadence without stamping yet; we stamp only after the DB write
        // succeeds so transient DB errors never drop a billing tick.
        let allowed = {
            let guard = FLEET_USAGE_LAST_INGEST
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let key = (node.id, service_id);
            !guard.get(&key).is_some_and(|&last| {
                now_inst.saturating_duration_since(last) < FLEET_USAGE_MIN_CADENCE
            })
        };
        if allowed {
            matched.push((service_id, r));
        }
    }
    if matched.is_empty() {
        return;
    }

    let svc_ids: Vec<PrimaryKey> = matched.iter().map(|(id, _)| *id).collect();
    let Ok(meta_rows) = sqlx::query!(
        r#"
        SELECT s.id AS service_id,
               s.project_id,
               s.environment_id,
               s.name AS service_name,
               p.user_id AS owner_user_id,
               p.team_id
          FROM services s
          JOIN projects p ON p.id = s.project_id
         WHERE s.id = ANY($1)
        "#,
        &svc_ids,
    )
    .fetch_all(db)
    .await
    else {
        return;
    };

    let meta_by_id: HashMap<PrimaryKey, _> =
        meta_rows.into_iter().map(|m| (m.service_id, m)).collect();
    let bucket_hour = crate::domain::usage::truncate_to_hour(Utc::now());
    let mut samples = Vec::with_capacity(matched.len());

    for (service_id, r) in matched {
        let Some(m) = meta_by_id.get(&service_id) else {
            continue;
        };
        samples.push(crate::domain::usage::UsageSample {
            owner_user_id: m.owner_user_id,
            team_id: m.team_id,
            project_id: m.project_id,
            environment_id: m.environment_id,
            service_id: m.service_id,
            service_name: m.service_name.clone(),
            bucket_hour,
            vcpu_millis_seconds: r.vcpu_millis_seconds.clamp(0, max_vcpu_millis_secs),
            memory_mib_seconds: r.memory_mib_seconds.clamp(0, max_mem_mib_secs),
            disk_mib_seconds: r.disk_mib_seconds.clamp(0, MAX_DISK_MIB_SECS),
            egress_bytes: r.egress_bytes.clamp(0, MAX_NET_BYTES_PER_TICK),
            ingress_bytes: r.ingress_bytes.clamp(0, MAX_NET_BYTES_PER_TICK),
            build_seconds: 0,
            sample_count: 1,
        });
    }

    if !samples.is_empty() {
        match crate::domain::usage::UsageBucket::record_samples(db, &samples).await {
            Ok(()) => {
                let mut guard = FLEET_USAGE_LAST_INGEST
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for sample in &samples {
                    guard.insert((node.id, sample.service_id), now_inst);
                }
                if guard.len() > 4096 {
                    guard.retain(|_, &mut ts| {
                        now_inst.saturating_duration_since(ts) < Duration::from_secs(3600)
                    });
                }
            }
            Err(err) => {
                warn!(node_id = node.id, %err, "failed to record remote fleet usage samples");
            }
        }
    }
}

/// Re-points a fleet node's tunnel ingress rules whenever Docker assigns new
/// ephemeral loopback ports to `hb-*` containers after a host reboot/restart.
async fn reconcile_reported_fleet_ports(
    db: &PgPool,
    node: &FleetNode,
    running_ports: &BTreeMap<String, u16>,
) {
    let Ok(targets) = ServiceFleetTarget::list_for_node(db, node.id).await else {
        return;
    };
    for target in targets {
        if target.status != "running" || target.runtime_ref.is_empty() {
            continue;
        }
        let Some(&port) = running_ports.get(target.runtime_ref.trim()) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        if let Ok(svc) = Service::find_by_id(db, target.service_id).await
            && let Ok(env) = Environment::find_by_id(db, svc.environment_id).await
            && let Some(url) = publish_fleet_service_route(db, node, &svc, &env, port).await
        {
            if i32::from(port) != target.local_port {
                let _ =
                    ServiceFleetTarget::set_local_port(db, target.service_id, node.id, port).await;
            }
            sync_extra_fleet_domains_for_service(db, node, svc.id, port, &url).await;
            if !url.eq_ignore_ascii_case(&target.public_url) {
                let _ = ServiceFleetTarget::mark_result(
                    db,
                    target.service_id,
                    node.id,
                    "running",
                    &target.runtime_ref,
                    &url,
                    "",
                )
                .await;
                if let Some(host) = cloudflare::hostname_from_url(&url)
                    && url.starts_with("https://")
                {
                    let _ = Service::replace_fleet_domain(db, svc.id, &host, &url).await;
                }
                auto_sync_fleet_backend_into_load_balancer(db, target.service_id, node, &url).await;
            }
        }
    }
}

pub async fn poll_next_job(
    db: &PgPool,
    node: &FleetNode,
    req: &AgentPollRequest,
) -> Result<Option<ClaimedFleetJobPayload>> {
    record_heartbeat_inner(db, node, req, true).await?;

    // Because `node-agent` runs one job at a time sequentially, any older
    // `running` job for this node when it polls again means the agent crashed
    // or lost connection mid-job; fail it cleanly and wipe its encrypted secrets.
    let _ = FleetDeployJob::fail_stale_running(db, Some(node.id), 0).await;

    let Some(job) = FleetDeployJob::claim_next_for_node(db, node.id).await? else {
        return Ok(None);
    };
    let decrypted = encryption::decrypt(&job.spec_json_encrypted).map_err(|_| {
        AppError::Internal("Could not decrypt fleet deployment specification.".into())
    })?;
    let spec: FleetJobSpec = serde_json::from_str(&decrypted)
        .map_err(|_| AppError::Internal("Malformed fleet deployment specification.".into()))?;
    Ok(Some(ClaimedFleetJobPayload {
        id: job.id,
        action: job.action,
        spec,
    }))
}

pub async fn complete_job(
    db: &PgPool,
    node: &FleetNode,
    job_id: PrimaryKey,
    req: &AgentCompleteRequest,
) -> Result<()> {
    // Security: NEVER trust an agent-reported arbitrary URL to add or override
    // LB backends. Only a server-provisioned tunnel route (from validated
    // loopback `local_port`) or the admin-configured `node.public_url` is used.
    let fallback_public_url = if !node.public_url.trim().is_empty() {
        validate_external_backend_url(node.public_url.trim()).unwrap_or_default()
    } else {
        String::new()
    };
    let clean_ref: String = req.runtime_ref.trim().chars().take(128).collect();
    let clean_err: String = req.error_message.trim().chars().take(1024).collect();

    // Encrypt ephemeral `logs` / `db_query` payloads with AES-256-GCM before
    // persisting so customer runtime logs and DB rows never sit in plaintext in
    // Postgres even briefly before the caller reads and wipes them.
    let job_action = FleetDeployJob::action_for_node(db, job_id, node.id).await?;
    let is_ephemeral = matches!(
        job_action.as_deref(),
        Some("logs" | "db_query" | "db_dump" | "db_restore")
    );
    let stored_logs = if is_ephemeral && req.succeeded && !req.logs.is_empty() {
        let max_plain = 180 * 1024;
        let capped = if req.logs.len() > max_plain {
            let mut idx = req.logs.len() - max_plain;
            while !req.logs.is_char_boundary(idx) && idx < req.logs.len() {
                idx += 1;
            }
            &req.logs[idx..]
        } else {
            req.logs.as_str()
        };
        encryption::encrypt(capped)?
    } else {
        req.logs.clone()
    };

    let Some(job) = FleetDeployJob::finish_for_node(
        db,
        FinishFleetJobInput {
            job_id,
            fleet_node_id: node.id,
            succeeded: req.succeeded,
            logs: &stored_logs,
            runtime_ref: &clean_ref,
            access_url: &fallback_public_url,
            error_message: &clean_err,
        },
    )
    .await?
    else {
        return Err(AppError::NotFound("Fleet deploy job not found.".into()));
    };

    if matches!(
        job.action.as_str(),
        "logs" | "db_query" | "db_dump" | "db_restore"
    ) {
        notify_ephemeral_job(job.id);
        return Ok(());
    }

    if job.action == "deploy" {
        let prev_target = ServiceFleetTarget::find(db, job.service_id, node.id)
            .await
            .ok()
            .flatten();
        let prev_target_url = prev_target
            .as_ref()
            .map(|t| t.public_url.clone())
            .unwrap_or_default();
        let keep_existing_live = !req.succeeded
            && req.preserve_existing_on_failure
            && prev_target
                .as_ref()
                .is_some_and(|t| t.status == "running" && !t.runtime_ref.trim().is_empty());

        let auto_route_url = if req.succeeded && req.local_port > 0 {
            if let Ok(svc) = Service::find_by_id(db, job.service_id).await
                && svc.source_kind != ServiceSourceKind::Plugin
                && let Ok(env) = Environment::find_by_id(db, svc.environment_id).await
            {
                let published =
                    publish_fleet_service_route(db, node, &svc, &env, req.local_port).await;
                if published.is_some() && !clean_ref.is_empty() {
                    FLEET_LAST_REPORTED_PORTS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(node.id)
                        .or_default()
                        .insert(clean_ref.clone(), req.local_port);
                }
                published
            } else {
                None
            }
        } else {
            None
        };

        let effective_url = if keep_existing_live {
            prev_target_url.clone()
        } else {
            auto_route_url.unwrap_or(fallback_public_url)
        };
        let effective_ref = if keep_existing_live {
            prev_target
                .as_ref()
                .map(|t| t.runtime_ref.clone())
                .unwrap_or_else(|| clean_ref.clone())
        } else {
            clean_ref.clone()
        };
        let target_status = if req.succeeded || keep_existing_live {
            "running"
        } else {
            "failed"
        };
        let _ = ServiceFleetTarget::mark_result(
            db,
            job.service_id,
            node.id,
            target_status,
            &effective_ref,
            &effective_url,
            if keep_existing_live { "" } else { &clean_err },
        )
        .await;
        if req.succeeded && req.local_port > 0 {
            let _ = ServiceFleetTarget::set_local_port(db, job.service_id, node.id, req.local_port)
                .await;
        }

        if let Some(dep_id) = job.deployment_id {
            let line = if req.succeeded {
                if effective_url.is_empty() {
                    format!(
                        "[homebody:{}] deployed successfully ({})\n",
                        node.region, clean_ref
                    )
                } else {
                    format!(
                        "[homebody:{}] deployed successfully ({}) -> {}\n",
                        node.region, clean_ref, effective_url
                    )
                }
            } else {
                format!("[homebody:{}] deploy failed: {}\n", node.region, clean_err)
            };

            // In Cloud Compute mode, the control plane does not run local Docker
            // containers, so completing the fleet job finishes the primary
            // deployment and updates the service state directly.
            if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
                let deploy_status = if req.succeeded {
                    crate::domain::value_objects::orchestrator::DeploymentStatus::Succeeded
                } else {
                    crate::domain::value_objects::orchestrator::DeploymentStatus::Failed
                };
                let summary = if req.succeeded {
                    format!("Deployed ({})", node.region)
                } else if clean_err.is_empty() {
                    format!("Deploy failed ({})", node.region)
                } else {
                    clean_err.clone()
                };
                let full_logs = if req.logs.trim().is_empty() {
                    line.clone()
                } else {
                    format!("{}\n{}", req.logs.trim_end(), line)
                };
                let _ = Deployment::finish_appending_logs(
                    db,
                    dep_id,
                    deploy_status,
                    &summary,
                    &full_logs,
                    &effective_ref,
                )
                .await;

                if let Ok(svc) = Service::find_by_id(db, job.service_id).await {
                    let project_opt = Project::find_by_id(db, svc.project_id).await.ok();
                    let cancelled_or_deleting = svc.status
                        == crate::domain::value_objects::orchestrator::ServiceStatus::Stopped
                        || svc.is_scheduled_for_deletion();
                    // If the owner was suspended or the user stopped/deleted the
                    // service while this deploy was in-flight, immediately enqueue
                    // a stop so orphaned containers never stay running.
                    let owner_suspended = if req.succeeded
                        && !cancelled_or_deleting
                        && let Some(ref project) = project_opt
                    {
                        crate::domain::billing::UserBillingAccount::is_suspended(
                            db,
                            project.user_id,
                        )
                        .await
                    } else {
                        false
                    };
                    let should_abort = owner_suspended || cancelled_or_deleting;
                    let svc_status = if should_abort {
                        crate::domain::value_objects::orchestrator::ServiceStatus::Stopped
                    } else if req.succeeded || keep_existing_live {
                        crate::domain::value_objects::orchestrator::ServiceStatus::Running
                    } else {
                        crate::domain::value_objects::orchestrator::ServiceStatus::Failed
                    };
                    let svc_ref = if keep_existing_live && !svc.runtime_id.trim().is_empty() {
                        svc.runtime_id.as_str()
                    } else {
                        effective_ref.as_str()
                    };
                    let _ = Service::update_runtime_state(
                        db,
                        svc.id,
                        svc_status,
                        svc_ref,
                        req.succeeded,
                    )
                    .await;
                    if should_abort {
                        if req.succeeded {
                            let _ = Deployment::finish_appending_logs(
                                db,
                                dep_id,
                                crate::domain::value_objects::orchestrator::DeploymentStatus::Failed,
                                if owner_suspended {
                                    "Stopped: account suspended during deploy"
                                } else {
                                    "Stopped while deploy was in progress"
                                },
                                "",
                                &clean_ref,
                            )
                            .await;
                        }
                        if let Some(ref project) = project_opt
                            && let Ok(env) = Environment::find_by_id(db, svc.environment_id).await
                        {
                            enqueue_service_stop(db, project, &env, &svc, Some(&[node.id])).await;
                        }
                    } else if req.succeeded && !effective_url.is_empty() {
                        if let Ok(parsed) = reqwest::Url::parse(&effective_url)
                            && let Some(host) = parsed.host_str()
                            && effective_url.starts_with("https://")
                        {
                            let _ = Service::replace_fleet_domain(db, svc.id, host, &effective_url)
                                .await;
                        } else if svc.public_domain.is_empty() {
                            let _ = Service::update_public_domain(db, svc.id, &effective_url).await;
                        }
                        if req.local_port > 0 {
                            sync_extra_fleet_domains_for_service(
                                db,
                                node,
                                svc.id,
                                req.local_port,
                                &effective_url,
                            )
                            .await;
                        }
                    }
                    // Only record local agent build time when the agent explicitly
                    // built from Git source (never double-bill CodeBuild or count
                    // queue wait / prebuilt image pulls).
                    if req.build_secs > 0
                        && let Some(ref project) = project_opt
                    {
                        let _ = crate::domain::usage::UsageBucket::record_build_seconds(
                            db,
                            project,
                            &svc,
                            req.build_secs.clamp(1, 3600),
                        )
                        .await;
                    }
                }
            } else {
                let _ = Deployment::append_log(db, dep_id, &line).await;
            }
        }

        if req.succeeded && !effective_url.is_empty() {
            if !prev_target_url.is_empty() && !prev_target_url.eq_ignore_ascii_case(&effective_url)
            {
                cleanup_removed_fleet_node_backends(db, &prev_target_url).await;
            }
            auto_sync_fleet_backend_into_load_balancer(db, job.service_id, node, &effective_url)
                .await;
        }
    }

    Ok(())
}

async fn auto_sync_fleet_backend_into_load_balancer(
    db: &PgPool,
    service_id: PrimaryKey,
    node: &FleetNode,
    public_url: &str,
) {
    let Ok(svc) = Service::find_by_id(db, service_id).await else {
        return;
    };
    let Ok(configs) = LoadBalancerConfig::list_for_environment(db, svc.environment_id).await else {
        return;
    };
    if configs.is_empty() {
        return;
    }

    let mut synced_lbs: Vec<PrimaryKey> = Vec::new();
    for cfg in configs {
        let existing = LoadBalancerBackend::list_for_config(db, cfg.id)
            .await
            .unwrap_or_default();
        let matching_local: Vec<&LoadBalancerBackend> = existing
            .iter()
            .filter(|b| b.target_service_id == Some(service_id))
            .collect();
        if matching_local.is_empty() {
            continue;
        }
        let mut added_for_cfg = false;
        for local_rule in matching_local {
            let already_present = existing.iter().any(|b| {
                b.path_prefix == local_rule.path_prefix
                    && b.external_url.eq_ignore_ascii_case(public_url)
            });
            if !already_present {
                let label = format!("{} ({})", svc.name, node.name);
                if LoadBalancerBackend::create(
                    db,
                    CreateLoadBalancerBackend {
                        config_id: cfg.id,
                        target_service_id: None,
                        external_url: public_url,
                        label: &label,
                        region: &node.region,
                        path_prefix: &local_rule.path_prefix,
                        weight: local_rule.weight,
                        is_backup: false,
                    },
                )
                .await
                .is_ok()
                {
                    added_for_cfg = true;
                }
            }
        }
        if added_for_cfg {
            synced_lbs.push(cfg.service_id);
        }
    }

    if !synced_lbs.is_empty() {
        crate::infra::load_balancer::sync_environment_routes(db, svc.environment_id).await;
        for lb_sid in synced_lbs {
            if let Ok(lb_svc) = Service::find_by_id(db, lb_sid).await {
                sync_edge_geo_router_if_enabled(db, &lb_svc).await;
            }
        }
    }
}

/// Removes any auto-synced Load Balancer backends pointing at a deleted or
/// unassigned fleet node's `public_url` and re-syncs local proxy + Edge Geo
/// Workers across every affected environment.
pub async fn cleanup_removed_fleet_node_backends(db: &PgPool, public_url: &str) {
    let clean = public_url.trim().trim_end_matches('/');
    if clean.is_empty() {
        return;
    }
    let Ok(env_ids) = LoadBalancerBackend::delete_by_external_url(db, clean).await else {
        return;
    };
    let unique_envs: HashSet<PrimaryKey> = env_ids.into_iter().collect();
    for env_id in unique_envs {
        crate::infra::load_balancer::sync_environment_routes(db, env_id).await;
        if let Ok(configs) = LoadBalancerConfig::list_for_environment(db, env_id).await {
            for cfg in configs.into_iter().filter(|c| c.edge_geo_enabled) {
                if let Ok(lb_svc) = Service::find_by_id(db, cfg.service_id).await {
                    sync_edge_geo_router_if_enabled(db, &lb_svc).await;
                }
            }
        }
    }
}

/// Renders the $0 Cloudflare Edge Geo-Router Worker script with validated
/// regional backend rules baked into `CONFIG`, escaping JS line terminators
/// (`U+2028`/`U+2029`) and HTML-sensitive characters.
pub fn render_geo_worker_script(rules: &[Value]) -> String {
    let raw = json!({ "rules": rules }).to_string();
    let safe_json = raw
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    EDGE_GEO_WORKER_TEMPLATE.replacen("__HOMEBODY_GEO_CONFIG__", &safe_json, 1)
}

/// Re-deploys an enabled Cloudflare Edge Geo-Router Worker whenever its
/// backends change (or cleanly disables it if 0 valid HTTPS backends remain).
pub async fn sync_edge_geo_router_if_enabled(db: &PgPool, lb_service: &Service) {
    let Ok(Some(cfg)) = LoadBalancerConfig::find_by_service_id(db, lb_service.id).await else {
        return;
    };
    if !cfg.edge_geo_enabled {
        return;
    }
    if lb_service.status != ServiceStatus::Running {
        let _ = disable_edge_geo_router(db, lb_service).await;
        return;
    }
    if let Err(err) = deploy_edge_geo_router(db, lb_service).await {
        warn!(
            service_id = lb_service.id,
            error = %err,
            "failed to re-sync Cloudflare Edge Geo-Router; disabling stale worker if no valid origins remain"
        );
        if err
            .to_string()
            .contains("Add at least one enabled HTTPS backend")
            || err
                .to_string()
                .contains("Publish a custom Cloudflare domain")
        {
            let _ = disable_edge_geo_router(db, lb_service).await;
        }
    }
}

/// Deploys (or updates) a $0 Cloudflare Edge Geo-Routing Worker on the Load
/// Balancer's published custom Cloudflare domain so global visitors hit the
/// nearest regional node directly from Cloudflare's edge.
pub async fn deploy_edge_geo_router(db: &PgPool, lb_service: &Service) -> Result<String> {
    if lb_service.status != ServiceStatus::Running {
        return Err(AppError::BadRequest(
            "Start this Load Balancer before enabling Cloudflare Edge Geo-Routing.".into(),
        ));
    }
    let cf = cloudflare::load_config(db).await?.ok_or_else(|| {
        AppError::BadRequest(
            "Connect your Cloudflare account first (Domains tab) to deploy the $0 Edge Geo-Router."
                .into(),
        )
    })?;
    let cfg = LoadBalancerConfig::ensure_for_service(
        db,
        lb_service.id,
        lb_service.project_id,
        lb_service.environment_id,
    )
    .await?;
    let backends = LoadBalancerBackend::list_for_config(db, cfg.id).await?;
    let domains = Service::list_domains(db, lb_service.id).await?;
    let cf_domain = domains
        .iter()
        .find(|d| d.is_custom() && !d.zone_id.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest(
                "Publish a custom Cloudflare domain on this Load Balancer (Domains tab) before enabling Edge Geo-Routing."
                    .into(),
            )
        })?;

    let services = Service::list_for_environment(db, lb_service.environment_id).await?;
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for b in &backends {
        if !b.enabled {
            continue;
        }
        let target_url = if let Some(tid) = b.target_service_id {
            services
                .iter()
                .find(|s| {
                    s.id == tid
                        && matches!(s.status, ServiceStatus::Running | ServiceStatus::Sleeping)
                })
                .and_then(|s| validate_external_backend_url(&s.public_domain).ok())
        } else {
            validate_external_backend_url(&b.external_url).ok()
        };
        let Some(url) = target_url else {
            continue;
        };
        if cloudflare::hostname_from_url(&url)
            .is_some_and(|h| h.eq_ignore_ascii_case(&cf_domain.hostname))
        {
            continue;
        }
        grouped
            .entry(b.path_prefix.clone())
            .or_default()
            .push(json!({
                "url": url,
                "region": if b.region.is_empty() { "local" } else { b.region.as_str() },
                "weight": b.weight.clamp(1, 1000),
                "is_backup": b.is_backup,
            }));
    }

    let mut rules: Vec<Value> = grouped
        .into_iter()
        .map(|(path_prefix, list)| {
            json!({
                "path_prefix": path_prefix,
                "backends": list,
            })
        })
        .collect();
    rules.sort_by(|a, b| {
        let la = a["path_prefix"].as_str().unwrap_or("").len();
        let lb = b["path_prefix"].as_str().unwrap_or("").len();
        lb.cmp(&la)
    });

    if rules.is_empty() {
        return Err(AppError::BadRequest(
            "Add at least one enabled HTTPS backend (such as a regional fleet node or a running local service with its own public HTTPS domain) before enabling Edge Geo-Routing."
                .into(),
        ));
    }

    if cf.account_id.is_empty()
        || !cf
            .account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AppError::BadRequest(
            "Invalid Cloudflare account ID.".into(),
        ));
    }

    let script = render_geo_worker_script(&rules);
    let worker_name = format!("homebody-geo-lb-{}", lb_service.id);
    let route_pattern = format!("{}/*", cf_domain.hostname);
    let client = &*CLOUDFLARE_HTTP_CLIENT;

    let mut b_bytes = [0u8; 16];
    rand::rng().fill(&mut b_bytes);
    let boundary = format!("----HomebodyGeo{}", URL_SAFE_NO_PAD.encode(b_bytes));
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
         {script}\r\n\
         --{boundary}--\r\n"
    );

    let upload_url = cf_api_url(&[
        "accounts",
        &cf.account_id,
        "workers",
        "scripts",
        &worker_name,
    ])?;
    let resp = client
        .put(upload_url)
        .bearer_auth(cf.api_token())
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(multipart_body)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare Workers API failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::BadRequest(format!(
            "Cloudflare rejected the Edge Geo-Router upload ({status}). Make sure your API token has Workers Scripts:Edit and Workers Routes:Edit permissions. ({body})"
        )));
    }

    let routes_url = cf_api_url(&["zones", &cf_domain.zone_id, "workers", "routes"])?;
    let mut existing_id: Option<String> = None;
    if let Ok(r) = client
        .get(routes_url.clone())
        .bearer_auth(cf.api_token())
        .send()
        .await
        && let Ok(v) = r.json::<Value>().await
    {
        existing_id = v
            .get("result")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|item| {
                    item.get("pattern")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p.eq_ignore_ascii_case(&route_pattern))
                })
            })
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
    }

    let route_res = if let Some(rid) = existing_id {
        let update_url = cf_api_url(&["zones", &cf_domain.zone_id, "workers", "routes", &rid])?;
        client
            .put(update_url)
            .bearer_auth(cf.api_token())
            .json(&json!({ "pattern": route_pattern, "script": worker_name }))
            .send()
            .await
    } else {
        client
            .post(routes_url)
            .bearer_auth(cf.api_token())
            .json(&json!({ "pattern": route_pattern, "script": worker_name }))
            .send()
            .await
    }
    .map_err(|e| AppError::Internal(format!("Cloudflare Workers route bind failed: {e}")))?;

    if !route_res.status().is_success() {
        let status = route_res.status();
        let body = route_res.text().await.unwrap_or_default();
        return Err(AppError::BadRequest(format!(
            "Cloudflare could not bind route '{route_pattern}' ({status}): {body}"
        )));
    }

    LoadBalancerConfig::set_edge_geo_state(db, lb_service.id, true, &worker_name, &route_pattern)
        .await?;
    Ok(route_pattern)
}

/// Disables the Cloudflare Edge Geo-Routing Worker on a Load Balancer,
/// cleaning up its zone route even if `service_domains` was already removed.
pub async fn disable_edge_geo_router(db: &PgPool, lb_service: &Service) -> Result<()> {
    let cfg = LoadBalancerConfig::find_by_service_id(db, lb_service.id).await?;
    if let Some(ref c) = cfg
        && !c.edge_worker_name.is_empty()
        && let Ok(Some(cf)) = cloudflare::load_config(db).await
    {
        let client = &*CLOUDFLARE_HTTP_CLIENT;
        let mut zone_ids: Vec<String> = Service::list_domains(db, lb_service.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|d| !d.zone_id.is_empty())
            .map(|d| d.zone_id)
            .collect();
        for z in &cf.zones {
            if !zone_ids.contains(&z.id) {
                zone_ids.push(z.id.clone());
            }
        }
        for zone_id in zone_ids {
            let Ok(routes_url) = cf_api_url(&["zones", &zone_id, "workers", "routes"]) else {
                continue;
            };
            if let Ok(resp) = client
                .get(routes_url)
                .bearer_auth(cf.api_token())
                .send()
                .await
                && let Ok(val) = resp.json::<Value>().await
                && let Some(arr) = val.get("result").and_then(Value::as_array)
            {
                for r in arr {
                    let matches_worker = r
                        .get("script")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s == c.edge_worker_name);
                    if matches_worker
                        && let Some(rid) = r.get("id").and_then(Value::as_str)
                        && let Ok(delete_route_url) =
                            cf_api_url(&["zones", &zone_id, "workers", "routes", rid])
                    {
                        let _ = client
                            .delete(delete_route_url)
                            .bearer_auth(cf.api_token())
                            .send()
                            .await;
                    }
                }
            }
        }
        if let Ok(delete_worker_url) = cf_api_url(&[
            "accounts",
            &cf.account_id,
            "workers",
            "scripts",
            &c.edge_worker_name,
        ]) {
            let _ = client
                .delete(delete_worker_url)
                .bearer_auth(cf.api_token())
                .send()
                .await;
        }
    }
    LoadBalancerConfig::set_edge_geo_state(db, lb_service.id, false, "", "").await?;
    Ok(())
}

/// Runs the standalone `homebody node-agent` loop on a remote regional server.
pub async fn run_node_agent_cli() -> Result<()> {
    let server_url = std::env::var("HOMEBODY_SERVER_URL")
        .map_err(|_| AppError::BadRequest("HOMEBODY_SERVER_URL is not set.".into()))?;
    let server_url = server_url.trim().trim_end_matches('/').to_string();
    let is_local_http =
        server_url.starts_with("http://127.0.0.1") || server_url.starts_with("http://localhost");
    if !server_url.starts_with("https://") && !is_local_http {
        return Err(AppError::BadRequest(
            "HOMEBODY_SERVER_URL must use https:// (or http://127.0.0.1 for local testing).".into(),
        ));
    }

    let token = std::env::var("HOMEBODY_NODE_TOKEN")
        .map_err(|_| AppError::BadRequest("HOMEBODY_NODE_TOKEN is not set.".into()))?;
    let token = token.trim().to_string();
    if !token.starts_with("hb_node_") {
        return Err(AppError::BadRequest(
            "HOMEBODY_NODE_TOKEN must start with hb_node_.".into(),
        ));
    }
    let public_url = std::env::var("HOMEBODY_NODE_PUBLIC_URL")
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client init failed: {e}")))?;

    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "fleet-node".to_string());
    let arch = std::env::consts::ARCH.to_string();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as i32)
        .unwrap_or(1);
    let ram_mib = read_host_ram_mib();
    let docker_version = read_docker_version().await;

    let host_caps = crate::infra::capabilities::current();
    let provider = host_caps.cloud_provider.clone();
    let availability_zone = host_caps.availability_zone.clone();

    // Maintain a persistent outbound Edge Tunnel (`wss://<hub>/api/fleet/agent/tunnel`)
    // so wildcard `*.homebody.nexus` traffic reaches containers on this node
    // with zero open inbound ports and zero `cloudflared` sidecar.
    tokio::spawn(crate::infra::edge_tunnel::run_fleet_agent_tunnel_loop(
        server_url.clone(),
        token.clone(),
    ));
    let container_runtime = host_caps.runtime_label().to_string();
    let strict_isolation = host_caps.strict_isolation;

    println!(
        "Homebody Fleet Node Agent started (host={hostname}, arch={arch}, cores={cpu_cores}, runtime={container_runtime}, strict={strict_isolation}, provider={}, server={server_url})",
        if provider.is_empty() {
            "default"
        } else {
            &provider
        }
    );

    let poll_url = format!("{server_url}/api/fleet/agent/poll");
    let heartbeat_url = format!("{server_url}/api/fleet/agent/heartbeat");
    let driver = DockerDriver;
    let mut active_tunnel_hash = String::new();
    let mut cached_running_ports = collect_agent_running_ports().await;
    let mut prev_net: HashMap<String, (std::time::Instant, Option<u64>, u64, u64)> = HashMap::new();
    let mut poll_tick: u64 = 0;
    let mut last_update_attempt: Option<std::time::Instant> = None;

    loop {
        // Refresh container loopback ports right after boot (tick 0) and every
        // ~32s (8 ticks) so any container restarted onto a new ephemeral port
        // after a power loss or crash auto-heals its Cloudflare Tunnel ingress.
        if poll_tick > 0 && poll_tick.is_multiple_of(8) {
            cached_running_ports = collect_agent_running_ports().await;
        }
        // Sample container resource usage every ~60s (15 ticks) for remote billing/ledger;
        // stage updated per-container counters and commit ONLY after the poll succeeds.
        let (usage_reports, staged_counters) = if poll_tick > 0 && poll_tick.is_multiple_of(15) {
            collect_agent_usage_reports(&prev_net).await
        } else {
            (Vec::new(), None)
        };
        let free_ram_mib = read_host_free_ram_mib();
        let free_disk_mib = read_host_free_disk_mib().await;
        let active_containers = count_agent_active_containers()
            .await
            .max(cached_running_ports.len() as i32);
        poll_tick = poll_tick.wrapping_add(1);

        let payload = AgentPollRequest {
            hostname: hostname.clone(),
            arch: arch.clone(),
            cpu_cores,
            ram_mib,
            docker_version: docker_version.clone(),
            public_url: public_url.clone(),
            provider: provider.clone(),
            availability_zone: availability_zone.clone(),
            free_ram_mib,
            free_disk_mib,
            active_containers,
            container_runtime: container_runtime.clone(),
            strict_isolation,
            running_ports: cached_running_ports.clone(),
            usage_reports,
        };

        match client
            .post(&poll_url)
            .bearer_auth(&token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Some(next_counters) = staged_counters {
                    prev_net = next_counters;
                }
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(tt) = val
                        .get("tunnel_token")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ensure_agent_cloudflared(tt, &mut active_tunnel_hash).await;
                    }
                    if let Some(job_val) = val.get("job").filter(|j| !j.is_null())
                        && let Ok(job) =
                            serde_json::from_value::<ClaimedFleetJobPayload>(job_val.clone())
                    {
                        println!(
                            "==> Executing fleet job #{} ({}: {}/{}/{})",
                            job.id,
                            job.action,
                            job.spec.project_slug,
                            job.spec.env_slug,
                            job.spec.service_slug
                        );

                        // Keep the node marked online during multi-minute Git builds.
                        // Strip `usage_reports` so the 20s heartbeat never replays a usage tick!
                        let hb_client = client.clone();
                        let hb_url = heartbeat_url.clone();
                        let hb_token = token.clone();
                        let mut hb_payload = payload.clone();
                        hb_payload.usage_reports.clear();
                        let hb_task = tokio::spawn(async move {
                            let mut tick = tokio::time::interval(Duration::from_secs(20));
                            tick.tick().await;
                            loop {
                                tick.tick().await;
                                let _ = hb_client
                                    .post(&hb_url)
                                    .bearer_auth(&hb_token)
                                    .json(&hb_payload)
                                    .send()
                                    .await;
                            }
                        });

                        let mut result = execute_claimed_job(
                            &driver,
                            &job,
                            &public_url,
                            &client,
                            &server_url,
                            &token,
                        )
                        .await;
                        hb_task.abort();
                        // Cap completion logs below the server's body limit (1 MiB) so
                        // verbose container logs or DB queries never fail with HTTP 413.
                        const MAX_AGENT_COMPLETE_LOG_BYTES: usize = 240 * 1024;
                        if result.logs.len() > MAX_AGENT_COMPLETE_LOG_BYTES {
                            let mut idx = result.logs.len() - MAX_AGENT_COMPLETE_LOG_BYTES;
                            while !result.logs.is_char_boundary(idx) {
                                idx += 1;
                            }
                            result.logs = result.logs[idx..].to_string();
                        }
                        cached_running_ports = collect_agent_running_ports().await;

                        let complete_url =
                            format!("{server_url}/api/fleet/agent/jobs/{}/complete", job.id);
                        for (attempt, delay_secs) in [0u64, 2, 5].into_iter().enumerate() {
                            if delay_secs > 0 {
                                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                            }
                            match client
                                .post(&complete_url)
                                .bearer_auth(&token)
                                .json(&result)
                                .send()
                                .await
                            {
                                Ok(r) if r.status().is_success() => break,
                                Ok(r) if attempt == 2 => {
                                    eprintln!(
                                        "Failed reporting fleet job #{} completion (HTTP {})",
                                        job.id,
                                        r.status()
                                    );
                                }
                                Err(err) if attempt == 2 => {
                                    eprintln!(
                                        "Failed reporting fleet job #{} completion: {}",
                                        job.id,
                                        err.without_url()
                                    );
                                }
                                _ => {}
                            }
                        }
                    } else if let Some(sv) = val.get("server_version").and_then(|v| v.as_str()) {
                        crate::infra::docker::maybe_self_update_container(
                            FLEET_AGENT_IMAGE,
                            sv,
                            &mut last_update_attempt,
                        )
                        .await;
                    }
                }
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
                eprintln!(
                    "Fleet node token rejected (401 Unauthorized). Re-pair this node from /node."
                );
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
            Ok(resp) => {
                eprintln!("Fleet poll returned HTTP {}", resp.status());
            }
            Err(err) => {
                eprintln!("Fleet poll error: {}", err.without_url());
            }
        }

        tokio::time::sleep(Duration::from_secs(4)).await;
    }
}

async fn count_agent_active_containers() -> i32 {
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["ps", "--filter", "name=^/hb-", "-q"])
            .output(),
    )
    .await
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count() as i32
}

async fn collect_agent_running_ports() -> BTreeMap<String, u16> {
    let mut ports = BTreeMap::new();
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args([
                "ps",
                "--filter",
                "name=^/hb-",
                "--format",
                "{{.ID}}\t{{.Ports}}",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    else {
        return ports;
    };
    if !out.status.success() {
        return ports;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(2, '\t');
        let Some(raw_id) = parts.next() else {
            continue;
        };
        let Some(raw_ports) = parts.next() else {
            continue;
        };
        let short_id: String = raw_id.trim().chars().take(12).collect();
        if !is_valid_reported_container_key(&short_id) {
            continue;
        }
        if let Some(port) = crate::infra::docker::extract_loopback_port_from_ps_ports(raw_ports)
            && port > 0
        {
            ports.insert(short_id, port);
        }
    }
    if ports.len() > MAX_REPORTED_RUNNING_PORTS {
        ports = ports.into_iter().take(MAX_REPORTED_RUNNING_PORTS).collect();
    }
    ports
}

fn read_host_free_ram_mib() -> i64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kib: i64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kib / 1024;
        }
    }
    0
}

async fn read_host_free_disk_mib() -> i64 {
    match crate::infra::node::cached_root_disk().await {
        Some((_, _, _, avail_bytes, _)) => (avail_bytes / (1024 * 1024)) as i64,
        None => 0,
    }
}

/// Lists primary running `hb-*` container names directly from Docker (decoupled
/// from loopback port discovery and `MAX_REPORTED_RUNNING_PORTS = 64`), skipping
/// `-r2-`..`-r8-` child replica containers because `sample_containers_for_metering`
/// expands and sums all sibling replicas automatically.
async fn list_primary_hb_containers() -> Vec<String> {
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["ps", "--filter", "name=^/hb-", "--format", "{{.Names}}"])
            .kill_on_drop(true)
            .output(),
    )
    .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut primaries = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let name = line.trim().trim_start_matches('/');
        if !name.starts_with("hb-") {
            continue;
        }
        let is_child_replica = (2..=crate::domain::service::MAX_SERVICE_REPLICAS).any(|idx| {
            name.ends_with(&format!("-r{idx}-blue")) || name.ends_with(&format!("-r{idx}-green"))
        });
        if !is_child_replica {
            primaries.push(name.to_string());
        }
    }
    primaries
}

async fn collect_agent_usage_reports(
    prev_net: &HashMap<String, (std::time::Instant, Option<u64>, u64, u64)>,
) -> (
    Vec<AgentUsageSample>,
    Option<HashMap<String, (std::time::Instant, Option<u64>, u64, u64)>>,
) {
    let refs = list_primary_hb_containers().await;
    if refs.is_empty() {
        return (Vec::new(), Some(HashMap::new()));
    }
    let Some(by_primary) =
        crate::infra::project_metrics::sample_containers_for_metering(&refs).await
    else {
        return (Vec::new(), None);
    };
    let now = std::time::Instant::now();
    let mut next_net: HashMap<String, (std::time::Instant, Option<u64>, u64, u64)> =
        HashMap::with_capacity(by_primary.len() * 2);

    let mut out = Vec::with_capacity(by_primary.len());
    for (runtime_ref, containers) in by_primary {
        let mut primary_cid = String::new();
        let mut total_vcpu = 0i64;
        let mut total_mem = 0i64;
        let mut total_disk = 0i64;
        let mut total_in = 0i64;
        let mut total_out = 0i64;
        let mut total_cpu_pct = 0.0f64;
        let mut max_mem_pct = 0.0f64;
        let mut sample_elapsed = 60.0f64;

        for c in containers {
            if primary_cid.is_empty() {
                primary_cid = c.container_id.clone();
            }
            next_net.insert(
                c.container_id.clone(),
                (now, c.cpu_total_ns, c.net_ingress_bytes, c.net_egress_bytes),
            );
            let (dt, vcpu_ms, din, dout) = match prev_net.get(&c.container_id).copied() {
                Some((prev_at, prev_cpu_ns, prev_in, prev_out)) => {
                    let dt = now
                        .saturating_duration_since(prev_at)
                        .as_secs_f64()
                        .clamp(1.0, 120.0);
                    let vcpu_ms = match (prev_cpu_ns, c.cpu_total_ns) {
                        (Some(p_ns), Some(cur_ns)) if cur_ns >= p_ns => {
                            ((cur_ns - p_ns) as f64 / 1_000_000.0).round() as i64
                        }
                        _ => (c.cpu_pct.max(0.0) * 10.0 * dt).round() as i64,
                    };
                    let din = if c.net_ingress_bytes >= prev_in {
                        c.net_ingress_bytes - prev_in
                    } else {
                        c.net_ingress_bytes
                    };
                    let dout = if c.net_egress_bytes >= prev_out {
                        c.net_egress_bytes - prev_out
                    } else {
                        c.net_egress_bytes
                    };
                    (dt, vcpu_ms.max(0), din as i64, dout as i64)
                }
                None => {
                    let dt = 60.0;
                    let vcpu_ms = (c.cpu_pct.max(0.0) * 10.0 * dt).round() as i64;
                    (dt, vcpu_ms.max(0), 0, 0)
                }
            };
            sample_elapsed = dt;
            total_vcpu = total_vcpu.saturating_add(vcpu_ms);
            total_mem =
                total_mem.saturating_add(
                    ((c.mem_used_bytes as f64 / (1024.0 * 1024.0)) * dt).round() as i64,
                );
            total_disk = total_disk.saturating_add(
                ((c.disk_writable_bytes as f64 / (1024.0 * 1024.0)) * dt).round() as i64,
            );
            total_in = total_in.saturating_add(din);
            total_out = total_out.saturating_add(dout);
            total_cpu_pct += c.cpu_pct;
            if c.mem_pct > max_mem_pct {
                max_mem_pct = c.mem_pct;
            }
        }

        out.push(AgentUsageSample {
            runtime_ref,
            container_id: primary_cid,
            elapsed_secs: sample_elapsed.round() as i64,
            vcpu_millis_seconds: total_vcpu,
            memory_mib_seconds: total_mem,
            disk_mib_seconds: total_disk,
            egress_bytes: total_out,
            ingress_bytes: total_in,
            cpu_pct: total_cpu_pct,
            mem_pct: max_mem_pct,
        });
    }
    (out, Some(next_net))
}

fn agent_cloudflared_tunnel_hash(tunnel_token: &str) -> String {
    sha256_hex(&format!("v2:127.0.0.1:20243:{tunnel_token}"))
        .chars()
        .take(16)
        .collect()
}

async fn ensure_agent_cloudflared(tunnel_token: &str, active_token_hash: &mut String) {
    const CONTAINER: &str = "homebody-fleet-cloudflared";
    let desired_hash = agent_cloudflared_tunnel_hash(tunnel_token);
    let label_arg = format!("homebody.tunnel_hash={desired_hash}");

    // Inspect existing container first so agent restarts / host reboots never
    // disrupt an already-running tunnel that has the exact same token.
    if let Ok(Ok(insp)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args([
                "inspect",
                "-f",
                "{{.State.Running}}|{{index .Config.Labels \"homebody.tunnel_hash\"}}",
                CONTAINER,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
        && insp.status.success()
    {
        let stdout = String::from_utf8_lossy(&insp.stdout);
        let mut parts = stdout.trim().splitn(2, '|');
        let running = parts.next() == Some("true");
        let existing_hash = parts.next().unwrap_or("");
        if running && existing_hash == desired_hash {
            *active_token_hash = desired_hash;
            return;
        }
    }

    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker")
            .args(["rm", "-f", CONTAINER])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let out = tokio::time::timeout(
        Duration::from_secs(90),
        Command::new("docker")
            .env("TUNNEL_TOKEN", tunnel_token)
            .args([
                "run",
                "-d",
                "--name",
                CONTAINER,
                "--restart",
                "unless-stopped",
                "--oom-score-adj",
                "-500",
                "--security-opt",
                "no-new-privileges:true",
                "--network",
                "host",
                "--label",
                &label_arg,
                "-e",
                "TUNNEL_TOKEN",
                "cloudflare/cloudflared:latest",
                "tunnel",
                "--no-autoupdate",
                "--protocol",
                "http2",
                "--metrics",
                "127.0.0.1:20243",
                "--grace-period",
                "30s",
                "run",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    match out {
        Ok(Ok(res)) if res.status.success() => {
            *active_token_hash = desired_hash;
            println!("==> Started {CONTAINER} (zero-port auto HTTPS tunnel)");
        }
        Ok(Ok(res)) => {
            let err = String::from_utf8_lossy(&res.stderr);
            eprintln!("Failed to start {CONTAINER}: {}", err.trim());
        }
        Ok(Err(err)) => {
            eprintln!("Failed to launch {CONTAINER}: {err}");
        }
        Err(_) => {
            eprintln!("Timed out starting {CONTAINER}; will retry on next poll.");
        }
    }
}

fn parse_loopback_port(url: Option<&str>) -> u16 {
    let Some(raw) = url else {
        return 0;
    };
    let trimmed = raw.trim().trim_end_matches('/');
    let Some(port_str) = trimmed.strip_prefix("http://127.0.0.1:") else {
        return 0;
    };
    port_str
        .split('/')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(0)
}

async fn resolve_agent_running_container(spec: &FleetJobSpec) -> Option<String> {
    let mut candidates = Vec::new();
    let rt = spec.runtime_ref.trim();
    if !rt.is_empty() && !rt.starts_with("builtin:") {
        candidates.push(rt.to_string());
    }
    let base = format!(
        "hb-{}-{}-{}",
        spec.project_slug, spec.env_slug, spec.service_slug
    );
    candidates.push(format!("{base}-blue"));
    candidates.push(format!("{base}-green"));
    candidates.push(base);

    for cand in candidates {
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new("docker")
                .args(["inspect", "-f", "{{.State.Running}}", &cand])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if let Ok(Ok(out)) = out
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == "true"
        {
            return Some(cand);
        }
    }
    None
}

async fn execute_claimed_job(
    driver: &DockerDriver,
    job: &ClaimedFleetJobPayload,
    node_public_url: &str,
    client: &reqwest::Client,
    server_url: &str,
    token: &str,
) -> AgentCompleteRequest {
    if job.action == "logs" {
        let Some(container) = resolve_agent_running_container(&job.spec).await else {
            return AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: String::new(),
                access_url: String::new(),
                local_port: 0,
                error_message: "Container is not currently running on this Fleet node.".to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            };
        };
        let tail = job.spec.log_tail.clamp(10, 400).to_string();
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("docker")
                .args(["logs", "--tail", &tail, "--timestamps", &container])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        return match out {
            Ok(Ok(res)) if res.status.success() => {
                let mut combined = String::from_utf8_lossy(&res.stdout).to_string();
                let stderr = String::from_utf8_lossy(&res.stderr);
                if !stderr.is_empty() {
                    if !combined.is_empty() && !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                    combined.push_str(&stderr);
                }
                AgentCompleteRequest {
                    succeeded: true,
                    logs: combined,
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: String::new(),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                }
            }
            _ => AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: "Failed to read container logs from Fleet node.".to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
        };
    }

    if job.action == "db_query" {
        let Some(kind) = crate::infra::db_viewer::DatabaseKind::parse(&job.spec.db_kind) else {
            return AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: String::new(),
                access_url: String::new(),
                local_port: 0,
                error_message: "Unsupported database kind.".to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            };
        };
        let Some(container) = resolve_agent_running_container(&job.spec).await else {
            return AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: String::new(),
                access_url: String::new(),
                local_port: 0,
                error_message: "Database container is not currently running on this Fleet node."
                    .to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            };
        };
        let qr = crate::infra::db_viewer::execute_query_on_local_container(
            kind,
            &container,
            &job.spec.env_vars,
            &job.spec.db_query,
            job.spec.db_read_only,
        )
        .await;
        return match serde_json::to_string(&qr) {
            Ok(encoded) => AgentCompleteRequest {
                succeeded: true,
                logs: encoded,
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: String::new(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
            Err(_) => AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: "Failed to serialize database query result.".to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
        };
    }

    if job.action == "db_restore" {
        let engine = crate::infra::backups::BackupEngine::parse(&job.spec.backup_engine);
        let Some(container) = resolve_agent_running_container(&job.spec).await else {
            return AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: String::new(),
                access_url: String::new(),
                local_port: 0,
                error_message: "Database container is not currently running on this server."
                    .to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            };
        };
        let blob_url = format!("{server_url}/api/fleet/agent/jobs/{}/blob", job.id);
        let resp = match client
            .get(&blob_url)
            .timeout(Duration::from_secs(240))
            .bearer_auth(token)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                return AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: format!(
                        "Failed fetching failover snapshot (HTTP {}).",
                        r.status().as_u16()
                    ),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                };
            }
            Err(err) => {
                return AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: format!(
                        "Failed downloading failover snapshot: {}",
                        err.without_url()
                    ),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                };
            }
        };
        let bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(err) => {
                return AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: format!("Failed reading failover snapshot body: {err}"),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                };
            }
        };
        if !job.spec.ephemeral_blob_token.is_empty() {
            let Some(kind) = crate::infra::db_viewer::DatabaseKind::parse(&job.spec.db_kind) else {
                return AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: "Unsupported database kind for import.".to_string(),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                };
            };
            return match crate::infra::db_viewer::import_container_bytes(
                kind,
                &container,
                &job.spec.env_vars,
                &bytes,
                job.spec.db_import_reset_schema,
            )
            .await
            {
                Ok(()) => AgentCompleteRequest {
                    succeeded: true,
                    logs: format!(
                        "[homebody] imported database dump ({} bytes)\n",
                        bytes.len()
                    ),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: String::new(),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                },
                Err(err) => AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: err,
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                },
            };
        }
        return match crate::infra::backups::restore_container_bytes_for_failover(
            engine,
            &container,
            &job.spec.env_vars,
            &bytes,
        )
        .await
        {
            Ok(()) => AgentCompleteRequest {
                succeeded: true,
                logs: format!(
                    "[homebody] restored {} snapshot ({} bytes)\n",
                    if job.spec.service_backup_id.is_some() {
                        "backup"
                    } else {
                        "failover"
                    },
                    bytes.len()
                ),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: String::new(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
            Err(err) => AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: err.to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
        };
    }

    if job.action == "db_dump" {
        let engine = crate::infra::backups::BackupEngine::parse(&job.spec.backup_engine);
        let Some(container) = resolve_agent_running_container(&job.spec).await else {
            return AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: String::new(),
                access_url: String::new(),
                local_port: 0,
                error_message: "Database container is not currently running on this server."
                    .to_string(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            };
        };
        let bytes = if !job.spec.ephemeral_blob_token.is_empty() {
            let Some(kind) = crate::infra::db_viewer::DatabaseKind::parse(&job.spec.db_kind) else {
                return AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message: "Unsupported database kind for SQL dump.".to_string(),
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                };
            };
            let gzip = job.spec.db_dump_format == "sql_gz";
            match crate::infra::db_viewer::dump_container_sql_bytes(
                kind,
                &container,
                &job.spec.env_vars,
                gzip,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => {
                    return AgentCompleteRequest {
                        succeeded: false,
                        logs: String::new(),
                        runtime_ref: container,
                        access_url: String::new(),
                        local_port: 0,
                        error_message: err.to_string(),
                        build_secs: 0,
                        preserve_existing_on_failure: false,
                    };
                }
            }
        } else {
            match crate::infra::backups::dump_container_bytes_for_failover(
                engine,
                &container,
                &job.spec.env_vars,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => {
                    return AgentCompleteRequest {
                        succeeded: false,
                        logs: String::new(),
                        runtime_ref: container,
                        access_url: String::new(),
                        local_port: 0,
                        error_message: err.to_string(),
                        build_secs: 0,
                        preserve_existing_on_failure: false,
                    };
                }
            }
        };
        let dump_label = if !job.spec.ephemeral_blob_token.is_empty() {
            "SQL dump"
        } else if job.spec.service_backup_id.is_some() {
            "backup snapshot"
        } else {
            "failback dump"
        };
        let blob_url = format!("{server_url}/api/fleet/agent/jobs/{}/blob", job.id);
        return match client
            .post(&blob_url)
            .timeout(Duration::from_secs(240))
            .bearer_auth(token)
            .header("Content-Type", "application/octet-stream")
            .body(bytes.clone())
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => AgentCompleteRequest {
                succeeded: true,
                logs: format!(
                    "[homebody] uploaded {} ({} bytes)\n",
                    dump_label,
                    bytes.len()
                ),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: String::new(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
            Ok(r) => {
                let status = r.status().as_u16();
                let detail = r
                    .text()
                    .await
                    .unwrap_or_default()
                    .trim()
                    .chars()
                    .take(300)
                    .collect::<String>();
                let error_message = if detail.is_empty() || detail == "Something went wrong" {
                    format!("Failed uploading {dump_label} (HTTP {status}).")
                } else {
                    format!("Failed uploading {dump_label} (HTTP {status}): {detail}")
                };
                AgentCompleteRequest {
                    succeeded: false,
                    logs: String::new(),
                    runtime_ref: container,
                    access_url: String::new(),
                    local_port: 0,
                    error_message,
                    build_secs: 0,
                    preserve_existing_on_failure: false,
                }
            }
            Err(err) => AgentCompleteRequest {
                succeeded: false,
                logs: String::new(),
                runtime_ref: container,
                access_url: String::new(),
                local_port: 0,
                error_message: format!("Failed uploading {dump_label}: {}", err.without_url()),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
        };
    }

    if job.action == "stop" {
        let _ = driver
            .stop_all_slots(
                &job.spec.project_slug,
                &job.spec.env_slug,
                &job.spec.service_slug,
                &job.spec.runtime_ref,
            )
            .await;
        return AgentCompleteRequest {
            succeeded: true,
            logs: "[homebody] stopped service containers\n".to_string(),
            runtime_ref: String::new(),
            access_url: String::new(),
            local_port: 0,
            error_message: String::new(),
            build_secs: 0,
            preserve_existing_on_failure: false,
        };
    }

    let is_local_git_build = job.spec.source_kind == "git" && job.spec.image.trim().is_empty();
    let started_at = Instant::now();

    let spec = DeploySpec {
        service_id: job.spec.service_id,
        project_slug: job.spec.project_slug.clone(),
        environment_slug: job.spec.env_slug.clone(),
        service_slug: job.spec.service_slug.clone(),
        image: job.spec.image.clone(),
        git_repo: job.spec.git_repo.clone(),
        git_branch: job.spec.git_branch.clone(),
        git_auth_token: job.spec.github_token.clone(),
        registry_auth: job.spec.registry_auth.clone(),
        start_command: job.spec.start_command.clone(),
        internal_port: job.spec.internal_port,
        public_domain: String::new(),
        expose_loopback: job.spec.expose_loopback,
        reuse_cached_image: job.spec.reuse_cached_image,
        build_only: false,
        cdn_caching: true,
        replicas: job
            .spec
            .replicas
            .clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS),
        cpu_limit_millicores: job.spec.cpu_limit_millicores,
        memory_limit_mb: job.spec.memory_limit_mb,
        pids_limit: job.spec.pids_limit,
        env_vars: job.spec.env_vars.clone(),
        volumes: job.spec.volumes.clone(),
    };

    match driver.deploy_with_logs(&spec, None).await {
        Ok(outcome) => {
            if outcome.succeeded && !outcome.retiring_runtime_ids.is_empty() {
                driver
                    .retire_containers_parallel(outcome.retiring_runtime_ids)
                    .await;
            }
            let local_port = parse_loopback_port(outcome.access_url.as_deref());
            let access_url = if !node_public_url.is_empty() {
                node_public_url.to_string()
            } else {
                outcome.access_url.unwrap_or_default()
            };
            let build_secs = if is_local_git_build {
                started_at.elapsed().as_secs().max(1) as i64
            } else {
                0
            };
            AgentCompleteRequest {
                succeeded: outcome.succeeded,
                logs: outcome.logs,
                runtime_ref: outcome.runtime_ref,
                access_url,
                local_port,
                error_message: if outcome.succeeded {
                    String::new()
                } else {
                    outcome.summary
                },
                build_secs,
                preserve_existing_on_failure: outcome.preserve_existing_on_failure,
            }
        }
        Err(err) => AgentCompleteRequest {
            succeeded: false,
            logs: format!("[homebody] deploy error: {err}\n"),
            runtime_ref: String::new(),
            access_url: String::new(),
            local_port: 0,
            error_message: err.to_string(),
            build_secs: 0,
            preserve_existing_on_failure: false,
        },
    }
}

fn read_host_ram_mib() -> i64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: i64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kb / 1024;
        }
    }
    0
}

async fn read_docker_version() -> String {
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["version", "--format", "{{.Server.Version}}"])
            .output(),
    )
    .await
    else {
        return String::new();
    };
    if out.status.success() {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_geo_worker_script_with_embedded_rules_escaping_and_loop_guard() {
        let rules = vec![json!({
            "path_prefix": "/",
            "backends": [
                { "url": "https://us.example.com", "region": "us-east", "weight": 100, "is_backup": false },
                { "url": "https://eu.example.com", "region": "eu-west", "weight": 100, "is_backup": false }
            ]
        })];
        let script = render_geo_worker_script(&rules);
        assert!(!script.contains("__HOMEBODY_GEO_CONFIG__"));
        assert!(script.contains("https://us.example.com"));
        assert!(script.contains("https://eu.example.com"));
        assert!(script.contains("x-homebody-geo-hop"));
        assert!(script.contains("x-homebody-region"));
        // Verify U+2028/U+2029 and `<` are escaped cleanly
        let injected = render_geo_worker_script(&[json!({
            "path_prefix": "/a\u{2028}</script>",
            "backends": []
        })]);
        assert!(!injected.contains('\u{2028}'));
        assert!(injected.contains("\\u2028"));
        assert!(injected.contains("\\u003c/script\\u003e"));
    }

    #[test]
    fn agent_install_script_passes_docker_gid_and_no_open_ports() {
        let sh = render_agent_install_script();
        assert!(sh.contains("./app node-agent"));
        assert!(sh.contains("HOMEBODY_NODE_TOKEN"));
        assert!(sh.contains("--group-add"));
        assert!(sh.contains("no-new-privileges:true"));
        assert!(!sh.contains(" -p "));
    }

    #[test]
    fn builds_valid_fleet_service_subdomains_and_parses_loopback_ports() {
        let prod = fleet_service_subdomain("api", "production", "eu-west", 4, "cloudflare", "t-1");
        assert_eq!(prod, "api-eu-west-n4");
        assert!(cloudflare::is_valid_dns_name(&format!(
            "{prod}.example.com"
        )));

        let staging =
            fleet_service_subdomain("web-app", "staging", "us-east", 12, "cloudflare", "t-1");
        assert_eq!(staging, "web-app-staging-us-east-n12");

        // Shared `homebody.nexus` Connect tunnels produce globally distinct
        // subdomains even when two different users both have `node_id == 1`.
        let connect_a =
            fleet_service_subdomain("api", "production", "eu-west", 1, "connect", "eu-a1b2");
        let connect_b =
            fleet_service_subdomain("api", "production", "eu-west", 1, "connect", "eu-z9y8");
        assert_ne!(connect_a, connect_b);
        assert!(cloudflare::is_valid_dns_name(&format!(
            "{connect_a}.homebody.nexus"
        )));

        let long_slug = "a".repeat(80);
        let truncated = fleet_service_subdomain(
            &long_slug,
            "staging",
            "ap-southeast",
            99,
            "cloudflare",
            "t-99",
        );
        assert!(truncated.len() <= 63);
        assert!(truncated.ends_with("-n99"));
        assert!(cloudflare::is_valid_dns_name(&format!(
            "{truncated}.example.com"
        )));

        assert_eq!(parse_loopback_port(Some("http://127.0.0.1:32849")), 32849);
        assert_eq!(parse_loopback_port(Some("http://127.0.0.1:8080/")), 8080);
        assert_eq!(parse_loopback_port(Some("http://169.254.169.254:80")), 0);
        assert_eq!(parse_loopback_port(Some("https://127.0.0.1:8080")), 0);
        assert_eq!(parse_loopback_port(None), 0);
    }

    #[sqlx::test]
    async fn end_to_end_fleet_auto_tunnel_lb_sync_reboot_reconcile_and_teardown(pool: PgPool) {
        use axum::extract::State as AxumState;
        use axum::routing::{delete, post, put};
        use axum::{Json as AxumJson, Router};

        #[derive(Default)]
        struct RelayEvents {
            registered: usize,
            published: Vec<(String, String)>,
            removed_routes: Vec<String>,
            torn_down: usize,
        }

        let events = Arc::new(Mutex::new(RelayEvents::default()));
        let app = Router::new()
            .route(
                "/api/connect/register",
                post(
                    |AxumState(ev): AxumState<Arc<Mutex<RelayEvents>>>| async move {
                        ev.lock().unwrap().registered += 1;
                        AxumJson(json!({
                            "node_id": 77,
                            "node_slug": "eu-west-vps-a7k2",
                            "domain": "homebody.nexus",
                            "dashboard_url": "https://eu-west-vps-a7k2.homebody.nexus",
                            "node_token": "hb_conn_fleet_secret_token_1234567890",
                            "tunnel_token": "eyJ_mock_cloudflared_tunnel_token_9876543210"
                        }))
                    },
                ),
            )
            .route(
                "/api/connect/node/routes",
                put(
                    |AxumState(ev): AxumState<Arc<Mutex<RelayEvents>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        let sub = body["subdomain"].as_str().unwrap_or_default().to_string();
                        let target = body["local_target"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string();
                        ev.lock().unwrap().published.push((sub.clone(), target));
                        AxumJson(json!({
                            "url": format!("https://{sub}.homebody.nexus"),
                            "hostname": format!("{sub}.homebody.nexus")
                        }))
                    },
                )
                .delete(
                    |AxumState(ev): AxumState<Arc<Mutex<RelayEvents>>>,
                     AxumJson(body): AxumJson<Value>| async move {
                        let host = body["hostname"].as_str().unwrap_or_default().to_string();
                        ev.lock().unwrap().removed_routes.push(host);
                        AxumJson(json!({ "ok": true }))
                    },
                ),
            )
            .route(
                "/api/connect/node",
                delete(
                    |AxumState(ev): AxumState<Arc<Mutex<RelayEvents>>>| async move {
                        ev.lock().unwrap().torn_down += 1;
                        AxumJson(json!({ "ok": true }))
                    },
                ),
            )
            .with_state(Arc::clone(&events));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_url = format!("http://{addr}");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Seed Homebody Connect client pointing at our mock relay.
        let _ = crate::test_support::insert_user(
            &pool,
            "fleet-e2e@example.com",
            crate::domain::user::Role::Admin,
            "127.0.0.1",
        )
        .await;
        let enc_node = encryption::encrypt("hb_conn_primary_token_1234567890").unwrap();
        let enc_tunnel = encryption::encrypt("eyJ_primary_tunnel_token_1234567890").unwrap();
        sqlx::query!(
            r#"
            INSERT INTO homebody_connect_client (
                id, relay_url, domain, node_id, node_slug, dashboard_url,
                node_token_encrypted, tunnel_token_encrypted, updated_at
            )
            VALUES (1, $1, 'homebody.nexus', 1, 'primary-node', 'https://primary-node.homebody.nexus', $2, $3, NOW())
            ON CONFLICT (id) DO UPDATE SET relay_url = EXCLUDED.relay_url
            "#,
            relay_url,
            enc_node,
            enc_tunnel,
        )
        .execute(&pool)
        .await
        .unwrap();

        // 1. Pair a Fleet node with NO manual public_url -> auto-provisions tunnel!
        let pairing = create_node_pairing(
            &pool,
            "EU Frankfurt VPS",
            "eu-west",
            "",
            "https://primary-node.homebody.nexus",
        )
        .await
        .unwrap();
        assert!(pairing.node.has_tunnel());
        assert_eq!(pairing.node.tunnel_provider, "connect");
        assert_eq!(pairing.node.tunnel_domain, "homebody.nexus");
        assert!(pairing.node.tunnel_token_encrypted.starts_with("enc:v1:"));
        assert!(
            pairing
                .node
                .tunnel_api_token_encrypted
                .starts_with("enc:v1:")
        );
        assert_eq!(
            decrypt_node_tunnel_token(&pairing.node).as_deref(),
            Some("eyJ_mock_cloudflared_tunnel_token_9876543210")
        );
        // Security: serialized FleetNode must never leak encrypted tokens.
        let serialized = serde_json::to_string(&pairing.node).unwrap();
        assert!(!serialized.contains("tunnel_token_encrypted"));
        assert!(!serialized.contains("tunnel_api_token_encrypted"));
        assert!(!serialized.contains("enc:v1:"));

        // 2. Bearer auth accepts the issued token and rejects forged tokens.
        let authed = authenticate_node_bearer(&pool, &format!("Bearer {}", pairing.token))
            .await
            .unwrap();
        assert_eq!(authed.id, pairing.node.id);
        assert!(
            authenticate_node_bearer(&pool, "Bearer hb_node_invalid_forged_token_0000000000")
                .await
                .is_err()
        );

        // 3. Create project + environment + app service + Load Balancer targeting app.
        let user_id: i32 = sqlx::query_scalar!("SELECT id FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        let proj_id: i32 = sqlx::query_scalar!(
            "INSERT INTO projects (user_id, name, slug, description, logo) VALUES ($1, 'Demo', 'demo', '', 'rocket') RETURNING id",
            user_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let env_id: i32 = sqlx::query_scalar!(
            "INSERT INTO environments (project_id, name, slug, is_production) VALUES ($1, 'Production', 'production', true) RETURNING id",
            proj_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, internal_port, status
            )
            VALUES ($1, $2, 'API', 'api', 'image', 'nginx:alpine', 8080, 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let lb_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, internal_port, status
            )
            VALUES ($1, $2, 'LB', 'lb', 'plugin', 'builtin:load-balancer', 8080, 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let lb_cfg = LoadBalancerConfig::ensure_for_service(&pool, lb_svc_id, proj_id, env_id)
            .await
            .unwrap();
        LoadBalancerBackend::create(
            &pool,
            CreateLoadBalancerBackend {
                config_id: lb_cfg.id,
                target_service_id: Some(svc_id),
                external_url: "",
                label: "API (local)",
                region: "us-east",
                path_prefix: "/api",
                weight: 100,
                is_backup: false,
            },
        )
        .await
        .unwrap();

        ServiceFleetTarget::replace_for_service(&pool, svc_id, &[pairing.node.id], 1)
            .await
            .unwrap();
        let project = Project::find_by_id(&pool, proj_id).await.unwrap();
        let env = Environment::find_by_id(&pool, env_id).await.unwrap();
        let service = Service::find_by_id(&pool, svc_id).await.unwrap();

        // 4. Enqueue deploy, poll it, and complete it with a spoofed access_url + real local_port.
        let queued = enqueue_service_deploy(
            &pool,
            &project,
            &env,
            &service,
            None,
            &BTreeMap::new(),
            None,
        )
        .await;
        assert_eq!(queued, 1);

        let claimed = poll_next_job(
            &pool,
            &authed,
            &AgentPollRequest {
                hostname: "eu-box".into(),
                arch: "x86_64".into(),
                cpu_cores: 4,
                ram_mib: 4096,
                docker_version: "27.0.0".into(),
                public_url: "https://spoofed-heartbeat.evil.example".into(),
                running_ports: BTreeMap::new(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .expect("should claim queued deploy job");
        assert_eq!(claimed.action, "deploy");

        complete_job(
            &pool,
            &authed,
            claimed.id,
            &AgentCompleteRequest {
                succeeded: true,
                logs: "deployed ok".into(),
                runtime_ref: "hb-demo-production-api".into(),
                access_url: "https://spoofed-complete.evil.example".into(),
                local_port: 32849,
                error_message: String::new(),
                build_secs: 0,
                preserve_existing_on_failure: false,
            },
        )
        .await
        .unwrap();

        let target = ServiceFleetTarget::find(&pool, svc_id, pairing.node.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(target.status, "running");
        assert!(target.public_url.starts_with("https://api-eu-west-"));
        assert!(target.public_url.ends_with(".homebody.nexus"));
        assert!(!target.public_url.contains("evil.example"));

        {
            let ev = events.lock().unwrap();
            assert_eq!(ev.registered, 1);
            assert_eq!(ev.published.len(), 1);
            assert_eq!(ev.published[0].1, "http://127.0.0.1:32849");
        }

        // Verify Load Balancer auto-synced the regional backend with inherited path_prefix!
        let backends = LoadBalancerBackend::list_for_config(&pool, lb_cfg.id)
            .await
            .unwrap();
        assert!(backends.iter().any(|b| {
            b.external_url == target.public_url && b.region == "eu-west" && b.path_prefix == "/api"
        }));

        // 5. Simulate power-loss reboot where Docker assigns a NEW ephemeral port (39102).
        let mut reboot_ports = BTreeMap::new();
        reboot_ports.insert("hb-demo-production-api".to_string(), 39102u16);
        record_heartbeat(
            &pool,
            &authed,
            &AgentPollRequest {
                hostname: "eu-box".into(),
                arch: "x86_64".into(),
                cpu_cores: 4,
                ram_mib: 4096,
                docker_version: "27.0.0".into(),
                public_url: String::new(),
                running_ports: reboot_ports.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Wait briefly for the async reboot port-reconcile task to push the updated port.
        let mut synced = false;
        for _ in 0..20 {
            if events.lock().unwrap().published.len() >= 2 {
                synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            synced,
            "reboot port drift should auto-resync tunnel ingress"
        );
        assert_eq!(
            events.lock().unwrap().published[1].1,
            "http://127.0.0.1:39102"
        );

        // Repeat identical heartbeat -> O(1) cache hit must NOT re-call the relay.
        record_heartbeat(
            &pool,
            &authed,
            &AgentPollRequest {
                hostname: "eu-box".into(),
                arch: "x86_64".into(),
                cpu_cores: 4,
                ram_mib: 4096,
                docker_version: "27.0.0".into(),
                public_url: String::new(),
                running_ports: reboot_ports,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(events.lock().unwrap().published.len(), 2);

        // 6. Stop service -> LB backend removed automatically.
        enqueue_service_stop(&pool, &project, &env, &service, None).await;
        let backends_after_stop = LoadBalancerBackend::list_for_config(&pool, lb_cfg.id)
            .await
            .unwrap();
        assert!(
            !backends_after_stop
                .iter()
                .any(|b| b.external_url == target.public_url)
        );

        // 7. Delete fleet node -> removes routes and tears down tunnel on relay.
        let removed = FleetNode::delete_returning(&pool, pairing.node.id)
            .await
            .unwrap()
            .unwrap();
        cleanup_deleted_fleet_node(&pool, &removed, std::slice::from_ref(&target.public_url)).await;
        {
            let ev = events.lock().unwrap();
            assert_eq!(ev.removed_routes.len(), 1);
            assert_eq!(ev.torn_down, 1);
        }

        server_task.abort();
    }

    #[test]
    fn agent_install_script_is_valid_posix_sh_with_cloud_autodetect() {
        let script = render_agent_install_script();
        assert!(script.contains("HOMEBODY_STRICT_ISOLATION"));
        assert!(script.contains("HOMEBODY_ENROLL_TOKEN"));
        assert!(script.contains("/api/fleet/enroll"));
        assert!(script.contains("169.254.169.254/latest/api/token"));
        assert!(script.contains("169.254.169.254/latest/meta-data/instance-id"));
        assert!(script.contains("DOCKER-USER"));
        assert!(script.contains("get.docker.com"));
        assert!(script.contains("HOMEBODY_INSTALL_GVISOR"));
        assert!(script.contains("sha512sum -c runsc.sha512"));
        assert!(script.contains("HOMEBODY_LOCKDOWN_UFW"));
        assert!(script.contains("ufw default deny incoming"));
        assert!(script.contains("--network host"));
        let mut child = std::process::Command::new("sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh -n");
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "agent.sh failed sh -n syntax check: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn control_plane_bootstrap_scripts_are_valid_and_hardened() {
        let setup_sh = std::fs::read_to_string("scripts/control-plane/setup.sh")
            .expect("read scripts/control-plane/setup.sh");
        let caddyfile = std::fs::read_to_string("scripts/control-plane/Caddyfile")
            .expect("read scripts/control-plane/Caddyfile");
        let compose = std::fs::read_to_string("scripts/control-plane/docker-compose.yml")
            .expect("read scripts/control-plane/docker-compose.yml");

        assert!(caddyfile.contains("admin off"));
        assert!(caddyfile.contains("ask http://homebody:8080/api/edge/tls-ask"));
        assert!(caddyfile.contains("header_up X-Real-IP {remote_host}"));
        assert!(caddyfile.contains("header_up -CF-Connecting-IP"));
        assert!(caddyfile.contains("respond \"Misdirected Request\" 421"));

        assert!(compose.contains("no-new-privileges:true"));
        assert!(compose.contains("127.0.0.1:20242"));
        assert!(compose.contains("read_only: true"));
        assert!(!compose.contains("/var/run/docker.sock"));

        assert!(setup_sh.contains("ufw default deny incoming"));
        assert!(setup_sh.contains("caddy validate"));
        let out = std::process::Command::new("bash")
            .arg("-n")
            .arg("scripts/control-plane/setup.sh")
            .output()
            .expect("run bash -n on scripts/control-plane/setup.sh");
        assert!(
            out.status.success(),
            "scripts/control-plane/setup.sh failed bash -n: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[sqlx::test]
    async fn cluster_auto_enrollment_mints_and_deduplicates_nodes_by_instance_id(pool: PgPool) {
        // Disabled by default -> unauthorized.
        let unauth = enroll_node_with_bearer(
            &pool,
            "Bearer hb_enroll_nonexistent_token_000000000000",
            &AgentEnrollRequest::default(),
        )
        .await;
        assert!(matches!(unauth, Err(AppError::Unauthorized)));

        // Enable auto-enrollment.
        save_enrollment_settings(&pool, true, "us-east", 10, true, true)
            .await
            .unwrap();
        let view = load_enrollment_view(&pool).await;
        assert!(view.enabled);
        assert!(view.token.starts_with("hb_enroll_"));

        // Enroll first AWS EC2 instance.
        let auth_hdr = format!("Bearer {}", view.token);
        let first = enroll_node_with_bearer(
            &pool,
            &auth_hdr,
            &AgentEnrollRequest {
                name: String::new(),
                hostname: "ip-10-0-1-42".into(),
                region: String::new(),
                provider: "aws".into(),
                availability_zone: "us-east-2a".into(),
                instance_id: "i-0abc1234567890def".into(),
            },
        )
        .await
        .unwrap();
        assert!(first.node_token.starts_with("hb_node_"));
        assert_eq!(first.region, "us-east");
        assert!(first.strict_isolation);

        // Newly minted per-node token authenticates cleanly.
        let authed = authenticate_node_bearer(&pool, &format!("Bearer {}", first.node_token))
            .await
            .unwrap();
        assert_eq!(authed.id, first.node_id);
        assert_eq!(authed.provider, "aws");
        assert_eq!(authed.availability_zone, "us-east-2a");

        // Re-enrolling same AWS instance ID deduplicates cleanly (same node_id).
        let second = enroll_node_with_bearer(
            &pool,
            &auth_hdr,
            &AgentEnrollRequest {
                name: String::new(),
                hostname: "ip-10-0-1-42".into(),
                region: String::new(),
                provider: "aws".into(),
                availability_zone: "us-east-2a".into(),
                instance_id: "i-0abc1234567890def".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(second.node_id, first.node_id);
        assert_ne!(second.node_token, first.node_token);

        // Disabling enrollment immediately rejects further enrollments.
        save_enrollment_settings(&pool, false, "us-east", 10, true, false)
            .await
            .unwrap();
        let blocked = enroll_node_with_bearer(
            &pool,
            &auth_hdr,
            &AgentEnrollRequest {
                instance_id: "i-0newinstance9999999".into(),
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(blocked, Err(AppError::Unauthorized)));
    }

    #[sqlx::test]
    async fn fleet_usage_ingestion_scopes_to_node_clamps_hardware_and_blocks_slug_collisions(
        pool: PgPool,
    ) {
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;
        use std::collections::BTreeMap;

        let owner = insert_user(&pool, "fleet-meter@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                name: "Fleet App".to_string(),
                slug: Slug::parse("fleet-app").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();

        let mk_svc = |slug: &str| CreateService {
            project_id: project.id,
            environment_id: env.id,
            plugin_id: None,
            plugin_version: String::new(),
            auto_upgrade: AutoUpgradePolicy::Security,
            name: slug.to_string(),
            slug: Slug::parse(slug).unwrap(),
            source_kind: ServiceSourceKind::Image,
            image: "nginx:alpine".to_string(),
            git_repo: String::new(),
            git_branch: "main".to_string(),
            start_command: String::new(),
            internal_port: 80,
            public_domain: String::new(),
            env_vars: BTreeMap::new(),
            plugin_config_json: "{}".to_string(),
        };
        let assigned_svc = Service::create(&pool, &mk_svc("assigned-api"))
            .await
            .unwrap();
        let other_svc = Service::create(&pool, &mk_svc("other-api")).await.unwrap();

        let mut node = FleetNode::create(
            &pool,
            "Edge 1",
            "us-east",
            "",
            "hash-meter-node-1",
            "hb_node_m1",
        )
        .await
        .unwrap();
        node.cpu_cores = 2;
        node.ram_mib = 2048;

        // Assign ONLY `assigned_svc` to `node` (not `other_svc`).
        ServiceFleetTarget::replace_for_service(&pool, assigned_svc.id, &[node.id], 1)
            .await
            .unwrap();
        let rt_ref = format!("hb-p{}-e{}-s{}-blue", project.id, env.id, assigned_svc.id);
        ServiceFleetTarget::mark_result(
            &pool,
            assigned_svc.id,
            node.id,
            "running",
            &rt_ref,
            "",
            "",
        )
        .await
        .unwrap();

        // 1. Rogue report for unassigned `other_svc` AND a decoy slug `-s{assigned_svc.id}-`
        //    without preceding `-e<digits>-` MUST be ignored.
        // 2. Valid report for `assigned_svc` with absurdly inflated CPU/RAM MUST be clamped to
        //    the node's real hardware capacity (2 cores * 1000 * 120 = 240_000, 2048 * 120 = 245_760).
        ingest_fleet_usage_reports(
            &pool,
            &node,
            &[
                AgentUsageSample {
                    container_id: "deadbeef0001".to_string(),
                    runtime_ref: format!("hb-p{}-e{}-s{}-blue", project.id, env.id, other_svc.id),
                    vcpu_millis_seconds: 50_000,
                    memory_mib_seconds: 50_000,
                    disk_mib_seconds: 0,
                    egress_bytes: 1_000,
                    ingress_bytes: 0,
                    elapsed_secs: 60,
                    cpu_pct: 5.0,
                    mem_pct: 10.0,
                },
                AgentUsageSample {
                    container_id: "deadbeef0002".to_string(),
                    runtime_ref: format!("hb-myproj-prod-s{}-blue", assigned_svc.id),
                    vcpu_millis_seconds: 99_999,
                    memory_mib_seconds: 99_999,
                    disk_mib_seconds: 0,
                    egress_bytes: 9_999,
                    ingress_bytes: 0,
                    elapsed_secs: 60,
                    cpu_pct: 5.0,
                    mem_pct: 10.0,
                },
                AgentUsageSample {
                    container_id: "abc123def456".to_string(),
                    runtime_ref: rt_ref.clone(),
                    vcpu_millis_seconds: 999_999_999,
                    memory_mib_seconds: 999_999_999,
                    disk_mib_seconds: 100,
                    egress_bytes: 4_096,
                    ingress_bytes: 512,
                    elapsed_secs: 60,
                    cpu_pct: 50.0,
                    mem_pct: 50.0,
                },
            ],
        )
        .await;

        let (since, until, label) = crate::domain::usage::current_month_window(Utc::now());
        let assigned_sum = crate::domain::usage::UsageBucket::summarize_for_service(
            &pool,
            assigned_svc.id,
            since,
            until,
            &label,
        )
        .await
        .unwrap();
        assert_eq!(assigned_sum.vcpu_millis_seconds, 240_000);
        assert_eq!(assigned_sum.memory_mib_seconds, 245_760);
        assert_eq!(assigned_sum.egress_bytes, 4_096);

        let other_sum = crate::domain::usage::UsageBucket::summarize_for_service(
            &pool,
            other_svc.id,
            since,
            until,
            &label,
        )
        .await
        .unwrap();
        assert_eq!(other_sum.sample_count, 0);

        // Immediate replay within 45s cadence guard MUST be dropped.
        ingest_fleet_usage_reports(
            &pool,
            &node,
            &[AgentUsageSample {
                container_id: "abc123def456".to_string(),
                runtime_ref: rt_ref,
                vcpu_millis_seconds: 10_000,
                memory_mib_seconds: 10_000,
                disk_mib_seconds: 0,
                egress_bytes: 2_000,
                ingress_bytes: 0,
                elapsed_secs: 60,
                cpu_pct: 5.0,
                mem_pct: 10.0,
            }],
        )
        .await;
        let after_replay = crate::domain::usage::UsageBucket::summarize_for_service(
            &pool,
            assigned_svc.id,
            since,
            until,
            &label,
        )
        .await
        .unwrap();
        assert_eq!(after_replay.vcpu_millis_seconds, 240_000);
        assert_eq!(after_replay.egress_bytes, 4_096);
    }

    #[sqlx::test]
    async fn fleet_deploy_job_claims_atomically_and_wipes_encrypted_specs_on_finish(pool: PgPool) {
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;
        use std::collections::BTreeMap;

        let owner = insert_user(&pool, "fleet-job@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                name: "Job App".to_string(),
                slug: Slug::parse("job-app").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "worker".to_string(),
                slug: Slug::parse("worker").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".to_string(),
                git_repo: String::new(),
                git_branch: "main".to_string(),
                start_command: String::new(),
                internal_port: 80,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();
        let node = FleetNode::create(
            &pool,
            "Worker Node",
            "us-east",
            "",
            "hash-job-node-1",
            "hb_node_j1",
        )
        .await
        .unwrap();

        let enqueued = FleetDeployJob::enqueue(
            &pool,
            node.id,
            svc.id,
            None,
            "deploy",
            "enc:v1:sensitive-env-secrets",
        )
        .await
        .unwrap();
        let job_id = enqueued.id;

        // First claim gets the job; second claim sees None (atomic SKIP LOCKED).
        let claimed = FleetDeployJob::claim_next_for_node(&pool, node.id)
            .await
            .unwrap()
            .expect("first claim succeeds");
        assert_eq!(claimed.id, job_id);
        assert!(
            FleetDeployJob::claim_next_for_node(&pool, node.id)
                .await
                .unwrap()
                .is_none()
        );

        // Finishing the job wipes `spec_json_encrypted`.
        FleetDeployJob::finish_for_node(
            &pool,
            FinishFleetJobInput {
                job_id,
                fleet_node_id: node.id,
                succeeded: true,
                logs: "ok",
                runtime_ref: "hb-job-prod-worker-blue",
                access_url: "",
                error_message: "",
            },
        )
        .await
        .unwrap();
        let spec_after: String = sqlx::query_scalar!(
            "SELECT spec_json_encrypted FROM fleet_deploy_jobs WHERE id = $1",
            job_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(spec_after.is_empty());
    }

    #[sqlx::test]
    async fn remote_fleet_logs_and_db_query_encrypt_in_transit_and_wipe_immediately_after_read(
        pool: PgPool,
    ) {
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::infra::db_viewer::{DatabaseKind, QueryResult};
        use crate::test_support::insert_user;
        use std::collections::BTreeMap;

        let owner = insert_user(&pool, "fleet-debug@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                name: "Debug App".to_string(),
                slug: Slug::parse("debug-app").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "postgres".to_string(),
                slug: Slug::parse("postgres").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "postgres:17".to_string(),
                git_repo: String::new(),
                git_branch: "main".to_string(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();
        let node = FleetNode::create(
            &pool,
            "Cloud Worker",
            "us-east",
            "",
            "hash-debug-node-1",
            "hb_node_dbg",
        )
        .await
        .unwrap();
        // Mark node online via heartbeat + assign service.
        FleetNode::update_heartbeat(
            &pool,
            node.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "ip-10-0-0-9",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "27.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 6000,
                free_disk_mib: 40000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();
        ServiceFleetTarget::replace_for_service(&pool, svc.id, &[node.id], 1)
            .await
            .unwrap();
        ServiceFleetTarget::mark_result(
            &pool,
            svc.id,
            node.id,
            "running",
            "hb-p1-e1-s1-blue",
            "",
            "",
        )
        .await
        .unwrap();

        // Spawn simulated remote Fleet node-agent that polls and responds to 1 `logs`
        // job and 1 `db_query` job, asserting stored payloads are encrypted at rest!
        let agent_pool = pool.clone();
        let agent_node = FleetNode::find_by_id(&pool, node.id)
            .await
            .unwrap()
            .unwrap();
        let agent = tokio::spawn(async move {
            let mut handled = 0;
            while handled < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let Ok(Some(claimed)) = poll_next_job(
                    &agent_pool,
                    &agent_node,
                    &AgentPollRequest {
                        hostname: "ip-10-0-0-9".into(),
                        arch: "x86_64".into(),
                        docker_version: "27.0".into(),
                        public_url: String::new(),
                        provider: "aws".into(),
                        availability_zone: "us-east-2a".into(),
                        cpu_cores: 4,
                        ram_mib: 8192,
                        free_ram_mib: 6000,
                        free_disk_mib: 40000,
                        active_containers: 1,
                        container_runtime: "runsc".into(),
                        strict_isolation: true,
                        running_ports: BTreeMap::new(),
                        usage_reports: Vec::new(),
                    },
                )
                .await
                else {
                    continue;
                };
                handled += 1;
                let payload = if claimed.action == "logs" {
                    "2026-12-30T12:00:00Z server listening on :8080\n".to_string()
                } else {
                    assert_eq!(claimed.action, "db_query");
                    assert_eq!(claimed.spec.db_query, "SELECT 42 AS answer");
                    assert!(claimed.spec.db_read_only);
                    serde_json::to_string(&QueryResult {
                        columns: vec!["answer".to_string()],
                        rows: vec![vec!["42".to_string()]],
                        row_count: 1,
                        duration_ms: 3,
                        message: None,
                        error: None,
                        truncated: false,
                    })
                    .unwrap()
                };
                complete_job(
                    &agent_pool,
                    &agent_node,
                    claimed.id,
                    &AgentCompleteRequest {
                        succeeded: true,
                        logs: payload,
                        runtime_ref: "hb-p1-e1-s1-blue".into(),
                        access_url: String::new(),
                        local_port: 0,
                        error_message: String::new(),
                        build_secs: 0,
                        preserve_existing_on_failure: false,
                    },
                )
                .await
                .unwrap();
            }
        });

        let logs = run_remote_service_logs(&pool, &project, &env, &svc, 50)
            .await
            .unwrap();
        assert!(logs.contains("server listening on :8080"));

        let qr = run_remote_db_query(
            &pool,
            &project,
            &env,
            &svc,
            DatabaseKind::Postgres,
            "SELECT 42 AS answer",
            true,
        )
        .await
        .unwrap();
        assert_eq!(qr.columns, vec!["answer"]);
        assert_eq!(qr.rows, vec![vec!["42"]]);
        agent.await.unwrap();

        // Verify ALL ephemeral job specs AND returned logs/DB rows were wiped to empty!
        let leftover: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*)::BIGINT FROM fleet_deploy_jobs WHERE action IN ('logs', 'db_query') AND (spec_json_encrypted <> '' OR logs <> '')"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .unwrap_or(0);
        assert_eq!(leftover, 0);
    }

    #[sqlx::test]
    async fn database_plugins_enqueue_on_fleet_with_volumes_and_colocation(pool: sqlx::PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;

        crate::infra::plugins::seed_builtin_plugins(&pool)
            .await
            .unwrap();
        let owner = insert_user(&pool, "fleet-db@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                name: "Db App".into(),
                slug: Slug::parse("db-app").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();

        let node_a = FleetNode::create(&pool, "node-a", "us-east", "", "hash-a", "hbf_aaaa")
            .await
            .unwrap();
        let node_b = FleetNode::create(&pool, "node-b", "us-east", "", "hash-b", "hbf_bbbb")
            .await
            .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            node_a.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "node-a",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 4096,
                free_disk_mib: 40_000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            node_b.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "node-b",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2b",
                free_ram_mib: 7000,
                free_disk_mib: 40_000,
                active_containers: 0,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();

        let pg_plugin = crate::domain::plugin::Plugin::find_by_slug(&pool, "postgres")
            .await
            .unwrap();
        let pg_svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: Some(pg_plugin.id),
                plugin_version: pg_plugin.version.clone(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "PostgreSQL 18".into(),
                slug: Slug::parse("postgresql-18").unwrap(),
                source_kind: ServiceSourceKind::Plugin,
                image: "postgres:18-alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        // Assign Postgres to node_a (even though node_b has more free RAM).
        ServiceFleetTarget::replace_for_service(&pool, pg_svc.id, &[node_a.id], 1)
            .await
            .unwrap();

        // Database plugin MUST enqueue on Fleet with expose_loopback=false, volumes, and exact service_slug.
        let queued =
            enqueue_service_deploy(&pool, &project, &env, &pg_svc, None, &BTreeMap::new(), None)
                .await;
        assert_eq!(queued, 1);

        let claimed = FleetDeployJob::claim_next_for_node(&pool, node_a.id)
            .await
            .unwrap()
            .expect("postgres job claimed");
        let raw = encryption::decrypt(&claimed.spec_json_encrypted).unwrap();
        let spec: FleetJobSpec = serde_json::from_str(&raw).unwrap();
        assert_eq!(spec.service_slug, "postgresql-18");
        assert!(!spec.expose_loopback);
        assert!(!spec.volumes.is_empty());

        // Sibling app in the same environment MUST co-locate onto node_a (despite node_b having more RAM).
        let picked = FleetNode::select_best_node_for_environment(&pool, env.id, None, 512, true)
            .await
            .unwrap()
            .expect("co-located node picked");
        assert_eq!(picked.id, node_a.id);

        // If node_a goes offline (e.g. terminated by AWS ASG), scheduling MUST fall back to online node_b.
        sqlx::query!(
            "UPDATE fleet_nodes SET last_seen_at = NOW() - INTERVAL '10 minutes' WHERE id = $1",
            node_a.id
        )
        .execute(&pool)
        .await
        .unwrap();
        let fallback = FleetNode::select_best_node_for_environment(&pool, env.id, None, 512, true)
            .await
            .unwrap()
            .expect("healthy fallback node picked");
        assert_eq!(fallback.id, node_b.id);
    }

    #[sqlx::test]
    async fn remote_fleet_service_backup_and_restore_roundtrip(pool: sqlx::PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;

        let owner = insert_user(&pool, "fleet-bk@example.com", Role::Admin, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                name: "Backup App".into(),
                slug: Slug::parse("backup-app").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();

        let mut env_vars = BTreeMap::new();
        env_vars.insert("POSTGRES_USER".to_string(), "appuser".to_string());
        env_vars.insert("POSTGRES_DB".to_string(), "appdb".to_string());
        env_vars.insert(
            "POSTGRES_PASSWORD".to_string(),
            "super-secret-pw".to_string(),
        );
        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "PostgreSQL 18".into(),
                slug: Slug::parse("postgresql-18").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "postgres:18-alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars,
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        let node = FleetNode::create(&pool, "bk-node", "us-east", "", "hash-bk", "hbf_bkbk")
            .await
            .unwrap();
        let other_node =
            FleetNode::create(&pool, "other-node", "us-east", "", "hash-oth", "hbf_ooth")
                .await
                .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            node.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "bk-node",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 4096,
                free_disk_mib: 40_000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();
        ServiceFleetTarget::replace_for_service(&pool, svc.id, &[node.id], 1)
            .await
            .unwrap();

        let sample_dump = b"PGDMP\x01\x0e\x00\x04\x08fleet-remote-backup-payload".to_vec();

        // Spawn simulated Fleet agent handling 1 db_dump + 1 db_restore job.
        let agent_pool = pool.clone();
        let agent_node = node.clone();
        let rogue_node = other_node.clone();
        let agent_dump = sample_dump.clone();
        let agent = tokio::spawn(async move {
            let mut handled = 0;
            while handled < 2 {
                let Some(claimed) = poll_next_job(
                    &agent_pool,
                    &agent_node,
                    &AgentPollRequest {
                        hostname: "bk-node".into(),
                        arch: "x86_64".into(),
                        cpu_cores: 4,
                        ram_mib: 8192,
                        docker_version: "29.0".into(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap() else {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                handled += 1;
                // Secrets MUST never be sent in remote backup/restore job specs.
                assert!(!claimed.spec.env_vars.contains_key("POSTGRES_PASSWORD"));
                assert_eq!(
                    claimed
                        .spec
                        .env_vars
                        .get("POSTGRES_USER")
                        .map(String::as_str),
                    Some("appuser")
                );
                assert!(claimed.spec.service_backup_id.is_some());

                if claimed.action == "db_dump" {
                    // Cross-node upload must be rejected.
                    assert!(
                        store_job_failback_blob(&agent_pool, &rogue_node, claimed.id, &agent_dump)
                            .await
                            .is_err()
                    );
                    store_job_failback_blob(&agent_pool, &agent_node, claimed.id, &agent_dump)
                        .await
                        .unwrap();
                    // Replay upload onto the same backup row must be rejected.
                    assert!(
                        store_job_failback_blob(&agent_pool, &agent_node, claimed.id, &agent_dump)
                            .await
                            .is_err()
                    );
                    complete_job(
                        &agent_pool,
                        &agent_node,
                        claimed.id,
                        &AgentCompleteRequest {
                            succeeded: true,
                            logs: "[homebody] uploaded backup dump\n".into(),
                            runtime_ref: "hb-backup-app-production-postgresql-18".into(),
                            access_url: String::new(),
                            local_port: 0,
                            error_message: String::new(),
                            build_secs: 0,
                            preserve_existing_on_failure: false,
                        },
                    )
                    .await
                    .unwrap();
                } else {
                    assert_eq!(claimed.action, "db_restore");
                    // Cross-node download must be rejected.
                    assert!(
                        fetch_job_failover_blob(&agent_pool, &rogue_node, claimed.id)
                            .await
                            .is_err()
                    );
                    let fetched = fetch_job_failover_blob(&agent_pool, &agent_node, claimed.id)
                        .await
                        .unwrap();
                    assert_eq!(fetched, agent_dump);
                    complete_job(
                        &agent_pool,
                        &agent_node,
                        claimed.id,
                        &AgentCompleteRequest {
                            succeeded: true,
                            logs: "[homebody] restored backup snapshot\n".into(),
                            runtime_ref: "hb-backup-app-production-postgresql-18".into(),
                            access_url: String::new(),
                            local_port: 0,
                            error_message: String::new(),
                            build_secs: 0,
                            preserve_existing_on_failure: false,
                        },
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let backup =
            crate::infra::backups::run_service_backup(&pool, &project, &env, &svc, "manual")
                .await
                .unwrap();
        assert_eq!(backup.status, "succeeded");
        assert!(backup.size_bytes > 0);
        assert!(!backup.storage_key.is_empty());

        let (_, downloaded) = crate::infra::backups::download_backup_bytes(&pool, &backup)
            .await
            .unwrap();
        assert_eq!(downloaded, sample_dump);

        let msg =
            crate::infra::backups::restore_service_backup(&pool, &project, &env, &svc, &backup)
                .await
                .unwrap();
        assert!(msg.contains("Restored PostgreSQL snapshot"));
        agent.await.unwrap();

        // Clean up the encrypted local snapshot file created by the test.
        crate::infra::backups::delete_backup(&pool, &backup)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn remote_fleet_ephemeral_sql_dump_and_import_roundtrip(pool: sqlx::PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;
        use tokio::io::AsyncReadExt;

        let owner = insert_user(&pool, "fleet-dump@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                name: "Dump App".into(),
                slug: Slug::parse("dump-app").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();

        let mut env_vars = BTreeMap::new();
        env_vars.insert("POSTGRES_USER".to_string(), "app".to_string());
        env_vars.insert("POSTGRES_DB".to_string(), "appdb".to_string());
        env_vars.insert("POSTGRES_PASSWORD".to_string(), "top-secret-pw".to_string());

        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "PostgreSQL 18".into(),
                slug: Slug::parse("postgresql-18").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "postgres:18-alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars,
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        let node = FleetNode::create(&pool, "dump-node", "us-east", "", "hash-dump", "hbf_dump")
            .await
            .unwrap();
        let rogue_node = FleetNode::create(
            &pool,
            "rogue-dump-node",
            "us-east",
            "",
            "hash-rogue-dump",
            "hbf_rgdp",
        )
        .await
        .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            node.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "dump-node",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 4096,
                free_disk_mib: 40_000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();
        ServiceFleetTarget::replace_for_service(&pool, svc.id, &[node.id], 1)
            .await
            .unwrap();

        let expected_sql = b"-- PostgreSQL dump\nCREATE TABLE widgets (id INT);\n".to_vec();
        let import_sql = b"INSERT INTO widgets VALUES (1);\n".to_vec();

        let agent_pool = pool.clone();
        let agent_node = node.clone();
        let agent_sql = expected_sql.clone();
        let agent_import = import_sql.clone();
        let agent = tokio::spawn(async move {
            for step in 0..2 {
                let claimed = loop {
                    if let Some(job) = poll_next_job(
                        &agent_pool,
                        &agent_node,
                        &AgentPollRequest {
                            hostname: "dump-node".into(),
                            arch: "x86_64".into(),
                            cpu_cores: 4,
                            ram_mib: 8192,
                            docker_version: "29.0".into(),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    {
                        break job;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                };
                assert!(!claimed.spec.env_vars.contains_key("POSTGRES_PASSWORD"));
                assert!(!claimed.spec.ephemeral_blob_token.is_empty());

                if step == 0 {
                    assert_eq!(claimed.action, "db_dump");
                    assert_eq!(claimed.spec.db_dump_format, "sql");
                    // Cross-node upload must be rejected.
                    assert!(
                        store_job_failback_blob(&agent_pool, &rogue_node, claimed.id, &agent_sql)
                            .await
                            .is_err()
                    );
                    store_job_failback_blob(&agent_pool, &agent_node, claimed.id, &agent_sql)
                        .await
                        .unwrap();
                    // Replay upload must be rejected.
                    assert!(
                        store_job_failback_blob(&agent_pool, &agent_node, claimed.id, &agent_sql)
                            .await
                            .is_err()
                    );
                    complete_job(
                        &agent_pool,
                        &agent_node,
                        claimed.id,
                        &AgentCompleteRequest {
                            succeeded: true,
                            logs: "[homebody] uploaded SQL dump\n".into(),
                            runtime_ref: "hb-dump-app-production-postgresql-18".into(),
                            access_url: String::new(),
                            local_port: 0,
                            error_message: String::new(),
                            build_secs: 0,
                            preserve_existing_on_failure: false,
                        },
                    )
                    .await
                    .unwrap();
                } else {
                    assert_eq!(claimed.action, "db_restore");
                    assert!(claimed.spec.db_import_reset_schema);
                    assert!(
                        fetch_job_failover_blob(&agent_pool, &rogue_node, claimed.id)
                            .await
                            .is_err()
                    );
                    let fetched = fetch_job_failover_blob(&agent_pool, &agent_node, claimed.id)
                        .await
                        .unwrap();
                    assert_eq!(fetched, agent_import);
                    // Replay download must be rejected.
                    assert!(
                        fetch_job_failover_blob(&agent_pool, &agent_node, claimed.id)
                            .await
                            .is_err()
                    );
                    complete_job(
                        &agent_pool,
                        &agent_node,
                        claimed.id,
                        &AgentCompleteRequest {
                            succeeded: true,
                            logs: "[homebody] imported database dump\n".into(),
                            runtime_ref: "hb-dump-app-production-postgresql-18".into(),
                            access_url: String::new(),
                            local_port: 0,
                            error_message: String::new(),
                            build_secs: 0,
                            preserve_existing_on_failure: false,
                        },
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let mut dump_file = run_remote_db_sql_dump(
            &pool,
            &project,
            &env,
            &svc,
            crate::infra::db_viewer::DatabaseKind::Postgres,
            false,
        )
        .await
        .unwrap();
        let mut dump_bytes = Vec::new();
        dump_file.read_to_end(&mut dump_bytes).await.unwrap();
        assert_eq!(dump_bytes, expected_sql);

        run_remote_db_import(
            &pool,
            &project,
            &env,
            &svc,
            crate::infra::db_viewer::DatabaseKind::Postgres,
            &import_sql,
            true,
        )
        .await
        .unwrap();

        agent.await.unwrap();
    }

    #[sqlx::test]
    async fn resolve_or_ensure_fleet_cname_target_self_heals_missing_public_url(pool: PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;

        let owner = insert_user(&pool, "dns-tester@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                name: "Bibby".into(),
                slug: Slug::parse("bibby").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "Bibby".into(),
                slug: Slug::parse("bibby").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        let node = FleetNode::create(&pool, "edge-node", "us-east", "", "hash-edge", "hbf_edge")
            .await
            .unwrap();
        let node = FleetNode::set_tunnel(
            &pool,
            node.id,
            SetFleetTunnelInput {
                provider: "edge",
                tunnel_id: "edge-fleet-test",
                tunnel_domain: "homebody.nexus",
                tunnel_zone_id: "edge",
                tunnel_token_encrypted: "",
                tunnel_api_token_encrypted: "",
            },
        )
        .await
        .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            node.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "edge-node",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 4096,
                free_disk_mib: 40_000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();

        // Simulate a running service whose fleet target has a local_port but no
        // public_url and no `fleet` row in `service_domains` yet.
        ServiceFleetTarget::replace_for_service(&pool, svc.id, &[node.id], 1)
            .await
            .unwrap();
        ServiceFleetTarget::mark_result(
            &pool,
            svc.id,
            node.id,
            "running",
            "hb-bibby-production",
            "",
            "",
        )
        .await
        .unwrap();
        ServiceFleetTarget::set_local_port(&pool, svc.id, node.id, 41_234)
            .await
            .unwrap();

        let cname = resolve_or_ensure_fleet_cname_target(&pool, &svc).await;
        assert!(
            cname.ends_with(".homebody.nexus"),
            "expected auto-healed .homebody.nexus CNAME target, got '{cname}'"
        );

        let updated_target = ServiceFleetTarget::find(&pool, svc.id, node.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated_target.public_url, format!("https://{cname}"));

        let domains = Service::list_domains(&pool, svc.id).await.unwrap();
        assert!(
            domains
                .iter()
                .any(|d| d.provider == "fleet" && d.hostname == cname),
            "expected persisted fleet domain row for {cname}"
        );
    }

    #[sqlx::test]
    async fn recover_missing_node_tunnel_migrates_stale_cloudflare_node_to_edge(pool: PgPool) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;

        let owner = insert_user(&pool, "tunnel-recover@example.com", Role::Free, "127.0.0.1").await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                name: "Bibby".into(),
                slug: Slug::parse("bibby-recover").unwrap(),
                description: String::new(),
                logo: "rocket".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            &pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "Bibby".into(),
                slug: Slug::parse("bibby").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        let node = FleetNode::create(&pool, "stale-cf-node", "us-east", "", "hash-cf", "hbf_cf")
            .await
            .unwrap();
        let enc_tok = encryption::encrypt("stale-deleted-cf-token").unwrap();
        let stale_node = FleetNode::set_tunnel(
            &pool,
            node.id,
            SetFleetTunnelInput {
                provider: "cloudflare",
                tunnel_id: "00000000-0000-0000-0000-000000000000",
                tunnel_domain: "homebody.nexus",
                tunnel_zone_id: "zone-stale",
                tunnel_token_encrypted: &enc_tok,
                tunnel_api_token_encrypted: "",
            },
        )
        .await
        .unwrap();
        FleetNode::update_heartbeat(
            &pool,
            stale_node.id,
            crate::domain::fleet::FleetHeartbeatInput {
                hostname: "stale-cf-node",
                arch: "x86_64",
                cpu_cores: 4,
                ram_mib: 8192,
                docker_version: "29.0",
                reported_public_url: None,
                provider: "aws",
                availability_zone: "us-east-2a",
                free_ram_mib: 4096,
                free_disk_mib: 40_000,
                active_containers: 1,
                container_runtime: "runsc",
                strict_isolation: true,
            },
        )
        .await
        .unwrap();
        ServiceFleetTarget::replace_for_service(&pool, svc.id, &[stale_node.id], 1)
            .await
            .unwrap();
        ServiceFleetTarget::mark_result(
            &pool,
            svc.id,
            stale_node.id,
            "running",
            "hb-bibby-stale",
            "",
            "",
        )
        .await
        .unwrap();
        ServiceFleetTarget::set_local_port(&pool, svc.id, stale_node.id, 42_123)
            .await
            .unwrap();

        let recovered = recover_missing_node_tunnel_with_edge(&pool, &stale_node, true)
            .await
            .expect("should migrate stale Cloudflare node to Edge Tunnel");
        assert_eq!(recovered.tunnel_provider, "edge");
        assert_eq!(recovered.tunnel_id, format!("edge-fleet-{}", stale_node.id));
        assert!(recovered.tunnel_token_encrypted.is_empty());

        let published_url = publish_custom_fleet_subdomain(&pool, &svc, "bibby-recovered")
            .await
            .expect("publishing .homebody.nexus subdomain should succeed after Edge recovery");
        assert_eq!(published_url, "https://bibby-recovered.homebody.nexus");
    }

    #[test]
    fn agent_cloudflared_tunnel_hash_rotates_legacy_unscoped_metrics_containers() {
        let legacy: String = sha256_hex("tok-abc").chars().take(16).collect();
        let current = agent_cloudflared_tunnel_hash("tok-abc");
        assert_eq!(current.len(), 16);
        assert_ne!(current, legacy);
        assert_eq!(current, agent_cloudflared_tunnel_hash("tok-abc"));
    }
}
