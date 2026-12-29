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
    FinishFleetJobInput, FleetDeployJob, FleetHeartbeatInput, FleetNode, ServiceFleetTarget,
};
use crate::domain::load_balancer::{
    CreateLoadBalancerBackend, LoadBalancerBackend, LoadBalancerConfig,
    validate_external_backend_url,
};
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::{ServiceSourceKind, ServiceStatus};
use crate::infra::cloudflare;
use crate::infra::docker::{DeploySpec, DockerDriver};
use crate::infra::encryption;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;
use tokio::process::Command;

const FLEET_AGENT_IMAGE: &str = "ghcr.io/bytebury/homebody:latest";
const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const EDGE_GEO_WORKER_TEMPLATE: &str = include_str!("../../cloudflare/edge-geo-router-worker.js");

#[derive(Debug, Clone)]
pub struct CreatedFleetPairing {
    pub node: FleetNode,
    pub token: String,
    pub install_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetJobSpec {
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
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub github_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub error_message: String,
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

    let clean_server = server_url.trim().trim_end_matches('/');
    let mut env_args = format!(
        "HOMEBODY_SERVER_URL={} HOMEBODY_NODE_TOKEN={}",
        shell_single_quote(clean_server),
        shell_single_quote(&token),
    );
    if !node.public_url.is_empty() {
        env_args.push_str(&format!(
            " HOMEBODY_NODE_PUBLIC_URL={}",
            shell_single_quote(&node.public_url)
        ));
    }
    let install_command = format!(
        "curl -fsSL {}/api/fleet/agent.sh | {env_args} sh",
        shell_single_quote(clean_server)
    );

    Ok(CreatedFleetPairing {
        node,
        token,
        install_command,
    })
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

if [ -z "${{HOMEBODY_SERVER_URL:-}}" ] || [ -z "${{HOMEBODY_NODE_TOKEN:-}}" ]; then
  echo "Error: HOMEBODY_SERVER_URL and HOMEBODY_NODE_TOKEN must be set." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required on this fleet server. Install Docker first." >&2
  exit 1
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

echo "==> Starting ${{CONTAINER}} (zero open ports, outbound HTTPS polling)..."
# shellcheck disable=SC2086
docker run -d \
  --name "${{CONTAINER}}" \
  --restart unless-stopped \
  --security-opt no-new-privileges:true \
  ${{GROUP_FLAG}} \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e HOMEBODY_SERVER_URL="${{HOMEBODY_SERVER_URL}}" \
  -e HOMEBODY_NODE_TOKEN="${{HOMEBODY_NODE_TOKEN}}" \
  -e HOMEBODY_NODE_PUBLIC_URL="${{HOMEBODY_NODE_PUBLIC_URL:-}}" \
  "${{IMAGE}}" \
  ./app node-agent

echo "==> Homebody Fleet Node Agent is running! Check /node on your primary server."
"#
    )
}

/// Enqueues encrypted deploy jobs for every regional fleet node assigned to
/// `service`. Returns the number of remote nodes queued.
pub async fn enqueue_service_deploy(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    deployment_id: Option<PrimaryKey>,
    resolved_env: &BTreeMap<String, String>,
    github_token: Option<String>,
) -> usize {
    if !service.supports_replicas() {
        return 0;
    }
    let targets = match ServiceFleetTarget::list_for_service(db, service.id).await {
        Ok(list) if !list.is_empty() => list,
        _ => return 0,
    };

    let source_kind = match service.source_kind {
        ServiceSourceKind::Git => "git",
        ServiceSourceKind::Image => "image",
        ServiceSourceKind::Plugin => "plugin",
    };

    let mut queued = 0usize;
    for target in targets {
        let spec = FleetJobSpec {
            project_slug: project.slug.to_string(),
            env_slug: env.slug.to_string(),
            service_slug: service.slug.to_string(),
            service_name: service.name.clone(),
            source_kind: source_kind.to_string(),
            image: service.image.clone(),
            git_repo: service.git_repo.clone(),
            git_branch: service.git_branch.clone(),
            start_command: service.start_command.clone(),
            internal_port: service.internal_port,
            replicas: target
                .replicas
                .clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS),
            env_vars: resolved_env.clone(),
            github_token: github_token.clone(),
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
    let node_ids: Vec<PrimaryKey> = match only_node_ids {
        Some(list) => list.to_vec(),
        None => ServiceFleetTarget::list_for_service(db, service.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.fleet_node_id)
            .collect(),
    };
    if node_ids.is_empty() {
        return;
    }

    let spec = FleetJobSpec {
        project_slug: project.slug.to_string(),
        env_slug: env.slug.to_string(),
        service_slug: service.slug.to_string(),
        service_name: service.name.clone(),
        source_kind: "image".to_string(),
        image: String::new(),
        git_repo: String::new(),
        git_branch: String::new(),
        start_command: String::new(),
        internal_port: service.internal_port,
        replicas: 1,
        env_vars: BTreeMap::new(),
        github_token: None,
    };
    let Ok(raw_json) = serde_json::to_string(&spec) else {
        return;
    };
    let Ok(encrypted) = encryption::encrypt(&raw_json) else {
        return;
    };

    for nid in node_ids {
        let _ = FleetDeployJob::enqueue(db, nid, service.id, None, "stop", &encrypted).await;
        if only_node_ids.is_none() {
            let _ =
                ServiceFleetTarget::mark_result(db, service.id, nid, "stopped", "", "", "").await;
        }
    }
}

pub async fn record_heartbeat(db: &PgPool, node: &FleetNode, req: &AgentPollRequest) -> Result<()> {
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
        },
    )
    .await
}

pub async fn poll_next_job(
    db: &PgPool,
    node: &FleetNode,
    req: &AgentPollRequest,
) -> Result<Option<ClaimedFleetJobPayload>> {
    record_heartbeat(db, node, req).await?;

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
    // Security: NEVER trust an agent-reported URL to add or override LB
    // backends. Only the admin-configured `node.public_url` is authoritative.
    let admin_public_url = if !node.public_url.trim().is_empty() {
        validate_external_backend_url(node.public_url.trim()).unwrap_or_default()
    } else {
        String::new()
    };
    let clean_ref: String = req.runtime_ref.trim().chars().take(128).collect();
    let clean_err: String = req.error_message.trim().chars().take(1024).collect();

    let Some(job) = FleetDeployJob::finish_for_node(
        db,
        FinishFleetJobInput {
            job_id,
            fleet_node_id: node.id,
            succeeded: req.succeeded,
            logs: &req.logs,
            runtime_ref: &clean_ref,
            access_url: &admin_public_url,
            error_message: &clean_err,
        },
    )
    .await?
    else {
        return Err(AppError::NotFound("Fleet deploy job not found.".into()));
    };

    if job.action == "deploy" {
        let target_status = if req.succeeded { "running" } else { "failed" };
        let _ = ServiceFleetTarget::mark_result(
            db,
            job.service_id,
            node.id,
            target_status,
            &clean_ref,
            &admin_public_url,
            &clean_err,
        )
        .await;

        if let Some(dep_id) = job.deployment_id {
            let line = if req.succeeded {
                format!(
                    "[fleet:{}:{}] deployed successfully ({})\n",
                    node.region, node.name, clean_ref
                )
            } else {
                format!(
                    "[fleet:{}:{}] deploy failed: {}\n",
                    node.region, node.name, clean_err
                )
            };
            let _ = Deployment::append_log(db, dep_id, &line).await;
        }

        // Auto-register this regional fleet node's admin-configured HTTPS URL
        // into any Load Balancer plugin routing `job.service_id`, inheriting
        // that service's exact `path_prefix` and `weight`!
        if req.succeeded && !admin_public_url.is_empty() {
            auto_sync_fleet_backend_into_load_balancer(db, job.service_id, node, &admin_public_url)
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

    let script = render_geo_worker_script(&rules);
    let worker_name = format!("homebody-geo-lb-{}", lb_service.id);
    let route_pattern = format!("{}/*", cf_domain.hostname);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client error: {e}")))?;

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

    let upload_url = format!(
        "{CF_API_BASE}/accounts/{}/workers/scripts/{worker_name}",
        cf.account_id
    );
    let resp = client
        .put(&upload_url)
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

    let routes_url = format!("{CF_API_BASE}/zones/{}/workers/routes", cf_domain.zone_id);
    let mut existing_id: Option<String> = None;
    if let Ok(r) = client
        .get(&routes_url)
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
        client
            .put(format!("{routes_url}/{rid}"))
            .bearer_auth(cf.api_token())
            .json(&json!({ "pattern": route_pattern, "script": worker_name }))
            .send()
            .await
    } else {
        client
            .post(&routes_url)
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
        && let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
    {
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
            let routes_url = format!("{CF_API_BASE}/zones/{zone_id}/workers/routes");
            if let Ok(resp) = client
                .get(&routes_url)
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
                    if matches_worker && let Some(rid) = r.get("id").and_then(Value::as_str) {
                        let _ = client
                            .delete(format!("{routes_url}/{rid}"))
                            .bearer_auth(cf.api_token())
                            .send()
                            .await;
                    }
                }
            }
        }
        let _ = client
            .delete(format!(
                "{CF_API_BASE}/accounts/{}/workers/scripts/{}",
                cf.account_id, c.edge_worker_name
            ))
            .bearer_auth(cf.api_token())
            .send()
            .await;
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

    println!(
        "Homebody Fleet Node Agent started (host={hostname}, arch={arch}, cores={cpu_cores}, server={server_url})"
    );

    let poll_url = format!("{server_url}/api/fleet/agent/poll");
    let heartbeat_url = format!("{server_url}/api/fleet/agent/heartbeat");
    let driver = DockerDriver;

    loop {
        let payload = AgentPollRequest {
            hostname: hostname.clone(),
            arch: arch.clone(),
            cpu_cores,
            ram_mib,
            docker_version: docker_version.clone(),
            public_url: public_url.clone(),
        };

        match client
            .post(&poll_url)
            .bearer_auth(&token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = resp.json::<Value>().await
                    && let Some(job_val) = val.get("job").filter(|j| !j.is_null())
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
                    let hb_client = client.clone();
                    let hb_url = heartbeat_url.clone();
                    let hb_token = token.clone();
                    let hb_payload = payload.clone();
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

                    let result = execute_claimed_job(&driver, &job, &public_url).await;
                    hb_task.abort();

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

async fn execute_claimed_job(
    driver: &DockerDriver,
    job: &ClaimedFleetJobPayload,
    node_public_url: &str,
) -> AgentCompleteRequest {
    if job.action == "stop" {
        let _ = driver
            .stop_all_slots(
                &job.spec.project_slug,
                &job.spec.env_slug,
                &job.spec.service_slug,
                "",
            )
            .await;
        return AgentCompleteRequest {
            succeeded: true,
            logs: "[fleet-agent] stopped all local replica slots\n".to_string(),
            runtime_ref: String::new(),
            access_url: String::new(),
            error_message: String::new(),
        };
    }

    let spec = DeploySpec {
        service_id: 0,
        project_slug: job.spec.project_slug.clone(),
        environment_slug: job.spec.env_slug.clone(),
        service_slug: job.spec.service_slug.clone(),
        image: job.spec.image.clone(),
        git_repo: job.spec.git_repo.clone(),
        git_branch: job.spec.git_branch.clone(),
        git_auth_token: job.spec.github_token.clone(),
        start_command: job.spec.start_command.clone(),
        internal_port: job.spec.internal_port,
        public_domain: String::new(),
        expose_loopback: true,
        reuse_cached_image: false,
        cdn_caching: true,
        replicas: job
            .spec
            .replicas
            .clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS),
        env_vars: job.spec.env_vars.clone(),
        volumes: Vec::new(),
    };

    match driver.deploy_with_logs(&spec, None).await {
        Ok(outcome) => {
            if outcome.succeeded && !outcome.retiring_runtime_ids.is_empty() {
                driver
                    .retire_containers_parallel(outcome.retiring_runtime_ids)
                    .await;
            }
            let access_url = if !node_public_url.is_empty() {
                node_public_url.to_string()
            } else {
                outcome.access_url.unwrap_or_default()
            };
            AgentCompleteRequest {
                succeeded: outcome.succeeded,
                logs: outcome.logs,
                runtime_ref: outcome.runtime_ref,
                access_url,
                error_message: if outcome.succeeded {
                    String::new()
                } else {
                    outcome.summary
                },
            }
        }
        Err(err) => AgentCompleteRequest {
            succeeded: false,
            logs: format!("[fleet-agent] error: {err}\n"),
            runtime_ref: String::new(),
            access_url: String::new(),
            error_message: err.to_string(),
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
}
