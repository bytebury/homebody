//! Explicit runtime capability configuration for single-binary operation across:
//! - **Self-hosted** (default): local Docker orchestration + optional fleet nodes
//! - **Cloud Relay Hub** (`relay_enabled`, `!cloud_compute_enabled`): Connect tunnel hub
//! - **Cloud PaaS** (`cloud_compute_enabled`): multi-tenant control plane scheduling
//!   workloads strictly onto hardened Fleet compute nodes (AWS EC2, Hetzner, etc.)
//!
//! All knobs are 12-factor environment variables so Terraform, AWS ECS/EC2 user-data,
//! Docker Compose, and systemd can configure any deployment without code changes.

use crate::domain::service::{
    MAX_CPU_MILLICORES, MAX_MEMORY_LIMIT_MB, MAX_PIDS_LIMIT, MIN_CPU_MILLICORES,
    MIN_MEMORY_LIMIT_MB, MIN_PIDS_LIMIT, ServiceLimits,
};
use crate::prelude::*;
use sqlx::PgPool;
use std::sync::RwLock;

pub const DEFAULT_STRICT_CPU_MILLICORES: i32 = 500;
pub const DEFAULT_STRICT_MEMORY_MB: i32 = 512;
pub const DEFAULT_STRICT_PIDS_LIMIT: i32 = 256;

/// Hard per-container ceilings on shared Cloud Compute nodes by billing tier.
/// Free accounts stay tightly bounded so no single free user can starve a
/// bare-metal server; Pro accounts can dial up to 4 vCPU / 4 GiB per container.
pub const FREE_CLOUD_MAX_CPU_MILLICORES: i32 = 500;
pub const FREE_CLOUD_MAX_MEMORY_MB: i32 = 512;
pub const FREE_CLOUD_MAX_PIDS_LIMIT: i32 = 256;

pub const PRO_CLOUD_MAX_CPU_MILLICORES: i32 = 4_000;
pub const PRO_CLOUD_MAX_MEMORY_MB: i32 = 4_096;
pub const PRO_CLOUD_MAX_PIDS_LIMIT: i32 = 512;

const ALLOWED_RUNTIMES: &[&str] = &["runc", "runsc", "kata", "kata-runtime", "crun"];

static DB_OVERRIDE: RwLock<Option<CloudProviderConfig>> = RwLock::new(None);

/// Persisted admin Cloud Provider settings from `/admin/cloud`. When present in
/// Postgres, these override 12-factor environment defaults live without a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudProviderConfig {
    pub cloud_compute_enabled: bool,
    pub cloud_provider: String,
    pub availability_zone: String,
    pub strict_isolation: bool,
    pub require_strict_compute_nodes: bool,
    pub container_runtime: String,
    pub default_cpu_limit_millicores: Option<i32>,
    pub default_memory_limit_mb: Option<i32>,
    pub default_pids_limit: Option<i32>,
    pub aws_region: String,
    pub aws_access_key_id: String,
    pub aws_secret_access_key: String,
    pub aws_asg_name: String,
    pub aws_instance_type: String,
    pub aws_min_nodes: i32,
    pub aws_max_nodes: i32,
    pub aws_auto_scale_enabled: bool,
    pub public_server_url: String,
    pub updated_at: Option<DateTime<Utc>>,
}

impl CloudProviderConfig {
    pub fn from_capabilities(caps: &Capabilities) -> Self {
        Self {
            cloud_compute_enabled: caps.cloud_compute_enabled,
            cloud_provider: caps.cloud_provider.clone(),
            availability_zone: caps.availability_zone.clone(),
            strict_isolation: caps.strict_isolation,
            require_strict_compute_nodes: caps.require_strict_compute_nodes,
            container_runtime: caps.container_runtime.clone().unwrap_or_default(),
            default_cpu_limit_millicores: caps.default_cpu_limit_millicores,
            default_memory_limit_mb: caps.default_memory_limit_mb,
            default_pids_limit: caps.default_pids_limit,
            aws_region: String::new(),
            aws_access_key_id: String::new(),
            aws_secret_access_key: String::new(),
            aws_asg_name: "homebody-fleet-asg".to_string(),
            aws_instance_type: "t3.large".to_string(),
            aws_min_nodes: 1,
            aws_max_nodes: 10,
            aws_auto_scale_enabled: true,
            public_server_url: String::new(),
            updated_at: None,
        }
    }

    pub fn is_aws_connected(&self) -> bool {
        !self.aws_region.trim().is_empty()
            && !self.aws_access_key_id.trim().is_empty()
            && !self.aws_secret_access_key.trim().is_empty()
    }

    pub fn provider_label(&self) -> &'static str {
        provider_display_label(&self.cloud_provider)
    }

    pub fn cpu_cores_input(&self) -> String {
        match self.default_cpu_limit_millicores {
            Some(m) if m % 1000 == 0 => format!("{}", m / 1000),
            Some(m) => format!("{:.2}", f64::from(m) / 1000.0)
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_string(),
            None => String::new(),
        }
    }

    pub fn memory_mb_input(&self) -> String {
        self.default_memory_limit_mb
            .map(|m| m.to_string())
            .unwrap_or_default()
    }

    pub fn pids_limit_input(&self) -> String {
        self.default_pids_limit
            .map(|p| p.to_string())
            .unwrap_or_default()
    }
}

pub fn provider_display_label(provider: &str) -> &'static str {
    match provider.trim().to_ascii_lowercase().as_str() {
        "aws" => "Amazon Web Services (AWS)",
        "hetzner" => "Hetzner Cloud",
        "gcp" => "Google Cloud (GCP)",
        "digitalocean" => "DigitalOcean",
        "azure" => "Microsoft Azure",
        "bare-metal" => "Bare Metal / Custom",
        "" => "None (Self-Hosted)",
        _ => "Custom Cloud Provider",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub relay_enabled: bool,
    pub cloud_compute_enabled: bool,
    pub usage_billing_enabled: bool,
    pub strict_isolation: bool,
    pub require_strict_compute_nodes: bool,
    /// Optional non-default OCI runtime (`runsc` for gVisor, `kata`, `crun`).
    pub container_runtime: Option<String>,
    pub default_cpu_limit_millicores: Option<i32>,
    pub default_memory_limit_mb: Option<i32>,
    pub default_pids_limit: Option<i32>,
    pub cloud_provider: String,
    pub availability_zone: String,
}

fn parse_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name).ok().and_then(|v| parse_bool_str(&v))
}

fn env_i32(name: &str) -> Option<i32> {
    std::env::var(name).ok()?.trim().parse::<i32>().ok()
}

/// Validates and normalizes an OCI runtime name (`runc`, `runsc`, `kata`,
/// `kata-runtime`, `crun`). Rejects arbitrary flags or shell metacharacters.
pub fn normalize_container_runtime(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if ALLOWED_RUNTIMES.contains(&trimmed.as_str()) {
        Some(trimmed)
    } else {
        None
    }
}

/// Normalizes a cloud provider tag (`aws`, `hetzner`, `gcp`, `digitalocean`,
/// `azure`, `bare-metal`, etc.) to safe lowercase ASCII slug characters.
pub fn normalize_provider_tag(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect()
}

/// Normalizes an availability zone label (e.g. `us-east-1a`, `fsn1-dc14`).
pub fn normalize_az_tag(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(40)
        .collect()
}

impl Capabilities {
    pub fn from_env() -> Self {
        let relay_enabled = crate::infra::connect::is_relay_enabled_for_overrides(None, None);
        let cloud_compute_enabled = env_bool("HOMEBODY_CLOUD_COMPUTE").unwrap_or(false);
        let stripe_configured = std::env::var("STRIPE_SECRET_KEY")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
        let usage_billing_enabled =
            stripe_configured && env_bool("HOMEBODY_USAGE_BILLING").unwrap_or(false);

        let strict_isolation =
            env_bool("HOMEBODY_STRICT_ISOLATION").unwrap_or(cloud_compute_enabled);
        let require_strict_compute_nodes =
            env_bool("HOMEBODY_REQUIRE_STRICT_COMPUTE").unwrap_or(cloud_compute_enabled);

        let container_runtime = std::env::var("HOMEBODY_CONTAINER_RUNTIME")
            .ok()
            .and_then(|v| normalize_container_runtime(&v))
            .filter(|rt| rt != "runc");

        let default_cpu_limit_millicores = env_i32("HOMEBODY_DEFAULT_CPU_MILLICORES")
            .or(strict_isolation.then_some(DEFAULT_STRICT_CPU_MILLICORES))
            .map(|v| v.clamp(MIN_CPU_MILLICORES, MAX_CPU_MILLICORES));

        let default_memory_limit_mb = env_i32("HOMEBODY_DEFAULT_MEMORY_MB")
            .or(strict_isolation.then_some(DEFAULT_STRICT_MEMORY_MB))
            .map(|v| v.clamp(MIN_MEMORY_LIMIT_MB, MAX_MEMORY_LIMIT_MB));

        let default_pids_limit = env_i32("HOMEBODY_DEFAULT_PIDS_LIMIT")
            .or(strict_isolation.then_some(DEFAULT_STRICT_PIDS_LIMIT))
            .map(|v| v.clamp(MIN_PIDS_LIMIT, MAX_PIDS_LIMIT));

        let cloud_provider = std::env::var("HOMEBODY_NODE_PROVIDER")
            .or_else(|_| std::env::var("HOMEBODY_CLOUD_PROVIDER"))
            .map(|v| normalize_provider_tag(&v))
            .unwrap_or_default();

        let availability_zone = std::env::var("HOMEBODY_NODE_AZ")
            .map(|v| normalize_az_tag(&v))
            .unwrap_or_default();

        Self {
            relay_enabled,
            cloud_compute_enabled,
            usage_billing_enabled,
            strict_isolation,
            require_strict_compute_nodes,
            container_runtime,
            default_cpu_limit_millicores,
            default_memory_limit_mb,
            default_pids_limit,
            cloud_provider,
            availability_zone,
        }
    }

    /// Whether `/projects` and `/usage` are active on this server.
    pub fn projects_enabled(&self) -> bool {
        !self.relay_enabled || self.cloud_compute_enabled
    }

    /// Whether this server may execute Docker workloads directly on the local
    /// host. False on Cloud PaaS control planes so untrusted tenant containers
    /// never share the host holding Postgres, Stripe, or encryption keys.
    pub fn local_docker_workloads_enabled(&self) -> bool {
        !self.relay_enabled && !self.cloud_compute_enabled
    }

    /// Whether paired Fleet compute nodes may connect and receive jobs.
    pub fn fleet_enabled(&self) -> bool {
        !self.relay_enabled || self.cloud_compute_enabled
    }

    /// Effective OCI runtime label reported in telemetry (`runc`, `runsc`, etc.).
    pub fn runtime_label(&self) -> &str {
        self.container_runtime.as_deref().unwrap_or("runc")
    }

    /// Returns the maximum CPU, memory, and PIDs a tenant on `is_pro_or_admin`
    /// may allocate per container in Cloud Compute mode.
    pub fn cloud_ceilings_for_plan(&self, is_pro_or_admin: bool) -> ServiceLimits {
        if is_pro_or_admin {
            ServiceLimits {
                cpu_limit_millicores: Some(
                    self.default_cpu_limit_millicores
                        .unwrap_or(1_000)
                        .max(PRO_CLOUD_MAX_CPU_MILLICORES),
                ),
                memory_limit_mb: Some(
                    self.default_memory_limit_mb
                        .unwrap_or(512)
                        .max(PRO_CLOUD_MAX_MEMORY_MB),
                ),
                pids_limit: Some(
                    self.default_pids_limit
                        .unwrap_or(256)
                        .max(PRO_CLOUD_MAX_PIDS_LIMIT),
                ),
            }
        } else {
            ServiceLimits {
                cpu_limit_millicores: Some(FREE_CLOUD_MAX_CPU_MILLICORES),
                memory_limit_mb: Some(FREE_CLOUD_MAX_MEMORY_MB),
                pids_limit: Some(FREE_CLOUD_MAX_PIDS_LIMIT),
            }
        }
    }

    /// Applies strict-mode fallback resource caps for any field the service
    /// left unset (`None`), and in Cloud Compute mode clamps every container to
    /// its plan ceiling (`0.5 vCPU / 512 MiB / 256 PIDs` for Free, `4 vCPU /
    /// 4 GiB / 512 PIDs` for Pro/Admin) so no single tenant can starve shared
    /// bare-metal Fleet servers.
    pub fn effective_limits_for_plan(
        &self,
        requested: ServiceLimits,
        is_pro_or_admin: bool,
    ) -> ServiceLimits {
        if !self.strict_isolation {
            return requested;
        }
        let cpu = requested
            .cpu_limit_millicores
            .or(self.default_cpu_limit_millicores);
        let mem = requested.memory_limit_mb.or(self.default_memory_limit_mb);
        let pids = requested.pids_limit.or(self.default_pids_limit);
        if self.cloud_compute_enabled {
            let ceilings = self.cloud_ceilings_for_plan(is_pro_or_admin);
            let max_cpu = ceilings
                .cpu_limit_millicores
                .unwrap_or(PRO_CLOUD_MAX_CPU_MILLICORES);
            let max_mem = ceilings.memory_limit_mb.unwrap_or(PRO_CLOUD_MAX_MEMORY_MB);
            let max_pids = ceilings.pids_limit.unwrap_or(PRO_CLOUD_MAX_PIDS_LIMIT);
            ServiceLimits {
                cpu_limit_millicores: cpu.map(|v| v.min(max_cpu)),
                memory_limit_mb: mem.map(|v| v.min(max_mem)),
                pids_limit: pids.map(|v| v.min(max_pids)),
            }
        } else {
            ServiceLimits {
                cpu_limit_millicores: cpu,
                memory_limit_mb: mem,
                pids_limit: pids,
            }
        }
    }

    /// Applies strict-mode fallback resource caps using Pro/Admin ceilings.
    /// Tenant-facing deploy and configuration paths should prefer
    /// `effective_limits_for_plan` so Free accounts remain strictly capped.
    pub fn effective_limits(&self, requested: ServiceLimits) -> ServiceLimits {
        self.effective_limits_for_plan(requested, true)
    }

    pub fn with_override(mut self, cfg: &CloudProviderConfig) -> Self {
        self.cloud_compute_enabled = cfg.cloud_compute_enabled;
        self.relay_enabled = self.relay_enabled
            || crate::infra::connect::is_relay_enabled_for_overrides(
                Some(cfg.cloud_compute_enabled),
                Some(cfg.public_server_url.as_str()),
            );
        self.cloud_provider = normalize_provider_tag(&cfg.cloud_provider);
        self.availability_zone = normalize_az_tag(&cfg.availability_zone);
        self.strict_isolation = cfg.strict_isolation;
        self.require_strict_compute_nodes = cfg.require_strict_compute_nodes;
        self.container_runtime =
            normalize_container_runtime(&cfg.container_runtime).filter(|rt| rt != "runc");
        self.default_cpu_limit_millicores = cfg
            .default_cpu_limit_millicores
            .or(cfg
                .strict_isolation
                .then_some(DEFAULT_STRICT_CPU_MILLICORES))
            .map(|v| v.clamp(MIN_CPU_MILLICORES, MAX_CPU_MILLICORES));
        self.default_memory_limit_mb = cfg
            .default_memory_limit_mb
            .or(cfg.strict_isolation.then_some(DEFAULT_STRICT_MEMORY_MB))
            .map(|v| v.clamp(MIN_MEMORY_LIMIT_MB, MAX_MEMORY_LIMIT_MB));
        self.default_pids_limit = cfg
            .default_pids_limit
            .or(cfg.strict_isolation.then_some(DEFAULT_STRICT_PIDS_LIMIT))
            .map(|v| v.clamp(MIN_PIDS_LIMIT, MAX_PIDS_LIMIT));
        self
    }
}

pub fn current() -> Capabilities {
    static ENV_BASE: std::sync::LazyLock<Capabilities> =
        std::sync::LazyLock::new(Capabilities::from_env);
    let base = ENV_BASE.clone();
    match DB_OVERRIDE.read() {
        Ok(guard) => match guard.as_ref() {
            Some(cfg) => base.with_override(cfg),
            None => base,
        },
        Err(_) => base,
    }
}

fn set_cached_override(cfg: Option<CloudProviderConfig>) {
    if let Ok(mut guard) = DB_OVERRIDE.write() {
        *guard = cfg;
    }
}

/// Returns the persisted `cloud_compute_enabled` flag from Postgres
/// (`cloud_provider_config`), if loaded. Reads `DB_OVERRIDE` directly so
/// `connect::is_relay_enabled` never re-enters `ENV_BASE`.
pub(crate) fn db_cloud_compute_enabled() -> Option<bool> {
    DB_OVERRIDE
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().map(|cfg| cfg.cloud_compute_enabled))
}

/// Returns the persisted `public_server_url` from Postgres
/// (`cloud_provider_config`), if loaded and non-empty.
pub(crate) fn db_public_server_url() -> Option<String> {
    DB_OVERRIDE.read().ok().and_then(|guard| {
        guard
            .as_ref()
            .map(|cfg| cfg.public_server_url.trim().to_string())
            .filter(|url| !url.is_empty())
    })
}

/// Loads persisted Cloud Provider settings from Postgres (if configured via
/// `/admin/cloud`). Returns `Ok(None)` when the server is using env defaults.
pub async fn load_db_config(db: &PgPool) -> Result<Option<CloudProviderConfig>> {
    let row = sqlx::query!(
        r#"
        SELECT cloud_compute_enabled, cloud_provider, availability_zone,
               strict_isolation, require_strict_compute_nodes, container_runtime,
               default_cpu_limit_millicores, default_memory_limit_mb,
               default_pids_limit, aws_region, aws_access_key_id,
               aws_secret_access_key_encrypted, aws_asg_name, aws_instance_type,
               aws_min_nodes, aws_max_nodes, aws_auto_scale_enabled,
               public_server_url, updated_at
          FROM cloud_provider_config
         WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(|r| {
        let aws_secret = if r.aws_secret_access_key_encrypted.is_empty() {
            String::new()
        } else {
            crate::infra::encryption::decrypt(&r.aws_secret_access_key_encrypted)
                .unwrap_or_default()
        };
        CloudProviderConfig {
            cloud_compute_enabled: r.cloud_compute_enabled,
            cloud_provider: r.cloud_provider,
            availability_zone: r.availability_zone,
            strict_isolation: r.strict_isolation,
            require_strict_compute_nodes: r.require_strict_compute_nodes,
            container_runtime: r.container_runtime,
            default_cpu_limit_millicores: r.default_cpu_limit_millicores,
            default_memory_limit_mb: r.default_memory_limit_mb,
            default_pids_limit: r.default_pids_limit,
            aws_region: r.aws_region,
            aws_access_key_id: r.aws_access_key_id,
            aws_secret_access_key: aws_secret,
            aws_asg_name: if r.aws_asg_name.is_empty() {
                "homebody-fleet-asg".to_string()
            } else {
                r.aws_asg_name
            },
            aws_instance_type: if r.aws_instance_type.is_empty() {
                "t3.large".to_string()
            } else {
                r.aws_instance_type
            },
            aws_min_nodes: r.aws_min_nodes,
            aws_max_nodes: r.aws_max_nodes,
            aws_auto_scale_enabled: r.aws_auto_scale_enabled,
            public_server_url: r.public_server_url,
            updated_at: Some(r.updated_at),
        }
    }))
}

/// Hydrates the in-memory runtime capability override from Postgres on boot.
pub async fn hydrate_from_db(db: &PgPool) {
    match load_db_config(db).await {
        Ok(cfg) => {
            if let Some(ref c) = cfg {
                tracing::info!(
                    cloud_compute_enabled = c.cloud_compute_enabled,
                    cloud_provider = %c.cloud_provider,
                    "loaded cloud provider config from database"
                );
            }
            set_cached_override(cfg);
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to load cloud_provider_config on startup");
        }
    }
}

/// Persists admin Cloud Provider settings and activates them immediately
/// across the running server with zero restart.
pub async fn save_db_config(
    db: &PgPool,
    input: CloudProviderConfig,
) -> Result<CloudProviderConfig> {
    let provider = normalize_provider_tag(&input.cloud_provider);
    if input.cloud_compute_enabled && provider.is_empty() {
        return Err(AppError::BadRequest(
            "Select a cloud provider before enabling Cloud Compute mode.".into(),
        ));
    }
    let az = normalize_az_tag(&input.availability_zone);
    let runtime = if input.container_runtime.trim().is_empty()
        || input.container_runtime.trim().eq_ignore_ascii_case("runc")
    {
        String::new()
    } else {
        normalize_container_runtime(&input.container_runtime).ok_or_else(|| {
            AppError::BadRequest(
                "Container runtime must be one of: runc, runsc, kata, kata-runtime, or crun."
                    .into(),
            )
        })?
    };

    let limits = ServiceLimits {
        cpu_limit_millicores: input.default_cpu_limit_millicores,
        memory_limit_mb: input.default_memory_limit_mb,
        pids_limit: input.default_pids_limit,
    };
    limits.validate()?;

    let existing = load_db_config(db).await.unwrap_or(None);
    let aws_region = if input.aws_region.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.aws_region.clone())
            .unwrap_or_default()
    } else {
        let r = input.aws_region.trim().to_ascii_lowercase();
        crate::infra::aws::validate_aws_region(&r)?;
        r
    };
    let aws_access_key_id = if input.aws_access_key_id.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.aws_access_key_id.clone())
            .unwrap_or_default()
    } else {
        input.aws_access_key_id.trim().to_string()
    };
    let aws_secret_access_key = if input.aws_secret_access_key.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.aws_secret_access_key.clone())
            .unwrap_or_default()
    } else {
        input.aws_secret_access_key.trim().to_string()
    };
    let encrypted_aws_secret = if aws_secret_access_key.is_empty() {
        String::new()
    } else {
        crate::infra::encryption::encrypt(&aws_secret_access_key)?
    };
    let aws_asg_name = if input.aws_asg_name.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.aws_asg_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "homebody-fleet-asg".to_string())
    } else {
        input.aws_asg_name.trim().chars().take(64).collect()
    };
    let aws_instance_type = if input.aws_instance_type.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.aws_instance_type.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "t3.large".to_string())
    } else {
        crate::infra::aws::validate_ec2_instance_type(&input.aws_instance_type)?
    };
    let aws_min_nodes = input.aws_min_nodes.clamp(0, 32);
    let aws_max_nodes = input.aws_max_nodes.clamp(aws_min_nodes.max(1), 32);
    let public_server_url = if input.public_server_url.trim().is_empty() {
        existing
            .as_ref()
            .map(|e| e.public_server_url.clone())
            .unwrap_or_default()
    } else {
        let raw: String = input
            .public_server_url
            .trim()
            .trim_end_matches('/')
            .chars()
            .take(255)
            .collect();
        let parsed = url::Url::parse(&raw).map_err(|_| {
            AppError::BadRequest(
                "Public Server URL must be a valid http:// or https:// URL.".into(),
            )
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(AppError::BadRequest(
                "Public Server URL must use http:// or https:// with a valid host.".into(),
            ));
        }
        raw
    };

    let updated_at: DateTime<Utc> = sqlx::query_scalar!(
        r#"
        INSERT INTO cloud_provider_config (
            id, cloud_compute_enabled, cloud_provider, availability_zone,
            strict_isolation, require_strict_compute_nodes, container_runtime,
            default_cpu_limit_millicores, default_memory_limit_mb,
            default_pids_limit, aws_region, aws_access_key_id,
            aws_secret_access_key_encrypted, aws_asg_name, aws_instance_type,
            aws_min_nodes, aws_max_nodes, aws_auto_scale_enabled,
            public_server_url, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, NOW())
        ON CONFLICT (id) DO UPDATE SET
            cloud_compute_enabled = EXCLUDED.cloud_compute_enabled,
            cloud_provider = EXCLUDED.cloud_provider,
            availability_zone = EXCLUDED.availability_zone,
            strict_isolation = EXCLUDED.strict_isolation,
            require_strict_compute_nodes = EXCLUDED.require_strict_compute_nodes,
            container_runtime = EXCLUDED.container_runtime,
            default_cpu_limit_millicores = EXCLUDED.default_cpu_limit_millicores,
            default_memory_limit_mb = EXCLUDED.default_memory_limit_mb,
            default_pids_limit = EXCLUDED.default_pids_limit,
            aws_region = EXCLUDED.aws_region,
            aws_access_key_id = EXCLUDED.aws_access_key_id,
            aws_secret_access_key_encrypted = EXCLUDED.aws_secret_access_key_encrypted,
            aws_asg_name = EXCLUDED.aws_asg_name,
            aws_instance_type = EXCLUDED.aws_instance_type,
            aws_min_nodes = EXCLUDED.aws_min_nodes,
            aws_max_nodes = EXCLUDED.aws_max_nodes,
            aws_auto_scale_enabled = EXCLUDED.aws_auto_scale_enabled,
            public_server_url = EXCLUDED.public_server_url,
            updated_at = NOW()
        RETURNING updated_at
        "#,
        input.cloud_compute_enabled,
        provider,
        az,
        input.strict_isolation,
        input.require_strict_compute_nodes,
        runtime,
        limits.cpu_limit_millicores,
        limits.memory_limit_mb,
        limits.pids_limit,
        aws_region,
        aws_access_key_id,
        encrypted_aws_secret,
        aws_asg_name,
        aws_instance_type,
        aws_min_nodes,
        aws_max_nodes,
        input.aws_auto_scale_enabled,
        public_server_url,
    )
    .fetch_one(db)
    .await?;

    let saved = CloudProviderConfig {
        cloud_compute_enabled: input.cloud_compute_enabled,
        cloud_provider: provider,
        availability_zone: az,
        strict_isolation: input.strict_isolation,
        require_strict_compute_nodes: input.require_strict_compute_nodes,
        container_runtime: runtime,
        default_cpu_limit_millicores: limits.cpu_limit_millicores,
        default_memory_limit_mb: limits.memory_limit_mb,
        default_pids_limit: limits.pids_limit,
        aws_region,
        aws_access_key_id,
        aws_secret_access_key,
        aws_asg_name,
        aws_instance_type,
        aws_min_nodes,
        aws_max_nodes,
        aws_auto_scale_enabled: input.aws_auto_scale_enabled,
        public_server_url,
        updated_at: Some(updated_at),
    };
    set_cached_override(Some(saved.clone()));
    Ok(saved)
}

/// Clears the DB override row so the server falls back to environment variables.
pub async fn clear_db_config(db: &PgPool) -> Result<()> {
    sqlx::query!("DELETE FROM cloud_provider_config WHERE id = 1")
        .execute(db)
        .await?;
    set_cached_override(None);
    Ok(())
}

/// Explicitly wipes stored AWS credentials, region, ASG name, and auto-scaling
/// flags while keeping `cloud_compute_enabled = true` on `bare-metal` so hosted
/// workloads keep running on paired bare-metal/Fleet servers.
pub async fn clear_aws_credentials(db: &PgPool) -> Result<()> {
    sqlx::query!(
        r#"
        UPDATE cloud_provider_config
           SET cloud_provider = 'bare-metal',
               aws_region = '',
               aws_access_key_id = '',
               aws_secret_access_key_encrypted = '',
               aws_asg_name = '',
               aws_min_nodes = 0,
               aws_auto_scale_enabled = FALSE,
               updated_at = NOW()
         WHERE id = 1
        "#
    )
    .execute(db)
    .await?;
    let reloaded = load_db_config(db).await?;
    set_cached_override(reloaded);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_runtime_and_provider_tags_strictly() {
        assert_eq!(
            normalize_container_runtime("runsc").as_deref(),
            Some("runsc")
        );
        assert_eq!(
            normalize_container_runtime("RUNSC").as_deref(),
            Some("runsc")
        );
        assert_eq!(normalize_container_runtime("kata").as_deref(), Some("kata"));
        assert_eq!(normalize_container_runtime("--privileged"), None);
        assert_eq!(normalize_container_runtime("runsc; rm -rf /"), None);

        assert_eq!(normalize_provider_tag(" AWS "), "aws");
        assert_eq!(normalize_provider_tag("aws;echo"), "awsecho");
        assert_eq!(normalize_az_tag("US-East-1a"), "us-east-1a");
    }

    #[test]
    fn strict_isolation_applies_fallback_caps_without_weakening_explicit_limits() {
        let caps = Capabilities {
            relay_enabled: true,
            cloud_compute_enabled: true,
            usage_billing_enabled: false,
            strict_isolation: true,
            require_strict_compute_nodes: true,
            container_runtime: Some("runsc".to_string()),
            default_cpu_limit_millicores: Some(500),
            default_memory_limit_mb: Some(512),
            default_pids_limit: Some(256),
            cloud_provider: "aws".to_string(),
            availability_zone: "us-east-1a".to_string(),
        };

        assert!(caps.projects_enabled());
        assert!(caps.fleet_enabled());
        assert!(!caps.local_docker_workloads_enabled());
        assert_eq!(caps.runtime_label(), "runsc");

        let defaulted = caps.effective_limits(ServiceLimits::default());
        assert_eq!(defaulted.cpu_limit_millicores, Some(500));
        assert_eq!(defaulted.memory_limit_mb, Some(512));
        assert_eq!(defaulted.pids_limit, Some(256));

        let custom = caps.effective_limits(ServiceLimits {
            cpu_limit_millicores: Some(250),
            memory_limit_mb: None,
            pids_limit: Some(128),
        });
        assert_eq!(custom.cpu_limit_millicores, Some(250));
        assert_eq!(custom.memory_limit_mb, Some(512));
        assert_eq!(custom.pids_limit, Some(128));

        // Free tier in Cloud Compute is strictly clamped to 0.5 vCPU / 512 MiB / 256 PIDs
        // even if the service requests higher values.
        let greedy = ServiceLimits {
            cpu_limit_millicores: Some(8_000),
            memory_limit_mb: Some(8_192),
            pids_limit: Some(2_048),
        };
        let free_clamped = caps.effective_limits_for_plan(greedy, false);
        assert_eq!(
            free_clamped.cpu_limit_millicores,
            Some(FREE_CLOUD_MAX_CPU_MILLICORES)
        );
        assert_eq!(free_clamped.memory_limit_mb, Some(FREE_CLOUD_MAX_MEMORY_MB));
        assert_eq!(free_clamped.pids_limit, Some(FREE_CLOUD_MAX_PIDS_LIMIT));

        // Pro tier in Cloud Compute is clamped at 4 vCPU / 4096 MiB / 512 PIDs.
        let pro_clamped = caps.effective_limits_for_plan(greedy, true);
        assert_eq!(
            pro_clamped.cpu_limit_millicores,
            Some(PRO_CLOUD_MAX_CPU_MILLICORES)
        );
        assert_eq!(pro_clamped.memory_limit_mb, Some(PRO_CLOUD_MAX_MEMORY_MB));
        assert_eq!(pro_clamped.pids_limit, Some(PRO_CLOUD_MAX_PIDS_LIMIT));
    }

    #[test]
    fn db_override_switches_cloud_compute_and_provider_live() {
        let base = Capabilities {
            relay_enabled: true,
            cloud_compute_enabled: false,
            usage_billing_enabled: false,
            strict_isolation: false,
            require_strict_compute_nodes: false,
            container_runtime: None,
            default_cpu_limit_millicores: None,
            default_memory_limit_mb: None,
            default_pids_limit: None,
            cloud_provider: String::new(),
            availability_zone: String::new(),
        };
        assert!(!base.projects_enabled());
        assert!(!base.fleet_enabled());

        let updated = base.with_override(&CloudProviderConfig {
            cloud_compute_enabled: true,
            cloud_provider: "aws".to_string(),
            availability_zone: "us-east-2a".to_string(),
            strict_isolation: true,
            require_strict_compute_nodes: true,
            container_runtime: "runsc".to_string(),
            default_cpu_limit_millicores: None,
            default_memory_limit_mb: None,
            default_pids_limit: None,
            aws_region: String::new(),
            aws_access_key_id: String::new(),
            aws_secret_access_key: String::new(),
            aws_asg_name: "homebody-fleet-asg".to_string(),
            aws_instance_type: "t3.large".to_string(),
            aws_min_nodes: 1,
            aws_max_nodes: 10,
            aws_auto_scale_enabled: true,
            public_server_url: String::new(),
            updated_at: None,
        });
        assert!(updated.cloud_compute_enabled);
        assert!(updated.projects_enabled());
        assert!(updated.fleet_enabled());
        assert!(!updated.local_docker_workloads_enabled());
        assert_eq!(updated.cloud_provider, "aws");
        assert_eq!(updated.availability_zone, "us-east-2a");
        assert_eq!(updated.container_runtime.as_deref(), Some("runsc"));
        assert_eq!(
            updated.default_cpu_limit_millicores,
            Some(DEFAULT_STRICT_CPU_MILLICORES)
        );
    }

    #[test]
    fn db_cloud_compute_override_enables_relay_without_cf_token() {
        let base = Capabilities {
            relay_enabled: false,
            cloud_compute_enabled: false,
            usage_billing_enabled: false,
            strict_isolation: false,
            require_strict_compute_nodes: false,
            container_runtime: None,
            default_cpu_limit_millicores: None,
            default_memory_limit_mb: None,
            default_pids_limit: None,
            cloud_provider: String::new(),
            availability_zone: String::new(),
        };
        let updated = base.with_override(&CloudProviderConfig {
            cloud_compute_enabled: true,
            cloud_provider: "aws".to_string(),
            availability_zone: "us-east-2a".to_string(),
            strict_isolation: true,
            require_strict_compute_nodes: true,
            container_runtime: String::new(),
            default_cpu_limit_millicores: None,
            default_memory_limit_mb: None,
            default_pids_limit: None,
            aws_region: String::new(),
            aws_access_key_id: String::new(),
            aws_secret_access_key: String::new(),
            aws_asg_name: "homebody-fleet-asg".to_string(),
            aws_instance_type: "t3.large".to_string(),
            aws_min_nodes: 1,
            aws_max_nodes: 10,
            aws_auto_scale_enabled: true,
            public_server_url: "https://homebody.cloud".to_string(),
            updated_at: None,
        });
        assert!(updated.cloud_compute_enabled);
        assert!(updated.relay_enabled);
        assert!(updated.projects_enabled());
        assert!(!updated.local_docker_workloads_enabled());
    }
}
