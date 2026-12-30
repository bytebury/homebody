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
            updated_at: None,
        }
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
        let relay_enabled = crate::infra::connect::is_relay_enabled();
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

    /// Applies strict-mode fallback resource caps for any field the service
    /// left unset (`None`). Never weakens an explicit tighter cap.
    pub fn effective_limits(&self, requested: ServiceLimits) -> ServiceLimits {
        if !self.strict_isolation {
            return requested;
        }
        ServiceLimits {
            cpu_limit_millicores: requested
                .cpu_limit_millicores
                .or(self.default_cpu_limit_millicores),
            memory_limit_mb: requested.memory_limit_mb.or(self.default_memory_limit_mb),
            pids_limit: requested.pids_limit.or(self.default_pids_limit),
        }
    }

    pub fn with_override(mut self, cfg: &CloudProviderConfig) -> Self {
        self.cloud_compute_enabled = cfg.cloud_compute_enabled;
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
    let base = Capabilities::from_env();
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

/// Loads persisted Cloud Provider settings from Postgres (if configured via
/// `/admin/cloud`). Returns `Ok(None)` when the server is using env defaults.
pub async fn load_db_config(db: &PgPool) -> Result<Option<CloudProviderConfig>> {
    let row = sqlx::query!(
        r#"
        SELECT cloud_compute_enabled, cloud_provider, availability_zone,
               strict_isolation, require_strict_compute_nodes, container_runtime,
               default_cpu_limit_millicores, default_memory_limit_mb,
               default_pids_limit, updated_at
          FROM cloud_provider_config
         WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(|r| CloudProviderConfig {
        cloud_compute_enabled: r.cloud_compute_enabled,
        cloud_provider: r.cloud_provider,
        availability_zone: r.availability_zone,
        strict_isolation: r.strict_isolation,
        require_strict_compute_nodes: r.require_strict_compute_nodes,
        container_runtime: r.container_runtime,
        default_cpu_limit_millicores: r.default_cpu_limit_millicores,
        default_memory_limit_mb: r.default_memory_limit_mb,
        default_pids_limit: r.default_pids_limit,
        updated_at: Some(r.updated_at),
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

    let updated_at: DateTime<Utc> = sqlx::query_scalar!(
        r#"
        INSERT INTO cloud_provider_config (
            id, cloud_compute_enabled, cloud_provider, availability_zone,
            strict_isolation, require_strict_compute_nodes, container_runtime,
            default_cpu_limit_millicores, default_memory_limit_mb,
            default_pids_limit, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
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
}
