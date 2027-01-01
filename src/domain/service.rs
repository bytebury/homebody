use crate::domain::plugin::{Plugin, is_newer_version};
use crate::domain::value_objects::orchestrator::{
    AutoUpgradePolicy, ServiceSourceKind, ServiceStatus,
};
use crate::domain::value_objects::slug::Slug;
use crate::infra::encryption;
use crate::prelude::*;
use std::collections::BTreeMap;

pub const MAX_SERVICE_REPLICAS: i32 = 8;
pub const MIN_CPU_MILLICORES: i32 = 100;
pub const MAX_CPU_MILLICORES: i32 = 32_000;
pub const MIN_MEMORY_LIMIT_MB: i32 = 64;
pub const MAX_MEMORY_LIMIT_MB: i32 = 131_072;
pub const MIN_PIDS_LIMIT: i32 = 32;
pub const MAX_PIDS_LIMIT: i32 = 65_536;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceLimits {
    pub cpu_limit_millicores: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub pids_limit: Option<i32>,
}

impl ServiceLimits {
    pub fn validate(&self) -> Result<()> {
        if let Some(cpu) = self.cpu_limit_millicores
            && !(MIN_CPU_MILLICORES..=MAX_CPU_MILLICORES).contains(&cpu)
        {
            return Err(AppError::BadRequest(format!(
                "CPU limit must be between {:.1} and {} vCPUs (or blank for unlimited).",
                MIN_CPU_MILLICORES as f64 / 1000.0,
                MAX_CPU_MILLICORES / 1000
            )));
        }
        if let Some(mem) = self.memory_limit_mb
            && !(MIN_MEMORY_LIMIT_MB..=MAX_MEMORY_LIMIT_MB).contains(&mem)
        {
            return Err(AppError::BadRequest(format!(
                "Memory limit must be between {MIN_MEMORY_LIMIT_MB} MiB and {MAX_MEMORY_LIMIT_MB} MiB (or blank for unlimited)."
            )));
        }
        if let Some(pids) = self.pids_limit
            && !(MIN_PIDS_LIMIT..=MAX_PIDS_LIMIT).contains(&pids)
        {
            return Err(AppError::BadRequest(format!(
                "PIDs limit must be between {MIN_PIDS_LIMIT} and {MAX_PIDS_LIMIT} (or blank for unlimited)."
            )));
        }
        Ok(())
    }

    pub fn parse_inputs(cpu_cores: &str, memory_mb: &str, pids_limit: &str) -> Result<Self> {
        let cpu_raw = cpu_cores.trim();
        let cpu_limit_millicores = if cpu_raw.is_empty() {
            None
        } else {
            let v: f64 = cpu_raw.parse().map_err(|_| {
                AppError::BadRequest(
                    "CPU limit must be a number of vCPUs (e.g. 0.5 or 2).".to_string(),
                )
            })?;
            if !v.is_finite() || v < 0.0 {
                return Err(AppError::BadRequest(
                    "CPU limit must be a positive number of vCPUs.".to_string(),
                ));
            }
            if v == 0.0 {
                None
            } else {
                Some((v * 1000.0).round() as i32)
            }
        };

        let mem_raw = memory_mb.trim();
        let memory_limit_mb = if mem_raw.is_empty() {
            None
        } else {
            let v: i32 = mem_raw.parse().map_err(|_| {
                AppError::BadRequest(
                    "Memory limit must be a whole number of MiB (e.g. 512 or 2048).".to_string(),
                )
            })?;
            if v == 0 { None } else { Some(v) }
        };

        let pids_raw = pids_limit.trim();
        let pids_limit = if pids_raw.is_empty() {
            None
        } else {
            let v: i32 = pids_raw.parse().map_err(|_| {
                AppError::BadRequest("PIDs limit must be a whole number (e.g. 256).".to_string())
            })?;
            if v == 0 { None } else { Some(v) }
        };

        let limits = Self {
            cpu_limit_millicores,
            memory_limit_mb,
            pids_limit,
        };
        limits.validate()?;
        Ok(limits)
    }
}

/// Lightweight projection for the 60-second background usage meter (skips
/// decrypting `env_vars_encrypted`).
#[derive(Debug, Clone)]
pub struct ServiceMeteringTarget {
    pub service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub owner_user_id: PrimaryKey,
    pub team_id: Option<PrimaryKey>,
    pub service_name: String,
    pub runtime_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Service {
    pub id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub plugin_id: Option<PrimaryKey>,
    pub plugin_version: String,
    pub auto_upgrade: AutoUpgradePolicy,
    pub name: String,
    pub slug: Slug,
    pub source_kind: ServiceSourceKind,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub local_url: String,
    pub replicas: i32,
    pub status: ServiceStatus,
    pub runtime_id: String,
    pub env_vars: BTreeMap<String, String>,
    pub plugin_config_json: String,
    pub canvas_x: i32,
    pub canvas_y: i32,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub scheduled_delete_at: Option<DateTime<Utc>>,
    pub serverless: bool,
    pub idle_timeout_minutes: i32,
    pub build_only: bool,
    pub cpu_limit_millicores: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub pids_limit: Option<i32>,
    pub build_compute_type: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Lightweight per-project service projection for MCP `get_project` without
/// decrypting `env_vars_encrypted`.
#[derive(Debug, Clone)]
pub struct ServiceMcpSummary {
    pub id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub name: String,
    pub slug: Slug,
    pub status: ServiceStatus,
    pub image: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub serverless: bool,
    pub build_only: bool,
}

impl ServiceMcpSummary {
    pub fn internal_hostname(&self) -> String {
        format!("{}.homebody.internal", self.slug.as_str())
    }
}

struct ServiceRow {
    id: PrimaryKey,
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    plugin_id: Option<PrimaryKey>,
    plugin_version: String,
    auto_upgrade: AutoUpgradePolicy,
    name: String,
    slug: Slug,
    source_kind: ServiceSourceKind,
    image: String,
    git_repo: String,
    git_branch: String,
    start_command: String,
    internal_port: i32,
    public_domain: String,
    local_url: String,
    replicas: i32,
    status: ServiceStatus,
    runtime_id: String,
    env_vars_encrypted: String,
    plugin_config_json: String,
    canvas_x: i32,
    canvas_y: i32,
    last_deployed_at: Option<DateTime<Utc>>,
    scheduled_delete_at: Option<DateTime<Utc>>,
    serverless: bool,
    idle_timeout_minutes: i32,
    build_only: bool,
    cpu_limit_millicores: Option<i32>,
    memory_limit_mb: Option<i32>,
    pids_limit: Option<i32>,
    build_compute_type: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ServiceRow {
    fn decrypt(self) -> Result<Service> {
        let env_vars: BTreeMap<String, String> = if self.env_vars_encrypted.is_empty() {
            BTreeMap::new()
        } else {
            let plain = encryption::decrypt(&self.env_vars_encrypted)?;
            serde_json::from_str(&plain).unwrap_or_default()
        };
        Ok(Service {
            id: self.id,
            project_id: self.project_id,
            environment_id: self.environment_id,
            plugin_id: self.plugin_id,
            plugin_version: self.plugin_version,
            auto_upgrade: self.auto_upgrade,
            name: self.name,
            slug: self.slug,
            source_kind: self.source_kind,
            image: self.image,
            git_repo: self.git_repo,
            git_branch: self.git_branch,
            start_command: self.start_command,
            internal_port: self.internal_port,
            public_domain: self.public_domain,
            local_url: self.local_url,
            replicas: self.replicas,
            status: self.status,
            runtime_id: self.runtime_id,
            env_vars,
            plugin_config_json: self.plugin_config_json,
            canvas_x: self.canvas_x,
            canvas_y: self.canvas_y,
            last_deployed_at: self.last_deployed_at,
            scheduled_delete_at: self.scheduled_delete_at,
            serverless: self.serverless,
            idle_timeout_minutes: self.idle_timeout_minutes,
            build_only: self.build_only,
            cpu_limit_millicores: self.cpu_limit_millicores,
            memory_limit_mb: self.memory_limit_mb,
            pids_limit: self.pids_limit,
            build_compute_type: self.build_compute_type,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateService {
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub plugin_id: Option<PrimaryKey>,
    pub plugin_version: String,
    pub auto_upgrade: AutoUpgradePolicy,
    pub name: String,
    pub slug: Slug,
    pub source_kind: ServiceSourceKind,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub env_vars: BTreeMap<String, String>,
    pub plugin_config_json: String,
}

#[derive(Debug, Clone)]
pub struct PluginUpdateNotice {
    pub plugin_slug: String,
    pub plugin_name: String,
    pub current_version: String,
    pub latest_version: String,
    pub current_image: String,
    pub latest_image: String,
    pub is_security_update: bool,
    pub security_advisory: String,
}

#[derive(Debug, Clone)]
pub struct ServiceRuntimeSummary {
    pub id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub status: ServiceStatus,
    pub runtime_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDomain {
    pub id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub hostname: String,
    pub url: String,
    pub provider: String,
    pub zone_id: String,
    pub verification_status: String,
    pub verification_token: String,
    pub cf_custom_hostname_id: String,
    pub ownership_txt_name: String,
    pub ownership_txt_value: String,
    pub ssl_status: String,
    pub last_error: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl ServiceDomain {
    pub fn is_custom(&self) -> bool {
        matches!(
            self.provider.as_str(),
            "cloudflare" | "manual" | "fleet_custom" | "connect_custom"
        )
    }

    pub fn is_cloud_managed_custom(&self) -> bool {
        matches!(self.provider.as_str(), "fleet_custom" | "connect_custom")
    }

    pub fn is_verified(&self) -> bool {
        self.verification_status == "active"
    }

    pub fn is_routing_active(&self) -> bool {
        matches!(
            self.verification_status.as_str(),
            "verifying_ssl" | "active"
        )
    }

    pub fn is_pending(&self) -> bool {
        self.verification_status == "pending"
    }

    pub fn is_verifying_ssl(&self) -> bool {
        self.verification_status == "verifying_ssl"
    }

    pub fn is_catch_all(&self) -> bool {
        self.hostname == "*"
    }

    pub fn is_wildcard(&self) -> bool {
        self.hostname == "*" || self.hostname.starts_with("*.")
    }

    pub fn needs_setup_instructions(&self) -> bool {
        matches!(
            self.provider.as_str(),
            "fleet_custom" | "connect_custom" | "manual"
        ) && !self.is_verified()
    }

    pub fn verification_txt_host(&self) -> String {
        if !self.ownership_txt_name.trim().is_empty() {
            self.ownership_txt_name.clone()
        } else {
            format!(
                "_homebody-verify.{}",
                self.hostname.trim_start_matches("*.")
            )
        }
    }

    pub fn verification_txt_value(&self) -> String {
        if !self.ownership_txt_value.trim().is_empty() {
            self.ownership_txt_value.clone()
        } else if !self.verification_token.trim().is_empty() {
            format!("hb-verify={}", self.verification_token)
        } else {
            String::new()
        }
    }

    pub fn status_label(&self) -> &'static str {
        if self.provider == "manual" && self.is_catch_all() {
            return "Catch-All Active";
        }
        match (self.provider.as_str(), self.verification_status.as_str()) {
            ("manual", "pending") => "Setup Required",
            ("manual", "active") => "Verified HTTPS",
            (_, "pending") => "Pending DNS",
            (_, "verifying_ssl") => "Issuing SSL",
            _ => "Active HTTPS",
        }
    }

    pub fn status_badge_class(&self) -> &'static str {
        if self.provider == "manual" && self.is_catch_all() {
            return "badge-success";
        }
        match self.verification_status.as_str() {
            "active" => "badge-success",
            "verifying_ssl" => "badge-info",
            _ => "badge-warning",
        }
    }

    pub fn provider_badge(&self) -> &'static str {
        match self.provider.as_str() {
            "cloudflare" => "Cloudflare Tunnel",
            "manual" => "BYO Proxy",
            "fleet_custom" => "Custom Domain",
            "connect_custom" => "Custom Domain (Connect)",
            "fleet_named" => "Custom Subdomain",
            "fleet" => "Homebody Cloud",
            _ => "Homebody Connect",
        }
    }
}

pub struct PendingDomainInput<'a> {
    pub hostname: &'a str,
    pub url: &'a str,
    pub provider: &'a str,
    pub zone_id: &'a str,
    pub verification_token: &'a str,
    pub ownership_txt_name: &'a str,
    pub ownership_txt_value: &'a str,
    pub last_error: &'a str,
}

pub struct DomainVerificationUpdate<'a> {
    pub verification_status: &'a str,
    pub zone_id: Option<&'a str>,
    pub cf_custom_hostname_id: Option<&'a str>,
    pub ownership_txt_name: Option<&'a str>,
    pub ownership_txt_value: Option<&'a str>,
    pub ssl_status: &'a str,
    pub last_error: &'a str,
}

impl Service {
    pub fn internal_hostname(&self) -> String {
        format!("{}.homebody.internal", self.slug)
    }

    /// Best clickable URL for opening this service: custom HTTPS domain if
    /// published, otherwise the local loopback preview URL (`http://127.0.0.1:<port>`).
    pub fn primary_url(&self) -> &str {
        if !self.public_domain.is_empty() {
            &self.public_domain
        } else {
            &self.local_url
        }
    }

    pub fn is_custom_domain(&self) -> bool {
        self.public_domain.starts_with("https://")
    }

    pub fn is_scheduled_for_deletion(&self) -> bool {
        self.scheduled_delete_at.is_some()
    }

    pub fn supports_serverless(&self) -> bool {
        !self.is_native_builtin_plugin() && !self.build_only
    }

    /// True if this service can run in build-only (one-shot / Cron job) mode,
    /// where deploying builds/pulls the image without starting a long-running
    /// container or waiting on an HTTP port readiness check.
    pub fn supports_build_only(&self) -> bool {
        !self.is_native_builtin_plugin() && self.source_kind != ServiceSourceKind::Plugin
    }

    /// True if this service runs in Docker and supports container CPU, memory,
    /// and PIDs caps.
    pub fn supports_resource_limits(&self) -> bool {
        !self.is_native_builtin_plugin()
    }

    pub fn has_resource_limits(&self) -> bool {
        self.cpu_limit_millicores.is_some()
            || self.memory_limit_mb.is_some()
            || self.pids_limit.is_some()
    }

    pub fn resource_limits(&self) -> ServiceLimits {
        ServiceLimits {
            cpu_limit_millicores: self.cpu_limit_millicores,
            memory_limit_mb: self.memory_limit_mb,
            pids_limit: self.pids_limit,
        }
    }

    pub fn cpu_limit_input_value(&self) -> String {
        match self.cpu_limit_millicores {
            Some(m) if m % 1000 == 0 => (m / 1000).to_string(),
            Some(m) => {
                let s = format!("{:.2}", m as f64 / 1000.0);
                s.trim_end_matches('0').trim_end_matches('.').to_string()
            }
            None => String::new(),
        }
    }

    pub fn memory_limit_input_value(&self) -> String {
        self.memory_limit_mb
            .map(|mb| mb.to_string())
            .unwrap_or_default()
    }

    pub fn pids_limit_input_value(&self) -> String {
        self.pids_limit.map(|p| p.to_string()).unwrap_or_default()
    }

    pub fn resource_limits_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.cpu_limit_millicores.is_some() {
            parts.push(format!("{} vCPU", self.cpu_limit_input_value()));
        }
        if let Some(mb) = self.memory_limit_mb {
            if mb >= 1024 && mb % 1024 == 0 {
                parts.push(format!("{} GiB RAM", mb / 1024));
            } else {
                parts.push(format!("{mb} MiB RAM"));
            }
        }
        if let Some(pids) = self.pids_limit {
            parts.push(format!("{pids} PIDs"));
        }
        if parts.is_empty() {
            "Unlimited".to_string()
        } else {
            parts.join(" · ")
        }
    }

    /// True when a build-only job service has a built image ready for Cron or
    /// one-shot execution.
    pub fn is_build_only_ready(&self) -> bool {
        self.build_only && self.status == ServiceStatus::Stopped && self.last_deployed_at.is_some()
    }

    pub fn display_status_label(&self) -> &'static str {
        if self.is_build_only_ready() {
            "ready"
        } else {
            self.status.as_str()
        }
    }

    pub fn display_status_badge_class(&self) -> &'static str {
        if self.is_build_only_ready() {
            "badge-success"
        } else {
            self.status.badge_class()
        }
    }

    pub fn display_led_class(&self) -> &'static str {
        if self.is_build_only_ready() {
            "led-running"
        } else {
            match self.status {
                ServiceStatus::Running => "led-running",
                ServiceStatus::Sleeping => "led-sleeping",
                ServiceStatus::Building => "led-building",
                ServiceStatus::Deploying => "led-deploying",
                ServiceStatus::Failed => "led-failed",
                ServiceStatus::Stopped => "led-stopped",
            }
        }
    }

    pub fn is_sleeping(&self) -> bool {
        self.status == ServiceStatus::Sleeping
    }

    pub fn idle_timeout_label(&self) -> String {
        let mins = self.idle_timeout_minutes.clamp(1, 1440);
        if mins >= 60 && mins % 60 == 0 {
            let hrs = mins / 60;
            if hrs == 1 {
                "1 hour".to_string()
            } else {
                format!("{hrs} hours")
            }
        } else {
            format!("{mins} min")
        }
    }

    pub fn scheduled_delete_iso(&self) -> String {
        self.scheduled_delete_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_default()
    }

    pub fn deletion_countdown_label(&self) -> String {
        let Some(due_at) = self.scheduled_delete_at else {
            return String::new();
        };
        format_deletion_countdown(due_at, Utc::now())
    }

    pub fn is_telemetry_plugin(&self) -> bool {
        self.runtime_id == "builtin:telemetry"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("telemetry"))
    }

    pub fn is_builds_plugin(&self) -> bool {
        self.runtime_id == "builtin:builds"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("homebody-builds"))
    }

    pub fn is_backups_plugin(&self) -> bool {
        self.runtime_id == "builtin:backups"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("homebody-backups"))
    }

    pub fn is_status_page_plugin(&self) -> bool {
        self.runtime_id == "builtin:status-page"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("status-page"))
    }

    pub fn is_load_balancer_plugin(&self) -> bool {
        self.runtime_id == "builtin:load-balancer"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("load-balancer"))
    }

    pub fn is_cron_plugin(&self) -> bool {
        self.runtime_id == "builtin:cron"
            || self.image.contains("crazymax/yacron")
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && (self.slug.as_str().contains("cron-runner")
                    || self.slug.as_str().contains("cron-scheduler")))
    }

    pub fn is_worm_audit_plugin(&self) -> bool {
        self.runtime_id == "builtin:worm-audit"
            || (self.source_kind == ServiceSourceKind::Plugin
                && self.image.trim().is_empty()
                && self.slug.as_str().contains("worm-audit"))
    }

    pub fn is_native_builtin_plugin(&self) -> bool {
        self.is_telemetry_plugin()
            || self.is_builds_plugin()
            || self.is_backups_plugin()
            || self.is_status_page_plugin()
            || self.is_load_balancer_plugin()
            || self.is_cron_plugin()
            || self.is_worm_audit_plugin()
    }

    pub fn is_database_service(&self) -> bool {
        !self.is_native_builtin_plugin()
            && crate::infra::db_viewer::DatabaseKind::detect(self).is_some()
    }

    /// True if this service is a stateless application service that can be
    /// horizontally scaled to multiple replicas (excludes databases and plugins).
    pub fn supports_replicas(&self) -> bool {
        !self.is_native_builtin_plugin()
            && !self.is_database_service()
            && !self.build_only
            && self.source_kind != ServiceSourceKind::Plugin
    }

    pub fn effective_replicas(&self) -> i32 {
        if self.supports_replicas() {
            self.replicas.clamp(1, MAX_SERVICE_REPLICAS)
        } else {
            1
        }
    }

    /// True if this service is an application service eligible for Status Page
    /// HTTP uptime monitoring (excludes databases and plugin infrastructure).
    pub fn is_status_page_eligible(&self) -> bool {
        !self.is_native_builtin_plugin()
            && !self.is_database_service()
            && !self.build_only
            && self.source_kind != ServiceSourceKind::Plugin
    }

    /// Returns the list of sibling service IDs explicitly attached to this
    /// Telemetry, Homebody Builds, Homebody Backups, Status Page, or Load Balancer plugin.
    pub fn telemetry_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn builds_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn backups_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn status_page_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn load_balancer_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn worm_audit_attached_ids(&self) -> Vec<PrimaryKey> {
        self.attached_service_ids()
    }

    pub fn attached_service_ids(&self) -> Vec<PrimaryKey> {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&self.plugin_config_json) else {
            return Vec::new();
        };
        let Some(arr) = val.get("attached_service_ids").and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        let mut ids: Vec<PrimaryKey> = arr
            .iter()
            .filter_map(|v| v.as_i64())
            .filter_map(|n| PrimaryKey::try_from(n).ok())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    pub fn encode_telemetry_attached_ids(ids: &[PrimaryKey]) -> String {
        Self::encode_attached_service_ids(ids)
    }

    pub fn encode_builds_attached_ids(ids: &[PrimaryKey]) -> String {
        Self::encode_attached_service_ids(ids)
    }

    pub fn encode_backups_attached_ids(ids: &[PrimaryKey]) -> String {
        Self::encode_attached_service_ids(ids)
    }

    pub fn encode_status_page_attached_ids(ids: &[PrimaryKey]) -> String {
        Self::encode_attached_service_ids(ids)
    }

    pub fn encode_worm_audit_attached_ids(ids: &[PrimaryKey]) -> String {
        Self::encode_attached_service_ids(ids)
    }

    pub fn encode_attached_service_ids(ids: &[PrimaryKey]) -> String {
        let mut clean: Vec<PrimaryKey> = ids.to_vec();
        clean.sort_unstable();
        clean.dedup();
        serde_json::json!({ "attached_service_ids": clean }).to_string()
    }

    /// Infers a known project/plugin logo slug (for `logos::plugin_logo`) from
    /// this service's image or slug so service cards are recognizable at a glance.
    /// Returns `""` when no built-in project logo applies.
    pub fn logo_slug(&self) -> &'static str {
        let img = self.image.to_ascii_lowercase();
        let slug = self.slug.as_str();
        if img.contains("postgres") || slug.contains("postgres") {
            "postgres"
        } else if img.contains("litestream") || img.contains("sqlite") || slug.contains("sqlite") {
            "sqlite"
        } else if img.contains("redis") || slug.contains("redis") {
            "redis"
        } else if img.contains("caddy") || slug.contains("caddy") {
            "caddy-proxy"
        } else if img.contains("minio") || slug.contains("minio") {
            "minio"
        } else if img.starts_with("registry:") || img == "registry" || slug.contains("oci-registry")
        {
            "oci-registry"
        } else if img.contains("yacron") || slug.contains("cron") {
            "cron-runner"
        } else if img.contains("tailscale") || slug.contains("tailscale") {
            "tailscale"
        } else if img.contains("wg-easy") || img.contains("wireguard") || slug.contains("wireguard")
        {
            "wireguard"
        } else if img.contains("cloudflared") || slug.contains("cloudflare") {
            "cloudflare-tunnel"
        } else if slug.contains("telemetry") || self.runtime_id == "builtin:telemetry" {
            "telemetry"
        } else if slug.contains("homebody-builds") || self.runtime_id == "builtin:builds" {
            "homebody-builds"
        } else if slug.contains("homebody-backups") || self.runtime_id == "builtin:backups" {
            "homebody-backups"
        } else if slug.contains("status-page") || self.runtime_id == "builtin:status-page" {
            "status-page"
        } else if slug.contains("load-balancer") || self.runtime_id == "builtin:load-balancer" {
            "load-balancer"
        } else if slug.contains("cron-runner")
            || slug.contains("cron-scheduler")
            || self.runtime_id == "builtin:cron"
        {
            "cron-runner"
        } else if slug.contains("worm-audit") || self.runtime_id == "builtin:worm-audit" {
            "worm-audit"
        } else {
            ""
        }
    }

    pub fn source_summary(&self) -> String {
        match self.source_kind {
            ServiceSourceKind::Image => self.image.clone(),
            ServiceSourceKind::Git => format!("{}@{}", self.git_repo, self.git_branch),
            ServiceSourceKind::Plugin => {
                if self.image.is_empty() {
                    "plugin-hook".to_string()
                } else {
                    self.image.clone()
                }
            }
        }
    }

    pub fn env_vars_text(&self) -> String {
        self.env_vars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Strips matching outer `.env`-style single or double quotes from an env
    /// var value (`"TOKEN"` / `'TOKEN'` -> `TOKEN`) without corrupting JSON
    /// objects or multi-token quoted flags like `"--foo" "--bar"`.
    pub fn unquote_env_value(raw: &str) -> String {
        let v = raw.trim();
        if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
            let inner = &v[1..v.len() - 1];
            if !inner.contains('\'') {
                return inner.to_string();
            }
        }
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            let inner = &v[1..v.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            let mut valid_single_quoted = true;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => {
                            // Trailing backslash escaped the closing quote itself.
                            valid_single_quoted = false;
                            break;
                        }
                    }
                } else if c == '"' {
                    valid_single_quoted = false;
                    break;
                } else {
                    out.push(c);
                }
            }
            if valid_single_quoted {
                return out;
            }
        }
        v.to_string()
    }

    pub fn parse_env_text(raw: &str) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let effective = trimmed
                .strip_prefix("export ")
                .map(str::trim_start)
                .unwrap_or(trimmed);
            let Some((k, v)) = effective.split_once('=') else {
                return Err(AppError::BadRequest(format!(
                    "Invalid env line '{trimmed}': expected KEY=VALUE."
                )));
            };
            let key = k.trim();
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(AppError::BadRequest(format!(
                    "Invalid env var name '{key}': use letters, digits, and underscores."
                )));
            }
            map.insert(key.to_string(), Self::unquote_env_value(v));
        }
        Ok(map)
    }

    /// Returns an update notice if this plugin-backed service is behind its
    /// catalog plugin (newer version or updated container image).
    pub fn update_notice(&self, plugin: &Plugin) -> Option<PluginUpdateNotice> {
        if self.plugin_id != Some(plugin.id) || !plugin.enabled {
            return None;
        }
        let latest_image = plugin.runtime_image();
        let normalized_latest_image = if latest_image == "hooks-only" {
            String::new()
        } else {
            latest_image
        };

        let version_is_newer = !self.plugin_version.trim().is_empty()
            && is_newer_version(&plugin.version, &self.plugin_version);
        let service_is_ahead = !self.plugin_version.trim().is_empty()
            && is_newer_version(&self.plugin_version, &plugin.version);
        let image_differs = !normalized_latest_image.is_empty()
            && !self.image.is_empty()
            && self.image != normalized_latest_image
            && !service_is_ahead;

        if !version_is_newer && !image_differs {
            return None;
        }

        Some(PluginUpdateNotice {
            plugin_slug: plugin.slug.to_string(),
            plugin_name: plugin.name.clone(),
            current_version: if self.plugin_version.is_empty() {
                "installed".to_string()
            } else {
                self.plugin_version.clone()
            },
            latest_version: plugin.version.clone(),
            current_image: self.image.clone(),
            latest_image: normalized_latest_image,
            is_security_update: plugin.is_security_update,
            security_advisory: plugin.security_advisory.clone(),
        })
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn list_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE environment_id = $1
               AND scheduled_delete_at IS NULL
             ORDER BY created_at ASC, id ASC
            "#,
            environment_id
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    /// Lightweight per-project service projection for MCP `get_project` that
    /// avoids N+1 environment queries and skips `env_vars_encrypted` decryption.
    pub async fn list_mcp_summaries_for_project<'e, E>(
        exec: E,
        project_id: PrimaryKey,
    ) -> Result<Vec<ServiceMcpSummary>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceMcpSummary,
            r#"
            SELECT id, environment_id, name, slug as "slug: Slug",
                   status as "status: ServiceStatus",
                   image, internal_port, public_domain, serverless, build_only
              FROM services
             WHERE project_id = $1
               AND scheduled_delete_at IS NULL
             ORDER BY created_at ASC, id ASC
            "#,
            project_id
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    /// Lists `(exportable_names, skipped_local_names)` for the "Save as Template"
    /// preview modal without decrypting `env_vars_encrypted`.
    pub async fn exportable_preview_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<(Vec<String>, Vec<String>)>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query!(
            r#"
            SELECT name, plugin_id,
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, runtime_id
              FROM services
             WHERE environment_id = $1
               AND scheduled_delete_at IS NULL
             ORDER BY created_at ASC, id ASC
            "#,
            environment_id
        )
        .fetch_all(exec)
        .await?;
        let mut exportable = Vec::new();
        let mut skipped = Vec::new();
        for r in rows {
            let is_native = r.runtime_id.starts_with("builtin:");
            let can_export = r.plugin_id.is_some()
                || is_native
                || (r.source_kind == ServiceSourceKind::Git && r.git_repo.starts_with("https://"))
                || (r.source_kind != ServiceSourceKind::Git && !r.image.trim().is_empty());
            if can_export {
                exportable.push(r.name);
            } else {
                skipped.push(r.name);
            }
        }
        Ok((exportable, skipped))
    }

    /// Lists every service in `environment_id`, including ones currently in the
    /// 7-day Scheduled for Deletion grace period. Used when tearing down an
    /// entire project or environment so no containers are ever orphaned.
    pub async fn list_all_for_environment_including_scheduled<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE environment_id = $1
             ORDER BY created_at ASC, id ASC
            "#,
            environment_id
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    /// Lists services in `environment_id` that are currently scheduled for
    /// deletion (still running during their 7-day grace period).
    pub async fn list_scheduled_for_deletion<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE environment_id = $1
               AND scheduled_delete_at IS NOT NULL
             ORDER BY scheduled_delete_at ASC, id ASC
            "#,
            environment_id
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    /// Lists all services across every project whose 7-day deletion grace
    /// period has elapsed and are ready for permanent teardown.
    pub async fn list_due_for_deletion<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE scheduled_delete_at IS NOT NULL
               AND scheduled_delete_at <= NOW()
             ORDER BY scheduled_delete_at ASC, id ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    /// Marks `id` for permanent deletion 7 days from now while leaving its
    /// container and routes running. Idempotent if already scheduled.
    pub async fn schedule_deletion<'e, E>(exec: E, id: PrimaryKey) -> Result<DateTime<Utc>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let due_at = sqlx::query_scalar!(
            r#"
            UPDATE services
               SET scheduled_delete_at = COALESCE(scheduled_delete_at, NOW() + INTERVAL '7 days')
             WHERE id = $1
            RETURNING scheduled_delete_at as "scheduled_delete_at!"
            "#,
            id
        )
        .fetch_one(exec)
        .await?;
        Ok(due_at)
    }

    pub async fn update_serverless<'e, E>(
        exec: E,
        id: PrimaryKey,
        serverless: bool,
        idle_timeout_minutes: i32,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let clamped = idle_timeout_minutes.clamp(1, 1440);
        // Scale-to-zero operates on a single container; reset replicas to 1 when enabling.
        sqlx::query!(
            r#"
            UPDATE services
               SET serverless = $2,
                   idle_timeout_minutes = $3,
                   replicas = CASE WHEN $2 THEN 1 ELSE replicas END
             WHERE id = $1
            "#,
            id,
            serverless,
            clamped,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_build_only<'e, E>(exec: E, id: PrimaryKey, build_only: bool) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        // Build-only job services do not run containers, so disable scale-to-zero
        // and reset replicas to 1 when enabling build-only mode.
        sqlx::query!(
            r#"
            UPDATE services
               SET build_only = $2,
                   serverless = CASE WHEN $2 THEN FALSE ELSE serverless END,
                   replicas = CASE WHEN $2 THEN 1 ELSE replicas END
             WHERE id = $1
            "#,
            id,
            build_only,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_resource_limits<'e, E>(
        exec: E,
        id: PrimaryKey,
        limits: ServiceLimits,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        limits.validate()?;
        sqlx::query!(
            r#"
            UPDATE services
               SET cpu_limit_millicores = $2,
                   memory_limit_mb = $3,
                   pids_limit = $4
             WHERE id = $1
            "#,
            id,
            limits.cpu_limit_millicores,
            limits.memory_limit_mb,
            limits.pids_limit,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_build_compute_type<'e, E>(
        exec: E,
        id: PrimaryKey,
        compute_type: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            r#"
            UPDATE services
               SET build_compute_type = $2,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            id,
            compute_type,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Lists all running Docker container services with project ownership for
    /// the periodic usage meter in a single query without decrypting env vars.
    pub async fn list_running_for_metering<'e, E>(exec: E) -> Result<Vec<ServiceMeteringTarget>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceMeteringTarget,
            r#"
            SELECT s.id AS service_id,
                   s.project_id,
                   s.environment_id,
                   p.user_id AS owner_user_id,
                   p.team_id,
                   s.name AS service_name,
                   s.runtime_id
              FROM services s
              JOIN projects p ON p.id = s.project_id
             WHERE s.status = 'running'
               AND s.build_only = FALSE
               AND s.scheduled_delete_at IS NULL
               AND s.runtime_id <> ''
               AND s.runtime_id NOT LIKE 'builtin:%'
             ORDER BY s.id ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn update_replicas<'e, E>(exec: E, id: PrimaryKey, replicas: i32) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let clamped = replicas.clamp(1, MAX_SERVICE_REPLICAS);
        // Multi-replica pools stay always-on (disables scale-to-zero automatically).
        sqlx::query!(
            r#"
            UPDATE services
               SET replicas = $2,
                   serverless = CASE WHEN $2 > 1 THEN FALSE ELSE serverless END
             WHERE id = $1
            "#,
            id,
            clamped,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Cancels a pending scheduled deletion so the service moves straight back
    /// onto the active project canvas with zero downtime.
    pub async fn cancel_deletion<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET scheduled_delete_at = NULL WHERE id = $1",
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn list_plugin_services<'e, E>(exec: E) -> Result<Vec<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT id, project_id, environment_id, plugin_id,
                   plugin_version,
                   auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   name, slug as "slug: Slug",
                   source_kind as "source_kind: ServiceSourceKind",
                   image, git_repo, git_branch, start_command,
                   internal_port, public_domain, local_url, replicas,
                   status as "status: ServiceStatus",
                   runtime_id, env_vars_encrypted, plugin_config_json,
                   canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                   serverless, idle_timeout_minutes, build_only,
                   cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                   created_at, updated_at
              FROM services
             WHERE plugin_id IS NOT NULL
               AND scheduled_delete_at IS NULL
             ORDER BY id ASC
            "#
        )
        .fetch_all(exec)
        .await?;
        rows.into_iter().map(ServiceRow::decrypt).collect()
    }

    /// Finds the active (`running`) `telemetry` plugin service in `environment_id`,
    /// if installed and running.
    pub async fn find_active_telemetry_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'telemetry'
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// Finds any `telemetry` plugin service in `environment_id` (running or stopped).
    pub async fn find_telemetry_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'telemetry'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// True if `service_id` is explicitly attached to an active (`running`)
    /// Telemetry plugin in `environment_id`.
    pub async fn is_service_telemetry_attached<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
        service_id: PrimaryKey,
    ) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let Some(tel) = Self::find_active_telemetry_for_environment(exec, environment_id).await?
        else {
            return Ok(false);
        };
        Ok(tel.telemetry_attached_ids().contains(&service_id))
    }

    /// Finds the active (`running`) `homebody-builds` plugin service in `environment_id`.
    pub async fn find_active_builds_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'homebody-builds'
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// Finds any `homebody-builds` plugin service in `environment_id` (running or stopped).
    pub async fn find_builds_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'homebody-builds'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// Sets whether a service explicitly offloads Docker builds off-box via
    /// Homebody Builds (stored directly on the service without requiring a
    /// separate canvas plugin).
    pub async fn set_offload_builds<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        enabled: bool,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET offload_builds = $2, updated_at = NOW() WHERE id = $1",
            service_id,
            enabled
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// True if `service_id` has off-box Homebody Builds enabled (either directly
    /// via `services.offload_builds` or via a legacy `builtin:builds` plugin in
    /// `environment_id`).
    pub async fn is_service_builds_attached(
        db: &sqlx::PgPool,
        environment_id: PrimaryKey,
        service_id: PrimaryKey,
    ) -> Result<bool> {
        let direct = sqlx::query_scalar!(
            "SELECT offload_builds FROM services WHERE id = $1",
            service_id
        )
        .fetch_optional(db)
        .await?
        .unwrap_or(false);
        if direct {
            return Ok(true);
        }
        let Some(builds) = Self::find_active_builds_for_environment(db, environment_id).await?
        else {
            return Ok(false);
        };
        Ok(builds.builds_attached_ids().contains(&service_id))
    }

    /// Finds the active (`running`) `homebody-backups` plugin service in `environment_id`.
    pub async fn find_active_backups_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'homebody-backups'
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// Finds any `homebody-backups` plugin service in `environment_id` (running or stopped).
    pub async fn find_backups_for_environment<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.plugin_id,
                   s.plugin_version,
                   s.auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                   s.name, s.slug as "slug: Slug",
                   s.source_kind as "source_kind: ServiceSourceKind",
                   s.image, s.git_repo, s.git_branch, s.start_command,
                   s.internal_port, s.public_domain, s.local_url, s.replicas,
                   s.status as "status: ServiceStatus",
                   s.runtime_id, s.env_vars_encrypted, s.plugin_config_json,
                   s.canvas_x, s.canvas_y, s.last_deployed_at, s.scheduled_delete_at,
                   s.serverless, s.idle_timeout_minutes, s.build_only,
                   s.cpu_limit_millicores, s.memory_limit_mb, s.pids_limit, s.build_compute_type,
                   s.created_at, s.updated_at
              FROM services s
              JOIN plugins p ON p.id = s.plugin_id
             WHERE s.environment_id = $1
               AND p.slug = 'homebody-backups'
               AND s.scheduled_delete_at IS NULL
             ORDER BY s.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(exec)
        .await?;
        row.map(ServiceRow::decrypt).transpose()
    }

    /// True if `service_id` is explicitly attached to an active (`running`)
    /// Homebody Backups plugin in `environment_id`.
    pub async fn is_service_backups_attached<'e, E>(
        exec: E,
        environment_id: PrimaryKey,
        service_id: PrimaryKey,
    ) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let Some(backups) = Self::find_active_backups_for_environment(exec, environment_id).await?
        else {
            return Ok(false);
        };
        Ok(backups.backups_attached_ids().contains(&service_id))
    }

    pub async fn update_plugin_config_json<'e, E>(
        exec: E,
        id: PrimaryKey,
        plugin_config_json: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET plugin_config_json = $1 WHERE id = $2",
            plugin_config_json,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Returns all published services explicitly attached to an active
    /// `telemetry` plugin so the built-in telemetry proxy hydrates on startup.
    pub async fn list_published_for_telemetry_proxy<'e, E>(
        exec: E,
    ) -> Result<Vec<(PrimaryKey, PrimaryKey, PrimaryKey, String, String)>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query!(
            r#"
            SELECT s.id, s.project_id, s.environment_id, s.public_domain, s.local_url,
                   t.plugin_config_json as telemetry_config_json
              FROM services s
              JOIN services t ON t.environment_id = s.environment_id
              JOIN plugins p ON p.id = t.plugin_id
             WHERE s.public_domain LIKE 'https://%'
               AND s.local_url LIKE 'http://127.0.0.1:%'
               AND p.slug = 'telemetry'
               AND t.status = 'running'
               AND s.id <> t.id
            "#
        )
        .fetch_all(exec)
        .await?;

        let mut out = Vec::new();
        for r in rows {
            let attached = serde_json::from_str::<serde_json::Value>(&r.telemetry_config_json)
                .ok()
                .and_then(|v| {
                    v.get("attached_service_ids")
                        .and_then(|a| a.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|n| n.as_i64())
                                .any(|id| id == i64::from(r.id))
                        })
                })
                .unwrap_or(false);
            if attached {
                out.push((
                    r.id,
                    r.project_id,
                    r.environment_id,
                    r.public_domain,
                    r.local_url,
                ));
            }
        }
        Ok(out)
    }

    /// Lightweight summary of all active services across `project_ids` (skips
    /// decrypting env vars so `/projects` usage snapshots stay fast).
    pub async fn list_runtime_summaries_for_projects<'e, E>(
        exec: E,
        project_ids: &[PrimaryKey],
    ) -> Result<Vec<ServiceRuntimeSummary>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if project_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as!(
            ServiceRuntimeSummary,
            r#"
            SELECT id, project_id,
                   status as "status: ServiceStatus",
                   runtime_id
              FROM services
             WHERE project_id = ANY($1)
               AND scheduled_delete_at IS NULL
            "#,
            project_ids
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn create<'e, E>(exec: E, req: &CreateService) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let env_json = serde_json::to_string(&req.env_vars)
            .map_err(|e| AppError::Internal(format!("Failed to serialize env vars: {e}")))?;
        let encrypted_env = encryption::encrypt(&env_json)?;

        let row = sqlx::query_as!(
            ServiceRow,
            r#"
            INSERT INTO services (
                project_id, environment_id, plugin_id,
                plugin_version, auto_upgrade,
                name, slug, source_kind, image, git_repo, git_branch,
                start_command, internal_port, public_domain,
                env_vars_encrypted, plugin_config_json
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            RETURNING id, project_id, environment_id, plugin_id,
                      plugin_version,
                      auto_upgrade as "auto_upgrade: AutoUpgradePolicy",
                      name, slug as "slug: Slug",
                      source_kind as "source_kind: ServiceSourceKind",
                      image, git_repo, git_branch, start_command,
                      internal_port, public_domain, local_url, replicas,
                      status as "status: ServiceStatus",
                      runtime_id, env_vars_encrypted, plugin_config_json,
                      canvas_x, canvas_y, last_deployed_at, scheduled_delete_at,
                      serverless, idle_timeout_minutes, build_only,
                      cpu_limit_millicores, memory_limit_mb, pids_limit, build_compute_type,
                      created_at, updated_at
            "#,
            req.project_id,
            req.environment_id,
            req.plugin_id,
            req.plugin_version,
            req.auto_upgrade.as_str(),
            req.name,
            req.slug.as_str(),
            req.source_kind.as_str(),
            req.image,
            req.git_repo,
            req.git_branch,
            req.start_command,
            req.internal_port,
            req.public_domain,
            encrypted_env,
            req.plugin_config_json,
        )
        .fetch_one(exec)
        .await?;
        row.decrypt()
    }

    pub async fn update_auto_upgrade<'e, E>(
        exec: E,
        id: PrimaryKey,
        policy: AutoUpgradePolicy,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET auto_upgrade = $1 WHERE id = $2",
            policy.as_str(),
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn apply_plugin_upgrade<'e, E>(
        exec: E,
        id: PrimaryKey,
        image: &str,
        start_command: &str,
        internal_port: i32,
        plugin_version: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            r#"
            UPDATE services
               SET image = $1,
                   start_command = $2,
                   internal_port = $3,
                   plugin_version = $4
             WHERE id = $5
            "#,
            image,
            start_command,
            internal_port,
            plugin_version,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_env_vars<'e, E>(
        exec: E,
        id: PrimaryKey,
        env_vars: &BTreeMap<String, String>,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let env_json = serde_json::to_string(env_vars)
            .map_err(|e| AppError::Internal(format!("Failed to serialize env vars: {e}")))?;
        let encrypted = encryption::encrypt(&env_json)?;
        sqlx::query!(
            "UPDATE services SET env_vars_encrypted = $1 WHERE id = $2",
            encrypted,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn rename<'e, E>(exec: E, id: PrimaryKey, name: &str, slug: &Slug) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET name = $1, slug = $2 WHERE id = $3",
            name,
            slug.as_str(),
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_source<'e, E>(
        exec: E,
        id: PrimaryKey,
        source_kind: ServiceSourceKind,
        image: &str,
        git_repo: &str,
        git_branch: &str,
        internal_port: i32,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            r#"
            UPDATE services
               SET source_kind = $1,
                   image = $2,
                   git_repo = $3,
                   git_branch = $4,
                   internal_port = $5
             WHERE id = $6
            "#,
            source_kind.as_str(),
            image,
            git_repo,
            git_branch,
            internal_port,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_start_command<'e, E>(
        exec: E,
        id: PrimaryKey,
        start_command: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET start_command = $1 WHERE id = $2",
            start_command,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_public_domain<'e, E>(
        exec: E,
        id: PrimaryKey,
        public_domain: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET public_domain = $1 WHERE id = $2",
            public_domain,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn list_domains<'e, E>(exec: E, service_id: PrimaryKey) -> Result<Vec<ServiceDomain>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            ServiceDomain,
            r#"
            SELECT id, service_id, hostname, url, provider, zone_id,
                   verification_status, verification_token, cf_custom_hostname_id,
                   ownership_txt_name, ownership_txt_value, ssl_status, last_error,
                   verified_at, created_at
              FROM service_domains
             WHERE service_id = $1
             ORDER BY CASE verification_status
                          WHEN 'active' THEN 0
                          WHEN 'verifying_ssl' THEN 1
                          ELSE 2
                      END ASC,
                      CASE provider
                          WHEN 'cloudflare' THEN 0
                          WHEN 'fleet_custom' THEN 0
                          WHEN 'connect_custom' THEN 0
                          WHEN 'manual' THEN 0
                          WHEN 'fleet_named' THEN 1
                          WHEN 'connect' THEN 2
                          WHEN 'fleet' THEN 3
                          ELSE 4
                      END ASC, id ASC
            "#,
            service_id
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn find_service_domain(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        hostname: &str,
    ) -> Result<Option<ServiceDomain>> {
        let host = hostname.trim().to_ascii_lowercase();
        if host.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query_as!(
            ServiceDomain,
            r#"
            SELECT id, service_id, hostname, url, provider, zone_id,
                   verification_status, verification_token, cf_custom_hostname_id,
                   ownership_txt_name, ownership_txt_value, ssl_status, last_error,
                   verified_at, created_at
              FROM service_domains
             WHERE service_id = $1 AND LOWER(hostname) = $2
            "#,
            service_id,
            host
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Batch-loads `service_domains` for a slice of service IDs in a single
    /// Postgres query (eliminating N+1 queries in watchdogs & telemetry sync).
    pub async fn list_domains_for_services(
        db: &sqlx::PgPool,
        service_ids: &[PrimaryKey],
    ) -> Result<std::collections::HashMap<PrimaryKey, Vec<ServiceDomain>>> {
        let mut by_service: std::collections::HashMap<PrimaryKey, Vec<ServiceDomain>> =
            std::collections::HashMap::new();
        if service_ids.is_empty() {
            return Ok(by_service);
        }
        let rows = sqlx::query_as!(
            ServiceDomain,
            r#"
            SELECT id, service_id, hostname, url, provider, zone_id,
                   verification_status, verification_token, cf_custom_hostname_id,
                   ownership_txt_name, ownership_txt_value, ssl_status, last_error,
                   verified_at, created_at
              FROM service_domains
             WHERE service_id = ANY($1)
             ORDER BY CASE verification_status
                          WHEN 'active' THEN 0
                          WHEN 'verifying_ssl' THEN 1
                          ELSE 2
                      END ASC,
                      CASE provider
                          WHEN 'cloudflare' THEN 0
                          WHEN 'fleet_custom' THEN 0
                          WHEN 'connect_custom' THEN 0
                          WHEN 'manual' THEN 0
                          WHEN 'fleet_named' THEN 1
                          WHEN 'connect' THEN 2
                          WHEN 'fleet' THEN 3
                          ELSE 4
                      END ASC, id ASC
            "#,
            service_ids
        )
        .fetch_all(db)
        .await?;
        for row in rows {
            by_service.entry(row.service_id).or_default().push(row);
        }
        Ok(by_service)
    }

    /// Returns the `service_id` currently holding an active/verified claim on
    /// `hostname`, if any. Unverified `pending` claims never block the real
    /// domain owner from claiming and verifying the domain.
    pub async fn find_domain_owner(
        db: &sqlx::PgPool,
        hostname: &str,
    ) -> Result<Option<PrimaryKey>> {
        let host = hostname.trim().to_ascii_lowercase();
        if host.is_empty() {
            return Ok(None);
        }
        let owner = sqlx::query_scalar!(
            r#"
            SELECT service_id
              FROM service_domains
             WHERE LOWER(hostname) = $1
               AND verification_status IN ('verifying_ssl', 'active')
             LIMIT 1
            "#,
            host
        )
        .fetch_optional(db)
        .await?;
        Ok(owner)
    }

    /// Attaches or updates an active HTTPS domain on `service_id` and syncs the
    /// primary `services.public_domain` column (preferring verified custom domains).
    /// Refuses to silently hijack a hostname already owned by another service.
    pub async fn upsert_domain(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        hostname: &str,
        url: &str,
        provider: &str,
        zone_id: &str,
    ) -> Result<()> {
        let host = hostname.trim().to_ascii_lowercase();
        let mut tx = db.begin().await?;
        sqlx::query!("SELECT pg_advisory_xact_lock(hashtext($1))", host)
            .execute(&mut *tx)
            .await?;

        let existing_owner = sqlx::query_scalar!(
            r#"
            SELECT service_id
              FROM service_domains
             WHERE LOWER(hostname) = $1
               AND verification_status IN ('verifying_ssl', 'active')
             LIMIT 1
            "#,
            host
        )
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(owner) = existing_owner
            && owner != service_id
        {
            return Err(AppError::Conflict(format!(
                "Domain '{host}' is already attached to another service."
            )));
        }

        sqlx::query!(
            r#"
            DELETE FROM service_domains
             WHERE LOWER(hostname) = $1
               AND service_id <> $2
               AND verification_status = 'pending'
            "#,
            host,
            service_id
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO service_domains (
                service_id, hostname, url, provider, zone_id,
                verification_status, ssl_status, last_error, verified_at
            )
            VALUES ($1, $2, $3, $4, $5, 'active', 'active', '', NOW())
            ON CONFLICT (service_id, hostname) DO UPDATE SET
                url = EXCLUDED.url,
                provider = EXCLUDED.provider,
                zone_id = EXCLUDED.zone_id,
                verification_status = 'active',
                ssl_status = 'active',
                last_error = '',
                verified_at = COALESCE(service_domains.verified_at, NOW())
            "#,
            service_id,
            host,
            url.trim(),
            provider,
            zone_id,
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Self::sync_primary_public_domain(db, service_id).await
    }

    /// Creates or updates a pending custom domain claim on `service_id` that
    /// requires DNS ownership / HTTPS verification before activation.
    pub async fn upsert_pending_domain(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        input: PendingDomainInput<'_>,
    ) -> Result<ServiceDomain> {
        let host = input.hostname.trim().to_ascii_lowercase();
        if let Some(existing_owner) = Self::find_domain_owner(db, &host).await?
            && existing_owner != service_id
        {
            return Err(AppError::Conflict(format!(
                "Domain '{host}' is already verified and attached to another service."
            )));
        }

        let row = sqlx::query_as!(
            ServiceDomain,
            r#"
            INSERT INTO service_domains (
                service_id, hostname, url, provider, zone_id,
                verification_status, verification_token,
                ownership_txt_name, ownership_txt_value,
                ssl_status, last_error
            )
            VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, 'pending', $9)
            ON CONFLICT (service_id, hostname) DO UPDATE SET
                url = EXCLUDED.url,
                provider = EXCLUDED.provider,
                zone_id = CASE WHEN EXCLUDED.zone_id <> '' THEN EXCLUDED.zone_id ELSE service_domains.zone_id END,
                verification_token = CASE
                    WHEN service_domains.verification_token <> '' THEN service_domains.verification_token
                    ELSE EXCLUDED.verification_token
                END,
                ownership_txt_name = CASE
                    WHEN service_domains.ownership_txt_name <> '' THEN service_domains.ownership_txt_name
                    ELSE EXCLUDED.ownership_txt_name
                END,
                ownership_txt_value = CASE
                    WHEN service_domains.ownership_txt_value <> '' THEN service_domains.ownership_txt_value
                    ELSE EXCLUDED.ownership_txt_value
                END,
                last_error = EXCLUDED.last_error
            RETURNING id, service_id, hostname, url, provider, zone_id,
                      verification_status, verification_token, cf_custom_hostname_id,
                      ownership_txt_name, ownership_txt_value, ssl_status, last_error,
                      verified_at, created_at
            "#,
            service_id,
            host,
            input.url.trim(),
            input.provider,
            input.zone_id,
            input.verification_token,
            input.ownership_txt_name,
            input.ownership_txt_value,
            input.last_error,
        )
        .fetch_one(db)
        .await?;

        Self::sync_primary_public_domain(db, service_id).await?;
        Ok(row)
    }

    /// Updates the verification/SSL state of a custom domain. Promoting to
    /// `verifying_ssl` or `active` acquires an advisory lock on the hostname
    /// and evicts any stale unverified claims by other services.
    pub async fn update_domain_verification(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        hostname: &str,
        update: DomainVerificationUpdate<'_>,
    ) -> Result<()> {
        let host = hostname.trim().to_ascii_lowercase();
        let promoting = matches!(update.verification_status, "verifying_ssl" | "active");
        let mut tx = db.begin().await?;
        if promoting {
            sqlx::query!("SELECT pg_advisory_xact_lock(hashtext($1))", host)
                .execute(&mut *tx)
                .await?;
            let existing_owner = sqlx::query_scalar!(
                r#"
                SELECT service_id
                  FROM service_domains
                 WHERE LOWER(hostname) = $1
                   AND verification_status IN ('verifying_ssl', 'active')
                 LIMIT 1
                "#,
                host
            )
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(owner) = existing_owner
                && owner != service_id
            {
                return Err(AppError::Conflict(format!(
                    "Domain '{host}' is already verified on another service."
                )));
            }
            sqlx::query!(
                r#"
                DELETE FROM service_domains
                 WHERE LOWER(hostname) = $1
                   AND service_id <> $2
                   AND verification_status = 'pending'
                "#,
                host,
                service_id
            )
            .execute(&mut *tx)
            .await?;
        }

        let is_active = update.verification_status == "active";
        sqlx::query!(
            r#"
            UPDATE service_domains
               SET verification_status = $3,
                   zone_id = COALESCE(NULLIF($4, ''), zone_id),
                   cf_custom_hostname_id = COALESCE(NULLIF($5, ''), cf_custom_hostname_id),
                   ownership_txt_name = COALESCE(NULLIF($6, ''), ownership_txt_name),
                   ownership_txt_value = COALESCE(NULLIF($7, ''), ownership_txt_value),
                   ssl_status = $8,
                   last_error = $9,
                   verified_at = CASE WHEN $10 THEN COALESCE(verified_at, NOW()) ELSE verified_at END
             WHERE service_id = $1 AND LOWER(hostname) = $2
            "#,
            service_id,
            host,
            update.verification_status,
            update.zone_id.unwrap_or(""),
            update.cf_custom_hostname_id.unwrap_or(""),
            update.ownership_txt_name.unwrap_or(""),
            update.ownership_txt_value.unwrap_or(""),
            update.ssl_status,
            update.last_error,
            is_active,
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Self::sync_primary_public_domain(db, service_id).await
    }

    /// Replaces any prior auto-assigned Fleet HTTPS domain for `service_id`
    /// with `hostname` / `url` and syncs `services.public_domain`.
    pub async fn replace_fleet_domain(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        hostname: &str,
        url: &str,
    ) -> Result<()> {
        let host = hostname.trim().to_ascii_lowercase();
        if host.is_empty() || !url.trim().starts_with("https://") {
            return Ok(());
        }
        sqlx::query!(
            "DELETE FROM service_domains WHERE service_id = $1 AND provider = 'fleet' AND hostname <> $2",
            service_id,
            host
        )
        .execute(db)
        .await?;
        Self::upsert_domain(db, service_id, &host, url, "fleet", "").await
    }

    pub async fn remove_domain(
        db: &sqlx::PgPool,
        service_id: PrimaryKey,
        hostname: &str,
    ) -> Result<()> {
        let host = hostname.trim().to_ascii_lowercase();
        sqlx::query!(
            "DELETE FROM service_domains WHERE service_id = $1 AND hostname = $2",
            service_id,
            host
        )
        .execute(db)
        .await?;

        Self::sync_primary_public_domain(db, service_id).await
    }

    async fn sync_primary_public_domain(db: &sqlx::PgPool, service_id: PrimaryKey) -> Result<()> {
        let domains = Self::list_domains(db, service_id).await?;
        // Prefer verified/active domains so an unverified custom domain never
        // hijacks the service's working "Open App" URL before DNS/SSL is ready.
        let primary = domains
            .iter()
            .find(|d| d.is_verified())
            .or_else(|| domains.iter().find(|d| d.is_routing_active()))
            .map(|d| d.url.as_str())
            .unwrap_or("");
        Self::update_public_domain(db, service_id, primary).await
    }

    pub async fn update_local_url<'e, E>(exec: E, id: PrimaryKey, local_url: &str) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE services SET local_url = $1 WHERE id = $2",
            local_url,
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn update_runtime_state<'e, E>(
        exec: E,
        id: PrimaryKey,
        status: ServiceStatus,
        runtime_id: &str,
        deployed: bool,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if deployed {
            sqlx::query!(
                r#"
                UPDATE services
                   SET status = $1,
                       runtime_id = $2,
                       last_deployed_at = NOW()
                 WHERE id = $3
                "#,
                status.as_str(),
                runtime_id,
                id
            )
            .execute(exec)
            .await?;
        } else {
            sqlx::query!(
                r#"
                UPDATE services
                   SET status = $1,
                       runtime_id = $2
                 WHERE id = $3
                "#,
                status.as_str(),
                runtime_id,
                id
            )
            .execute(exec)
            .await?;
        }
        Ok(())
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM services WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Clears `public_domain` AND matching `service_domains` rows pointing at a
    /// disconnected zone (e.g. `https://*.homebody.nexus`) so stale links aren't
    /// left behind or re-hydrated into `app_proxy` on restart.
    pub async fn clear_domains_for_zone(db: &sqlx::PgPool, zone_domain: &str) -> Result<u64> {
        let clean = zone_domain.trim().trim_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return Ok(0);
        }
        let url_pattern = format!("https://%.{clean}");
        let host_pattern = format!("%.{}", clean);
        let _ = sqlx::query!(
            "DELETE FROM service_domains WHERE LOWER(hostname) LIKE $1 OR LOWER(url) LIKE $2",
            host_pattern,
            url_pattern,
        )
        .execute(db)
        .await?;

        let res = sqlx::query!(
            r#"
            UPDATE services s
               SET public_domain = COALESCE(
                   (SELECT sd.url FROM service_domains sd
                     WHERE sd.service_id = s.id
                     ORDER BY sd.id ASC
                     LIMIT 1),
                   ''
               ),
                   updated_at = NOW()
             WHERE LOWER(s.public_domain) LIKE $1
            "#,
            url_pattern,
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected())
    }

    /// Removes `provider = 'fleet'` `service_domains` rows matching any of the
    /// given URLs (used when deleting or draining/rescheduling off a Fleet node)
    /// and resyncs `services.public_domain` to the next remaining domain or `""`.
    pub async fn clear_fleet_domains_by_urls(db: &sqlx::PgPool, urls: &[String]) -> Result<u64> {
        let normalized: Vec<String> = urls
            .iter()
            .map(|u| u.trim().trim_end_matches('/').to_ascii_lowercase())
            .filter(|u| !u.is_empty())
            .collect();
        if normalized.is_empty() {
            return Ok(0);
        }
        let _ = sqlx::query!(
            "DELETE FROM service_domains WHERE provider = 'fleet' AND LOWER(RTRIM(url, '/')) = ANY($1)",
            &normalized,
        )
        .execute(db)
        .await?;

        let res = sqlx::query!(
            r#"
            UPDATE services s
               SET public_domain = COALESCE(
                   (SELECT sd.url FROM service_domains sd
                     WHERE sd.service_id = s.id
                     ORDER BY sd.id ASC
                     LIMIT 1),
                   ''
               ),
                   updated_at = NOW()
             WHERE LOWER(RTRIM(s.public_domain, '/')) = ANY($1)
            "#,
            &normalized,
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected())
    }

    /// Resets any services left stuck in `building`/`deploying` after a server restart.
    pub async fn recover_interrupted_deploys(db: &sqlx::PgPool) -> Result<u64> {
        let stuck = sqlx::query!(
            r#"
            SELECT s.id,
                   s.runtime_id,
                   p.slug AS project_slug,
                   e.slug AS env_slug,
                   s.slug AS service_slug
              FROM services s
              JOIN projects p ON p.id = s.project_id
              JOIN environments e ON e.id = s.environment_id
             WHERE s.status IN ('building', 'deploying')
            "#
        )
        .fetch_all(db)
        .await?;

        if stuck.is_empty() {
            return Ok(0);
        }

        let running_refs = crate::infra::docker::list_running_container_refs().await;
        let mut updated = 0u64;
        for svc in &stuck {
            let still_running = running_refs.as_ref().is_some_and(|refs| {
                let base = format!(
                    "hb-{}-{}-{}",
                    svc.project_slug, svc.env_slug, svc.service_slug
                );
                let rt = svc.runtime_id.trim();
                (!rt.is_empty() && refs.contains(rt))
                    || refs.contains(&base)
                    || refs.contains(&format!("{base}-blue"))
                    || refs.contains(&format!("{base}-green"))
            });
            let next_status = if still_running { "running" } else { "failed" };
            let res = sqlx::query!(
                r#"
                UPDATE services
                   SET status = $1,
                       updated_at = NOW()
                 WHERE id = $2
                   AND status IN ('building', 'deploying')
                "#,
                next_status,
                svc.id,
            )
            .execute(db)
            .await?;
            updated += res.rows_affected();
        }
        Ok(updated)
    }

    /// Formats a symbolic cross-service variable reference (`${{slug.KEY}}`).
    pub fn reference_expr(source_slug: &str, source_key: &str) -> String {
        format!("${{{{{source_slug}.{source_key}}}}}")
    }

    /// Extracts all valid `${{service-slug.VAR_KEY}}` references from a value.
    pub fn extract_references(value: &str) -> Vec<(String, String)> {
        let mut refs = Vec::new();
        let mut rest = value;
        while let Some(start) = rest.find("${{") {
            let after_open = &rest[start + 3..];
            let Some(end) = after_open.find("}}") else {
                break;
            };
            let inner = after_open[..end].trim();
            if let Some((slug, key)) = inner.split_once('.') {
                let slug = slug.trim();
                let key = key.trim();
                if is_valid_ref_slug(slug) && is_valid_env_key(key) {
                    refs.push((slug.to_string(), key.to_string()));
                }
            }
            rest = &after_open[end + 2..];
        }
        refs
    }

    /// Unique sorted sibling service slugs referenced by this service's env vars.
    pub fn linked_service_slugs(&self) -> Vec<String> {
        let mut slugs: Vec<String> = self
            .env_vars
            .values()
            .flat_map(|v| Self::extract_references(v))
            .map(|(slug, _)| slug)
            .collect();
        slugs.sort();
        slugs.dedup();
        slugs
    }

    /// Encodes linked sibling variables for canvas arrow labels:
    /// `source-slug:VAR1,VAR2;other-slug:VAR3`.
    pub fn linked_summary_pairs(&self) -> String {
        let mut by_source: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (target_key, val) in &self.env_vars {
            for (source_slug, _) in Self::extract_references(val) {
                let entry = by_source.entry(source_slug).or_default();
                if !entry.contains(target_key) {
                    entry.push(target_key.clone());
                }
            }
        }
        by_source
            .into_iter()
            .map(|(slug, vars)| format!("{slug}:{}", vars.join(",")))
            .collect::<Vec<_>>()
            .join(";")
    }

    /// Resolves all `${{sibling_slug.VAR_KEY}}` references against sibling
    /// services in the same environment without mutating stored references.
    pub fn resolve_env_vars(&self, siblings: &[Service]) -> ResolvedEnv {
        let mut lookup: BTreeMap<(String, String), String> = BTreeMap::new();
        for sib in siblings {
            if sib.id == self.id {
                continue;
            }
            let slug = sib.slug.as_str().to_string();
            lookup.insert(
                (slug.clone(), "HOMEBODY_PRIVATE_HOST".to_string()),
                sib.internal_hostname(),
            );
            lookup.insert(
                (slug.clone(), "HOMEBODY_PRIVATE_PORT".to_string()),
                sib.internal_port.to_string(),
            );
            for (k, v) in &sib.env_vars {
                // Skip chained references so resolution stays 1-hop and cycle-free.
                if !v.contains("${{") {
                    lookup.insert((slug.clone(), k.clone()), v.clone());
                }
            }
        }

        let mut resolved = BTreeMap::new();
        let mut linked_count = 0usize;
        let mut unresolved = Vec::new();

        for (key, raw_val) in &self.env_vars {
            let mut out = String::with_capacity(raw_val.len());
            let mut rest = raw_val.as_str();
            while let Some(start) = rest.find("${{") {
                out.push_str(&rest[..start]);
                let after_open = &rest[start + 3..];
                let Some(end) = after_open.find("}}") else {
                    out.push_str(&rest[start..]);
                    rest = "";
                    break;
                };
                let token = &rest[start..start + 3 + end + 2];
                let inner = after_open[..end].trim();
                if let Some((slug, var_key)) = inner.split_once('.') {
                    let slug = slug.trim();
                    let var_key = var_key.trim();
                    if let Some(val) = lookup.get(&(slug.to_string(), var_key.to_string())) {
                        out.push_str(val);
                        linked_count += 1;
                    } else {
                        out.push_str(token);
                        unresolved.push(format!("{slug}.{var_key}"));
                    }
                } else {
                    out.push_str(token);
                }
                rest = &after_open[end + 2..];
            }
            out.push_str(rest);
            resolved.insert(key.clone(), out);
        }

        unresolved.sort();
        unresolved.dedup();
        ResolvedEnv {
            resolved,
            linked_count,
            unresolved,
        }
    }

    /// Returns all active `${{...}}` links configured on this service along with
    /// whether each target resolves cleanly against current siblings.
    pub fn active_links(&self, siblings: &[Service]) -> Vec<ActiveEnvLink> {
        let mut available: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for sib in siblings {
            if sib.id == self.id {
                continue;
            }
            let slug = sib.slug.as_str().to_string();
            available.insert((slug.clone(), "HOMEBODY_PRIVATE_HOST".to_string()));
            available.insert((slug.clone(), "HOMEBODY_PRIVATE_PORT".to_string()));
            for (k, v) in &sib.env_vars {
                if !v.contains("${{") {
                    available.insert((slug.clone(), k.clone()));
                }
            }
        }

        let mut links = Vec::new();
        for (target_key, val) in &self.env_vars {
            for (source_slug, source_key) in Self::extract_references(val) {
                let is_resolved = available.contains(&(source_slug.clone(), source_key.clone()));
                links.push(ActiveEnvLink {
                    target_key: target_key.clone(),
                    source_slug,
                    source_key,
                    is_resolved,
                });
            }
        }
        links
    }

    /// Builds grouped sibling variable suggestions for the Service Inspector UI.
    pub fn sibling_var_groups(&self, siblings: &[Service]) -> Vec<SiblingVarGroup> {
        let mut groups = Vec::new();
        for sib in siblings {
            if sib.id == self.id {
                continue;
            }
            let sib_slug = sib.slug.as_str();
            let mut vars = Vec::new();

            // Collect sibling's concrete env vars (prioritizing connection/export vars)
            let mut keys: Vec<&String> = sib
                .env_vars
                .iter()
                .filter(|(_, v)| !v.contains("${{"))
                .map(|(k, _)| k)
                .collect();
            keys.sort_by_key(|k| (var_priority(k), k.as_str()));

            for key in keys {
                let ref_expr = Self::reference_expr(sib_slug, key);
                let is_linked = self.env_vars.values().any(|v| v.contains(&ref_expr));
                vars.push(LinkableVar {
                    key: key.clone(),
                    is_primary: var_priority(key) == 0,
                    is_linked,
                });
            }

            // Always offer the internal DNS hostname so apps can link to any sibling service
            let host_key = "HOMEBODY_PRIVATE_HOST".to_string();
            let host_ref = Self::reference_expr(sib_slug, &host_key);
            vars.push(LinkableVar {
                key: host_key,
                is_primary: false,
                is_linked: self.env_vars.values().any(|v| v.contains(&host_ref)),
            });

            if !vars.is_empty() {
                let has_unlinked_primary = vars.iter().any(|v| v.is_primary && !v.is_linked);
                groups.push(SiblingVarGroup {
                    service_id: sib.id,
                    service_name: sib.name.clone(),
                    service_slug: sib_slug.to_string(),
                    vars,
                    has_unlinked_primary,
                });
            }
        }
        groups
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedEnv {
    pub resolved: BTreeMap<String, String>,
    pub linked_count: usize,
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ActiveEnvLink {
    pub target_key: String,
    pub source_slug: String,
    pub source_key: String,
    pub is_resolved: bool,
}

#[derive(Debug, Clone)]
pub struct LinkableVar {
    pub key: String,
    pub is_primary: bool,
    pub is_linked: bool,
}

#[derive(Debug, Clone)]
pub struct SiblingVarGroup {
    pub service_id: PrimaryKey,
    pub service_name: String,
    pub service_slug: String,
    pub vars: Vec<LinkableVar>,
    pub has_unlinked_primary: bool,
}

fn var_priority(key: &str) -> u8 {
    if key.ends_with("_URL")
        || key.ends_with("_ENDPOINT")
        || key.ends_with("_PATH")
        || key.starts_with("PG")
        || key.starts_with("S3_")
        || key.starts_with("REDIS_")
        || key == "TAILSCALE_HOST"
    {
        0
    } else {
        1
    }
}

fn is_valid_ref_slug(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn format_deletion_countdown(due_at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let remaining_secs = due_at.signed_duration_since(now).num_seconds();
    if remaining_secs <= 0 {
        return "due for teardown".to_string();
    }
    let days = remaining_secs / 86_400;
    let hours = (remaining_secs % 86_400) / 3_600;
    let mins = (remaining_secs % 3_600) / 60;
    if days > 0 {
        if hours > 0 {
            format!("deletes in {days}d {hours}h")
        } else {
            format!("deletes in {days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("deletes in {hours}h {mins}m")
        } else {
            format!("deletes in {hours}h")
        }
    } else {
        format!("deletes in {}m", mins.max(1))
    }
}

pub fn is_valid_env_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_service(id: i32, slug: &str, vars: &[(&str, &str)]) -> Service {
        let mut env_vars = BTreeMap::new();
        for (k, v) in vars {
            env_vars.insert((*k).to_string(), (*v).to_string());
        }
        Service {
            id,
            project_id: 1,
            environment_id: 1,
            plugin_id: None,
            plugin_version: String::new(),
            auto_upgrade: AutoUpgradePolicy::Security,
            name: slug.to_string(),
            slug: Slug::parse(slug).unwrap(),
            source_kind: ServiceSourceKind::Image,
            image: "alpine:latest".to_string(),
            git_repo: String::new(),
            git_branch: "main".to_string(),
            start_command: String::new(),
            internal_port: 5432,
            public_domain: String::new(),
            local_url: String::new(),
            replicas: 1,
            status: ServiceStatus::Stopped,
            runtime_id: String::new(),
            env_vars,
            plugin_config_json: "{}".to_string(),
            canvas_x: 0,
            canvas_y: 0,
            last_deployed_at: None,
            scheduled_delete_at: None,
            serverless: false,
            idle_timeout_minutes: 15,
            build_only: false,
            cpu_limit_millicores: None,
            memory_limit_mb: None,
            pids_limit: None,
            build_compute_type: String::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn formats_deletion_countdown_labels() {
        let now = Utc::now();
        assert_eq!(
            format_deletion_countdown(now + chrono::Duration::hours(7 * 24 - 1), now),
            "deletes in 6d 23h"
        );
        assert_eq!(
            format_deletion_countdown(now + chrono::Duration::days(3), now),
            "deletes in 3d"
        );
        assert_eq!(
            format_deletion_countdown(now + chrono::Duration::minutes(135), now),
            "deletes in 2h 15m"
        );
        assert_eq!(
            format_deletion_countdown(now + chrono::Duration::seconds(30), now),
            "deletes in 1m"
        );
        assert_eq!(
            format_deletion_countdown(now - chrono::Duration::seconds(1), now),
            "due for teardown"
        );
    }

    #[test]
    fn resolves_sibling_env_references_and_detects_missing_ones() {
        let pg = fake_service(
            1,
            "postgres",
            &[
                (
                    "DATABASE_URL",
                    "postgres://homebody:secret@postgres.homebody.internal:5432/app",
                ),
                ("PGHOST", "postgres.homebody.internal"),
            ],
        );
        let app = fake_service(
            2,
            "web-api",
            &[
                ("DATABASE_URL", "${{postgres.DATABASE_URL}}"),
                ("CUSTOM_CONN", "${{postgres.DATABASE_URL}}?sslmode=disable"),
                ("DB_HOST", "${{postgres.HOMEBODY_PRIVATE_HOST}}"),
                ("BROKEN", "${{deleted-redis.REDIS_URL}}"),
                ("PLAIN", "hello"),
            ],
        );

        let siblings = vec![pg, app.clone()];
        let out = app.resolve_env_vars(&siblings);
        assert_eq!(out.linked_count, 3);
        assert_eq!(
            out.resolved.get("DATABASE_URL").unwrap(),
            "postgres://homebody:secret@postgres.homebody.internal:5432/app"
        );
        assert_eq!(
            out.resolved.get("CUSTOM_CONN").unwrap(),
            "postgres://homebody:secret@postgres.homebody.internal:5432/app?sslmode=disable"
        );
        assert_eq!(
            out.resolved.get("DB_HOST").unwrap(),
            "postgres.homebody.internal"
        );
        assert_eq!(out.resolved.get("PLAIN").unwrap(), "hello");
        assert_eq!(out.unresolved, vec!["deleted-redis.REDIS_URL".to_string()]);
        assert_eq!(
            app.linked_service_slugs(),
            vec!["deleted-redis".to_string(), "postgres".to_string()]
        );
    }

    #[test]
    fn build_only_job_service_displays_ready_once_built_and_disables_http_scaling() {
        let mut job = fake_service(10, "database-refresh", &[]);
        job.source_kind = ServiceSourceKind::Git;
        job.build_only = true;

        assert!(job.supports_build_only());
        assert!(!job.supports_serverless());
        assert!(!job.supports_replicas());
        assert!(!job.is_status_page_eligible());

        // Before first build, still shows stopped.
        assert!(!job.is_build_only_ready());
        assert_eq!(job.display_status_label(), "stopped");
        assert_eq!(job.display_status_badge_class(), "badge-neutral");
        assert_eq!(job.display_led_class(), "led-stopped");

        // Once built cleanly, shows ready with green LED + badge.
        job.last_deployed_at = Some(Utc::now());
        assert!(job.is_build_only_ready());
        assert_eq!(job.display_status_label(), "ready");
        assert_eq!(job.display_status_badge_class(), "badge-success");
        assert_eq!(job.display_led_class(), "led-running");

        // A failed build still surfaces as failed.
        job.status = ServiceStatus::Failed;
        assert!(!job.is_build_only_ready());
        assert_eq!(job.display_status_label(), "failed");
        assert_eq!(job.display_status_badge_class(), "badge-danger");
        assert_eq!(job.display_led_class(), "led-failed");
    }

    #[test]
    fn parse_env_text_strips_matching_quotes_and_export_prefix_safely() {
        let parsed = Service::parse_env_text(
            r#"
            # comment
            PLAIN=hello
            DOUBLE="TOKEN_123"
            SINGLE='secret_value'
            export EXPORTED="from_shell"
            EMPTY_DOUBLE=""
            EMPTY_SINGLE=''
            ESCAPED="say \"hi\" \\ bye"
            JSON_SINGLE='{"a":"b"}'
            JSON_RAW={"a":"b"}
            MULTI_ARGS="--foo" "--bar"
            UNMATCHED="open_only
            "#,
        )
        .unwrap();

        assert_eq!(parsed.get("PLAIN").unwrap(), "hello");
        assert_eq!(parsed.get("DOUBLE").unwrap(), "TOKEN_123");
        assert_eq!(parsed.get("SINGLE").unwrap(), "secret_value");
        assert_eq!(parsed.get("EXPORTED").unwrap(), "from_shell");
        assert_eq!(parsed.get("EMPTY_DOUBLE").unwrap(), "");
        assert_eq!(parsed.get("EMPTY_SINGLE").unwrap(), "");
        assert_eq!(parsed.get("ESCAPED").unwrap(), r#"say "hi" \ bye"#);
        assert_eq!(parsed.get("JSON_SINGLE").unwrap(), r#"{"a":"b"}"#);
        assert_eq!(parsed.get("JSON_RAW").unwrap(), r#"{"a":"b"}"#);
        assert_eq!(parsed.get("MULTI_ARGS").unwrap(), r#""--foo" "--bar""#);
        assert_eq!(parsed.get("UNMATCHED").unwrap(), "\"open_only");
    }

    #[test]
    fn parses_and_validates_service_resource_limits() {
        let empty = ServiceLimits::parse_inputs("", "", "").unwrap();
        assert_eq!(empty, ServiceLimits::default());

        let parsed = ServiceLimits::parse_inputs("0.5", "512", "256").unwrap();
        assert_eq!(parsed.cpu_limit_millicores, Some(500));
        assert_eq!(parsed.memory_limit_mb, Some(512));
        assert_eq!(parsed.pids_limit, Some(256));

        let zeros = ServiceLimits::parse_inputs("0", "0", "0").unwrap();
        assert_eq!(zeros, ServiceLimits::default());

        // Reject out-of-range values cleanly
        assert!(ServiceLimits::parse_inputs("0.05", "", "").is_err());
        assert!(ServiceLimits::parse_inputs("64", "", "").is_err());
        assert!(ServiceLimits::parse_inputs("", "32", "").is_err());
        assert!(ServiceLimits::parse_inputs("", "", "10").is_err());

        let mut svc = fake_service(1, "api", &[]);
        assert_eq!(svc.resource_limits_summary(), "Unlimited");
        svc.cpu_limit_millicores = Some(1500);
        svc.memory_limit_mb = Some(2048);
        svc.pids_limit = Some(512);
        assert_eq!(svc.cpu_limit_input_value(), "1.5");
        assert_eq!(
            svc.resource_limits_summary(),
            "1.5 vCPU · 2 GiB RAM · 512 PIDs"
        );
    }
}
