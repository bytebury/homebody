//! Domain models for Phase 2 Multi-Server / Multi-Region Fleet Nodes,
//! service placement targets, and remote deployment jobs.

use crate::domain::load_balancer::{normalize_region, validate_external_backend_url};
use crate::prelude::*;
use sqlx::PgPool;

pub const FLEET_NODE_ONLINE_WINDOW_SECS: i64 = 45;
pub const MAX_FLEET_NODES: usize = 32;
/// Minimum free disk space (MiB) a Fleet compute node must retain before the
/// scheduler stops placing new workloads on it.
pub const MIN_SCHEDULABLE_FREE_DISK_MIB: i64 = 2_048;

pub const COMMON_REGIONS: &[(&str, &str)] = &[
    ("us-east", "us"),
    ("us-west", "us"),
    ("ca-central", "ca"),
    ("eu-west", "eu"),
    ("eu-central", "eu"),
    ("ap-northeast", "jp"),
    ("ap-southeast", "sg"),
    ("sa-east", "br"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNode {
    pub id: PrimaryKey,
    pub name: String,
    pub region: String,
    pub token_prefix: String,
    pub public_url: String,
    pub tunnel_provider: String,
    pub tunnel_id: String,
    pub tunnel_domain: String,
    pub tunnel_zone_id: String,
    #[serde(skip_serializing)]
    pub tunnel_token_encrypted: String,
    #[serde(skip_serializing)]
    pub tunnel_api_token_encrypted: String,
    pub hostname: String,
    pub arch: String,
    pub cpu_cores: i32,
    pub ram_mib: i64,
    pub docker_version: String,
    pub provider: String,
    pub availability_zone: String,
    pub free_ram_mib: i64,
    pub free_disk_mib: i64,
    pub active_containers: i32,
    pub max_containers: i32,
    pub container_runtime: String,
    pub strict_isolation: bool,
    pub accepts_workloads: bool,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub struct SetFleetTunnelInput<'a> {
    pub provider: &'a str,
    pub tunnel_id: &'a str,
    pub tunnel_domain: &'a str,
    pub tunnel_zone_id: &'a str,
    pub tunnel_token_encrypted: &'a str,
    pub tunnel_api_token_encrypted: &'a str,
}

pub struct EnrollFleetNodeInput<'a> {
    pub name: &'a str,
    pub region: &'a str,
    pub provider: &'a str,
    pub availability_zone: &'a str,
    pub hostname: &'a str,
    pub external_instance_id: &'a str,
    pub strict_isolation: bool,
    pub max_nodes: usize,
    pub token_hash: &'a str,
    pub token_prefix: &'a str,
}

/// Maps an explicit region or cloud availability zone (e.g. `us-east-2a`,
/// `fsn1-dc14`, `eu-central-1b`) to a normalized Homebody Fleet region tag.
pub fn infer_homebody_region(
    explicit_region: &str,
    availability_zone: &str,
    fallback_region: &str,
) -> String {
    let raw = if !explicit_region.trim().is_empty() {
        explicit_region.trim().to_ascii_lowercase()
    } else {
        availability_zone.trim().to_ascii_lowercase()
    };
    if raw.is_empty() {
        return normalize_region(fallback_region);
    }
    let mapped = if raw.starts_with("us-east") || raw.starts_with("ash") || raw.starts_with("nyc") {
        "us-east"
    } else if raw.starts_with("us-west") || raw.starts_with("hil") || raw.starts_with("sfo") {
        "us-west"
    } else if raw.starts_with("ca-") || raw.starts_with("tor") {
        "ca-central"
    } else if raw.starts_with("eu-west") || raw.starts_with("lon") || raw.starts_with("ams") {
        "eu-west"
    } else if raw.starts_with("eu-central")
        || raw.starts_with("eu-north")
        || raw.starts_with("fsn")
        || raw.starts_with("nbg")
        || raw.starts_with("hel")
        || raw.starts_with("fra")
    {
        "eu-central"
    } else if raw.starts_with("ap-northeast") || raw.starts_with("tok") {
        "ap-northeast"
    } else if raw.starts_with("ap-southeast")
        || raw.starts_with("ap-south")
        || raw.starts_with("sin")
    {
        "ap-southeast"
    } else if raw.starts_with("sa-") {
        "sa-east"
    } else {
        return normalize_region(&raw);
    };
    mapped.to_string()
}

/// Persisted cluster-wide Fleet Auto-Enrollment configuration (`id = 1`).
/// Allows EC2 Auto Scaling Groups or cloud VMs to join Fleet automatically
/// using a single revocable cluster token (`hb_enroll_...`).
#[derive(Debug, Clone)]
pub struct FleetEnrollmentConfig {
    pub enabled: bool,
    pub token_hash: String,
    pub token_prefix: String,
    pub token_encrypted: String,
    pub default_region: String,
    pub max_nodes: i32,
    pub strict_isolation: bool,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for FleetEnrollmentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_hash: String::new(),
            token_prefix: String::new(),
            token_encrypted: String::new(),
            default_region: "us-east".to_string(),
            max_nodes: 20,
            strict_isolation: true,
            updated_at: None,
        }
    }
}

impl FleetEnrollmentConfig {
    pub async fn load(db: &PgPool) -> Result<Self> {
        let row = sqlx::query!(
            r#"
            SELECT enabled, token_hash, token_prefix, token_encrypted,
                   default_region, max_nodes, strict_isolation, updated_at
              FROM fleet_enrollment_config
             WHERE id = 1
            "#
        )
        .fetch_optional(db)
        .await?;
        Ok(match row {
            Some(r) => Self {
                enabled: r.enabled,
                token_hash: r.token_hash,
                token_prefix: r.token_prefix,
                token_encrypted: r.token_encrypted,
                default_region: r.default_region,
                max_nodes: r.max_nodes,
                strict_isolation: r.strict_isolation,
                updated_at: Some(r.updated_at),
            },
            None => Self::default(),
        })
    }

    pub async fn find_active_by_token_hash(db: &PgPool, token_hash: &str) -> Result<Option<Self>> {
        let row = sqlx::query!(
            r#"
            SELECT enabled, token_hash, token_prefix, token_encrypted,
                   default_region, max_nodes, strict_isolation, updated_at
              FROM fleet_enrollment_config
             WHERE id = 1 AND enabled = TRUE AND token_hash = $1 AND token_hash <> ''
            "#,
            token_hash,
        )
        .fetch_optional(db)
        .await?;
        Ok(row.map(|r| Self {
            enabled: r.enabled,
            token_hash: r.token_hash,
            token_prefix: r.token_prefix,
            token_encrypted: r.token_encrypted,
            default_region: r.default_region,
            max_nodes: r.max_nodes,
            strict_isolation: r.strict_isolation,
            updated_at: Some(r.updated_at),
        }))
    }

    pub async fn save(db: &PgPool, cfg: &Self) -> Result<Self> {
        let default_region = normalize_region(&cfg.default_region);
        let max_nodes = cfg.max_nodes.clamp(1, MAX_FLEET_NODES as i32);
        let updated_at: DateTime<Utc> = sqlx::query_scalar!(
            r#"
            INSERT INTO fleet_enrollment_config (
                id, enabled, token_hash, token_prefix, token_encrypted,
                default_region, max_nodes, strict_isolation, updated_at
            )
            VALUES (1, $1, $2, $3, $4, $5, $6, $7, NOW())
            ON CONFLICT (id) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                token_hash = EXCLUDED.token_hash,
                token_prefix = EXCLUDED.token_prefix,
                token_encrypted = EXCLUDED.token_encrypted,
                default_region = EXCLUDED.default_region,
                max_nodes = EXCLUDED.max_nodes,
                strict_isolation = EXCLUDED.strict_isolation,
                updated_at = NOW()
            RETURNING updated_at
            "#,
            cfg.enabled,
            cfg.token_hash,
            cfg.token_prefix,
            cfg.token_encrypted,
            default_region,
            max_nodes,
            cfg.strict_isolation,
        )
        .fetch_one(db)
        .await?;
        Ok(Self {
            enabled: cfg.enabled,
            token_hash: cfg.token_hash.clone(),
            token_prefix: cfg.token_prefix.clone(),
            token_encrypted: cfg.token_encrypted.clone(),
            default_region,
            max_nodes,
            strict_isolation: cfg.strict_isolation,
            updated_at: Some(updated_at),
        })
    }
}

pub struct FleetHeartbeatInput<'a> {
    pub hostname: &'a str,
    pub arch: &'a str,
    pub cpu_cores: i32,
    pub ram_mib: i64,
    pub docker_version: &'a str,
    pub reported_public_url: Option<&'a str>,
    pub provider: &'a str,
    pub availability_zone: &'a str,
    pub free_ram_mib: i64,
    pub free_disk_mib: i64,
    pub active_containers: i32,
    pub container_runtime: &'a str,
    pub strict_isolation: bool,
}

impl FleetNode {
    pub fn region_flag_code(&self) -> &'static str {
        COMMON_REGIONS
            .iter()
            .find(|(code, _)| code.eq_ignore_ascii_case(&self.region))
            .map(|(_, flag)| *flag)
            .unwrap_or("unknown")
    }

    pub fn has_tunnel(&self) -> bool {
        if self.tunnel_provider.trim() == "edge" {
            return !self.tunnel_domain.trim().is_empty();
        }
        !self.tunnel_provider.trim().is_empty() && !self.tunnel_token_encrypted.trim().is_empty()
    }

    pub fn tunnel_badge(&self) -> String {
        if !self.tunnel_domain.trim().is_empty() {
            format!("*.{}", self.tunnel_domain.trim())
        } else {
            "auto HTTPS".to_string()
        }
    }

    pub fn is_online(&self) -> bool {
        self.last_seen_at
            .is_some_and(|seen| (Utc::now() - seen).num_seconds() <= FLEET_NODE_ONLINE_WINDOW_SECS)
    }

    /// Total RAM (MiB) allocatable to tenant containers after reserving OS,
    /// Docker daemon, and tunnel overhead (12.5% of host RAM, clamped to
    /// 256..=1024 MiB on hosts with >= 1 GiB RAM).
    pub fn allocatable_ram_mib(&self) -> i64 {
        if self.ram_mib <= 0 {
            return 0;
        }
        let os_reserve = if self.ram_mib >= 1024 {
            (self.ram_mib / 8).clamp(256, 1024)
        } else {
            0
        };
        (self.ram_mib - os_reserve).max(0)
    }

    pub fn is_schedulable(&self, required_ram_mib: i64, require_strict: bool) -> bool {
        self.is_schedulable_with_committed(required_ram_mib, 0, require_strict)
    }

    pub fn is_schedulable_with_committed(
        &self,
        required_ram_mib: i64,
        committed_ram_mib: i64,
        require_strict: bool,
    ) -> bool {
        if !self.is_online() || !self.accepts_workloads {
            return false;
        }
        if self.max_containers > 0 && self.active_containers >= self.max_containers {
            return false;
        }
        if require_strict && !self.strict_isolation {
            return false;
        }
        if self.free_disk_mib > 0 && self.free_disk_mib < MIN_SCHEDULABLE_FREE_DISK_MIB {
            return false;
        }
        if required_ram_mib > 0 {
            let allocatable = self.allocatable_ram_mib();
            if allocatable > 0 && committed_ram_mib.saturating_add(required_ram_mib) > allocatable {
                return false;
            }
            if self.free_ram_mib > 0 {
                if self.free_ram_mib < required_ram_mib {
                    return false;
                }
            } else if self.ram_mib > 0 && self.ram_mib < required_ram_mib {
                return false;
            }
        }
        true
    }

    pub fn isolation_badge(&self) -> Option<String> {
        let rt = self.container_runtime.trim();
        if !rt.is_empty() && rt != "runc" {
            let label = match rt {
                "runsc" => "gVisor (runsc)".to_string(),
                other => other.to_string(),
            };
            return Some(label);
        }
        if self.strict_isolation {
            return Some("hardened".to_string());
        }
        None
    }

    pub fn provider_label(&self) -> Option<String> {
        let p = self.provider.trim();
        let az = self.availability_zone.trim();
        match (p.is_empty(), az.is_empty()) {
            (false, false) => Some(format!("{p} · {az}")),
            (false, true) => Some(p.to_string()),
            (true, false) => Some(az.to_string()),
            (true, true) => None,
        }
    }

    pub fn capacity_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.free_ram_mib >= 1024 {
            parts.push(format!(
                "{:.1} GB free RAM",
                self.free_ram_mib as f64 / 1024.0
            ));
        } else if self.free_ram_mib > 0 {
            parts.push(format!("{} MiB free RAM", self.free_ram_mib));
        }
        if self.free_disk_mib >= 1024 {
            parts.push(format!(
                "{:.0} GB free disk",
                self.free_disk_mib as f64 / 1024.0
            ));
        }
        if self.max_containers > 0 {
            parts.push(format!(
                "{}/{} containers",
                self.active_containers.max(0),
                self.max_containers
            ));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" · "))
        }
    }

    pub fn specs_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.cpu_cores > 0 {
            parts.push(format!("{} cores", self.cpu_cores));
        }
        if self.ram_mib >= 1024 {
            parts.push(format!("{:.1} GB RAM", self.ram_mib as f64 / 1024.0));
        } else if self.ram_mib > 0 {
            parts.push(format!("{} MiB RAM", self.ram_mib));
        }
        if !self.arch.is_empty() {
            parts.push(self.arch.clone());
        }
        if parts.is_empty() {
            "waiting for agent...".to_string()
        } else {
            parts.join(" · ")
        }
    }

    pub async fn list_all(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            FleetNode,
            r#"
            SELECT id, name, region, token_prefix, public_url,
                   tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                   tunnel_token_encrypted, tunnel_api_token_encrypted,
                   hostname, arch, cpu_cores, ram_mib, docker_version,
                   provider, availability_zone, free_ram_mib, free_disk_mib,
                   active_containers, max_containers, container_runtime,
                   strict_isolation, accepts_workloads,
                   last_seen_at, created_at
              FROM fleet_nodes
             ORDER BY region ASC, name ASC, id ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find_by_id(db: &PgPool, id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            SELECT id, name, region, token_prefix, public_url,
                   tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                   tunnel_token_encrypted, tunnel_api_token_encrypted,
                   hostname, arch, cpu_cores, ram_mib, docker_version,
                   provider, availability_zone, free_ram_mib, free_disk_mib,
                   active_containers, max_containers, container_runtime,
                   strict_isolation, accepts_workloads,
                   last_seen_at, created_at
              FROM fleet_nodes
             WHERE id = $1
            "#,
            id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_token_hash(db: &PgPool, token_hash: &str) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            SELECT id, name, region, token_prefix, public_url,
                   tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                   tunnel_token_encrypted, tunnel_api_token_encrypted,
                   hostname, arch, cpu_cores, ram_mib, docker_version,
                   provider, availability_zone, free_ram_mib, free_disk_mib,
                   active_containers, max_containers, container_runtime,
                   strict_isolation, accepts_workloads,
                   last_seen_at, created_at
              FROM fleet_nodes
             WHERE token_hash = $1
            "#,
            token_hash,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn set_tunnel(
        db: &PgPool,
        id: PrimaryKey,
        input: SetFleetTunnelInput<'_>,
    ) -> Result<Self> {
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            UPDATE fleet_nodes
               SET tunnel_provider = $2,
                   tunnel_id = $3,
                   tunnel_domain = $4,
                   tunnel_zone_id = $5,
                   tunnel_token_encrypted = $6,
                   tunnel_api_token_encrypted = $7
             WHERE id = $1
            RETURNING id, name, region, token_prefix, public_url,
                      tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                      tunnel_token_encrypted, tunnel_api_token_encrypted,
                      hostname, arch, cpu_cores, ram_mib, docker_version,
                      provider, availability_zone, free_ram_mib, free_disk_mib,
                      active_containers, max_containers, container_runtime,
                      strict_isolation, accepts_workloads,
                      last_seen_at, created_at
            "#,
            id,
            input.provider,
            input.tunnel_id,
            input.tunnel_domain,
            input.tunnel_zone_id,
            input.tunnel_token_encrypted,
            input.tunnel_api_token_encrypted,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn create(
        db: &PgPool,
        name: &str,
        raw_region: &str,
        raw_public_url: &str,
        token_hash: &str,
        token_prefix: &str,
    ) -> Result<Self> {
        let count: i64 = sqlx::query_scalar!("SELECT COUNT(*) FROM fleet_nodes")
            .fetch_one(db)
            .await?
            .unwrap_or(0);
        if count as usize >= MAX_FLEET_NODES {
            return Err(AppError::BadRequest(format!(
                "You can pair at most {MAX_FLEET_NODES} fleet nodes."
            )));
        }
        let clean_name: String = name.trim().chars().take(64).collect();
        if clean_name.is_empty() {
            return Err(AppError::BadRequest(
                "Give this fleet server a name (for example: EU Frankfurt VPS).".into(),
            ));
        }
        let region = normalize_region(raw_region);
        let public_url = if raw_public_url.trim().is_empty() {
            String::new()
        } else {
            validate_external_backend_url(raw_public_url)?
        };
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            INSERT INTO fleet_nodes (name, region, token_hash, token_prefix, public_url)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, name, region, token_prefix, public_url,
                      tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                      tunnel_token_encrypted, tunnel_api_token_encrypted,
                      hostname, arch, cpu_cores, ram_mib, docker_version,
                      provider, availability_zone, free_ram_mib, free_disk_mib,
                      active_containers, max_containers, container_runtime,
                      strict_isolation, accepts_workloads,
                      last_seen_at, created_at
            "#,
            clean_name,
            region,
            token_hash,
            token_prefix,
            public_url,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn update_heartbeat(
        db: &PgPool,
        id: PrimaryKey,
        input: FleetHeartbeatInput<'_>,
    ) -> Result<()> {
        let clean_host: String = input.hostname.trim().chars().take(128).collect();
        let clean_arch: String = input.arch.trim().chars().take(32).collect();
        let clean_docker: String = input.docker_version.trim().chars().take(64).collect();
        let clean_provider = crate::infra::capabilities::normalize_provider_tag(input.provider);
        let clean_az = crate::infra::capabilities::normalize_az_tag(input.availability_zone);
        let clean_runtime =
            crate::infra::capabilities::normalize_container_runtime(input.container_runtime)
                .unwrap_or_else(|| "runc".to_string());
        // Security: `public_url` is strictly admin-controlled via `/node`.
        // Never allow a remote agent heartbeat to overwrite an admin-set URL
        // or inject a rogue HTTPS origin into Load Balancers.
        let _ = input.reported_public_url;
        sqlx::query!(
            r#"
            UPDATE fleet_nodes
               SET hostname = CASE WHEN $2 <> '' THEN $2 ELSE hostname END,
                   arch = CASE WHEN $3 <> '' THEN $3 ELSE arch END,
                   cpu_cores = CASE WHEN $4 > 0 THEN $4 ELSE cpu_cores END,
                   ram_mib = CASE WHEN $5::BIGINT > 0 THEN $5::BIGINT ELSE ram_mib END,
                   docker_version = CASE WHEN $6 <> '' THEN $6 ELSE docker_version END,
                   provider = CASE WHEN $7 <> '' THEN $7 ELSE provider END,
                   availability_zone = CASE WHEN $8 <> '' THEN $8 ELSE availability_zone END,
                   free_ram_mib = CASE WHEN $9::BIGINT >= 0 THEN $9::BIGINT ELSE free_ram_mib END,
                   free_disk_mib = CASE WHEN $10::BIGINT >= 0 THEN $10::BIGINT ELSE free_disk_mib END,
                   active_containers = GREATEST($11, 0),
                   container_runtime = $12,
                   strict_isolation = $13,
                   last_seen_at = NOW()
             WHERE id = $1
            "#,
            id,
            clean_host,
            clean_arch,
            input.cpu_cores.clamp(0, 1024),
            input.ram_mib.clamp(0, 16 * 1024 * 1024),
            clean_docker,
            clean_provider,
            clean_az,
            input.free_ram_mib.clamp(0, 16 * 1024 * 1024),
            input.free_disk_mib.clamp(0, 64 * 1024 * 1024),
            input.active_containers.clamp(0, 10_000),
            clean_runtime,
            input.strict_isolation,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn set_accepts_workloads(
        db: &PgPool,
        id: PrimaryKey,
        accepts_workloads: bool,
    ) -> Result<Self> {
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            UPDATE fleet_nodes
               SET accepts_workloads = $2
             WHERE id = $1
            RETURNING id, name, region, token_prefix, public_url,
                      tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                      tunnel_token_encrypted, tunnel_api_token_encrypted,
                      hostname, arch, cpu_cores, ram_mib, docker_version,
                      provider, availability_zone, free_ram_mib, free_disk_mib,
                      active_containers, max_containers, container_runtime,
                      strict_isolation, accepts_workloads,
                      last_seen_at, created_at
            "#,
            id,
            accepts_workloads,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    /// Sums reserved RAM limits (MiB) of all active/deploying/sleeping services
    /// placed on each Fleet node so the scheduler enforces committed memory
    /// budgets and cannot silently oversubscribe idle containers.
    pub async fn committed_ram_by_node(
        db: &PgPool,
    ) -> Result<std::collections::HashMap<PrimaryKey, i64>> {
        let default_mem_mb = crate::infra::capabilities::current()
            .default_memory_limit_mb
            .unwrap_or(crate::infra::capabilities::DEFAULT_STRICT_MEMORY_MB);
        let rows = sqlx::query!(
            r#"
            SELECT sft.fleet_node_id,
                   COALESCE(
                       SUM(COALESCE(s.memory_limit_mb, $1)::BIGINT * GREATEST(sft.replicas, 1)::BIGINT),
                       0
                   )::BIGINT AS "committed_mib!"
              FROM service_fleet_targets sft
              JOIN services s ON s.id = sft.service_id
             WHERE s.scheduled_delete_at IS NULL
               AND s.status IN ('running', 'deploying', 'sleeping')
             GROUP BY sft.fleet_node_id
            "#,
            default_mem_mb,
        )
        .fetch_all(db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.fleet_node_id, r.committed_mib))
            .collect())
    }

    /// Selects the highest-headroom healthy compute node matching optional
    /// region, committed RAM budget, disk headroom, and strict-isolation
    /// requirements.
    pub async fn select_best_node(
        db: &PgPool,
        preferred_region: Option<&str>,
        required_ram_mib: i64,
        require_strict: bool,
    ) -> Result<Option<Self>> {
        let (all, committed) = tokio::join!(Self::list_all(db), Self::committed_ram_by_node(db));
        let all = all?;
        let committed = committed.unwrap_or_default();
        Ok(pick_best_node_with_commitments(
            &all,
            &committed,
            preferred_region,
            required_ram_mib,
            require_strict,
        )
        .cloned())
    }

    /// Selects the best healthy compute node for a service in `environment_id`,
    /// strongly preferring a node that already hosts sibling services in the
    /// same environment so private `<slug>.homebody.internal` Docker DNS always
    /// resolves between apps and their backing databases.
    pub async fn select_best_node_for_environment(
        db: &PgPool,
        environment_id: PrimaryKey,
        preferred_region: Option<&str>,
        required_ram_mib: i64,
        require_strict: bool,
    ) -> Result<Option<Self>> {
        let (all, committed, sibling_node_ids) = tokio::join!(
            Self::list_all(db),
            Self::committed_ram_by_node(db),
            sqlx::query_scalar!(
                r#"
                SELECT DISTINCT sft.fleet_node_id
                  FROM service_fleet_targets sft
                  JOIN services s ON s.id = sft.service_id
                 WHERE s.environment_id = $1
                   AND s.scheduled_delete_at IS NULL
                "#,
                environment_id
            )
            .fetch_all(db),
        );
        let all = all?;
        let committed = committed.unwrap_or_default();
        if let Ok(sibling_ids) = sibling_node_ids
            && !sibling_ids.is_empty()
        {
            let colocated: Vec<Self> = all
                .iter()
                .filter(|n| sibling_ids.contains(&n.id))
                .cloned()
                .collect();
            if let Some(best_sibling) = pick_best_node_with_commitments(
                &colocated,
                &committed,
                preferred_region,
                required_ram_mib,
                require_strict,
            ) {
                return Ok(Some(best_sibling.clone()));
            }
        }
        Ok(pick_best_node_with_commitments(
            &all,
            &committed,
            preferred_region,
            required_ram_mib,
            require_strict,
        )
        .cloned())
    }

    /// Enrolls a newly booted cloud VM (e.g. from an AWS Auto Scaling Group)
    /// into Fleet, or reissues a fresh per-node token idempotently if the same
    /// `external_instance_id` (such as `i-0abc123...`) already exists.
    pub async fn enroll_or_reissue(db: &PgPool, input: EnrollFleetNodeInput<'_>) -> Result<Self> {
        let clean_instance: String = input
            .external_instance_id
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(80)
            .collect();
        let clean_provider = crate::infra::capabilities::normalize_provider_tag(input.provider);
        let clean_az = crate::infra::capabilities::normalize_az_tag(input.availability_zone);
        let clean_host: String = input.hostname.trim().chars().take(128).collect();
        let region = normalize_region(input.region);
        let fallback_name = if !clean_instance.is_empty() {
            if !clean_provider.is_empty() {
                format!("{clean_provider}-{clean_instance}")
            } else {
                clean_instance.clone()
            }
        } else if !clean_host.is_empty() {
            clean_host.clone()
        } else {
            format!("auto-{region}")
        };
        let clean_name: String = if input.name.trim().is_empty() {
            fallback_name
        } else {
            input.name.trim().to_string()
        }
        .chars()
        .take(64)
        .collect();

        // Serialize auto-enrollment against concurrent ASG boot storms so
        // `max_nodes` is enforced atomically, and preserve `accepts_workloads`
        // when an already-drained node re-enrolls.
        let mut tx = db.begin().await?;
        sqlx::query!("SELECT pg_advisory_xact_lock(7421903)")
            .execute(&mut *tx)
            .await?;

        if !clean_instance.is_empty()
            && let Some(existing) = sqlx::query_as!(
                FleetNode,
                r#"
                UPDATE fleet_nodes
                   SET token_hash = $2,
                       token_prefix = $3,
                       region = $4,
                       provider = CASE WHEN $5 <> '' THEN $5 ELSE provider END,
                       availability_zone = CASE WHEN $6 <> '' THEN $6 ELSE availability_zone END,
                       hostname = CASE WHEN $7 <> '' THEN $7 ELSE hostname END,
                       strict_isolation = $8,
                       last_seen_at = NOW()
                 WHERE external_instance_id = $1
                RETURNING id, name, region, token_prefix, public_url,
                          tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                          tunnel_token_encrypted, tunnel_api_token_encrypted,
                          hostname, arch, cpu_cores, ram_mib, docker_version,
                          provider, availability_zone, free_ram_mib, free_disk_mib,
                          active_containers, max_containers, container_runtime,
                          strict_isolation, accepts_workloads,
                          last_seen_at, created_at
                "#,
                clean_instance,
                input.token_hash,
                input.token_prefix,
                region,
                clean_provider,
                clean_az,
                clean_host,
                input.strict_isolation,
            )
            .fetch_optional(&mut *tx)
            .await?
        {
            tx.commit().await?;
            return Ok(existing);
        }

        let cap = input.max_nodes.clamp(1, MAX_FLEET_NODES);
        let count: i64 = sqlx::query_scalar!("SELECT COUNT(*) FROM fleet_nodes")
            .fetch_one(&mut *tx)
            .await?
            .unwrap_or(0);
        if count as usize >= cap {
            return Err(AppError::BadRequest(format!(
                "Fleet node auto-enrollment cap reached ({cap} nodes)."
            )));
        }

        let row = sqlx::query_as!(
            FleetNode,
            r#"
            INSERT INTO fleet_nodes (
                name, region, token_hash, token_prefix, public_url,
                hostname, provider, availability_zone, strict_isolation,
                external_instance_id, last_seen_at
            )
            VALUES ($1, $2, $3, $4, '', $5, $6, $7, $8, $9, NOW())
            RETURNING id, name, region, token_prefix, public_url,
                      tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                      tunnel_token_encrypted, tunnel_api_token_encrypted,
                      hostname, arch, cpu_cores, ram_mib, docker_version,
                      provider, availability_zone, free_ram_mib, free_disk_mib,
                      active_containers, max_containers, container_runtime,
                      strict_isolation, accepts_workloads,
                      last_seen_at, created_at
            "#,
            clean_name,
            region,
            input.token_hash,
            input.token_prefix,
            clean_host,
            clean_provider,
            clean_az,
            input.strict_isolation,
            clean_instance,
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    pub async fn delete_returning(db: &PgPool, id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            FleetNode,
            r#"
            DELETE FROM fleet_nodes
             WHERE id = $1
            RETURNING id, name, region, token_prefix, public_url,
                      tunnel_provider, tunnel_id, tunnel_domain, tunnel_zone_id,
                      tunnel_token_encrypted, tunnel_api_token_encrypted,
                      hostname, arch, cpu_cores, ram_mib, docker_version,
                      provider, availability_zone, free_ram_mib, free_disk_mib,
                      active_containers, max_containers, container_runtime,
                      strict_isolation, accepts_workloads,
                      last_seen_at, created_at
            "#,
            id
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceFleetTarget {
    pub service_id: PrimaryKey,
    pub fleet_node_id: PrimaryKey,
    pub replicas: i32,
    pub status: String,
    pub runtime_ref: String,
    pub public_url: String,
    pub local_port: i32,
    pub last_error: String,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl ServiceFleetTarget {
    pub async fn list_for_node(db: &PgPool, fleet_node_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceFleetTarget,
            r#"
            SELECT service_id, fleet_node_id, replicas, status, runtime_ref,
                   public_url, local_port, last_error, last_deployed_at, created_at
              FROM service_fleet_targets
             WHERE fleet_node_id = $1
             ORDER BY service_id ASC
            "#,
            fleet_node_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find(
        db: &PgPool,
        service_id: PrimaryKey,
        fleet_node_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            ServiceFleetTarget,
            r#"
            SELECT service_id, fleet_node_id, replicas, status, runtime_ref,
                   public_url, local_port, last_error, last_deployed_at, created_at
              FROM service_fleet_targets
             WHERE service_id = $1 AND fleet_node_id = $2
            "#,
            service_id,
            fleet_node_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn list_for_service(db: &PgPool, service_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceFleetTarget,
            r#"
            SELECT service_id, fleet_node_id, replicas, status, runtime_ref,
                   public_url, local_port, last_error, last_deployed_at, created_at
              FROM service_fleet_targets
             WHERE service_id = $1
             ORDER BY fleet_node_id ASC
            "#,
            service_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_for_services(db: &PgPool, service_ids: &[PrimaryKey]) -> Result<Vec<Self>> {
        if service_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as!(
            ServiceFleetTarget,
            r#"
            SELECT service_id, fleet_node_id, replicas, status, runtime_ref,
                   public_url, local_port, last_error, last_deployed_at, created_at
              FROM service_fleet_targets
             WHERE service_id = ANY($1)
             ORDER BY service_id ASC, fleet_node_id ASC
            "#,
            service_ids,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn update_replicas_for_service(
        db: &PgPool,
        service_id: PrimaryKey,
        replicas: i32,
    ) -> Result<()> {
        let clamped = replicas.clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS);
        sqlx::query!(
            "UPDATE service_fleet_targets SET replicas = $2 WHERE service_id = $1",
            service_id,
            clamped,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn replace_for_service(
        db: &PgPool,
        service_id: PrimaryKey,
        node_ids: &[PrimaryKey],
        replicas: i32,
    ) -> Result<Vec<PrimaryKey>> {
        let clamped_replicas = replicas.clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS);
        let mut tx = db.begin().await?;
        let existing_ids: Vec<PrimaryKey> = sqlx::query_scalar!(
            "SELECT fleet_node_id FROM service_fleet_targets WHERE service_id = $1",
            service_id
        )
        .fetch_all(&mut *tx)
        .await?;
        let removed: Vec<PrimaryKey> = existing_ids
            .iter()
            .copied()
            .filter(|id| !node_ids.contains(id))
            .collect();

        if node_ids.is_empty() {
            sqlx::query!(
                "DELETE FROM service_fleet_targets WHERE service_id = $1",
                service_id
            )
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(removed);
        }

        sqlx::query!(
            "DELETE FROM service_fleet_targets WHERE service_id = $1 AND NOT (fleet_node_id = ANY($2))",
            service_id,
            node_ids,
        )
        .execute(&mut *tx)
        .await?;

        for &nid in node_ids {
            sqlx::query!(
                r#"
                INSERT INTO service_fleet_targets (service_id, fleet_node_id, replicas)
                VALUES ($1, $2, $3)
                ON CONFLICT (service_id, fleet_node_id) DO UPDATE
                   SET replicas = EXCLUDED.replicas
                "#,
                service_id,
                nid,
                clamped_replicas,
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn mark_result(
        db: &PgPool,
        service_id: PrimaryKey,
        fleet_node_id: PrimaryKey,
        status: &str,
        runtime_ref: &str,
        public_url: &str,
        last_error: &str,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            UPDATE service_fleet_targets
               SET status = $3,
                   runtime_ref = $4,
                   public_url = CASE WHEN $5 <> '' THEN $5 ELSE public_url END,
                   last_error = $6,
                   last_deployed_at = CASE WHEN $3 = 'running' THEN NOW() ELSE last_deployed_at END
             WHERE service_id = $1 AND fleet_node_id = $2
            "#,
            service_id,
            fleet_node_id,
            status,
            runtime_ref,
            public_url,
            last_error,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn set_local_port(
        db: &PgPool,
        service_id: PrimaryKey,
        fleet_node_id: PrimaryKey,
        local_port: u16,
    ) -> Result<()> {
        sqlx::query!(
            "UPDATE service_fleet_targets SET local_port = $3 WHERE service_id = $1 AND fleet_node_id = $2",
            service_id,
            fleet_node_id,
            i32::from(local_port),
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetDeployJob {
    pub id: PrimaryKey,
    pub fleet_node_id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub deployment_id: Option<PrimaryKey>,
    pub action: String,
    pub spec_json_encrypted: String,
    pub status: String,
    pub logs: String,
    pub runtime_ref: String,
    pub access_url: String,
    pub error_message: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct FinishFleetJobInput<'a> {
    pub job_id: PrimaryKey,
    pub fleet_node_id: PrimaryKey,
    pub succeeded: bool,
    pub logs: &'a str,
    pub runtime_ref: &'a str,
    pub access_url: &'a str,
    pub error_message: &'a str,
}

impl FleetDeployJob {
    pub async fn enqueue(
        db: &PgPool,
        fleet_node_id: PrimaryKey,
        service_id: PrimaryKey,
        deployment_id: Option<PrimaryKey>,
        action: &str,
        spec_json_encrypted: &str,
    ) -> Result<Self> {
        // Supersede any older still-queued job for the same (node, service) and
        // wipe its encrypted env/token payload so stale secrets don't sit in DB.
        // Only supersede queued deploy/stop jobs when enqueueing a newer
        // deploy/stop; ephemeral `logs` and `db_query` jobs must never cancel a
        // queued deployment or stop.
        if matches!(action, "deploy" | "stop") {
            let superseded_deps = sqlx::query_scalar!(
                r#"
                UPDATE fleet_deploy_jobs
                   SET status = 'cancelled',
                       spec_json_encrypted = '',
                       updated_at = NOW()
                 WHERE fleet_node_id = $1
                   AND service_id = $2
                   AND status = 'queued'
                   AND action IN ('deploy', 'stop')
                RETURNING deployment_id
                "#,
                fleet_node_id,
                service_id,
            )
            .fetch_all(db)
            .await?;
            for dep_id in superseded_deps.into_iter().flatten() {
                let _ = sqlx::query!(
                    r#"
                    UPDATE deployments
                       SET status = 'failed',
                           summary = 'Superseded by a newer deployment or stop.',
                           finished_at = NOW()
                     WHERE id = $1
                       AND status IN ('queued', 'building', 'deploying')
                    "#,
                    dep_id,
                )
                .execute(db)
                .await;
            }
        }

        let row = sqlx::query_as!(
            FleetDeployJob,
            r#"
            INSERT INTO fleet_deploy_jobs
                (fleet_node_id, service_id, deployment_id, action, spec_json_encrypted, status)
            VALUES ($1, $2, $3, $4, $5, 'queued')
            RETURNING id, fleet_node_id, service_id, deployment_id, action, spec_json_encrypted,
                      status, logs, runtime_ref, access_url, error_message, created_at, updated_at
            "#,
            fleet_node_id,
            service_id,
            deployment_id,
            action,
            spec_json_encrypted,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    /// Atomically claims the oldest queued job for `fleet_node_id`.
    pub async fn claim_next_for_node(
        db: &PgPool,
        fleet_node_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            FleetDeployJob,
            r#"
            UPDATE fleet_deploy_jobs
               SET status = 'running', updated_at = NOW()
             WHERE id = (
                 SELECT id FROM fleet_deploy_jobs
                  WHERE fleet_node_id = $1
                    AND status = 'queued'
                  ORDER BY created_at ASC
                  LIMIT 1
                  FOR UPDATE SKIP LOCKED
             )
            RETURNING id, fleet_node_id, service_id, deployment_id, action, spec_json_encrypted,
                      status, logs, runtime_ref, access_url, error_message, created_at, updated_at
            "#,
            fleet_node_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Marks stale or interrupted `'running'` jobs as `'failed'`, wipes their
    /// encrypted secret payloads, clears stuck `'deploying'` target rows, and
    /// unblocks stuck Cloud Compute services/deployments.
    pub async fn fail_stale_running(
        db: &PgPool,
        fleet_node_id: Option<PrimaryKey>,
        max_age_secs: i64,
    ) -> Result<usize> {
        let rows = if let Some(nid) = fleet_node_id {
            sqlx::query!(
                r#"
                UPDATE fleet_deploy_jobs
                   SET status = 'failed',
                       spec_json_encrypted = '',
                       error_message = 'Agent restarted or lost connection before reporting completion.',
                       updated_at = NOW()
                 WHERE fleet_node_id = $1
                   AND status = 'running'
                RETURNING service_id, fleet_node_id, deployment_id
                "#,
                nid,
            )
            .fetch_all(db)
            .await?
            .into_iter()
            .map(|r| (r.service_id, r.fleet_node_id, r.deployment_id))
            .collect::<Vec<_>>()
        } else {
            let cutoff = Utc::now() - chrono::Duration::seconds(max_age_secs.max(60));
            sqlx::query!(
                r#"
                UPDATE fleet_deploy_jobs
                   SET status = 'failed',
                       spec_json_encrypted = '',
                       error_message = 'Timed out waiting for remote fleet agent to complete.',
                       updated_at = NOW()
                 WHERE status IN ('queued', 'running')
                   AND updated_at < $1
                RETURNING service_id, fleet_node_id, deployment_id
                "#,
                cutoff,
            )
            .fetch_all(db)
            .await?
            .into_iter()
            .map(|r| (r.service_id, r.fleet_node_id, r.deployment_id))
            .collect::<Vec<_>>()
        };

        let is_cloud_compute =
            !crate::infra::capabilities::current().local_docker_workloads_enabled();
        for &(service_id, nid, deployment_id) in &rows {
            let _ = sqlx::query!(
                r#"
                UPDATE service_fleet_targets
                   SET status = 'failed',
                       last_error = 'Remote deploy was interrupted before completing.'
                 WHERE service_id = $1 AND fleet_node_id = $2 AND status = 'deploying'
                "#,
                service_id,
                nid,
            )
            .execute(db)
            .await;

            if is_cloud_compute {
                if let Some(dep_id) = deployment_id {
                    let _ = sqlx::query!(
                        r#"
                        UPDATE deployments
                           SET status = 'failed',
                               summary = 'Deployment interrupted before completing. Please retry.',
                               logs = logs || E'\n[homebody] deployment interrupted before completing\n',
                               finished_at = NOW()
                         WHERE id = $1
                           AND status IN ('queued', 'building', 'deploying')
                        "#,
                        dep_id,
                    )
                    .execute(db)
                    .await;
                }
                let _ = sqlx::query!(
                    r#"
                    UPDATE services
                       SET status = 'failed',
                           updated_at = NOW()
                     WHERE id = $1
                       AND status IN ('building', 'deploying')
                    "#,
                    service_id,
                )
                .execute(db)
                .await;
            }
        }
        Ok(rows.len())
    }

    pub async fn finish_for_node(
        db: &PgPool,
        input: FinishFleetJobInput<'_>,
    ) -> Result<Option<Self>> {
        let status = if input.succeeded {
            "succeeded"
        } else {
            "failed"
        };
        let clean_ref: String = input.runtime_ref.trim().chars().take(128).collect();
        let clean_err: String = input.error_message.trim().chars().take(1024).collect();
        // Cap stored logs at 256 KiB per remote job to protect Postgres storage.
        let capped_logs: String = if input.logs.len() > 256 * 1024 {
            let start = input.logs.len() - 256 * 1024;
            let mut idx = start;
            while !input.logs.is_char_boundary(idx) && idx < input.logs.len() {
                idx += 1;
            }
            input.logs[idx..].to_string()
        } else {
            input.logs.to_string()
        };
        let row = sqlx::query_as!(
            FleetDeployJob,
            r#"
            UPDATE fleet_deploy_jobs
               SET status = $3,
                   spec_json_encrypted = '',
                   logs = $4,
                   runtime_ref = $5,
                   access_url = $6,
                   error_message = $7,
                   updated_at = NOW()
             WHERE id = $1
               AND fleet_node_id = $2
               AND status IN ('queued', 'running')
            RETURNING id, fleet_node_id, service_id, deployment_id, action, spec_json_encrypted,
                      status, logs, runtime_ref, access_url, error_message, created_at, updated_at
            "#,
            input.job_id,
            input.fleet_node_id,
            status,
            capped_logs,
            clean_ref,
            input.access_url,
            clean_err,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn action_for_node(
        db: &PgPool,
        job_id: PrimaryKey,
        fleet_node_id: PrimaryKey,
    ) -> Result<Option<String>> {
        let action = sqlx::query_scalar!(
            "SELECT action FROM fleet_deploy_jobs WHERE id = $1 AND fleet_node_id = $2",
            job_id,
            fleet_node_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(action)
    }

    pub async fn find_by_id(db: &PgPool, job_id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            FleetDeployJob,
            r#"
            SELECT id, fleet_node_id, service_id, deployment_id, action, spec_json_encrypted,
                   status, logs, runtime_ref, access_url, error_message, created_at, updated_at
              FROM fleet_deploy_jobs
             WHERE id = $1
            "#,
            job_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Wipes ephemeral remote `logs` / `db_query` payloads immediately after
    /// the caller reads them (plus any orphaned ephemeral rows older than 2m)
    /// so customer runtime logs and DB query results never linger in Postgres.
    pub async fn wipe_ephemeral_output(db: &PgPool, job_id: PrimaryKey) {
        let _ = sqlx::query!(
            r#"
            UPDATE fleet_deploy_jobs
               SET spec_json_encrypted = '',
                   logs = '',
                   error_message = ''
             WHERE id = $1
                OR (
                    action IN ('logs', 'db_query', 'db_dump', 'db_restore')
                    AND (logs <> '' OR error_message <> '')
                    AND updated_at < NOW() - INTERVAL '2 minutes'
                )
            "#,
            job_id,
        )
        .execute(db)
        .await;
    }
}

/// Pure scheduler scoring function enforcing both committed RAM budgets (so
/// idle containers cannot oversubscribe a node) and live free RAM / disk
/// headroom.
pub fn pick_best_node_with_commitments<'a>(
    nodes: &'a [FleetNode],
    committed_ram_by_node: &std::collections::HashMap<PrimaryKey, i64>,
    preferred_region: Option<&str>,
    required_ram_mib: i64,
    require_strict: bool,
) -> Option<&'a FleetNode> {
    let want_region = preferred_region
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(normalize_region);

    nodes
        .iter()
        .filter(|n| {
            let committed = committed_ram_by_node.get(&n.id).copied().unwrap_or(0);
            n.is_schedulable_with_committed(required_ram_mib, committed, require_strict)
        })
        .max_by_key(|n| {
            let region_match = want_region
                .as_deref()
                .is_some_and(|r| n.region.eq_ignore_ascii_case(r));
            // Always fill owned / bare-metal / Hetzner servers before bursting
            // onto pay-as-you-go AWS EC2 overflow nodes.
            let prefer_owned_metal = !n.provider.eq_ignore_ascii_case("aws");
            let sandboxed_runtime =
                !n.container_runtime.is_empty() && n.container_runtime != "runc";
            let committed = committed_ram_by_node.get(&n.id).copied().unwrap_or(0);
            let allocatable = n.allocatable_ram_mib();
            let uncommitted_ram = if allocatable > 0 {
                (allocatable - committed).max(0)
            } else {
                i64::MAX
            };
            let live_free_ram = if n.free_ram_mib > 0 {
                n.free_ram_mib
            } else {
                n.ram_mib
            };
            let effective_headroom_ram = live_free_ram.min(uncommitted_ram);
            let remaining_slots = (n.max_containers - n.active_containers).max(0);
            (
                region_match,
                prefer_owned_metal,
                sandboxed_runtime,
                n.strict_isolation,
                effective_headroom_ram,
                remaining_slots,
                std::cmp::Reverse(n.id),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick_best_node<'a>(
        nodes: &'a [FleetNode],
        preferred_region: Option<&str>,
        required_ram_mib: i64,
        require_strict: bool,
    ) -> Option<&'a FleetNode> {
        let empty = std::collections::HashMap::new();
        pick_best_node_with_commitments(
            nodes,
            &empty,
            preferred_region,
            required_ram_mib,
            require_strict,
        )
    }

    fn fake_node(
        id: PrimaryKey,
        region: &str,
        free_ram_mib: i64,
        strict: bool,
        runtime: &str,
    ) -> FleetNode {
        FleetNode {
            id,
            name: format!("node-{id}"),
            region: region.to_string(),
            token_prefix: "hb_node_test".to_string(),
            public_url: String::new(),
            tunnel_provider: String::new(),
            tunnel_id: String::new(),
            tunnel_domain: String::new(),
            tunnel_zone_id: String::new(),
            tunnel_token_encrypted: String::new(),
            tunnel_api_token_encrypted: String::new(),
            hostname: format!("host-{id}"),
            arch: "x86_64".to_string(),
            cpu_cores: 4,
            ram_mib: 8192,
            docker_version: "27.0".to_string(),
            provider: "aws".to_string(),
            availability_zone: format!("{region}a"),
            free_ram_mib,
            free_disk_mib: 40_000,
            active_containers: 5,
            max_containers: 50,
            container_runtime: runtime.to_string(),
            strict_isolation: strict,
            accepts_workloads: true,
            last_seen_at: Some(Utc::now()),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn picks_best_compute_node_respecting_isolation_drain_and_headroom() {
        let mut drained = fake_node(1, "us-east", 7000, true, "runsc");
        drained.accepts_workloads = false;

        let unhardened = fake_node(2, "us-east", 7000, false, "runc");
        let small = fake_node(3, "us-east", 256, true, "runsc");
        let good_eu = fake_node(4, "eu-central", 6000, true, "runsc");
        let good_us = fake_node(5, "us-east", 4000, true, "runsc");

        let nodes = vec![drained, unhardened, small, good_eu, good_us];

        // Prefers matching region while skipping drained, unhardened, and low-RAM nodes.
        let picked = pick_best_node(&nodes, Some("us-east"), 512, true).unwrap();
        assert_eq!(picked.id, 5);

        // Without region preference, picks highest free RAM among hardened nodes.
        let picked_any = pick_best_node(&nodes, None, 512, true).unwrap();
        assert_eq!(picked_any.id, 4);

        // Hardened owned / bare-metal / Hetzner nodes are filled before AWS EC2
        // overflow even when AWS has more free RAM or a different runtime.
        let mut bare_metal = fake_node(6, "us-east", 2048, true, "runc");
        bare_metal.provider = "hetzner".to_string();
        let mut nodes_with_metal = nodes.clone();
        nodes_with_metal.push(bare_metal);
        let picked_metal = pick_best_node(&nodes_with_metal, Some("us-east"), 512, true).unwrap();
        assert_eq!(picked_metal.id, 6);
        // When the bare-metal box cannot fit the workload, it overflows cleanly to AWS EC2.
        let overflow_aws = pick_best_node(&nodes_with_metal, Some("us-east"), 3000, true).unwrap();
        assert_eq!(overflow_aws.id, 5);

        // Impossible RAM requirement returns None cleanly.
        assert!(pick_best_node(&nodes, None, 16_384, true).is_none());

        assert_eq!(
            infer_homebody_region("", "us-east-2a", "us-west"),
            "us-east"
        );
        assert_eq!(
            infer_homebody_region("", "eu-central-1b", "us-east"),
            "eu-central"
        );
        assert_eq!(
            infer_homebody_region("", "fsn1-dc14", "us-east"),
            "eu-central"
        );
        assert_eq!(
            infer_homebody_region("ap-northeast-1", "us-east-1a", "us-east"),
            "ap-northeast"
        );
        assert_eq!(infer_homebody_region("", "", "us-west"), "us-west");
    }

    #[test]
    fn enforces_committed_ram_oversubscription_and_free_disk_admission() {
        // Two identical 8 GiB bare-metal servers (7168 MiB allocatable after 1 GiB OS reserve),
        // both reporting 7000 MiB live free RAM because containers are currently idle.
        let mut metal_a = fake_node(10, "us-east", 7000, true, "runc");
        metal_a.provider = "hetzner".to_string();
        let mut metal_b = fake_node(11, "us-east", 7000, true, "runc");
        metal_b.provider = "hetzner".to_string();
        let mut low_disk = fake_node(12, "us-east", 7000, true, "runc");
        low_disk.provider = "hetzner".to_string();
        low_disk.free_disk_mib = 1024; // Below 2048 MiB minimum free disk threshold

        let nodes = vec![metal_a.clone(), metal_b.clone(), low_disk];

        // Metal A has 6800 MiB already committed (only 368 MiB uncommitted), Metal B has 1024 MiB.
        // A 512 MiB workload must skip Metal A (would oversubscribe) and Low-Disk, picking Metal B.
        let mut committed = std::collections::HashMap::new();
        committed.insert(10, 6_800);
        committed.insert(11, 1_024);

        let picked =
            pick_best_node_with_commitments(&nodes, &committed, Some("us-east"), 512, true)
                .unwrap();
        assert_eq!(picked.id, 11);

        // Even when both nodes can fit the workload, prefer the one with more uncommitted headroom.
        committed.insert(10, 4_096);
        committed.insert(11, 1_024);
        let spread =
            pick_best_node_with_commitments(&nodes, &committed, Some("us-east"), 512, true)
                .unwrap();
        assert_eq!(spread.id, 11);

        // When all healthy nodes are committed to capacity, refuse oversubscription cleanly.
        committed.insert(10, 7_000);
        committed.insert(11, 7_000);
        assert!(
            pick_best_node_with_commitments(&nodes, &committed, Some("us-east"), 512, true)
                .is_none()
        );
    }
}
