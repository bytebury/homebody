//! Native zero-container Load Balancer plugin domain models & SQL queries.
//!
//! Supports weighted/canary splits, path-prefix routing (`/api` vs `/`),
//! round-robin / least-connections / IP-hash algorithms, active health checks
//! with automatic circuit-breaker ejection, active-passive backup backends,
//! and remote regional HTTPS backends (Phase 2 ready).

use crate::prelude::*;
use sqlx::PgPool;

pub const MAX_BACKENDS_PER_LB: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LbAlgorithm {
    #[default]
    RoundRobin,
    LeastConnections,
    IpHash,
    Weighted,
}

impl LbAlgorithm {
    pub const ALL: &'static [Self] = &[
        Self::RoundRobin,
        Self::LeastConnections,
        Self::IpHash,
        Self::Weighted,
    ];

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "least_connections" | "least-connections" | "least_conn" => Self::LeastConnections,
            "ip_hash" | "ip-hash" | "sticky" => Self::IpHash,
            "weighted" | "canary" => Self::Weighted,
            _ => Self::RoundRobin,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::LeastConnections => "least_connections",
            Self::IpHash => "ip_hash",
            Self::Weighted => "weighted",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::RoundRobin => "Round Robin",
            Self::LeastConnections => "Least Connections",
            Self::IpHash => "IP Hash (Sticky)",
            Self::Weighted => "Weighted / Canary",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadBalancerConfig {
    pub id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub algorithm: String,
    pub health_path: String,
    pub health_interval_secs: i32,
    pub unhealthy_threshold: i32,
    pub sticky_sessions: bool,
    pub edge_geo_enabled: bool,
    pub edge_worker_name: String,
    pub edge_route_pattern: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LoadBalancerConfig {
    pub fn parsed_algorithm(&self) -> LbAlgorithm {
        LbAlgorithm::parse(&self.algorithm)
    }

    pub async fn ensure_for_service(
        db: &PgPool,
        service_id: PrimaryKey,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
    ) -> Result<Self> {
        let row = sqlx::query_as!(
            LoadBalancerConfig,
            r#"
            INSERT INTO load_balancer_configs (service_id, project_id, environment_id)
            VALUES ($1, $2, $3)
            ON CONFLICT (service_id) DO UPDATE
               SET updated_at = load_balancer_configs.updated_at
            RETURNING id, service_id, project_id, environment_id, algorithm, health_path,
                      health_interval_secs, unhealthy_threshold, sticky_sessions,
                      edge_geo_enabled, edge_worker_name, edge_route_pattern,
                      created_at, updated_at
            "#,
            service_id,
            project_id,
            environment_id,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_service_id(db: &PgPool, service_id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            LoadBalancerConfig,
            r#"
            SELECT id, service_id, project_id, environment_id, algorithm, health_path,
                   health_interval_secs, unhealthy_threshold, sticky_sessions,
                   edge_geo_enabled, edge_worker_name, edge_route_pattern,
                   created_at, updated_at
              FROM load_balancer_configs
             WHERE service_id = $1
            "#,
            service_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn list_all_active(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            LoadBalancerConfig,
            r#"
            SELECT c.id, c.service_id, c.project_id, c.environment_id, c.algorithm, c.health_path,
                   c.health_interval_secs, c.unhealthy_threshold, c.sticky_sessions,
                   c.edge_geo_enabled, c.edge_worker_name, c.edge_route_pattern,
                   c.created_at, c.updated_at
              FROM load_balancer_configs c
              JOIN services s ON s.id = c.service_id
             WHERE s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY c.id ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_for_environment(
        db: &PgPool,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            LoadBalancerConfig,
            r#"
            SELECT id, service_id, project_id, environment_id, algorithm, health_path,
                   health_interval_secs, unhealthy_threshold, sticky_sessions,
                   edge_geo_enabled, edge_worker_name, edge_route_pattern,
                   created_at, updated_at
              FROM load_balancer_configs
             WHERE environment_id = $1
             ORDER BY id ASC
            "#,
            environment_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn update(
        db: &PgPool,
        service_id: PrimaryKey,
        algorithm: LbAlgorithm,
        raw_health_path: &str,
        health_interval_secs: i32,
        unhealthy_threshold: i32,
        sticky_sessions: bool,
    ) -> Result<Self> {
        let health_path = normalize_route_path(raw_health_path)?;
        let interval = health_interval_secs.clamp(5, 300);
        let threshold = unhealthy_threshold.clamp(1, 10);
        let row = sqlx::query_as!(
            LoadBalancerConfig,
            r#"
            UPDATE load_balancer_configs
               SET algorithm = $2,
                   health_path = $3,
                   health_interval_secs = $4,
                   unhealthy_threshold = $5,
                   sticky_sessions = $6,
                   updated_at = NOW()
             WHERE service_id = $1
            RETURNING id, service_id, project_id, environment_id, algorithm, health_path,
                      health_interval_secs, unhealthy_threshold, sticky_sessions,
                      edge_geo_enabled, edge_worker_name, edge_route_pattern,
                      created_at, updated_at
            "#,
            service_id,
            algorithm.as_str(),
            health_path,
            interval,
            threshold,
            sticky_sessions,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn set_edge_geo_state(
        db: &PgPool,
        service_id: PrimaryKey,
        enabled: bool,
        worker_name: &str,
        route_pattern: &str,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            UPDATE load_balancer_configs
               SET edge_geo_enabled = $2,
                   edge_worker_name = $3,
                   edge_route_pattern = $4,
                   updated_at = NOW()
             WHERE service_id = $1
            "#,
            service_id,
            enabled,
            worker_name,
            route_pattern,
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadBalancerBackend {
    pub id: PrimaryKey,
    pub config_id: PrimaryKey,
    pub target_service_id: Option<PrimaryKey>,
    pub external_url: String,
    pub label: String,
    pub region: String,
    pub path_prefix: String,
    pub weight: i32,
    pub enabled: bool,
    pub is_backup: bool,
    pub created_at: DateTime<Utc>,
}

pub struct CreateLoadBalancerBackend<'a> {
    pub config_id: PrimaryKey,
    pub target_service_id: Option<PrimaryKey>,
    pub external_url: &'a str,
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub is_backup: bool,
}

pub struct UpdateLoadBalancerBackend<'a> {
    pub id: PrimaryKey,
    pub config_id: PrimaryKey,
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub is_backup: bool,
    pub enabled: bool,
}

impl LoadBalancerBackend {
    pub async fn list_for_config(db: &PgPool, config_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            LoadBalancerBackend,
            r#"
            SELECT id, config_id, target_service_id, external_url, label, region,
                   path_prefix, weight, enabled, is_backup, created_at
              FROM load_balancer_backends
             WHERE config_id = $1
             ORDER BY LENGTH(path_prefix) DESC, is_backup ASC, id ASC
            "#,
            config_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find_by_id(db: &PgPool, id: PrimaryKey) -> Result<Self> {
        let row = sqlx::query_as!(
            LoadBalancerBackend,
            r#"
            SELECT id, config_id, target_service_id, external_url, label, region,
                   path_prefix, weight, enabled, is_backup, created_at
              FROM load_balancer_backends
             WHERE id = $1
            "#,
            id,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn create(db: &PgPool, input: CreateLoadBalancerBackend<'_>) -> Result<Self> {
        let existing = Self::list_for_config(db, input.config_id).await?;
        if existing.len() >= MAX_BACKENDS_PER_LB {
            return Err(AppError::BadRequest(format!(
                "A load balancer can have at most {MAX_BACKENDS_PER_LB} backends."
            )));
        }

        let path_prefix = normalize_route_path(input.path_prefix)?;
        let weight = input.weight.clamp(1, 1000);
        let region = normalize_region(input.region);
        let clean_label: String = input.label.trim().chars().take(64).collect();

        let external_url = if input.target_service_id.is_some() {
            String::new()
        } else {
            validate_external_backend_url(input.external_url)?
        };

        // Prevent duplicate (target_service_id, path_prefix) or (external_url, path_prefix).
        if existing.iter().any(|b| {
            b.path_prefix == path_prefix
                && ((input.target_service_id.is_some()
                    && b.target_service_id == input.target_service_id)
                    || (input.target_service_id.is_none()
                        && !external_url.is_empty()
                        && b.external_url.eq_ignore_ascii_case(&external_url)))
        }) {
            return Err(AppError::BadRequest(format!(
                "That backend is already registered on path '{path_prefix}'."
            )));
        }

        let row = sqlx::query_as!(
            LoadBalancerBackend,
            r#"
            INSERT INTO load_balancer_backends
                (config_id, target_service_id, external_url, label, region, path_prefix, weight, is_backup)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, config_id, target_service_id, external_url, label, region,
                      path_prefix, weight, enabled, is_backup, created_at
            "#,
            input.config_id,
            input.target_service_id,
            external_url,
            clean_label,
            region,
            path_prefix,
            weight,
            input.is_backup,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn update_rule(db: &PgPool, input: UpdateLoadBalancerBackend<'_>) -> Result<Self> {
        let path_prefix = normalize_route_path(input.path_prefix)?;
        let weight = input.weight.clamp(1, 1000);
        let region = normalize_region(input.region);
        let clean_label: String = input.label.trim().chars().take(64).collect();
        let row = sqlx::query_as!(
            LoadBalancerBackend,
            r#"
            UPDATE load_balancer_backends
               SET label = CASE WHEN $3 = '' THEN label ELSE $3 END,
                   region = $4,
                   path_prefix = $5,
                   weight = $6,
                   is_backup = $7,
                   enabled = $8
             WHERE id = $1 AND config_id = $2
            RETURNING id, config_id, target_service_id, external_url, label, region,
                      path_prefix, weight, enabled, is_backup, created_at
            "#,
            input.id,
            input.config_id,
            clean_label,
            region,
            path_prefix,
            weight,
            input.is_backup,
            input.enabled,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn delete(db: &PgPool, id: PrimaryKey, config_id: PrimaryKey) -> Result<()> {
        sqlx::query!(
            "DELETE FROM load_balancer_backends WHERE id = $1 AND config_id = $2",
            id,
            config_id,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Removes any auto-synced external backends matching `external_url` and
    /// returns the affected `environment_id`s so routes and Edge Geo Workers
    /// can be resynced immediately.
    pub async fn delete_by_external_url(
        db: &PgPool,
        external_url: &str,
    ) -> Result<Vec<PrimaryKey>> {
        let clean = external_url.trim().trim_end_matches('/');
        if clean.is_empty() {
            return Ok(Vec::new());
        }
        let env_ids = sqlx::query_scalar!(
            r#"
            DELETE FROM load_balancer_backends b
             USING load_balancer_configs c
             WHERE b.config_id = c.id
               AND b.target_service_id IS NULL
               AND LOWER(b.external_url) = LOWER($1)
            RETURNING c.environment_id
            "#,
            clean,
        )
        .fetch_all(db)
        .await?;
        Ok(env_ids)
    }

    pub async fn set_enabled(
        db: &PgPool,
        id: PrimaryKey,
        config_id: PrimaryKey,
        enabled: bool,
    ) -> Result<()> {
        sqlx::query!(
            "UPDATE load_balancer_backends SET enabled = $3 WHERE id = $1 AND config_id = $2",
            id,
            config_id,
            enabled,
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

/// Validates and normalizes an HTTP path prefix or health path (e.g. `/`, `/api`, `/healthz`).
pub fn normalize_route_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_string());
    }
    if trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(AppError::BadRequest(
            "Path must be a clean ASCII URL path starting with '/' (no spaces, '..', or query string)."
                .into(),
        ));
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let normalized = with_slash.trim_end_matches('/');
    if normalized.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

pub fn normalize_region(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if clean.is_empty() {
        "local".to_string()
    } else {
        clean
    }
}

/// Validates an external/remote backend URL using Homebody's strict HTTPS + SSRF guard
/// and returns its canonicalized ASCII origin (`https://host[:port]`).
pub fn validate_external_backend_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Select a service or enter a public HTTPS backend URL.".into(),
        ));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(AppError::BadRequest(
            "External backend URL must contain only printable ASCII characters.".into(),
        ));
    }
    crate::infra::plugins::hooks::validate_webhook_url(trimmed)?;
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| AppError::BadRequest("Invalid external backend URL.".into()))?;
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err(AppError::BadRequest(
            "External backend URL must be a bare HTTPS origin (e.g. https://eu.example.com) without path, query, or fragment.".into(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_regions_and_algorithms() {
        assert_eq!(normalize_route_path("").unwrap(), "/");
        assert_eq!(normalize_route_path("/").unwrap(), "/");
        assert_eq!(normalize_route_path("api/v1/").unwrap(), "/api/v1");
        assert_eq!(normalize_route_path("/healthz").unwrap(), "/healthz");
        assert!(normalize_route_path("/../etc").is_err());
        assert!(normalize_route_path("/api?foo=bar").is_err());
        assert!(normalize_route_path("/bad path").is_err());

        assert_eq!(normalize_region("US-East!"), "us-east");
        assert_eq!(normalize_region("   "), "local");

        assert_eq!(
            LbAlgorithm::parse("least_connections"),
            LbAlgorithm::LeastConnections
        );
        assert_eq!(LbAlgorithm::parse("canary"), LbAlgorithm::Weighted);
        assert_eq!(LbAlgorithm::parse("ip_hash"), LbAlgorithm::IpHash);
        assert_eq!(LbAlgorithm::parse("anything"), LbAlgorithm::RoundRobin);

        assert!(validate_external_backend_url("https://eu-node.homebody.nexus").is_ok());
        assert!(validate_external_backend_url("http://127.0.0.1:8080").is_err());
        assert!(validate_external_backend_url("https://169.254.169.254").is_err());
    }
}
