//! **Homebody Backups** — built-in, zero-container encrypted backup & restore
//! engine for databases (PostgreSQL, SQLite, Redis) and stateful volumes.
//!
//! Snapshots are compressed & AES-256-GCM encrypted using Homebody's
//! `ENCRYPTION_KEY`, stored either locally on disk (default, $0, zero setup)
//! or uploaded to any S3-compatible bucket (Cloudflare R2, AWS S3, Backblaze
//! B2, MinIO) via pure-Rust AWS SigV4 signing.

use crate::domain::environment::Environment;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::ServiceStatus;
use crate::infra::db::DbPool;
use crate::infra::encryption;
use crate::prelude::*;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

type HmacSha256 = Hmac<Sha256>;

const MAX_BACKUP_BYTES: usize = 512 * 1024 * 1024; // 512 MiB safety cap per snapshot

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupStorageBackend {
    #[default]
    Local,
    S3,
}

impl BackupStorageBackend {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "s3" | "r2" | "b2" => Self::S3,
            _ => Self::Local,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Local => "Local Encrypted Disk",
            Self::S3 => "S3 / Cloudflare R2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupSchedule {
    Manual,
    Every6Hours,
    #[default]
    Daily,
    Weekly,
}

impl BackupSchedule {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Self::Manual,
            "every_6_hours" | "6h" => Self::Every6Hours,
            "weekly" | "7d" => Self::Weekly,
            _ => Self::Daily,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Every6Hours => "every_6_hours",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Manual => "Manual only",
            Self::Every6Hours => "Every 6 hours",
            Self::Daily => "Daily (24h)",
            Self::Weekly => "Weekly (7d)",
        }
    }

    pub fn interval(&self) -> Option<chrono::Duration> {
        match self {
            Self::Manual => None,
            Self::Every6Hours => Some(chrono::Duration::hours(6)),
            Self::Daily => Some(chrono::Duration::hours(24)),
            Self::Weekly => Some(chrono::Duration::days(7)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupEngine {
    Postgres,
    Sqlite,
    Redis,
    Volume,
}

impl BackupEngine {
    pub fn detect(service: &Service) -> Self {
        let img = service.image.to_ascii_lowercase();
        // Only fall back to slug matching for plugin/image services so normal
        // Git web apps named e.g. `redis-ui` or `postgres-admin` are never
        // misclassified as databases.
        let use_slug = service.source_kind
            != crate::domain::value_objects::orchestrator::ServiceSourceKind::Git;
        let slug = service.slug.as_str();
        if img.contains("postgres") || (use_slug && slug.contains("postgres")) {
            Self::Postgres
        } else if img.contains("sqlite")
            || img.contains("litestream")
            || (use_slug && slug.contains("sqlite"))
        {
            Self::Sqlite
        } else if img.contains("redis")
            || img.contains("valkey")
            || (use_slug && slug.contains("redis"))
        {
            Self::Redis
        } else {
            Self::Volume
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" => Self::Postgres,
            "sqlite" => Self::Sqlite,
            "redis" => Self::Redis,
            _ => Self::Volume,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Sqlite => "sqlite",
            Self::Redis => "redis",
            Self::Volume => "volume",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Sqlite => "SQLite",
            Self::Redis => "Redis",
            Self::Volume => "Volume Archive",
        }
    }

    pub fn file_ext(&self) -> &'static str {
        match self {
            Self::Postgres => "dump",
            Self::Sqlite => "db",
            Self::Redis => "rdb",
            Self::Volume => "tar.gz",
        }
    }

    pub fn is_stateful_default(service: &Service) -> bool {
        let img = service.image.to_ascii_lowercase();
        let slug = service.slug.as_str();
        matches!(
            Self::detect(service),
            Self::Postgres | Self::Sqlite | Self::Redis
        ) || img.contains("minio")
            || slug.contains("minio")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupsConfig {
    #[serde(default)]
    pub backend: BackupStorageBackend,
    #[serde(default)]
    pub schedule: BackupSchedule,
    #[serde(default = "default_retention")]
    pub retention_count: u32,
    #[serde(default = "default_true")]
    pub pre_delete_snapshot: bool,
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default = "default_s3_region")]
    pub s3_region: String,
    #[serde(default = "default_s3_prefix")]
    pub s3_prefix: String,
    #[serde(default)]
    pub s3_access_key_id: String,
    #[serde(default)]
    pub s3_secret_access_key: String,
}

fn default_retention() -> u32 {
    7
}

fn default_true() -> bool {
    true
}

fn default_s3_region() -> String {
    "auto".to_string()
}

fn default_s3_prefix() -> String {
    "homebody-backups".to_string()
}

impl Default for BackupsConfig {
    fn default() -> Self {
        Self {
            backend: BackupStorageBackend::Local,
            schedule: BackupSchedule::Daily,
            retention_count: default_retention(),
            pre_delete_snapshot: true,
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_region: default_s3_region(),
            s3_prefix: default_s3_prefix(),
            s3_access_key_id: String::new(),
            s3_secret_access_key: String::new(),
        }
    }
}

impl BackupsConfig {
    pub fn s3_configured(&self) -> bool {
        !self.s3_endpoint.trim().is_empty()
            && !self.s3_bucket.trim().is_empty()
            && !self.s3_access_key_id.trim().is_empty()
            && !self.s3_secret_access_key.trim().is_empty()
    }

    /// Infers the active off-site S3 provider preset from `s3_endpoint` so the
    /// `/node` form opens on the matching radio chip without extra DB state.
    pub fn s3_provider(&self) -> &'static str {
        let ep = self.s3_endpoint.trim();
        if ep.is_empty() {
            return "aws";
        }
        let host = url::Url::parse(ep)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        if host.ends_with(".amazonaws.com") {
            "aws"
        } else if host.ends_with(".r2.cloudflarestorage.com") {
            "r2"
        } else if host.ends_with(".backblazeb2.com") {
            "b2"
        } else {
            "custom"
        }
    }

    /// Extracts the Cloudflare Account ID from a saved R2 endpoint URL.
    pub fn r2_account_id(&self) -> &str {
        let ep = self.s3_endpoint.trim();
        let Some(rest) = ep.strip_prefix("https://") else {
            return "";
        };
        let host = rest.split('/').next().unwrap_or("");
        host.strip_suffix(".r2.cloudflarestorage.com").unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct UpdateBackupsConfig {
    pub backend: BackupStorageBackend,
    pub schedule: BackupSchedule,
    pub retention_count: u32,
    pub pre_delete_snapshot: bool,
    pub s3_endpoint: String,
    pub s3_bucket: String,
    pub s3_region: String,
    pub s3_prefix: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BackupsStatusView {
    pub config: BackupsConfig,
    pub local_dir_display: String,
    pub total_snapshots: i64,
    pub total_size_label: String,
    pub archived_backups: Vec<ServiceBackup>,
    pub ready: bool,
    pub status_badge: &'static str,
    pub status_badge_class: &'static str,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceBackup {
    pub id: PrimaryKey,
    pub project_id: Option<PrimaryKey>,
    pub environment_id: Option<PrimaryKey>,
    pub service_id: Option<PrimaryKey>,
    pub project_name: String,
    pub environment_name: String,
    pub service_name: String,
    pub engine: String,
    pub trigger_kind: String,
    pub status: String,
    pub storage_backend: String,
    pub storage_key: String,
    pub size_bytes: i64,
    pub encrypted: bool,
    pub summary: String,
    pub logs: String,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

impl ServiceBackup {
    pub fn is_service_deleted(&self) -> bool {
        self.service_id.is_none()
    }

    pub fn belongs_to_service(&self, service_id: &PrimaryKey) -> bool {
        self.service_id == Some(*service_id)
    }

    pub fn origin_label(&self) -> String {
        match (
            self.project_name.trim().is_empty(),
            self.environment_name.trim().is_empty(),
        ) {
            (false, false) => format!("{} / {}", self.project_name, self.environment_name),
            (false, true) => self.project_name.clone(),
            (true, false) => self.environment_name.clone(),
            (true, true) => "archived".to_string(),
        }
    }

    pub fn engine_label(&self) -> &'static str {
        BackupEngine::parse(&self.engine).label()
    }

    pub fn size_label(&self) -> String {
        format_bytes(self.size_bytes.max(0) as u64)
    }

    pub fn storage_label(&self) -> &'static str {
        BackupStorageBackend::parse(&self.storage_backend).label()
    }

    pub fn badge_class(&self) -> &'static str {
        match self.status.as_str() {
            "succeeded" => "badge-success",
            "failed" => "badge-danger",
            _ => "badge-warning",
        }
    }

    pub fn trigger_label(&self) -> &'static str {
        match self.trigger_kind.as_str() {
            "scheduled" => "scheduled",
            "pre_delete" => "pre-delete",
            _ => "manual",
        }
    }

    pub fn download_filename(&self) -> String {
        let ext = BackupEngine::parse(&self.engine).file_ext();
        let safe_name: String = self
            .service_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let clean = safe_name.trim_matches('-');
        let stem = if clean.is_empty() { "service" } else { clean };
        format!(
            "{stem}-{}-b{}.{ext}",
            self.created_at.format("%Y%m%d-%H%M%S"),
            self.id
        )
    }

    pub async fn find_by_id(db: &DbPool, id: PrimaryKey) -> Result<Self> {
        let row = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn list_for_environment(
        db: &DbPool,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE environment_id = $2
                OR (project_id = $1 AND environment_id IS NULL)
             ORDER BY created_at DESC, id DESC
             LIMIT $3
            "#,
            project_id,
            environment_id,
            limit
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_for_service(
        db: &DbPool,
        service_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE service_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT $2
            "#,
            service_id,
            limit
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Lists completed snapshots that can be restored into a database service
    /// of `engine` within `project_id` (this service's own snapshots first,
    /// followed by compatible same-engine snapshots in the same project,
    /// including pre-delete/archived snapshots from replaced databases).
    pub async fn list_restorable_for_database(
        db: &DbPool,
        project_id: PrimaryKey,
        service_id: PrimaryKey,
        engine: BackupEngine,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE project_id = $1
               AND status = 'succeeded'
               AND storage_key <> ''
               AND engine = $2
             ORDER BY (service_id = $3) DESC NULLS LAST, created_at DESC, id DESC
             LIMIT $4
            "#,
            project_id,
            engine.as_str(),
            service_id,
            limit
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Lists backups whose source service/database (or environment/project) has
    /// been deleted so admins can still download or prune them from `/node`.
    pub async fn list_archived(db: &DbPool, limit: i64) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE service_id IS NULL
             ORDER BY created_at DESC, id DESC
             LIMIT $1
            "#,
            limit
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn latest_succeeded_for_service(
        db: &DbPool,
        service_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            ServiceBackup,
            r#"
            SELECT id, project_id, environment_id, service_id,
                   project_name, environment_name, service_name,
                   engine, trigger_kind, status, storage_backend, storage_key,
                   size_bytes, encrypted, summary, logs, created_at, completed_at
              FROM service_backups
             WHERE service_id = $1
               AND status = 'succeeded'
             ORDER BY created_at DESC, id DESC
             LIMIT 1
            "#,
            service_id
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn total_stats(db: &DbPool) -> Result<(i64, i64)> {
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) as "count!",
                   COALESCE(SUM(size_bytes), 0)::BIGINT as "total_bytes!"
              FROM service_backups
             WHERE status = 'succeeded'
            "#
        )
        .fetch_one(db)
        .await?;
        Ok((row.count, row.total_bytes))
    }
}

pub async fn load_config(db: &DbPool) -> Result<BackupsConfig> {
    let raw =
        sqlx::query_scalar!("SELECT config_encrypted FROM homebody_backups_config WHERE id = 1")
            .fetch_optional(db)
            .await?;

    let Some(stored) = raw else {
        return Ok(BackupsConfig::default());
    };
    if stored.is_empty() {
        return Ok(BackupsConfig::default());
    }
    let decrypted = encryption::decrypt(&stored).map_err(|err| {
        tracing::error!(
            error = %err,
            "Failed to decrypt homebody_backups_config (check ENCRYPTION_KEY / ENCRYPTION_KEY_PREVIOUS)"
        );
        err
    })?;
    Ok(serde_json::from_str::<BackupsConfig>(&decrypted).unwrap_or_default())
}

fn validate_s3_endpoint(raw: &str) -> Result<()> {
    let parsed = url::Url::parse(raw).map_err(|_| {
        AppError::BadRequest("Enter a valid S3 / Cloudflare R2 endpoint URL (https://...).".into())
    })?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(AppError::BadRequest(
            "S3 endpoint must use https:// (or http:// for a local LAN MinIO server).".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::BadRequest(
            "S3 endpoint URL must not contain embedded credentials.".into(),
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(AppError::BadRequest(
            "S3 endpoint URL must include a host.".into(),
        ));
    };
    match host {
        url::Host::Ipv4(ip) => {
            if ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
                return Err(AppError::BadRequest(
                    "S3 endpoint cannot target link-local or cloud metadata IP addresses.".into(),
                ));
            }
            if scheme == "http" && !(ip.is_private() || ip.is_loopback()) {
                return Err(AppError::BadRequest(
                    "Remote S3 endpoints must use https:// (http:// is only allowed for loopback/LAN MinIO)."
                        .into(),
                ));
            }
        }
        url::Host::Ipv6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                if v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() {
                    return Err(AppError::BadRequest(
                        "S3 endpoint cannot target link-local or cloud metadata IP addresses."
                            .into(),
                    ));
                }
                if scheme == "http" && !(v4.is_private() || v4.is_loopback()) {
                    return Err(AppError::BadRequest(
                        "Remote S3 endpoints must use https:// (http:// is only allowed for loopback/LAN MinIO)."
                            .into(),
                    ));
                }
            } else {
                let seg0 = ip.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                if is_link_local || ip.is_unspecified() || ip.is_multicast() {
                    return Err(AppError::BadRequest(
                        "S3 endpoint cannot target link-local or cloud metadata IP addresses."
                            .into(),
                    ));
                }
                if scheme == "http" && !(ip.is_loopback() || is_ula) {
                    return Err(AppError::BadRequest(
                        "Remote S3 endpoints must use https:// (http:// is only allowed for loopback/LAN MinIO)."
                            .into(),
                    ));
                }
            }
        }
        url::Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            let is_local_domain = lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".lan");
            if lower.is_empty() || lower == "metadata.google.internal" {
                return Err(AppError::BadRequest("Invalid S3 endpoint hostname.".into()));
            }
            if scheme == "http" && !is_local_domain {
                return Err(AppError::BadRequest(
                    "Remote S3 endpoints must use https:// (http:// is only allowed for local LAN MinIO)."
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

pub async fn save_config(db: &DbPool, req: UpdateBackupsConfig) -> Result<BackupsConfig> {
    let existing = load_config(db).await?;

    let s3_bucket = req.s3_bucket.trim().trim_matches('/').to_string();
    let s3_endpoint = normalize_s3_endpoint(&req.s3_endpoint, &s3_bucket);
    let mut s3_region = if req.s3_region.trim().is_empty() {
        "auto".to_string()
    } else {
        req.s3_region.trim().to_string()
    };
    if is_known_lowercase_s3_endpoint(&s3_endpoint) {
        s3_region = s3_region.to_ascii_lowercase();
    }
    let s3_prefix = req.s3_prefix.trim().trim_matches('/').to_string();
    let s3_access_key_id = req.s3_access_key_id.trim().to_string();
    let s3_secret_access_key = match req.s3_secret_access_key {
        Some(secret) if !secret.trim().is_empty() => secret.trim().to_string(),
        _ => existing.s3_secret_access_key,
    };

    if req.backend == BackupStorageBackend::S3 {
        validate_s3_endpoint(&s3_endpoint)?;
        if s3_bucket.is_empty() {
            return Err(AppError::BadRequest("Enter a bucket name.".into()));
        }
        if s3_access_key_id.is_empty() || s3_secret_access_key.is_empty() {
            return Err(AppError::BadRequest(
                "Enter both the S3 Access Key ID and Secret Access Key.".into(),
            ));
        }
    }

    let cfg = BackupsConfig {
        backend: req.backend,
        schedule: req.schedule,
        retention_count: req.retention_count.clamp(1, 100),
        pre_delete_snapshot: req.pre_delete_snapshot,
        s3_endpoint,
        s3_bucket,
        s3_region,
        s3_prefix,
        s3_access_key_id,
        s3_secret_access_key,
    };

    let json = serde_json::to_string(&cfg)
        .map_err(|e| AppError::Internal(format!("Failed to serialize backups config: {e}")))?;
    let encrypted = encryption::encrypt(&json)?;

    sqlx::query!(
        r#"
        INSERT INTO homebody_backups_config (id, config_encrypted, updated_at)
        VALUES (1, $1, NOW())
        ON CONFLICT (id) DO UPDATE SET
            config_encrypted = EXCLUDED.config_encrypted,
            updated_at = NOW()
        "#,
        encrypted
    )
    .execute(db)
    .await?;

    Ok(cfg)
}

pub async fn inspect_status(
    db: &DbPool,
    notice: Option<String>,
    error: Option<String>,
) -> BackupsStatusView {
    let config = load_config(db).await.unwrap_or_default();
    let (total_snapshots, total_bytes) = ServiceBackup::total_stats(db).await.unwrap_or((0, 0));
    let archived_backups = ServiceBackup::list_archived(db, 25)
        .await
        .unwrap_or_default();
    let local_dir = local_backups_dir();
    let ready = match config.backend {
        BackupStorageBackend::Local => true,
        BackupStorageBackend::S3 => config.s3_configured(),
    };
    let (status_badge, status_badge_class) = if !ready {
        ("needs credentials", "badge-warning")
    } else if config.backend == BackupStorageBackend::S3 {
        ("s3 / r2 ready", "badge-success")
    } else {
        ("local ready", "badge-success")
    };

    BackupsStatusView {
        config,
        local_dir_display: local_dir.display().to_string(),
        total_snapshots,
        total_size_label: format_bytes(total_bytes.max(0) as u64),
        archived_backups,
        ready,
        status_badge,
        status_badge_class,
        notice,
        error,
    }
}

pub fn local_backups_dir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        if let Ok(explicit) = std::env::var("HOMEBODY_BACKUPS_DIR")
            && !explicit.trim().is_empty()
        {
            return PathBuf::from(explicit.trim());
        }
        let system_dir = PathBuf::from("/var/lib/homebody/backups");
        if std::fs::create_dir_all(&system_dir).is_ok() {
            return system_dir;
        }
        if let Ok(home) = std::env::var("HOME") {
            let user_dir = PathBuf::from(home).join(".homebody").join("backups");
            if std::fs::create_dir_all(&user_dir).is_ok() {
                return user_dir;
            }
        }
        PathBuf::from(".homebody-backups")
    })
    .clone()
}

/// Runs a database-aware encrypted snapshot for `service`, stores it in the
/// configured backend (Local Disk or S3/R2), records metadata in Postgres, and
/// enforces the configured retention count.
pub async fn run_service_backup(
    db: &DbPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    trigger_kind: &str,
) -> Result<ServiceBackup> {
    if service.is_native_builtin_plugin() {
        return Err(AppError::BadRequest(
            "Built-in host plugins cannot be backed up.".into(),
        ));
    }
    let caps = crate::infra::capabilities::current();
    let local_docker = caps.local_docker_workloads_enabled();
    let use_remote_fleet = if local_docker {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        if !caps.fleet_enabled() {
            return Err(AppError::Forbidden(
                "On-demand snapshots are not available on this relay-only hub.".into(),
            ));
        }
        true
    };

    let cfg = load_config(db).await.unwrap_or_default();
    let engine = BackupEngine::detect(service);

    let backup_id = sqlx::query_scalar!(
        r#"
        INSERT INTO service_backups (
            project_id, environment_id, service_id,
            project_name, environment_name, service_name,
            engine, trigger_kind, status, storage_backend, summary
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'running', $9, 'Taking encrypted snapshot...')
        RETURNING id
        "#,
        project.id,
        env.id,
        service.id,
        project.name,
        env.name,
        service.name,
        engine.as_str(),
        trigger_kind,
        cfg.backend.as_str(),
    )
    .fetch_one(db)
    .await?;

    let backup_res = if use_remote_fleet {
        execute_remote_fleet_backup(db, &cfg, project, env, service, engine, backup_id).await
    } else {
        execute_backup_inner(&cfg, project, env, service, engine, backup_id).await
    };

    match backup_res {
        Ok((storage_key, size_bytes, logs)) => {
            let summary = format!(
                "{} snapshot ({}) stored on {} (AES-256-GCM encrypted)",
                engine.label(),
                format_bytes(size_bytes as u64),
                cfg.backend.label()
            );
            sqlx::query!(
                r#"
                UPDATE service_backups
                   SET status = 'succeeded',
                       storage_key = $1,
                       size_bytes = $2,
                       summary = $3,
                       logs = $4,
                       completed_at = NOW()
                 WHERE id = $5
                "#,
                storage_key,
                size_bytes,
                summary,
                logs,
                backup_id
            )
            .execute(db)
            .await?;

            // Enforce retention count automatically so storage never grows unbounded.
            if let Err(err) = prune_old_backups_for_service(db, &cfg, service.id).await {
                warn!(service_id = service.id, %err, "backup retention prune skipped");
            }

            ServiceBackup::find_by_id(db, backup_id).await
        }
        Err(err) => {
            let err_msg = err.to_string();
            let _ = sqlx::query!(
                r#"
                UPDATE service_backups
                   SET status = 'failed',
                       summary = $1,
                       logs = $2,
                       completed_at = NOW()
                 WHERE id = $3
                "#,
                format!("Backup failed: {err_msg}"),
                err_msg,
                backup_id
            )
            .execute(db)
            .await;
            let _ = crate::infra::alerts::emit_for_user_now(
                db,
                project.user_id,
                crate::domain::notification_event::AlertEvent::BackupFailed,
                &format!("Backup failed: {}", service.name),
                &format!("{} ({}): {}", project.name, env.name, err_msg),
                &format!("/projects/{}?env={}", project.id, env.id),
                &format!("backup-failed-{}", service.id),
            )
            .await;
            Err(err)
        }
    }
}

async fn execute_backup_inner(
    cfg: &BackupsConfig,
    project: &Project,
    env: &Environment,
    service: &Service,
    engine: BackupEngine,
    backup_id: PrimaryKey,
) -> Result<(String, i64, String)> {
    let container = resolve_running_container(project, env, service).await?;
    let mut log_lines = vec![format!(
        "[homebody:backups] engine={} container={} backend={}",
        engine.as_str(),
        container,
        cfg.backend.as_str()
    )];

    let raw_bytes = match engine {
        BackupEngine::Postgres => dump_postgres(&container, service, &mut log_lines).await?,
        BackupEngine::Sqlite => dump_sqlite(&container, service, &mut log_lines).await?,
        BackupEngine::Redis => dump_redis(&container, service, &mut log_lines).await?,
        BackupEngine::Volume => dump_volume(&container, &mut log_lines).await?,
    };

    if raw_bytes.is_empty() {
        return Err(AppError::Internal(
            "Snapshot produced 0 bytes — verify the database container is initialized and running."
                .into(),
        ));
    }
    if raw_bytes.len() > MAX_BACKUP_BYTES {
        return Err(AppError::BadRequest(format!(
            "Snapshot size ({}) exceeds the 512 MiB inline backup limit.",
            format_bytes(raw_bytes.len() as u64)
        )));
    }

    let raw_len = raw_bytes.len();
    log_lines.push(format!(
        "[homebody:backups] captured {raw_len} raw bytes; encrypting with AES-256-GCM..."
    ));

    let encrypted = encryption::encrypt_bytes(&raw_bytes)?;
    drop(raw_bytes);
    let size_bytes = encrypted.len() as i64;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let storage_key = format!(
        "p{}-e{}-s{}/{}-{}-b{}.{}.hbbk",
        project.id,
        env.id,
        service.id,
        service.slug.as_str(),
        stamp,
        backup_id,
        engine.file_ext()
    );

    write_encrypted_backup(cfg, &storage_key, &encrypted).await?;
    log_lines.push(format!(
        "[homebody:backups] stored {} ({}) at {}",
        cfg.backend.label(),
        format_bytes(encrypted.len() as u64),
        storage_key
    ));

    Ok((storage_key, size_bytes, log_lines.join("\n")))
}

async fn execute_remote_fleet_backup(
    db: &DbPool,
    cfg: &BackupsConfig,
    project: &Project,
    env: &Environment,
    service: &Service,
    engine: BackupEngine,
    backup_id: PrimaryKey,
) -> Result<(String, i64, String)> {
    let agent_logs = match crate::infra::fleet::run_remote_service_backup_dump(
        db, project, env, service, engine, backup_id,
    )
    .await
    {
        Ok(logs) => logs,
        Err(agent_err) => {
            // If the server-side blob upload handler recorded the exact S3/storage
            // failure on the in-progress backup row, surface that actionable error
            // instead of the agent's generic HTTP status message.
            if let Ok(existing) = ServiceBackup::find_by_id(db, backup_id).await {
                let recorded = existing.logs.trim();
                if !recorded.is_empty() {
                    return Err(AppError::Internal(recorded.to_string()));
                }
            }
            return Err(agent_err);
        }
    };
    let stored = ServiceBackup::find_by_id(db, backup_id).await?;
    if stored.storage_key.is_empty() || stored.size_bytes <= 0 {
        return Err(AppError::Internal(
            "Remote compute node finished backup job without uploading snapshot data.".into(),
        ));
    }
    let mut log_lines = vec![format!(
        "[homebody:backups] engine={} backend={} target=remote-fleet",
        engine.as_str(),
        cfg.backend.as_str()
    )];
    if !agent_logs.trim().is_empty() {
        log_lines.push(agent_logs.trim().to_string());
    }
    log_lines.push(format!(
        "[homebody:backups] stored {} ({}) at {}",
        cfg.backend.label(),
        format_bytes(stored.size_bytes.max(0) as u64),
        stored.storage_key
    ));
    Ok((stored.storage_key, stored.size_bytes, log_lines.join("\n")))
}

/// Encrypts and writes raw backup bytes uploaded by an authenticated Fleet node
/// agent for an in-progress `service_backups` row (`backup_id`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_remote_service_backup_bytes(
    db: &DbPool,
    backup_id: PrimaryKey,
    expected_project_id: PrimaryKey,
    expected_environment_id: PrimaryKey,
    expected_service_id: PrimaryKey,
    service_slug: &str,
    engine: BackupEngine,
    raw_bytes: &[u8],
) -> Result<()> {
    if raw_bytes.is_empty() {
        return Err(AppError::BadRequest(
            "Snapshot produced 0 bytes. Verify the database container is initialized and running."
                .into(),
        ));
    }
    if raw_bytes.len() > MAX_BACKUP_BYTES {
        return Err(AppError::BadRequest(format!(
            "Snapshot size ({}) exceeds the 512 MiB inline backup limit.",
            format_bytes(raw_bytes.len() as u64)
        )));
    }

    let backup = ServiceBackup::find_by_id(db, backup_id).await?;
    if backup.status != "running"
        || !backup.storage_key.is_empty()
        || backup.project_id != Some(expected_project_id)
        || backup.environment_id != Some(expected_environment_id)
        || backup.service_id != Some(expected_service_id)
    {
        return Err(AppError::Forbidden(
            "Backup record is not an active upload target for this service.".into(),
        ));
    }

    let cfg = match load_config(db).await {
        Ok(cfg) => cfg,
        Err(err) => {
            let err_msg = format!("Failed to load backup storage configuration: {err}");
            let _ = sqlx::query!(
                "UPDATE service_backups SET logs = $1 WHERE id = $2 AND status = 'running'",
                err_msg,
                backup_id
            )
            .execute(db)
            .await;
            return Err(err);
        }
    };
    let encrypted = encryption::encrypt_bytes(raw_bytes)?;
    let size_bytes = encrypted.len() as i64;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let clean_slug: String = service_slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let safe_slug = clean_slug.trim_matches('-');
    let slug = if safe_slug.is_empty() {
        "service"
    } else {
        safe_slug
    };
    let storage_key = format!(
        "p{}-e{}-s{}/{}-{}-b{}.{}.hbbk",
        expected_project_id,
        expected_environment_id,
        expected_service_id,
        slug,
        stamp,
        backup_id,
        engine.file_ext()
    );

    if let Err(err) = write_encrypted_backup(&cfg, &storage_key, &encrypted).await {
        let err_msg = err.to_string();
        tracing::warn!(
            backup_id,
            service_id = expected_service_id,
            backend = cfg.backend.as_str(),
            error = %err_msg,
            "remote service backup storage write failed"
        );
        let _ = sqlx::query!(
            "UPDATE service_backups SET logs = $1 WHERE id = $2 AND status = 'running'",
            err_msg,
            backup_id
        )
        .execute(db)
        .await;
        return Err(err);
    }

    sqlx::query!(
        r#"
        UPDATE service_backups
           SET storage_backend = $1,
               storage_key = $2,
               size_bytes = $3
         WHERE id = $4
           AND status = 'running'
        "#,
        cfg.backend.as_str(),
        storage_key,
        size_bytes,
        backup_id
    )
    .execute(db)
    .await?;

    Ok(())
}

/// Restores a previously captured snapshot directly into the running service
/// container using its database-native restore engine (local Docker or remote
/// Fleet compute node).
pub async fn restore_service_backup(
    db: &DbPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    backup: &ServiceBackup,
) -> Result<String> {
    if backup.status != "succeeded" || backup.storage_key.is_empty() {
        return Err(AppError::BadRequest(
            "Only completed snapshots can be restored.".into(),
        ));
    }

    let caps = crate::infra::capabilities::current();
    let local_docker = caps.local_docker_workloads_enabled();
    let use_remote_fleet = if local_docker {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        if !caps.fleet_enabled() {
            return Err(AppError::Forbidden(
                "Snapshot restores are not available on this relay-only hub.".into(),
            ));
        }
        true
    };

    let engine = BackupEngine::parse(&backup.engine);
    let restored_bytes = if use_remote_fleet {
        crate::infra::fleet::run_remote_service_backup_restore(
            db, project, env, service, engine, backup.id,
        )
        .await?;
        backup.size_bytes.max(0) as u64
    } else {
        let cfg = load_config(db).await.unwrap_or_default();
        let backend = BackupStorageBackend::parse(&backup.storage_backend);
        let raw_bytes = read_decrypted_backup(&cfg, backend, &backup.storage_key).await?;
        let container = resolve_running_container(project, env, service).await?;

        match engine {
            BackupEngine::Postgres => restore_postgres(&container, service, &raw_bytes).await?,
            BackupEngine::Sqlite => restore_sqlite(&container, service, &raw_bytes).await?,
            BackupEngine::Redis => restore_redis(&container, &raw_bytes).await?,
            BackupEngine::Volume => restore_volume(&container, &raw_bytes).await?,
        }
        raw_bytes.len() as u64
    };

    info!(
        backup_id = backup.id,
        service_id = service.id,
        engine = engine.as_str(),
        bytes = restored_bytes,
        "restored service backup"
    );
    Ok(format!(
        "Restored {} snapshot #{} ({}) into {}",
        engine.label(),
        backup.id,
        format_bytes(restored_bytes),
        service.name
    ))
}

/// Decrypts a snapshot and returns `(download_filename, raw_bytes)`.
pub async fn download_backup_bytes(
    db: &DbPool,
    backup: &ServiceBackup,
) -> Result<(String, Vec<u8>)> {
    if backup.status != "succeeded" || backup.storage_key.is_empty() {
        return Err(AppError::BadRequest(
            "This backup does not have a downloadable snapshot.".into(),
        ));
    }
    let cfg = load_config(db).await.unwrap_or_default();
    let backend = BackupStorageBackend::parse(&backup.storage_backend);
    let raw = read_decrypted_backup(&cfg, backend, &backup.storage_key).await?;
    Ok((backup.download_filename(), raw))
}

/// Marks any `service_backups` rows stuck in `'running'` from a previous server
/// crash as `'failed'` so the backup history stays accurate.
pub async fn recover_interrupted_backups(db: &DbPool) {
    let _ = sqlx::query!(
        r#"
        UPDATE service_backups
           SET status = 'failed',
               summary = 'Backup interrupted by server restart',
               completed_at = NOW()
         WHERE status = 'running'
        "#
    )
    .execute(db)
    .await;
}

/// Removes a backup's encrypted blob from storage and deletes its DB record.
/// Propagates storage deletion errors (other than missing/404 blobs) so blobs
/// are not silently orphaned when S3/disk removal fails.
pub async fn delete_backup(db: &DbPool, backup: &ServiceBackup) -> Result<()> {
    let cfg = load_config(db).await.unwrap_or_default();
    delete_backup_with_config(db, &cfg, backup).await
}

async fn delete_backup_with_config(
    db: &DbPool,
    cfg: &BackupsConfig,
    backup: &ServiceBackup,
) -> Result<()> {
    if !backup.storage_key.is_empty() {
        let backend = BackupStorageBackend::parse(&backup.storage_backend);
        delete_stored_backup(cfg, backend, &backup.storage_key).await?;
    }
    sqlx::query!("DELETE FROM service_backups WHERE id = $1", backup.id)
        .execute(db)
        .await?;
    Ok(())
}

async fn prune_old_backups_for_service(
    db: &DbPool,
    cfg: &BackupsConfig,
    service_id: PrimaryKey,
) -> Result<usize> {
    let keep = i64::from(cfg.retention_count.clamp(1, 100));
    let all = sqlx::query_as!(
        ServiceBackup,
        r#"
        SELECT id, project_id, environment_id, service_id,
               project_name, environment_name, service_name,
               engine, trigger_kind, status, storage_backend, storage_key,
               size_bytes, encrypted, summary, logs, created_at, completed_at
          FROM service_backups
         WHERE service_id = $1
           AND status = 'succeeded'
         ORDER BY created_at DESC, id DESC
         OFFSET $2
        "#,
        service_id,
        keep
    )
    .fetch_all(db)
    .await?;

    let mut removed = 0usize;
    for old in all {
        if delete_backup_with_config(db, cfg, &old).await.is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Runs all scheduled backups that are due across every project's active
/// `homebody-backups` plugin. Called periodically by `infra::scheduler`.
pub async fn run_due_scheduled_backups(db: &DbPool) -> Result<usize> {
    let cfg = load_config(db).await.unwrap_or_default();
    let Some(interval) = cfg.schedule.interval() else {
        return Ok(0);
    };
    if cfg.backend == BackupStorageBackend::S3 && !cfg.s3_configured() {
        return Ok(0);
    }

    let plugin_services = Service::list_plugin_services(db).await?;
    let mut ran = 0usize;
    let now = Utc::now();

    for backups_svc in plugin_services {
        if !backups_svc.is_backups_plugin() || backups_svc.status != ServiceStatus::Running {
            continue;
        }
        let attached_ids = backups_svc.backups_attached_ids();
        if attached_ids.is_empty() {
            continue;
        }
        let Ok(project) = Project::find_by_id(db, backups_svc.project_id).await else {
            continue;
        };
        let Ok(env) = Environment::find_by_id(db, backups_svc.environment_id).await else {
            continue;
        };

        for target_id in attached_ids {
            let Ok(target) = Service::find_by_id(db, target_id).await else {
                continue;
            };
            if target.project_id != project.id || target.environment_id != env.id {
                continue;
            }
            if target.is_scheduled_for_deletion() || target.status != ServiceStatus::Running {
                continue;
            }
            let latest = ServiceBackup::latest_succeeded_for_service(db, target.id)
                .await
                .ok()
                .flatten();
            let is_due = match latest {
                None => true,
                Some(prev) => now.signed_duration_since(prev.created_at) >= interval,
            };
            if !is_due {
                continue;
            }
            match run_service_backup(db, &project, &env, &target, "scheduled").await {
                Ok(_) => ran += 1,
                Err(err) => {
                    warn!(
                        service_id = target.id,
                        project_id = project.id,
                        %err,
                        "scheduled backup failed"
                    );
                }
            }
        }
    }

    Ok(ran)
}

/// Takes a best-effort final safety snapshot right before a database or service
/// is permanently destroyed (purge, scheduled-deletion expiry, environment
/// deletion, or project deletion) whenever the service is attached to an active
/// `Homebody Backups` plugin and `pre_delete_snapshot` is enabled.
///
/// The resulting backup row outlasts the deleted service (`ON DELETE SET NULL`)
/// so the snapshot remains downloadable even after teardown.
pub async fn maybe_run_pre_delete_snapshot(
    db: &DbPool,
    project: &Project,
    env: &Environment,
    service: &Service,
) {
    if service.is_native_builtin_plugin() || service.status != ServiceStatus::Running {
        return;
    }
    let Ok(cfg) = load_config(db).await else {
        return;
    };
    if !cfg.pre_delete_snapshot {
        return;
    }
    let attached = Service::is_service_backups_attached(db, env.id, service.id)
        .await
        .unwrap_or(false);
    if !attached {
        return;
    }
    match run_service_backup(db, project, env, service, "pre_delete").await {
        Ok(b) => info!(
            service_id = service.id,
            backup_id = b.id,
            "captured final pre-deletion backup snapshot"
        ),
        Err(err) => warn!(
            service_id = service.id,
            %err,
            "pre-deletion backup snapshot failed; proceeding with teardown"
        ),
    }
}

/// Tests connectivity to the configured S3 / R2 / B2 bucket so admins get
/// instant confirmation on `/node`.
///
/// Tries `HEAD /{bucket}` first. If that returns 403/405 (common with
/// object-scoped AWS IAM policies, Cloudflare R2 "Object Read & Write" tokens,
/// or Backblaze B2 bucket-restricted keys that disallow `HeadBucket` /
/// `ListBucket`), falls back to a tiny `PUT` + `DELETE` probe under the backup
/// prefix and surfaces the actual S3 XML error code/message on failure.
pub async fn test_s3_connection(cfg: &BackupsConfig) -> Result<String> {
    if !cfg.s3_configured() {
        return Err(AppError::BadRequest(
            "Fill in Endpoint, Bucket, Access Key ID, and Secret Access Key first.".into(),
        ));
    }
    let normalized_endpoint = normalize_s3_endpoint(&cfg.s3_endpoint, &cfg.s3_bucket);
    validate_s3_endpoint(&normalized_endpoint)?;

    let bucket_url = s3_bucket_url(cfg);
    let client = s3_http_client(&bucket_url)?;
    let resp = send_signed_s3_request(client, cfg, "HEAD", &bucket_url, &[]).await?;
    let head_status = resp.status();

    let head_bucket_region = resp
        .headers()
        .get("x-amz-bucket-region")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(ref actual_region) = head_bucket_region
        && !actual_region.eq_ignore_ascii_case(cfg.s3_region.trim())
    {
        return Err(AppError::BadRequest(format!(
            "S3 region mismatch: bucket '{}' is in '{}', but Homebody is configured for '{}' (HTTP {}).",
            cfg.s3_bucket, actual_region, cfg.s3_region, head_status
        )));
    }

    // Always verify actual `PutObject` writeability with a tiny probe when HEAD
    // succeeds (200) or is restricted (403/405), so read-only R2/S3 tokens are
    // caught here instead of failing later on the first real backup upload.
    if head_status.is_success()
        || head_status == reqwest::StatusCode::FORBIDDEN
        || head_status == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        let probe_url = s3_object_url(cfg, ".homebody-probe");
        let put_resp =
            send_signed_s3_request(client, cfg, "PUT", &probe_url, b"homebody-s3-probe").await?;
        if put_resp.status().is_success() {
            let del_resp = send_signed_s3_request(client, cfg, "DELETE", &probe_url, &[]).await;
            return match del_resp {
                Ok(r)
                    if r.status().is_success() || r.status() == reqwest::StatusCode::NOT_FOUND =>
                {
                    Ok(format!(
                        "Connected to bucket '{}' ({}) successfully (object upload & delete verified).",
                        cfg.s3_bucket, normalized_endpoint
                    ))
                }
                Ok(r) => Ok(format!(
                    "Connected to bucket '{}' ({}): upload succeeded, but cleanup delete returned HTTP {} (grant DeleteObject so retention pruning can remove old backups).",
                    cfg.s3_bucket,
                    normalized_endpoint,
                    r.status()
                )),
                Err(_) => Ok(format!(
                    "Connected to bucket '{}' ({}) successfully (object upload verified).",
                    cfg.s3_bucket, normalized_endpoint
                )),
            };
        }

        let put_status = put_resp.status();
        let put_region = put_resp
            .headers()
            .get("x-amz-bucket-region")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(head_bucket_region);
        let body_bytes = crate::infra::plugins::hooks::read_response_capped(put_resp, 8 * 1024)
            .await
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&body_bytes);
        return Err(AppError::BadRequest(format_s3_error_message(
            cfg,
            &normalized_endpoint,
            put_status,
            put_region.as_deref(),
            &body,
        )));
    }

    if head_status == reqwest::StatusCode::NOT_FOUND {
        return Err(AppError::BadRequest(format!(
            "S3 bucket '{}' was not found at {} (HTTP 404). Verify the bucket name and endpoint.",
            cfg.s3_bucket, normalized_endpoint
        )));
    }

    // For other errors (e.g. 301/307/400/500), try a lightweight GET so we can
    // inspect the S3 XML error code and message (HEAD never carries a body).
    let diag_url = format!("{bucket_url}?max-keys=0");
    if let Ok(diag_resp) = send_signed_s3_request(client, cfg, "GET", &diag_url, &[]).await {
        let diag_status = diag_resp.status();
        let diag_region = diag_resp
            .headers()
            .get("x-amz-bucket-region")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(head_bucket_region);
        let body_bytes = crate::infra::plugins::hooks::read_response_capped(diag_resp, 8 * 1024)
            .await
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&body_bytes);
        return Err(AppError::BadRequest(format_s3_error_message(
            cfg,
            &normalized_endpoint,
            diag_status,
            diag_region.as_deref(),
            &body,
        )));
    }

    Err(AppError::BadRequest(format!(
        "S3 bucket check returned HTTP {} (verify endpoint, bucket name, region, and access keys).",
        head_status
    )))
}

// ---------------------------------------------------------------------------
// Container resolution & database-specific dump / restore engines
// ---------------------------------------------------------------------------

async fn resolve_running_container(
    project: &Project,
    env: &Environment,
    service: &Service,
) -> Result<String> {
    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return Err(AppError::Forbidden(
            "On-demand snapshots are not available for this hosted service yet.".into(),
        ));
    }
    let mut candidates = Vec::new();
    if !service.runtime_id.trim().is_empty() && !service.runtime_id.starts_with("builtin:") {
        candidates.push(service.runtime_id.trim().to_string());
    }
    let base = format!(
        "hb-{}-{}-{}",
        project.slug.as_str(),
        env.slug.as_str(),
        service.slug.as_str()
    );
    candidates.push(format!("{base}-blue"));
    candidates.push(format!("{base}-green"));
    candidates.push(base);

    for cand in candidates {
        let out = Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", &cand])
            .output()
            .await;
        if let Ok(out) = out
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == "true"
        {
            return Ok(cand);
        }
    }

    Err(AppError::BadRequest(format!(
        "{} is not currently running — deploy/start it before taking or restoring a backup.",
        service.name
    )))
}

const BACKUP_EXEC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Runs `docker <args...>` capturing stdout up to `max_bytes` while concurrently
/// draining stderr, with `kill_on_drop(true)` and an explicit timeout so large
/// dumps cannot OOM small hosts or leak orphan `docker exec` processes.
async fn run_docker_capture_capped(
    args: &[&str],
    max_bytes: usize,
    timeout: std::time::Duration,
    label: &str,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to invoke {label}: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Internal(format!("{label} stdout unavailable")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::Internal(format!("{label} stderr unavailable")))?;

    let run_fut = async {
        let out_fut = async {
            let mut buf = Vec::new();
            let mut limited = stdout.take((max_bytes + 1) as u64);
            limited.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let err_fut = async {
            let mut buf = Vec::new();
            let mut limited = stderr.take(64 * 1024);
            let _ = limited.read_to_end(&mut buf).await;
            buf
        };
        let (out_res, err_bytes) = tokio::join!(out_fut, err_fut);
        let out_bytes = out_res?;
        if out_bytes.len() > max_bytes {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(std::io::Error::other(format!(
                "Backup output exceeds {} maximum limit.",
                format_bytes(max_bytes as u64)
            )));
        }
        let status = child.wait().await?;
        Ok((status, out_bytes, err_bytes))
    };

    let (status, out_bytes, err_bytes) = tokio::time::timeout(timeout, run_fut)
        .await
        .map_err(|_| AppError::Internal(format!("{label} timed out.")))?
        .map_err(|e| AppError::Internal(format!("{label} failed: {e}")))?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_bytes);
        return Err(AppError::Internal(format!(
            "{label} failed: {}",
            stderr.trim()
        )));
    }
    Ok(out_bytes)
}

/// Runs `docker <args...>` streaming `input` to stdin CONCURRENTLY with
/// `child.wait_with_output()` inside a timeout with `kill_on_drop(true)` so
/// verbose stderr output can never deadlock the pipe.
async fn run_docker_stdin_with_timeout(
    args: &[&str],
    input: &[u8],
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to invoke {label}: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::Internal(format!("{label} stdin unavailable")))?;

    let (write_res, wait_res) = tokio::time::timeout(timeout, async {
        let write_fut = async {
            let res = stdin.write_all(input).await;
            let _ = stdin.shutdown().await;
            drop(stdin);
            res
        };
        tokio::join!(write_fut, child.wait_with_output())
    })
    .await
    .map_err(|_| AppError::Internal(format!("{label} timed out.")))?;

    let out = wait_res.map_err(|e| AppError::Internal(format!("{label} failed: {e}")))?;
    if let Err(write_err) = write_res
        && out.status.success()
    {
        return Err(AppError::Internal(format!(
            "Failed streaming data to {label}: {write_err}"
        )));
    }
    Ok(out)
}

/// Evaluates `pg_restore` output: accepts exit 0, or exit 1 ONLY when
/// `pg_restore` completed with `"errors ignored on restore"` and emitted no
/// fatal, connection, or non-drop error lines.
pub(crate) fn classify_pg_restore_result(
    out: &std::process::Output,
) -> std::result::Result<(), String> {
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_lower = stderr.to_ascii_lowercase();
    let real_errors: Vec<&str> = stderr
        .lines()
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            if lower.contains("fatal:")
                || lower.contains("could not connect")
                || lower.contains("connection refused")
            {
                return true;
            }
            (lower.contains("pg_restore: error:") || lower.contains("error:"))
                && !lower.contains("does not exist")
        })
        .take(5)
        .collect();
    let completed_with_ignored = stderr_lower.contains("errors ignored on restore");
    if !real_errors.is_empty() || !completed_with_ignored {
        let detail = if !real_errors.is_empty() {
            real_errors.join(" | ")
        } else {
            let tail: Vec<&str> = stderr
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .rev()
                .take(5)
                .collect();
            if tail.is_empty() {
                format!("exit status {}", out.status)
            } else {
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            }
        };
        return Err(detail);
    }
    Ok(())
}

async fn dump_postgres(
    container: &str,
    service: &Service,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>> {
    dump_postgres_env(container, &service.env_vars, logs).await
}

async fn dump_postgres_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>> {
    let pg_user = env_vars
        .get("POSTGRES_USER")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("postgres");
    let pg_db = env_vars
        .get("POSTGRES_DB")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pg_user);
    logs.push(format!(
        "[homebody:backups] running pg_dump --format=custom (user={pg_user}, db={pg_db})"
    ));

    run_docker_capture_capped(
        &[
            "exec",
            container,
            "sh",
            "-c",
            r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec pg_dump -h 127.0.0.1 -U "$1" -d "$2" --format=custom --no-owner --no-acl"#,
            "--",
            pg_user,
            pg_db,
        ],
        MAX_BACKUP_BYTES,
        BACKUP_EXEC_TIMEOUT,
        "pg_dump",
    )
    .await
}

async fn restore_postgres(container: &str, service: &Service, dump_bytes: &[u8]) -> Result<()> {
    restore_postgres_env(container, &service.env_vars, dump_bytes, false).await
}

async fn wait_for_postgres_ready(
    container: &str,
    pg_user: &str,
    pg_db: &str,
    timeout: std::time::Duration,
) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let ok = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Command::new("docker")
                .args([
                    "exec",
                    container,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    pg_user,
                    "-d",
                    pg_db,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|s| s.success());
        if ok {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(AppError::Internal(format!(
                "Timed out waiting for PostgreSQL container '{container}' to accept connections."
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

async fn terminate_postgres_sessions(container: &str, pg_user: &str, pg_db: &str) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        Command::new("docker")
            .args([
                "exec",
                container,
                "sh",
                "-c",
                r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -v ON_ERROR_STOP=0 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();""#,
                "--",
                pg_user,
                pg_db,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await;
}

async fn restart_container_cleanly(container: &str, stop_grace_secs: u64) -> Result<()> {
    let grace = stop_grace_secs.to_string();
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(stop_grace_secs + 30),
        Command::new("docker")
            .args(["restart", "-t", &grace, container])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::Internal(format!("Restarting container '{container}' timed out.")))?
    .map_err(|e| AppError::Internal(format!("Failed restarting container '{container}': {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "Failed restarting container '{container}': {}",
            stderr.trim()
        )));
    }
    Ok(())
}

async fn verify_postgres_query_ready(container: &str, pg_user: &str, pg_db: &str) -> Result<()> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        Command::new("docker")
            .args([
                "exec",
                container,
                "sh",
                "-c",
                r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -tAc "SELECT 1""#,
                "--",
                pg_user,
                pg_db,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::Internal("PostgreSQL post-restore readiness check timed out.".into()))?
    .map_err(|e| AppError::Internal(format!("PostgreSQL readiness check failed: {e}")))?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "1" {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "PostgreSQL did not pass post-restore query check: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

async fn restore_postgres_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    dump_bytes: &[u8],
    reboot_after_restore: bool,
) -> Result<()> {
    let pg_user = env_vars
        .get("POSTGRES_USER")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("postgres");
    let pg_db = env_vars
        .get("POSTGRES_DB")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pg_user);

    // Wait for freshly booted Postgres containers (Cloud failover or home-box
    // reboot) to finish initdb/recovery, then close competing app connections
    // so `--clean --if-exists` never deadlocks on active sessions.
    wait_for_postgres_ready(
        container,
        pg_user,
        pg_db,
        std::time::Duration::from_secs(45),
    )
    .await?;
    terminate_postgres_sessions(container, pg_user, pg_db).await;

    let out = run_docker_stdin_with_timeout(
        &[
            "exec",
            "-i",
            container,
            "sh",
            "-c",
            r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec pg_restore -h 127.0.0.1 -U "$1" -d "$2" --clean --if-exists --no-owner --no-acl"#,
            "--",
            pg_user,
            pg_db,
        ],
        dump_bytes,
        BACKUP_EXEC_TIMEOUT,
        "pg_restore",
    )
    .await?;

    classify_pg_restore_result(&out)
        .map_err(|detail| AppError::Internal(format!("pg_restore failed: {detail}")))?;

    // Flush restored pages to disk before rebooting or accepting traffic.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        Command::new("docker")
            .args([
                "exec",
                container,
                "sh",
                "-c",
                r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -c "CHECKPOINT;""#,
                "--",
                pg_user,
                pg_db,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await;

    if reboot_after_restore {
        restart_container_cleanly(container, 15).await?;
        wait_for_postgres_ready(
            container,
            pg_user,
            pg_db,
            std::time::Duration::from_secs(45),
        )
        .await?;
    }
    verify_postgres_query_ready(container, pg_user, pg_db).await
}

async fn dump_sqlite(
    container: &str,
    service: &Service,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>> {
    dump_sqlite_env(container, &service.env_vars, logs).await
}

async fn dump_sqlite_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>> {
    let db_path = env_vars
        .get("SQLITE_DB_PATH")
        .or_else(|| env_vars.get("SQLITE_PATH"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
        .unwrap_or("/data/app.db");
    logs.push(format!("[homebody:backups] snapshotting SQLite {db_path}"));

    let script = r#"
set -e
DB="$1"
if [ ! -f "$DB" ]; then
  echo "SQLite database file not found: $DB" >&2
  exit 1
fi
if command -v sqlite3 >/dev/null 2>&1; then
  TMP="/tmp/.hb-sqlite-backup-$$.db"
  trap 'rm -f "$TMP"' EXIT
  sqlite3 -cmd ".timeout 10000" "$DB" ".backup '$TMP'"
  cat "$TMP"
else
  cat "$DB"
fi
"#;

    run_docker_capture_capped(
        &["exec", container, "sh", "-c", script, "--", db_path],
        MAX_BACKUP_BYTES,
        BACKUP_EXEC_TIMEOUT,
        "SQLite backup",
    )
    .await
}

async fn restore_sqlite(container: &str, service: &Service, db_bytes: &[u8]) -> Result<()> {
    restore_sqlite_env(container, &service.env_vars, db_bytes, false).await
}

async fn restore_sqlite_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    db_bytes: &[u8],
    reboot_after_restore: bool,
) -> Result<()> {
    let db_path = env_vars
        .get("SQLITE_DB_PATH")
        .or_else(|| env_vars.get("SQLITE_PATH"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
        .unwrap_or("/data/app.db");

    let script = r#"
set -e
DB="$1"
TMP="${DB}.hb-restore"
trap 'rm -f "$TMP"' EXIT
cat > "$TMP"
rm -f "${DB}-wal" "${DB}-shm" "${DB}-journal"
mv -f "$TMP" "$DB"
"#;

    let out = run_docker_stdin_with_timeout(
        &["exec", "-i", container, "sh", "-c", script, "--", db_path],
        db_bytes,
        BACKUP_EXEC_TIMEOUT,
        "SQLite restore",
    )
    .await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "SQLite restore failed: {}",
            stderr.trim()
        )));
    }
    if reboot_after_restore {
        // Restart so any open file descriptor inside the container closes the
        // unlinked inode and reopens the restored database cleanly.
        restart_container_cleanly(container, 10).await?;
        let verify_script = r#"
set -e
DB="$1"
[ -f "$DB" ]
if command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 -cmd ".timeout 5000" "$DB" "PRAGMA quick_check;" | grep -qi "^ok$"
fi
"#;
        let check = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            Command::new("docker")
                .args(["exec", container, "sh", "-c", verify_script, "--", db_path])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| AppError::Internal("SQLite post-restore integrity check timed out.".into()))?
        .map_err(|e| AppError::Internal(format!("SQLite post-restore check failed: {e}")))?;
        if !check.status.success() {
            let stderr = String::from_utf8_lossy(&check.stderr);
            return Err(AppError::Internal(format!(
                "SQLite integrity check failed after reboot: {}",
                stderr.trim()
            )));
        }
    }
    Ok(())
}

async fn dump_redis(
    container: &str,
    _service: &Service,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>> {
    dump_redis_container(container, logs).await
}

async fn dump_redis_container(container: &str, logs: &mut Vec<String>) -> Result<Vec<u8>> {
    logs.push("[homebody:backups] triggering Redis SAVE and capturing /data/dump.rdb".into());

    let save_out = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        Command::new("docker")
            .args([
                "exec",
                container,
                "sh",
                "-c",
                r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning SAVE"#,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::Internal("redis-cli SAVE timed out after 2 minutes.".into()))?
    .map_err(|e| AppError::Internal(format!("Failed to run redis-cli SAVE: {e}")))?;
    if !save_out.status.success() {
        let stderr = String::from_utf8_lossy(&save_out.stderr);
        return Err(AppError::Internal(format!(
            "redis-cli SAVE failed: {}",
            stderr.trim()
        )));
    }

    run_docker_capture_capped(
        &["exec", container, "cat", "/data/dump.rdb"],
        MAX_BACKUP_BYTES,
        BACKUP_EXEC_TIMEOUT,
        "Redis dump.rdb capture",
    )
    .await
}

async fn restore_redis(container: &str, rdb_bytes: &[u8]) -> Result<()> {
    // Stage into a sibling temp file first with concurrent draining so a
    // mid-stream error or timeout never truncates or corrupts live data.
    let stage_out = run_docker_stdin_with_timeout(
        &[
            "exec",
            "-i",
            container,
            "sh",
            "-c",
            "cat > /data/dump.rdb.hb-restore",
        ],
        rdb_bytes,
        std::time::Duration::from_secs(120),
        "Redis dump.rdb staging",
    )
    .await;
    let stage_out = match stage_out {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            let _ = Command::new("docker")
                .args(["exec", container, "rm", "-f", "/data/dump.rdb.hb-restore"])
                .kill_on_drop(true)
                .output()
                .await;
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(AppError::Internal(format!(
                "Redis restore failed: {}",
                stderr.trim()
            )));
        }
        Err(err) => {
            let _ = Command::new("docker")
                .args(["exec", container, "rm", "-f", "/data/dump.rdb.hb-restore"])
                .kill_on_drop(true)
                .output()
                .await;
            return Err(err);
        }
    };
    let _ = stage_out;

    // Temporarily disable Docker's `--restart unless-stopped` policy so
    // `SHUTDOWN NOSAVE` / `SIGKILL` does not trigger an async auto-restart
    // racing with our `docker start`. Always restore the policy afterward.
    let _ = Command::new("docker")
        .args(["update", "--restart=no", container])
        .kill_on_drop(true)
        .output()
        .await;

    let swap_and_restart: Result<()> = async {
        // Disable live AOF appending BEFORE swapping `/data/appendonlydir` so
        // an active `BGREWRITEAOF` cannot overwrite our restored manifest.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Command::new("docker")
                .args([
                    "exec",
                    container,
                    "sh",
                    "-c",
                    r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning CONFIG SET appendonly no >/dev/null 2>&1 || true"#,
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await;

        // Atomically install the restored RDB AND seed Redis 7 MP-AOF
        // (`appendonlydir/appendonly.aof.manifest` + RDB base file) or legacy
        // single-file `appendonly.aof` so `--appendonly yes` boots cleanly
        // with the restored snapshot instead of replaying stale AOF data.
        let swap_script = r#"
set -eu
mv -f /data/dump.rdb.hb-restore /data/dump.rdb
if [ -d /data/appendonlydir ]; then
  rm -rf /data/appendonlydir.hb-restore /data/appendonlydir.hb-old
  mkdir -p /data/appendonlydir.hb-restore
  cp /data/dump.rdb /data/appendonlydir.hb-restore/appendonly.aof.1.base.rdb
  : > /data/appendonlydir.hb-restore/appendonly.aof.1.incr.aof
  printf 'file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n' > /data/appendonlydir.hb-restore/appendonly.aof.manifest
  mv /data/appendonlydir /data/appendonlydir.hb-old
  mv /data/appendonlydir.hb-restore /data/appendonlydir
  rm -rf /data/appendonlydir.hb-old
elif [ -f /data/appendonly.aof ]; then
  cp /data/dump.rdb /data/appendonly.aof
fi
if id redis >/dev/null 2>&1; then
  chown -R redis:redis /data/dump.rdb /data/appendonlydir /data/appendonly.aof 2>/dev/null || true
fi
"#;
        let mv_out = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            Command::new("docker")
                .args(["exec", container, "sh", "-c", swap_script])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| AppError::Internal("Redis restore swap timed out.".into()))?
        .map_err(|e| AppError::Internal(format!("Failed swapping Redis snapshot files: {e}")))?;
        if !mv_out.status.success() {
            let stderr = String::from_utf8_lossy(&mv_out.stderr);
            return Err(AppError::Internal(format!(
                "Failed swapping Redis snapshot files: {}",
                stderr.trim()
            )));
        }

        let nosave = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            Command::new("docker")
                .args([
                    "exec",
                    container,
                    "sh",
                    "-c",
                    r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning SHUTDOWN NOSAVE"#,
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if !matches!(nosave, Ok(Ok(ref o)) if o.status.success()) {
            let _ = Command::new("docker")
                .args(["kill", "-s", "SIGKILL", container])
                .kill_on_drop(true)
                .output()
                .await;
        }
        // Wait for the container to fully stop before starting it cleanly.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            Command::new("docker")
                .args(["wait", container])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let start_out = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            Command::new("docker")
                .args(["start", container])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| AppError::Internal("Starting Redis after restore timed out.".into()))?
        .map_err(|e| AppError::Internal(format!("Failed starting Redis after restore: {e}")))?;
        if !start_out.status.success() {
            let stderr = String::from_utf8_lossy(&start_out.stderr);
            return Err(AppError::Internal(format!(
                "Failed starting Redis after restore: {}",
                stderr.trim()
            )));
        }
        // Wait until Redis finishes loading the restored RDB/AOF into memory
        // (avoiding `LOADING Redis is loading the dataset in memory` errors).
        wait_for_redis_ready(container, std::time::Duration::from_secs(30)).await?;
        Ok(())
    }
    .await;

    let _ = Command::new("docker")
        .args(["update", "--restart=unless-stopped", container])
        .kill_on_drop(true)
        .output()
        .await;
    swap_and_restart
}

async fn wait_for_redis_ready(container: &str, timeout: std::time::Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let pong = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Command::new("docker")
                .args([
                    "exec",
                    container,
                    "sh",
                    "-c",
                    r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning PING"#,
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|out| {
            out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "PONG"
        });
        if pong {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(AppError::Internal(format!(
                "Timed out waiting for Redis container '{container}' to finish loading dataset."
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
}

async fn dump_volume(container: &str, logs: &mut Vec<String>) -> Result<Vec<u8>> {
    let inspect = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        Command::new("docker")
            .args([
                "inspect",
                "--format",
                r#"{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}}{{"\n"}}{{end}}{{end}}"#,
                container,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::Internal("Inspecting container mounts timed out.".into()))?
    .map_err(|e| AppError::Internal(format!("Failed to inspect container mounts: {e}")))?;

    let mut targets: Vec<String> = String::from_utf8_lossy(&inspect.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with('/') && s.len() > 1)
        .map(|s| s.trim_start_matches('/').to_string())
        .collect();
    if targets.is_empty() {
        let has_data = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Command::new("docker")
                .args(["exec", container, "test", "-d", "/data"])
                .kill_on_drop(true)
                .status(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|s| s.success())
        .unwrap_or(false);
        if !has_data {
            return Err(AppError::BadRequest(
                "No persistent Docker volumes or /data directory found on this container (stateless app). Detach stateless web services from Backups and attach your database service instead.".into(),
            ));
        }
        targets.push("data".to_string());
    }
    logs.push(format!(
        "[homebody:backups] archiving container paths: {}",
        targets.join(", ")
    ));

    let mut args: Vec<&str> = vec!["exec", container, "tar", "-czf", "-", "-C", "/"];
    for t in &targets {
        args.push(t.as_str());
    }
    run_docker_capture_capped(
        &args,
        MAX_BACKUP_BYTES,
        BACKUP_EXEC_TIMEOUT,
        "Volume archive",
    )
    .await
}

async fn restore_volume(container: &str, tar_gz_bytes: &[u8]) -> Result<()> {
    // Reject archives containing parent-directory traversals before extraction
    // and strip owner/permission bits on extract.
    let list_out = run_docker_stdin_with_timeout(
        &["exec", "-i", container, "tar", "-tzf", "-"],
        tar_gz_bytes,
        BACKUP_EXEC_TIMEOUT,
        "Volume archive inspection",
    )
    .await?;
    if !list_out.status.success() {
        return Err(AppError::BadRequest(
            "Backup volume archive could not be verified.".into(),
        ));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    for entry in listing.lines() {
        let clean = entry.trim();
        if clean.split('/').any(|seg| seg == "..") {
            return Err(AppError::BadRequest(
                "Volume backup archive contains unsafe path traversal entries.".into(),
            ));
        }
    }

    let out = run_docker_stdin_with_timeout(
        &[
            "exec",
            "-i",
            container,
            "tar",
            "--no-same-owner",
            "--no-same-permissions",
            "-xzf",
            "-",
            "-C",
            "/",
        ],
        tar_gz_bytes,
        BACKUP_EXEC_TIMEOUT,
        "Volume restore",
    )
    .await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "Volume restore failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Storage backends: Local Encrypted Disk + Pure-Rust S3 / R2 SigV4
// ---------------------------------------------------------------------------

struct S3SafeDnsResolver {
    allow_public_http: bool,
}

fn is_forbidden_s3_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified() || v4.is_multicast(),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
            } else {
                let seg0 = v6.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                is_link_local || v6.is_unspecified() || v6.is_multicast()
            }
        }
    }
}

fn is_local_or_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_private() || v4.is_loopback()
            } else {
                let seg0 = v6.segments()[0];
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                v6.is_loopback() || is_ula
            }
        }
    }
}

impl reqwest::dns::Resolve for S3SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_public_http = self.allow_public_http;
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "S3 endpoint hostname did not resolve to any address",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if is_forbidden_s3_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "S3 endpoint resolved to a blocked link-local or metadata IP address",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if !allow_public_http && !is_local_or_private_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Plain http:// S3 endpoints may only resolve to loopback or private LAN addresses",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

static S3_HTTPS_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120))
        .dns_resolver(std::sync::Arc::new(S3SafeDnsResolver {
            allow_public_http: true,
        }))
        .build()
        .expect("build S3 HTTPS client")
});

static S3_LAN_HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120))
        .dns_resolver(std::sync::Arc::new(S3SafeDnsResolver {
            allow_public_http: false,
        }))
        .build()
        .expect("build S3 LAN HTTP client")
});

fn s3_http_client(url: &str) -> Result<&'static reqwest::Client> {
    let lower_scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    match lower_scheme.as_deref() {
        Some("https") => Ok(&S3_HTTPS_CLIENT),
        Some("http") => Ok(&S3_LAN_HTTP_CLIENT),
        _ => Err(AppError::BadRequest(
            "S3 endpoint must use https:// or local http://.".into(),
        )),
    }
}

async fn write_encrypted_backup(cfg: &BackupsConfig, key: &str, data: &[u8]) -> Result<()> {
    match cfg.backend {
        BackupStorageBackend::Local => {
            let path = safe_local_path(key)?;
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|e| {
                    AppError::Internal(format!("Failed creating backup folder: {e}"))
                })?;
            }
            tokio::fs::write(&path, data)
                .await
                .map_err(|e| AppError::Internal(format!("Failed writing backup file: {e}")))?;
            Ok(())
        }
        BackupStorageBackend::S3 => {
            if !cfg.s3_configured() {
                return Err(AppError::BadRequest(
                    "S3 / Cloudflare R2 credentials are incomplete. Configure Endpoint, Bucket, Access Key ID, and Secret Access Key on /node."
                        .into(),
                ));
            }
            let normalized_endpoint = normalize_s3_endpoint(&cfg.s3_endpoint, &cfg.s3_bucket);
            validate_s3_endpoint(&normalized_endpoint)?;
            let url = s3_object_url(cfg, key);
            let client = s3_http_client(&url)?;
            let resp = send_signed_s3_request(client, cfg, "PUT", &url, data).await?;
            if !resp.status().is_success() {
                let status = resp.status();
                let header_region = resp
                    .headers()
                    .get("x-amz-bucket-region")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let body_bytes = crate::infra::plugins::hooks::read_response_capped(resp, 8 * 1024)
                    .await
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&body_bytes);
                let formatted = format_s3_error_message(
                    cfg,
                    &normalized_endpoint,
                    status,
                    header_region.as_deref(),
                    &body,
                );
                if status.is_client_error() {
                    return Err(AppError::BadRequest(formatted));
                }
                return Err(AppError::Internal(formatted));
            }
            Ok(())
        }
    }
}

async fn read_decrypted_backup(
    cfg: &BackupsConfig,
    backend: BackupStorageBackend,
    key: &str,
) -> Result<Vec<u8>> {
    let encrypted = match backend {
        BackupStorageBackend::Local => {
            let path = safe_local_path(key)?;
            tokio::fs::read(&path)
                .await
                .map_err(|e| AppError::NotFound(format!("Backup file not found on disk: {e}")))?
        }
        BackupStorageBackend::S3 => {
            if !cfg.s3_configured() {
                return Err(AppError::BadRequest(
                    "S3 / Cloudflare R2 credentials must be configured on /node to read S3 backups."
                        .into(),
                ));
            }
            validate_s3_endpoint(&cfg.s3_endpoint)?;
            let url = s3_object_url(cfg, key);
            let client = s3_http_client(&url)?;
            let resp = send_signed_s3_request(client, cfg, "GET", &url, &[]).await?;
            if !resp.status().is_success() {
                return Err(AppError::NotFound(format!(
                    "Could not fetch backup from S3 (HTTP {})",
                    resp.status()
                )));
            }
            crate::infra::plugins::hooks::read_response_capped(resp, MAX_BACKUP_BYTES + 1024 * 1024)
                .await
                .map_err(|e| AppError::Internal(format!("Failed reading S3 body: {e}")))?
        }
    };

    encryption::decrypt_bytes(&encrypted)
}

async fn delete_stored_backup(
    cfg: &BackupsConfig,
    backend: BackupStorageBackend,
    key: &str,
) -> Result<()> {
    match backend {
        BackupStorageBackend::Local => {
            let path = safe_local_path(key)?;
            match tokio::fs::remove_file(&path).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(AppError::Internal(format!(
                    "Failed deleting local backup file: {e}"
                ))),
            }
        }
        BackupStorageBackend::S3 => {
            if !cfg.s3_configured() {
                return Ok(());
            }
            validate_s3_endpoint(&cfg.s3_endpoint)?;
            let url = s3_object_url(cfg, key);
            let client = s3_http_client(&url)?;
            let resp = send_signed_s3_request(client, cfg, "DELETE", &url, &[]).await?;
            if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
                return Err(AppError::Internal(format!(
                    "Failed deleting backup object from S3 (HTTP {})",
                    resp.status()
                )));
            }
            Ok(())
        }
    }
}

/// Lightweight (<5ms) probe returning a monotonic change token for a running
/// database container so Homebody Insurance can skip idle dumps and push fresh
/// snapshots immediately after real writes. Returns `None` when unsupported or
/// unavailable (caller falls back to periodic dumping).
pub(crate) async fn probe_container_change_fingerprint(
    engine: BackupEngine,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    let out = match engine {
        BackupEngine::Postgres => {
            let pg_user = env_vars
                .get("POSTGRES_USER")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("postgres");
            let pg_db = env_vars
                .get("POSTGRES_DB")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(pg_user);
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                Command::new("docker")
                    .args([
                        "exec",
                        container,
                        "sh",
                        "-c",
                        r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -tAc "SELECT pg_current_wal_lsn()::text || ':' || (SELECT COUNT(*)::text FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')) || ':' || COALESCE((SELECT SUM(n_tup_ins + n_tup_upd + n_tup_del)::text FROM pg_stat_user_tables), '0')""#,
                        "--",
                        pg_user,
                        pg_db,
                    ])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .ok()?
            .ok()?
        }
        BackupEngine::Sqlite => {
            let db_path = env_vars
                .get("SQLITE_DB_PATH")
                .or_else(|| env_vars.get("SQLITE_PATH"))
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                .unwrap_or("/data/app.db");
            let script = r#"
DB="$1"
[ -f "$DB" ] || exit 1
stat -c '%Y:%s' "$DB" 2>/dev/null || exit 1
if [ -f "${DB}-wal" ]; then
  stat -c '%Y:%s' "${DB}-wal" 2>/dev/null || true
fi
"#;
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                Command::new("docker")
                    .args(["exec", container, "sh", "-c", script, "--", db_path])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .ok()?
            .ok()?
        }
        BackupEngine::Redis => {
            let script = r#"
REDISCLI_AUTH="${REDIS_PASSWORD:-}"
export REDISCLI_AUTH
sz=$(redis-cli --no-auth-warning DBSIZE 2>/dev/null || true)
info=$(redis-cli --no-auth-warning INFO persistence 2>/dev/null | grep -E '^(rdb_changes_since_last_save|rdb_last_save_time):' | tr '\r\n' ';' || true)
printf '%s|%s' "$sz" "$info"
"#;
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                Command::new("docker")
                    .args(["exec", container, "sh", "-c", script])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .ok()?
            .ok()?
        }
        BackupEngine::Volume => return None,
    };

    if !out.status.success() {
        return None;
    }
    let token = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("|");
    if token.is_empty() { None } else { Some(token) }
}

/// Dumps a running database/stateful container's raw bytes for Cloud Failover
/// standby sync or failback resync, reusing the native backup engine.
pub(crate) async fn dump_container_bytes_for_failover(
    engine: BackupEngine,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut logs = Vec::new();
    match engine {
        BackupEngine::Postgres => dump_postgres_env(container, env_vars, &mut logs).await,
        BackupEngine::Sqlite => dump_sqlite_env(container, env_vars, &mut logs).await,
        BackupEngine::Redis => dump_redis_container(container, &mut logs).await,
        BackupEngine::Volume => dump_volume(container, &mut logs).await,
    }
}

/// Restores raw backup bytes into a running database/stateful container during
/// Cloud Failover activation or failback resync, cleanly rebooting the database
/// container and verifying readiness before returning.
pub(crate) async fn restore_container_bytes_for_failover(
    engine: BackupEngine,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    raw_bytes: &[u8],
) -> Result<()> {
    match engine {
        BackupEngine::Postgres => restore_postgres_env(container, env_vars, raw_bytes, true).await,
        BackupEngine::Sqlite => restore_sqlite_env(container, env_vars, raw_bytes, true).await,
        BackupEngine::Redis => restore_redis(container, raw_bytes).await,
        BackupEngine::Volume => {
            restore_volume(container, raw_bytes).await?;
            restart_container_cleanly(container, 10).await
        }
    }
}

/// Encrypts and writes a Cloud Failover snapshot blob using the server's
/// configured backup storage backend (S3/R2 when configured, otherwise local
/// encrypted disk).
pub(crate) async fn write_failover_blob(
    db: &DbPool,
    key: &str,
    raw_bytes: &[u8],
) -> Result<(BackupStorageBackend, String)> {
    let cfg = load_config(db).await?;
    let encrypted = encryption::encrypt_bytes(raw_bytes)?;
    write_encrypted_backup(&cfg, key, &encrypted).await?;
    Ok((cfg.backend, key.to_string()))
}

/// Reads and decrypts a Cloud Failover snapshot blob.
pub(crate) async fn read_failover_blob(
    db: &DbPool,
    backend: BackupStorageBackend,
    key: &str,
) -> Result<Vec<u8>> {
    let cfg = load_config(db).await.unwrap_or_default();
    read_decrypted_backup(&cfg, backend, key).await
}

/// Deletes a Cloud Failover snapshot blob (best-effort idempotent).
pub(crate) async fn delete_failover_blob(
    db: &DbPool,
    backend: BackupStorageBackend,
    key: &str,
) -> Result<()> {
    let cfg = load_config(db).await.unwrap_or_default();
    delete_stored_backup(&cfg, backend, key).await
}

fn safe_local_path(key: &str) -> Result<PathBuf> {
    if key.is_empty() || key.contains("..") || key.starts_with('/') {
        return Err(AppError::BadRequest("Invalid backup storage key.".into()));
    }
    Ok(local_backups_dir().join(key))
}

fn is_known_lowercase_s3_endpoint(endpoint: &str) -> bool {
    let host = url::Url::parse(endpoint)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default();
    host.ends_with(".amazonaws.com")
        || host.ends_with(".r2.cloudflarestorage.com")
        || host.ends_with(".backblazeb2.com")
}

/// Normalizes user-entered S3 endpoints so pasting a Cloudflare R2 bucket URL
/// (`https://<account>.r2.cloudflarestorage.com/<bucket>`) or an AWS S3
/// virtual-hosted bucket URL (`https://<bucket>.s3.<region>.amazonaws.com`)
/// does not duplicate the bucket segment in signed requests.
fn normalize_s3_endpoint(raw_endpoint: &str, bucket: &str) -> String {
    let trimmed = raw_endpoint.trim().trim_end_matches('/');
    let clean_bucket = bucket.trim().trim_matches('/');
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return trimmed.to_string();
    };

    if !clean_bucket.is_empty() {
        let path_trimmed = parsed.path().trim_matches('/');
        if path_trimmed.eq_ignore_ascii_case(clean_bucket) {
            parsed.set_path("");
        }
        if let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) {
            let vhost_prefix = format!("{}.s3.", clean_bucket.to_ascii_lowercase());
            if host.ends_with(".amazonaws.com") && host.starts_with(&vhost_prefix) {
                let stripped_host = &host[clean_bucket.len() + 1..];
                let _ = parsed.set_host(Some(stripped_host));
            }
        }
    }

    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.as_str().trim_end_matches('/').to_string()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let value = xml[start..end]
        .trim()
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    if value.is_empty() { None } else { Some(value) }
}

fn format_s3_error_message(
    cfg: &BackupsConfig,
    endpoint: &str,
    status: reqwest::StatusCode,
    header_region: Option<&str>,
    body: &str,
) -> String {
    let code = extract_xml_tag(body, "Code");
    let message = extract_xml_tag(body, "Message");
    let xml_region = extract_xml_tag(body, "Region");
    let actual_region = header_region.or(xml_region.as_deref());

    if let Some(region) = actual_region
        && !region.eq_ignore_ascii_case(cfg.s3_region.trim())
    {
        return format!(
            "S3 region mismatch: bucket '{}' is in '{}', but Homebody is configured for '{}' (HTTP {}).",
            cfg.s3_bucket, region, cfg.s3_region, status
        );
    }

    match code.as_deref() {
        Some("SignatureDoesNotMatch") => format!(
            "S3 rejected the request signature (SignatureDoesNotMatch, HTTP {}): verify your Secret Access Key and Region.",
            status
        ),
        Some("InvalidAccessKeyId") => format!(
            "S3 Access Key ID was not recognized (InvalidAccessKeyId, HTTP {}): verify your Access Key ID.",
            status
        ),
        Some("AccessDenied") => {
            if let Some(msg) = message.as_deref() {
                format!(
                    "S3 access denied (AccessDenied, HTTP {}): {} Verify this key has PutObject, GetObject, and DeleteObject permissions on bucket '{}'.",
                    status, msg, cfg.s3_bucket
                )
            } else {
                format!(
                    "S3 access denied (AccessDenied, HTTP {}): verify this key has PutObject, GetObject, and DeleteObject permissions on bucket '{}'.",
                    status, cfg.s3_bucket
                )
            }
        }
        Some("NoSuchBucket") => format!(
            "S3 bucket '{}' was not found at {} (NoSuchBucket, HTTP {}). Verify the bucket name and endpoint.",
            cfg.s3_bucket, endpoint, status
        ),
        Some("RequestTimeTooSkewed") => format!(
            "S3 rejected the request due to server clock skew (RequestTimeTooSkewed, HTTP {}): sync this host's clock with NTP.",
            status
        ),
        Some("AuthorizationHeaderMalformed") | Some("PermanentRedirect") => {
            if let Some(msg) = message.as_deref() {
                format!(
                    "S3 bucket check failed (HTTP {} {}): {}.",
                    status,
                    code.as_deref().unwrap_or(""),
                    msg
                )
            } else {
                format!(
                    "S3 bucket check returned HTTP {} ({}): verify endpoint and region.",
                    status,
                    code.as_deref().unwrap_or("")
                )
            }
        }
        Some(other) => {
            if let Some(msg) = message.as_deref() {
                format!("S3 bucket check returned HTTP {status} ({other}: {msg}).")
            } else {
                format!(
                    "S3 bucket check returned HTTP {status} ({other}): verify endpoint, bucket name, region, and access keys."
                )
            }
        }
        None => format!(
            "S3 bucket check returned HTTP {status} (verify endpoint, bucket name, region, and access keys)."
        ),
    }
}

fn s3_bucket_url(cfg: &BackupsConfig) -> String {
    let endpoint = normalize_s3_endpoint(&cfg.s3_endpoint, &cfg.s3_bucket);
    let bucket = cfg.s3_bucket.trim_matches('/');
    format!("{endpoint}/{bucket}")
}

fn s3_object_url(cfg: &BackupsConfig, key: &str) -> String {
    let base = s3_bucket_url(cfg);
    let prefix = cfg.s3_prefix.trim_matches('/');
    let clean_key = key.trim_start_matches('/');
    if prefix.is_empty() {
        format!("{base}/{clean_key}")
    } else {
        format!("{base}/{prefix}/{clean_key}")
    }
}

async fn send_signed_s3_request(
    client: &reqwest::Client,
    cfg: &BackupsConfig,
    method: &str,
    full_url: &str,
    payload: &[u8],
) -> Result<reqwest::Response> {
    let parsed = url::Url::parse(full_url)
        .map_err(|e| AppError::BadRequest(format!("Invalid S3 URL: {e}")))?;
    let host = match parsed.port() {
        Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or_default()),
        None => parsed.host_str().unwrap_or_default().to_string(),
    };
    let canonical_uri = match parsed.path() {
        "" => "/",
        path => path,
    };
    let canonical_query = parsed.query().unwrap_or("");
    let now = Utc::now();
    let region = if is_known_lowercase_s3_endpoint(&cfg.s3_endpoint) {
        cfg.s3_region.trim().to_ascii_lowercase()
    } else {
        cfg.s3_region.trim().to_string()
    };

    let (amz_date, payload_hash, auth_header) = sign_s3_v4(
        method,
        &host,
        canonical_uri,
        canonical_query,
        payload,
        &region,
        &cfg.s3_access_key_id,
        &cfg.s3_secret_access_key,
        now,
    );

    let req_method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|e| AppError::Internal(format!("Invalid HTTP method: {e}")))?;
    let mut builder = client
        .request(req_method, full_url)
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", &auth_header);

    if method == "PUT" {
        builder = builder
            .header("content-type", "application/octet-stream")
            .body(payload.to_vec());
    }

    builder
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 request failed: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn sign_s3_v4(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    access_key: &str,
    secret_key: &str,
    now: DateTime<Utc>,
) -> (String, String, String) {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex_sha256(payload);
    let region = if region.trim().is_empty() {
        "auto"
    } else {
        region.trim()
    };

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        hex_sha256(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (amz_date, payload_hash, authorization)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn binary_backup_encryption_roundtrips_cleanly() {
        let sample = b"PGDMP\x01\x0e\x00\x04\x08fake-postgres-dump-bytes";
        let enc = encryption::encrypt_bytes(sample).expect("encrypt");
        assert_ne!(enc.as_slice(), sample);
        assert!(enc.starts_with(b"HBBK\x01"));
        let dec = encryption::decrypt_bytes(&enc).expect("decrypt");
        assert_eq!(dec, sample);
    }

    #[test]
    fn sigv4_produces_deterministic_authorization_header() {
        let fixed_time = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let (date, hash, auth) = sign_s3_v4(
            "PUT",
            "example.r2.cloudflarestorage.com",
            "/my-bucket/homebody-backups/test.dump.hbbk",
            "",
            b"hello-backup",
            "auto",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            fixed_time,
        );
        assert_eq!(date, "20261228T120000Z");
        assert_eq!(hash.len(), 64);
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261228/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
    }

    #[test]
    fn safe_local_path_rejects_traversal() {
        assert!(safe_local_path("../escape").is_err());
        assert!(safe_local_path("/etc/passwd").is_err());
        assert!(safe_local_path("p1-e1-s2/postgres-2026.dump.hbbk").is_ok());
    }

    #[test]
    fn s3_endpoint_rejects_ipv4_mapped_metadata_and_plain_http_public() {
        assert!(validate_s3_endpoint("https://[::ffff:169.254.169.254]/").is_err());
        assert!(validate_s3_endpoint("http://[::ffff:169.254.169.254]/").is_err());
        assert!(validate_s3_endpoint("http://[::ffff:8.8.8.8]/").is_err());
        assert!(validate_s3_endpoint("http://127.0.0.1:9000").is_ok());
        assert!(validate_s3_endpoint("https://example.r2.cloudflarestorage.com").is_ok());
    }

    #[test]
    fn infers_s3_provider_presets_and_r2_account_id() {
        let default_cfg = BackupsConfig::default();
        assert_eq!(default_cfg.s3_provider(), "aws");
        assert_eq!(default_cfg.r2_account_id(), "");

        let aws_cfg = BackupsConfig {
            s3_endpoint: "https://s3.us-west-2.amazonaws.com".into(),
            ..Default::default()
        };
        assert_eq!(aws_cfg.s3_provider(), "aws");

        let r2_cfg = BackupsConfig {
            s3_endpoint: "https://abc123def456.r2.cloudflarestorage.com".into(),
            ..Default::default()
        };
        assert_eq!(r2_cfg.s3_provider(), "r2");
        assert_eq!(r2_cfg.r2_account_id(), "abc123def456");

        let b2_cfg = BackupsConfig {
            s3_endpoint: "https://s3.us-west-004.backblazeb2.com".into(),
            ..Default::default()
        };
        assert_eq!(b2_cfg.s3_provider(), "b2");

        let custom_cfg = BackupsConfig {
            s3_endpoint: "http://127.0.0.1:9000".into(),
            ..Default::default()
        };
        assert_eq!(custom_cfg.s3_provider(), "custom");
    }

    #[test]
    fn normalizes_s3_endpoints_with_bucket_suffix_or_vhost() {
        assert_eq!(
            normalize_s3_endpoint(
                "https://abc123.r2.cloudflarestorage.com/my-backups/",
                "my-backups"
            ),
            "https://abc123.r2.cloudflarestorage.com"
        );
        assert_eq!(
            normalize_s3_endpoint(
                "https://my-backups.s3.us-east-1.amazonaws.com/",
                "my-backups"
            ),
            "https://s3.us-east-1.amazonaws.com"
        );
        assert_eq!(
            normalize_s3_endpoint("http://127.0.0.1:9000/", "my-backups"),
            "http://127.0.0.1:9000"
        );
    }

    #[test]
    fn formats_s3_xml_errors_and_region_mismatches() {
        let cfg = BackupsConfig {
            s3_endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            s3_bucket: "prod-backups".into(),
            s3_region: "us-east-1".into(),
            ..Default::default()
        };

        let region_err = format_s3_error_message(
            &cfg,
            &cfg.s3_endpoint,
            reqwest::StatusCode::MOVED_PERMANENTLY,
            Some("us-west-2"),
            "",
        );
        assert!(region_err.contains("us-west-2"));
        assert!(region_err.contains("us-east-1"));

        let sig_err = format_s3_error_message(
            &cfg,
            &cfg.s3_endpoint,
            reqwest::StatusCode::FORBIDDEN,
            None,
            "<Error><Code>SignatureDoesNotMatch</Code><Message>bad sig</Message></Error>",
        );
        assert!(sig_err.contains("SignatureDoesNotMatch"));
        assert!(sig_err.contains("Secret Access Key"));

        let access_err = format_s3_error_message(
            &cfg,
            &cfg.s3_endpoint,
            reqwest::StatusCode::FORBIDDEN,
            None,
            "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
        );
        assert!(access_err.contains("AccessDenied"));
        assert!(access_err.contains("PutObject"));
    }
}
