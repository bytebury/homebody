//! Homebody Build Workers: 1-command paired build machines (desktop PC, Mac, NAS,
//! or bigger VPS) that connect **outbound over HTTPS** to a small Homebody server.
//!
//! Zero open ports, zero SSH keys, zero external Docker registry required:
//! - The fast build machine runs `ghcr.io/bytebury/homebody:latest ./app builder-worker`
//! - It polls `POST /api/builds/worker/claim` every 3s with its CPU/RAM/Docker specs
//! - When a deploy starts, it builds the Docker image for the server's exact CPU
//!   architecture (`linux/amd64` / `linux/arm64`), streams live logs back, compresses
//!   the final runtime image (`docker save | gzip`), uploads it in 12 MB chunks
//!   (Cloudflare-Tunnel-safe), and the small Homebody box runs `docker load` + a
//!   zero-downtime blue/green swap.

use crate::domain::service::Service;
use crate::infra::docker::{DeploySpec, LogSender};
use crate::infra::encryption;
use crate::infra::source_picker;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use rand::RngExt;
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

pub const WORKER_IMAGE: &str = "ghcr.io/bytebury/homebody:latest";
pub const WORKER_ONLINE_WINDOW_SECS: i64 = 45;
pub const DEFAULT_MAX_CONCURRENT_BUILDS: i32 = 2;
pub const MIN_CONCURRENT_BUILDS: i32 = 1;
pub const MAX_CONCURRENT_BUILDS: i32 = 16;
pub const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const UPLOAD_CHUNK_BYTES: usize = 12 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 1500 * 1024 * 1024;
const MAX_JOB_LOGS_BYTES: usize = 256 * 1024;
const WORKER_BUILD_MAX_WAIT: Duration = Duration::from_secs(25 * 60);
const WORKER_CLAIM_WAIT: Duration = Duration::from_secs(60);
const WORKER_ACTIVE_STALE_SECS: i64 = 120;
const BUILD_DISPATCH_LOCK_KEY: i64 = 0x4842_4255_494C_4453; // "HBBUILDS"
const MAX_DECOMPRESSED_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB cap against gzip bombs
const MAX_TAR_ENTRIES: usize = 50_000;

pub fn clamp_concurrency(n: i32) -> i32 {
    n.clamp(MIN_CONCURRENT_BUILDS, MAX_CONCURRENT_BUILDS)
}

static JOB_ARTIFACT_LOCKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PrimaryKey, std::sync::Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn job_artifact_lock(job_id: PrimaryKey) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let mut map = JOB_ARTIFACT_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 256 {
        map.retain(|_, v| std::sync::Arc::strong_count(v) > 1);
    }
    map.entry(job_id)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn evict_job_artifact_lock(job_id: PrimaryKey) {
    let mut map = JOB_ARTIFACT_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(lock) = map.get(&job_id)
        && std::sync::Arc::strong_count(lock) <= 1
    {
        map.remove(&job_id);
    }
}

/// Removes stale `/tmp/homebody-build-artifacts-<old-pid>` directories left
/// behind by previous server processes that crashed mid-upload.
pub fn cleanup_stale_artifact_dirs() {
    let current_name = format!("homebody-build-artifacts-{}", std::process::id());
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("homebody-build-artifacts-") && name != current_name {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildWorkerInfo {
    pub id: PrimaryKey,
    pub name: String,
    pub token_prefix: String,
    pub hostname: String,
    pub arch: String,
    pub cpu_cores: i32,
    pub ram_mib: i64,
    pub docker_version: String,
    pub max_concurrent_builds: i32,
    pub active_builds: i64,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub is_online: bool,
    pub is_busy: bool,
    #[serde(default)]
    pub is_node_worker: bool,
}

impl BuildWorkerInfo {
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
            "waiting for first connection...".to_string()
        } else {
            parts.join(" · ")
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreatedWorkerPairing {
    pub worker_id: PrimaryKey,
    pub name: String,
    pub token: String,
    pub install_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeat {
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
    /// Number of builds currently running on this worker process.
    #[serde(default)]
    pub active_builds: Option<i32>,
    /// Remaining local build slots on this worker (`Some(0)` means heartbeat only).
    #[serde(default)]
    pub available_slots: Option<i32>,
    /// Optional one-time concurrency override sent on worker startup when
    /// `HOMEBODY_BUILD_CONCURRENCY` is explicitly configured in the environment.
    #[serde(default)]
    pub requested_concurrency: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    pub job: Option<ClaimedBuildJob>,
    pub max_concurrent_builds: i32,
}

#[derive(Debug, Clone)]
pub struct RegistryPushConfig {
    pub image_tag: String,
    pub server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedBuildJob {
    pub id: PrimaryKey,
    pub git_repo: String,
    pub git_branch: String,
    pub target_platform: String,
    pub image_tag: String,
    #[serde(default)]
    pub github_token: Option<String>,
    #[serde(default)]
    pub push_to_registry: bool,
    #[serde(default)]
    pub registry_server: Option<String>,
    #[serde(default)]
    pub registry_username: Option<String>,
    #[serde(default)]
    pub registry_password: Option<String>,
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

fn generate_worker_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    format!("hbb_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn artifact_base_dir() -> PathBuf {
    std::env::temp_dir().join(format!("homebody-build-artifacts-{}", std::process::id()))
}

pub fn artifact_job_dir(job_id: PrimaryKey) -> PathBuf {
    let safe_id = job_id.max(0) as u64;
    artifact_base_dir().join(format!("job-{safe_id}"))
}

fn validated_artifact_job_dir(job_id: PrimaryKey) -> Result<PathBuf> {
    if job_id <= 0 {
        return Err(AppError::BadRequest("Invalid build job ID.".into()));
    }
    let base = artifact_base_dir();
    let dir = base.join(format!("job-{}", job_id as u64));
    if dir.parent() != Some(base.as_path()) {
        return Err(AppError::BadRequest("Invalid build artifact path.".into()));
    }
    Ok(dir)
}

fn safe_artifact_child(job_dir: &std::path::Path, file_name: &str) -> Result<PathBuf> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
    {
        return Err(AppError::BadRequest(
            "Invalid build artifact filename.".into(),
        ));
    }
    let path = job_dir.join(file_name);
    if path.parent() != Some(job_dir) {
        return Err(AppError::BadRequest("Invalid build artifact path.".into()));
    }
    Ok(path)
}

fn ensure_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    let base = artifact_base_dir();
    if path != base && path.parent() != Some(base.as_path()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to create directory outside build artifact root",
        ));
    }
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Creates a `0o700` subdirectory directly inside a worker job's `work_dir`
/// (e.g. `docker-cfg` for ephemeral `DOCKER_CONFIG`), rejecting path traversal.
fn ensure_private_work_subdir(
    work_dir: &std::path::Path,
    child_name: &str,
) -> std::io::Result<PathBuf> {
    if child_name.is_empty()
        || child_name.contains('/')
        || child_name.contains('\\')
        || child_name.contains("..")
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing invalid worker subdirectory name",
        ));
    }
    let path = work_dir.join(child_name);
    if path.parent() != Some(work_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to create directory outside worker job root",
        ));
    }
    std::fs::create_dir_all(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(path)
}

/// Computes the newly appended suffix of a sliding-window (`RIGHT(..., N)`) log
/// buffer without risking UTF-8 boundary panics or stalling past 256 KiB.
fn diff_sliding_logs<'a>(previous: &str, current: &'a str) -> &'a str {
    if current.is_empty() || current == previous {
        return "";
    }
    if previous.is_empty() {
        return current;
    }
    if let Some(rest) = current.strip_prefix(previous) {
        return rest;
    }
    // `RIGHT(...)` wrapped: find the longest tail anchor from `previous` inside `current`.
    let anchor_len = previous.len().min(512);
    let mut anchor_start = previous.len() - anchor_len;
    while anchor_start < previous.len() && !previous.is_char_boundary(anchor_start) {
        anchor_start += 1;
    }
    let anchor = &previous[anchor_start..];
    if !anchor.is_empty()
        && let Some(pos) = current.rfind(anchor)
    {
        return &current[pos + anchor.len()..];
    }
    current
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn build_install_command(server_url: &str, token: &str) -> String {
    let base = server_url.trim().trim_end_matches('/');
    let q_script = shell_single_quote(&format!("{base}/api/builds/worker.sh"));
    let q_base = shell_single_quote(base);
    let q_token = shell_single_quote(token);
    format!(
        "curl -fsSL {q_script} | HOMEBODY_SERVER_URL={q_base} HOMEBODY_BUILD_TOKEN={q_token} sh"
    )
}

pub const MAX_PERSONAL_WORKERS_PER_USER: i64 = 5;

/// Generates a new paired build machine token (stored SHA-256 hashed) and
/// returns the copy-paste 1-line Docker installer command.
pub async fn create_worker_pairing(
    db: &PgPool,
    raw_name: &str,
    max_concurrent_builds: Option<i32>,
    server_url: &str,
) -> Result<CreatedWorkerPairing> {
    create_worker_pairing_for_owner(db, raw_name, max_concurrent_builds, server_url, None).await
}

pub async fn create_worker_pairing_for_owner(
    db: &PgPool,
    raw_name: &str,
    max_concurrent_builds: Option<i32>,
    server_url: &str,
    owner_user_id: Option<PrimaryKey>,
) -> Result<CreatedWorkerPairing> {
    if let Some(uid) = owner_user_id {
        let count = sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!" FROM homebody_build_workers WHERE owner_user_id = $1"#,
            uid
        )
        .fetch_one(db)
        .await?;
        if count >= MAX_PERSONAL_WORKERS_PER_USER {
            return Err(AppError::BadRequest(format!(
                "You can pair up to {MAX_PERSONAL_WORKERS_PER_USER} personal Build Machines. Remove an unused one first."
            )));
        }
    }

    let clean_name = raw_name.trim();
    let name = if clean_name.is_empty() {
        "Build Machine".to_string()
    } else {
        clean_name.chars().take(60).collect()
    };
    let concurrency =
        clamp_concurrency(max_concurrent_builds.unwrap_or(DEFAULT_MAX_CONCURRENT_BUILDS));

    let token = generate_worker_token();
    let token_hash = sha256_hex(&token);
    let token_prefix: String = token.chars().take(12).collect();

    let row = sqlx::query!(
        r#"
        INSERT INTO homebody_build_workers (name, token_hash, token_prefix, max_concurrent_builds, owner_user_id)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id
        "#,
        name,
        token_hash,
        token_prefix,
        concurrency,
        owner_user_id,
    )
    .fetch_one(db)
    .await?;

    Ok(CreatedWorkerPairing {
        worker_id: row.id,
        name,
        install_command: build_install_command(server_url, &token),
        token,
    })
}

pub async fn update_worker_concurrency(
    db: &PgPool,
    worker_id: PrimaryKey,
    max_concurrent_builds: i32,
) -> Result<()> {
    let concurrency = clamp_concurrency(max_concurrent_builds);
    let updated = sqlx::query!(
        "UPDATE homebody_build_workers SET max_concurrent_builds = $2 WHERE id = $1 AND owner_user_id IS NULL",
        worker_id,
        concurrency,
    )
    .execute(db)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound("Build Machine not found.".into()));
    }
    Ok(())
}

pub async fn update_worker_concurrency_for_user(
    db: &PgPool,
    worker_id: PrimaryKey,
    owner_user_id: PrimaryKey,
    max_concurrent_builds: i32,
) -> Result<()> {
    let concurrency = clamp_concurrency(max_concurrent_builds);
    let updated = sqlx::query!(
        "UPDATE homebody_build_workers SET max_concurrent_builds = $3 WHERE id = $1 AND owner_user_id = $2",
        worker_id,
        owner_user_id,
        concurrency,
    )
    .execute(db)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound("Build Machine not found.".into()));
    }
    Ok(())
}

async fn list_workers_by_owner(
    db: &PgPool,
    owner_user_id: Option<PrimaryKey>,
) -> Vec<BuildWorkerInfo> {
    let Ok(rows) = sqlx::query!(
        r#"
        SELECT w.id, w.name, w.token_prefix, w.hostname, w.arch, w.cpu_cores, w.ram_mib,
               w.docker_version, w.max_concurrent_builds, w.last_seen_at, w.created_at,
               (
                   SELECT COUNT(*)
                     FROM homebody_build_jobs j
                    WHERE j.worker_id = w.id
                      AND j.status IN ('building', 'uploading', 'loading')
                      AND j.updated_at > NOW() - INTERVAL '120 seconds'
               ) AS "active_builds!"
          FROM homebody_build_workers w
         WHERE w.owner_user_id IS NOT DISTINCT FROM $1
         ORDER BY w.last_seen_at DESC NULLS LAST, w.id DESC
        "#,
        owner_user_id,
    )
    .fetch_all(db)
    .await
    else {
        return Vec::new();
    };

    let now = Utc::now();
    rows.into_iter()
        .map(|r| {
            let is_busy = r.active_builds > 0;
            let is_online = is_busy
                || r.last_seen_at
                    .is_some_and(|ts| (now - ts).num_seconds() <= WORKER_ONLINE_WINDOW_SECS);
            BuildWorkerInfo {
                id: r.id,
                name: r.name,
                token_prefix: r.token_prefix,
                hostname: r.hostname,
                arch: r.arch,
                cpu_cores: r.cpu_cores,
                ram_mib: r.ram_mib,
                docker_version: r.docker_version,
                max_concurrent_builds: clamp_concurrency(r.max_concurrent_builds),
                active_builds: r.active_builds,
                last_seen_at: r.last_seen_at,
                created_at: r.created_at,
                is_online,
                is_busy,
                is_node_worker: owner_user_id.is_none(),
            }
        })
        .collect()
}

pub async fn list_workers(db: &PgPool) -> Vec<BuildWorkerInfo> {
    list_workers_by_owner(db, None).await
}

pub async fn list_workers_for_user(db: &PgPool, owner_user_id: PrimaryKey) -> Vec<BuildWorkerInfo> {
    list_workers_by_owner(db, Some(owner_user_id)).await
}

/// Lists Build Machines visible to `user_id` on the Dashboard: their personal
/// BYO builders plus, for admins, host/node Build Machines paired in `/node`.
pub async fn list_workers_visible_to_user(
    db: &PgPool,
    user_id: PrimaryKey,
    include_node_workers: bool,
) -> Vec<BuildWorkerInfo> {
    if !include_node_workers {
        return list_workers_for_user(db, user_id).await;
    }
    let (mut personal, node) = tokio::join!(list_workers_for_user(db, user_id), list_workers(db));
    personal.extend(node);
    personal.sort_by(|a, b| {
        b.is_online
            .cmp(&a.is_online)
            .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
            .then_with(|| b.id.cmp(&a.id))
    });
    personal
}

pub async fn has_online_worker(db: &PgPool) -> bool {
    list_workers(db).await.iter().any(|w| w.is_online)
}

pub async fn has_online_worker_for_user(db: &PgPool, owner_user_id: PrimaryKey) -> bool {
    list_workers_for_user(db, owner_user_id)
        .await
        .iter()
        .any(|w| w.is_online)
}

/// True when at least one online paired Build Machine currently has a free
/// concurrent build slot (`active_builds < max_concurrent_builds`).
pub async fn has_available_worker_slot(db: &PgPool) -> bool {
    list_workers(db)
        .await
        .iter()
        .any(|w| w.is_online && w.active_builds < i64::from(w.max_concurrent_builds))
}

pub async fn delete_worker(db: &PgPool, worker_id: PrimaryKey) -> Result<()> {
    sqlx::query!(
        "DELETE FROM homebody_build_workers WHERE id = $1 AND owner_user_id IS NULL",
        worker_id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn delete_worker_for_user(
    db: &PgPool,
    worker_id: PrimaryKey,
    owner_user_id: PrimaryKey,
) -> Result<()> {
    let res = sqlx::query!(
        "DELETE FROM homebody_build_workers WHERE id = $1 AND owner_user_id = $2",
        worker_id,
        owner_user_id,
    )
    .execute(db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Build Machine not found.".into()));
    }
    Ok(())
}

pub async fn authenticate_worker(db: &PgPool, bearer_token: &str) -> Option<PrimaryKey> {
    let token = bearer_token.trim();
    if !token.starts_with("hbb_") || token.len() < 24 {
        return None;
    }
    let hash = sha256_hex(token);
    sqlx::query_scalar!(
        "SELECT id FROM homebody_build_workers WHERE token_hash = $1",
        hash
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
}

/// Updates worker heartbeat/specs and atomically claims the next eligible queued
/// build job if this worker has remaining concurrency capacity.
pub async fn heartbeat_and_claim_job(
    db: &PgPool,
    worker_id: PrimaryKey,
    hb: &WorkerHeartbeat,
) -> Result<ClaimOutcome> {
    let hostname: String = hb.hostname.trim().chars().take(120).collect();
    let arch: String = hb.arch.trim().chars().take(40).collect();
    let docker_version: String = hb.docker_version.trim().chars().take(40).collect();
    let requested_concurrency = hb.requested_concurrency.map(clamp_concurrency);

    let worker = sqlx::query!(
        r#"
        UPDATE homebody_build_workers
           SET hostname = CASE WHEN $2 <> '' THEN $2 ELSE hostname END,
               arch = CASE WHEN $3 <> '' THEN $3 ELSE arch END,
               cpu_cores = CASE WHEN $4 > 0 THEN $4 ELSE cpu_cores END,
               ram_mib = CASE WHEN $5::bigint > 0 THEN $5::bigint ELSE ram_mib END,
               docker_version = CASE WHEN $6 <> '' THEN $6 ELSE docker_version END,
               max_concurrent_builds = COALESCE($7, max_concurrent_builds),
               last_seen_at = NOW()
         WHERE id = $1
        RETURNING max_concurrent_builds, last_dispatched_seq, owner_user_id
        "#,
        worker_id,
        hostname,
        arch,
        hb.cpu_cores,
        hb.ram_mib,
        docker_version,
        requested_concurrency,
    )
    .fetch_one(db)
    .await?;

    let max_concurrent_builds = clamp_concurrency(worker.max_concurrent_builds);

    if hb.available_slots.is_some_and(|slots| slots <= 0) {
        return Ok(ClaimOutcome {
            job: None,
            max_concurrent_builds,
        });
    }

    let active_jobs = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*) AS "count!"
          FROM homebody_build_jobs
         WHERE worker_id = $1
           AND status IN ('building', 'uploading', 'loading')
           AND updated_at > NOW() - INTERVAL '120 seconds'
        "#,
        worker_id,
    )
    .fetch_one(db)
    .await?;

    if active_jobs >= i64::from(max_concurrent_builds) {
        return Ok(ClaimOutcome {
            job: None,
            max_concurrent_builds,
        });
    }

    // Strict tenant isolation: a personal BYO builder (`owner_user_id = Some(uid)`)
    // may ONLY claim jobs enqueued for `uid`, and platform builders (`owner_user_id IS NULL`)
    // only claim platform jobs (`j.owner_user_id IS NULL`).
    let claimed = sqlx::query!(
        r#"
        UPDATE homebody_build_jobs
           SET status = 'building',
               worker_id = $1,
               updated_at = NOW()
         WHERE id = (
             SELECT j.id
               FROM homebody_build_jobs j
              WHERE j.status = 'queued'
                AND j.owner_user_id IS NOT DISTINCT FROM $3
                AND (
                    j.preferred_worker_id = $1
                    OR (
                        j.preferred_worker_id IS NULL
                        AND (
                            j.created_at < NOW() - INTERVAL '10 seconds'
                            OR NOT EXISTS (
                                SELECT 1
                                  FROM homebody_build_workers ow
                                 WHERE ow.id <> $1
                                   AND ow.owner_user_id IS NOT DISTINCT FROM $3
                                   AND (
                                       ow.last_seen_at > NOW() - INTERVAL '45 seconds'
                                       OR EXISTS (
                                           SELECT 1
                                             FROM homebody_build_jobs aj
                                            WHERE aj.worker_id = ow.id
                                              AND aj.status IN ('building', 'uploading', 'loading')
                                              AND aj.updated_at > NOW() - INTERVAL '120 seconds'
                                       )
                                   )
                                   AND (
                                       SELECT COUNT(*)
                                         FROM homebody_build_jobs aj
                                        WHERE (
                                            aj.worker_id = ow.id
                                            AND aj.status IN ('building', 'uploading', 'loading')
                                            AND aj.updated_at > NOW() - INTERVAL '120 seconds'
                                        ) OR (
                                            aj.preferred_worker_id = ow.id
                                            AND aj.status = 'queued'
                                            AND aj.created_at > NOW() - INTERVAL '10 seconds'
                                        )
                                   ) < ow.max_concurrent_builds
                                   AND (ow.last_dispatched_seq, ow.id) < ($2, $1)
                            )
                        )
                    )
                    OR (
                        j.preferred_worker_id IS NOT NULL
                        AND j.preferred_worker_id <> $1
                        AND (
                            j.created_at < NOW() - INTERVAL '10 seconds'
                            OR NOT EXISTS (
                                SELECT 1
                                  FROM homebody_build_workers pw
                                 WHERE pw.id = j.preferred_worker_id
                                   AND pw.owner_user_id IS NOT DISTINCT FROM $3
                                   AND pw.last_seen_at > NOW() - INTERVAL '45 seconds'
                            )
                        )
                    )
                )
              ORDER BY
                CASE WHEN j.preferred_worker_id = $1 THEN 0 ELSE 1 END,
                j.id ASC
              LIMIT 1
                FOR UPDATE SKIP LOCKED
         )
        RETURNING id, git_repo, git_branch, target_platform, image_tag, github_token_encrypted,
                  preferred_worker_id, push_to_registry, registry_server, registry_username,
                  registry_password_encrypted
        "#,
        worker_id,
        worker.last_dispatched_seq,
        worker.owner_user_id,
    )
    .fetch_optional(db)
    .await?;

    let Some(row) = claimed else {
        return Ok(ClaimOutcome {
            job: None,
            max_concurrent_builds,
        });
    };

    // If this worker claimed an unassigned or failover job (not originally
    // dispatched to it), advance its round-robin sequence so the next job
    // rotates fairly to other workers.
    if row.preferred_worker_id != Some(worker_id) {
        let _ = sqlx::query!(
            "UPDATE homebody_build_workers SET last_dispatched_seq = nextval('homebody_build_dispatch_seq') WHERE id = $1",
            worker_id,
        )
        .execute(db)
        .await;
    }

    let github_token = if row.github_token_encrypted.is_empty() {
        None
    } else {
        encryption::decrypt(&row.github_token_encrypted).ok()
    };
    let registry_password = if row.registry_password_encrypted.is_empty() {
        None
    } else {
        encryption::decrypt(&row.registry_password_encrypted).ok()
    };

    Ok(ClaimOutcome {
        job: Some(ClaimedBuildJob {
            id: row.id,
            git_repo: row.git_repo,
            git_branch: row.git_branch,
            target_platform: row.target_platform,
            image_tag: row.image_tag,
            github_token,
            push_to_registry: row.push_to_registry,
            registry_server: (!row.registry_server.is_empty()).then_some(row.registry_server),
            registry_username: (!row.registry_username.is_empty()).then_some(row.registry_username),
            registry_password,
        }),
        max_concurrent_builds,
    })
}

pub async fn append_job_logs(
    db: &PgPool,
    worker_id: PrimaryKey,
    job_id: PrimaryKey,
    chunk: &str,
) -> Result<()> {
    let _ = sqlx::query!(
        "UPDATE homebody_build_workers SET last_seen_at = NOW() WHERE id = $1",
        worker_id
    )
    .execute(db)
    .await;

    if chunk.is_empty() {
        let updated = sqlx::query!(
            "UPDATE homebody_build_jobs SET updated_at = NOW() WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')",
            job_id,
            worker_id
        )
        .execute(db)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AppError::Forbidden(
                "Build job not found or not active for this worker.".into(),
            ));
        }
        return Ok(());
    }
    let clipped_raw: String = chunk.chars().take(32_768).collect();
    let clipped = crate::infra::log_format::scrub_internal_infra_refs(&clipped_raw);
    let updated = sqlx::query!(
        r#"
        UPDATE homebody_build_jobs
           SET logs = RIGHT(logs || $3, $4),
               updated_at = NOW()
         WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')
        "#,
        job_id,
        worker_id,
        clipped,
        MAX_JOB_LOGS_BYTES as i32,
    )
    .execute(db)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::Forbidden(
            "Build job not found or not active for this worker.".into(),
        ));
    }
    Ok(())
}

pub async fn write_job_artifact_chunk(
    db: &PgPool,
    worker_id: PrimaryKey,
    job_id: PrimaryKey,
    part: u32,
    bytes: &[u8],
) -> Result<()> {
    if job_id <= 0 {
        return Err(AppError::BadRequest("Invalid build job ID.".into()));
    }
    if bytes.is_empty() {
        return Err(AppError::BadRequest("Artifact chunk is empty.".into()));
    }
    if bytes.len() > MAX_CHUNK_BYTES {
        return Err(AppError::BadRequest(
            "Artifact chunk exceeds 16 MB limit.".into(),
        ));
    }
    if part >= 256 {
        return Err(AppError::BadRequest(
            "Artifact chunk index exceeds maximum allowed parts.".into(),
        ));
    }

    // Acquire the per-job lock BEFORE checking DB status so a retried chunk
    // cannot race past `complete_job` and revert a terminal status to 'uploading'.
    let job_lock = job_artifact_lock(job_id);
    let _job_guard = job_lock.lock().await;

    let Some(verified_job_id) = sqlx::query_scalar!(
        "SELECT id FROM homebody_build_jobs WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')",
        job_id,
        worker_id
    )
    .fetch_optional(db)
    .await?
    else {
        return Err(AppError::Forbidden(
            "Build job not found or not owned by this worker.".into(),
        ));
    };

    let job_dir = validated_artifact_job_dir(verified_job_id)?;
    if part == 0 {
        let _ = tokio::fs::remove_dir_all(&job_dir).await;
    }
    if let Some(parent) = job_dir.parent() {
        ensure_private_dir(parent)
            .map_err(|e| AppError::Internal(format!("Failed preparing artifact dir: {e}")))?;
    }
    ensure_private_dir(&job_dir)
        .map_err(|e| AppError::Internal(format!("Failed preparing job artifact dir: {e}")))?;

    let part_index = u8::try_from(part).map_err(|_| {
        AppError::BadRequest("Artifact chunk index exceeds maximum allowed parts.".into())
    })?;
    let part_path = safe_artifact_child(&job_dir, &format!("part-{part_index:06}.bin"))?;

    // Compute total bytes across all parts excluding any overwrite of `part` so
    // network retries of the same chunk are idempotent and cannot corrupt the archive.
    let mut existing_total = 0u64;
    if let Ok(mut entries) = tokio::fs::read_dir(&job_dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            if entry.path() == part_path {
                continue;
            }
            if let Ok(meta) = entry.metadata().await {
                existing_total = existing_total.saturating_add(meta.len());
            }
        }
    }
    if existing_total.saturating_add(bytes.len() as u64) > MAX_ARTIFACT_BYTES {
        let _ = tokio::fs::remove_dir_all(&job_dir).await;
        return Err(AppError::BadRequest(
            "Built image archive exceeds 1.5 GB maximum size.".into(),
        ));
    }

    let tmp_part = safe_artifact_child(
        &job_dir,
        &format!("part-{part_index:06}-{}.tmp", uuid::Uuid::new_v4()),
    )?;
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    open_opts.mode(0o600);
    let mut file = open_opts
        .open(&tmp_part)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write build artifact: {e}")))?;
    file.write_all(bytes)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write build artifact: {e}")))?;
    file.flush()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to flush build artifact: {e}")))?;
    drop(file);
    tokio::fs::rename(&tmp_part, &part_path)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to commit build artifact chunk: {e}")))?;

    let _ = sqlx::query!(
        "UPDATE homebody_build_workers SET last_seen_at = NOW() WHERE id = $1",
        worker_id
    )
    .execute(db)
    .await;

    let updated = sqlx::query!(
        "UPDATE homebody_build_jobs SET status = 'uploading', updated_at = NOW() WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')",
        job_id,
        worker_id
    )
    .execute(db)
    .await?;
    if updated.rows_affected() == 0 {
        let _ = tokio::fs::remove_dir_all(&job_dir).await;
        return Err(AppError::Forbidden(
            "Build job is no longer accepting artifact chunks.".into(),
        ));
    }
    Ok(())
}

const MAX_MANIFEST_JSON_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
struct DockerArchiveManifest {
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
}

async fn mark_job_failed(
    db: &PgPool,
    worker_id: PrimaryKey,
    job_id: PrimaryKey,
    job_dir: &Path,
    err: &str,
) {
    let _ = tokio::fs::remove_dir_all(job_dir).await;
    let err_clean: String = err.trim().chars().take(500).collect();
    let _ = sqlx::query!(
        r#"
        UPDATE homebody_build_jobs
           SET status = 'failed',
               error_message = $3,
               github_token_encrypted = '',
               registry_password_encrypted = '',
               updated_at = NOW()
         WHERE id = $1 AND worker_id = $2
        "#,
        job_id,
        worker_id,
        err_clean,
    )
    .execute(db)
    .await;
}

fn normalize_tar_path(raw: &str) -> std::result::Result<String, String> {
    if raw.contains('\0') {
        return Err("Build archive contains a NUL byte in a tar entry path.".to_string());
    }
    if raw.starts_with('/') {
        return Err(format!(
            "Build archive contains forbidden absolute path '{raw}'."
        ));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!(
                "Build archive contains path traversal entry '{raw}'."
            ));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn parse_tar_size(field: &[u8]) -> std::result::Result<u64, String> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU/PAX base-256 binary encoding when high bit is set.
    if (field[0] & 0x80) != 0 {
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| "Build archive tar entry size overflow.".to_string())?;
        }
        return Ok(val);
    }
    let s = std::str::from_utf8(field)
        .map_err(|_| "Build archive tar entry has invalid UTF-8 size.".to_string())?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| format!("Build archive tar entry has invalid octal size '{s}'."))
}

fn parse_tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_pax_headers(data: &[u8]) -> (Option<String>, Option<String>, Option<u64>) {
    let mut path = None;
    let mut linkpath = None;
    let mut size = None;
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&rest[..sp]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp + 1 || rec_len > rest.len() {
            break;
        }
        let kv = &rest[sp + 1..rec_len];
        let kv = kv.strip_suffix(b"\n").unwrap_or(kv);
        if let Some(eq) = kv.iter().position(|&b| b == b'=') {
            let key = &kv[..eq];
            let val = &kv[eq + 1..];
            if key == b"path" {
                path = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"linkpath" {
                linkpath = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"size"
                && let Ok(s) = std::str::from_utf8(val)
                && let Ok(n) = s.parse::<u64>()
            {
                size = Some(n);
            }
        }
        rest = &rest[rec_len..];
    }
    (path, linkpath, size)
}

async fn read_exact_or_eof<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> std::result::Result<bool, String> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .await
            .map_err(|e| format!("Failed reading decompressed build archive: {e}"))?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err("Build archive ended unexpectedly mid-block.".to_string());
        }
        filled += n;
    }
    Ok(true)
}

async fn skip_exact_bytes<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    mut remaining: u64,
    total_decompressed: &mut u64,
) -> std::result::Result<(), String> {
    let mut discard = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(discard.len() as u64) as usize;
        let n = reader
            .read(&mut discard[..to_read])
            .await
            .map_err(|e| format!("Failed skipping tar entry payload: {e}"))?;
        if n == 0 {
            return Err("Build archive truncated inside tar entry payload.".to_string());
        }
        remaining -= n as u64;
        *total_decompressed = total_decompressed.saturating_add(n as u64);
        if *total_decompressed > MAX_DECOMPRESSED_ARCHIVE_BYTES {
            return Err("Decompressed build archive exceeds 4 GiB safety limit.".to_string());
        }
    }
    Ok(())
}

async fn read_exact_payload<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    size: u64,
    max_allowed: usize,
    total_decompressed: &mut u64,
) -> std::result::Result<Vec<u8>, String> {
    if size > max_allowed as u64 {
        return Err(format!(
            "Build archive metadata entry exceeds {} KiB limit.",
            max_allowed / 1024
        ));
    }
    let mut buf = vec![0u8; size as usize];
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .await
            .map_err(|e| format!("Failed reading tar metadata entry: {e}"))?;
        if n == 0 {
            return Err("Build archive truncated inside metadata entry.".to_string());
        }
        filled += n;
        *total_decompressed = total_decompressed.saturating_add(n as u64);
        if *total_decompressed > MAX_DECOMPRESSED_ARCHIVE_BYTES {
            return Err("Decompressed build archive exceeds 4 GiB safety limit.".to_string());
        }
    }
    let pad = (512 - (size % 512)) % 512;
    if pad > 0 {
        skip_exact_bytes(reader, pad, total_decompressed).await?;
    }
    Ok(buf)
}

async fn drain_trailing_zero_blocks<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    total_decompressed: &mut u64,
) -> std::result::Result<(), String> {
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| format!("Failed draining tar archive trailer: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        *total_decompressed = total_decompressed.saturating_add(n as u64);
        if *total_decompressed > MAX_DECOMPRESSED_ARCHIVE_BYTES {
            return Err("Decompressed build archive exceeds 4 GiB safety limit.".to_string());
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Err(
                "Build archive contains unexpected non-zero data after end-of-archive marker."
                    .to_string(),
            );
        }
    }
}

async fn audit_tar_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    expected_tag: &str,
) -> std::result::Result<(), String> {
    let mut seen_paths = std::collections::HashSet::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut index_bytes: Option<Vec<u8>> = None;
    let mut repositories_bytes: Option<Vec<u8>> = None;
    let mut next_long_name: Option<String> = None;
    let mut next_long_link: Option<String> = None;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_linkpath: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut total_decompressed: u64 = 0;
    let mut entry_count: usize = 0;
    let mut header = [0u8; 512];

    while read_exact_or_eof(reader, &mut header).await? {
        total_decompressed = total_decompressed.saturating_add(512);
        if total_decompressed > MAX_DECOMPRESSED_ARCHIVE_BYTES {
            return Err("Decompressed build archive exceeds 4 GiB safety limit.".to_string());
        }
        if header.iter().all(|&b| b == 0) {
            // Drain all remaining zero padding blocks to EOF so `gzip -dc`
            // finishes CRC/ISIZE verification without SIGPIPE and no trailing
            // non-zero data or concatenated gzip members can sneak past.
            drain_trailing_zero_blocks(reader, &mut total_decompressed).await?;
            break;
        }
        entry_count += 1;
        if entry_count > MAX_TAR_ENTRIES {
            return Err("Build archive exceeds maximum tar entry count.".to_string());
        }

        let typeflag = header[156];
        let raw_size = parse_tar_size(&header[124..136])?;

        match typeflag {
            b'L' => {
                let data = read_exact_payload(reader, raw_size, 16 * 1024, &mut total_decompressed)
                    .await?;
                next_long_name = Some(parse_tar_cstr(&data));
                continue;
            }
            b'K' => {
                let data = read_exact_payload(reader, raw_size, 16 * 1024, &mut total_decompressed)
                    .await?;
                next_long_link = Some(parse_tar_cstr(&data));
                continue;
            }
            b'x' => {
                let data = read_exact_payload(reader, raw_size, 64 * 1024, &mut total_decompressed)
                    .await?;
                let (p, lp, s) = parse_pax_headers(&data);
                if p.is_some() {
                    next_pax_path = p;
                }
                if lp.is_some() {
                    next_pax_linkpath = lp;
                }
                if s.is_some() {
                    next_pax_size = s;
                }
                continue;
            }
            b'g' => {
                let data = read_exact_payload(reader, raw_size, 64 * 1024, &mut total_decompressed)
                    .await?;
                let (p, lp, s) = parse_pax_headers(&data);
                if p.is_some() || lp.is_some() || s.is_some() {
                    return Err(
                        "Build archive contains forbidden global PAX path/linkpath/size override."
                            .to_string(),
                    );
                }
                continue;
            }
            b'3' | b'4' | b'6' => {
                return Err("Build archive contains forbidden device or FIFO entry.".to_string());
            }
            _ => {}
        }

        let size = next_pax_size.take().unwrap_or(raw_size);
        let resolved_link_override = next_pax_linkpath.take().or_else(|| next_long_link.take());
        next_long_link = None;

        let raw_path = if let Some(p) = next_pax_path.take() {
            next_long_name = None;
            p
        } else if let Some(p) = next_long_name.take() {
            p
        } else {
            let name = parse_tar_cstr(&header[0..100]);
            let prefix = parse_tar_cstr(&header[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        let norm_path = normalize_tar_path(&raw_path)?;
        if norm_path.is_empty() {
            let padded = size.div_ceil(512).saturating_mul(512);
            skip_exact_bytes(reader, padded, &mut total_decompressed).await?;
            continue;
        }

        let is_dir = typeflag == b'5';
        let is_regular = typeflag == b'0' || typeflag == 0;
        if !is_dir && !seen_paths.insert(norm_path.clone()) {
            return Err(format!(
                "Build archive contains duplicate normalized entry '{norm_path}'."
            ));
        }

        if matches!(typeflag, b'1' | b'2') {
            let linkname =
                resolved_link_override.unwrap_or_else(|| parse_tar_cstr(&header[157..257]));
            let _ = normalize_tar_path(&linkname)?;
        }

        if norm_path == "manifest.json" {
            if !is_regular {
                return Err("Build archive manifest.json must be a regular file.".to_string());
            }
            let bytes = read_exact_payload(
                reader,
                size,
                MAX_MANIFEST_JSON_BYTES,
                &mut total_decompressed,
            )
            .await?;
            manifest_bytes = Some(bytes);
        } else if norm_path == "index.json" {
            if !is_regular {
                return Err("Build archive index.json must be a regular file.".to_string());
            }
            let bytes = read_exact_payload(
                reader,
                size,
                MAX_MANIFEST_JSON_BYTES,
                &mut total_decompressed,
            )
            .await?;
            index_bytes = Some(bytes);
        } else if norm_path == "repositories" {
            // `docker save` always emits a legacy `repositories` file alongside
            // `manifest.json`/`index.json`; capture and strictly validate its tags.
            if !is_regular {
                return Err("Build archive repositories file must be a regular file.".to_string());
            }
            let bytes = read_exact_payload(
                reader,
                size,
                MAX_MANIFEST_JSON_BYTES,
                &mut total_decompressed,
            )
            .await?;
            repositories_bytes = Some(bytes);
        } else {
            let padded = size.div_ceil(512).saturating_mul(512);
            skip_exact_bytes(reader, padded, &mut total_decompressed).await?;
        }
    }

    let manifest = manifest_bytes.ok_or_else(|| {
        "Uploaded image archive is missing manifest.json or is not a valid .tar.gz archive."
            .to_string()
    })?;
    validate_manifest_json_bytes(&manifest, expected_tag)?;
    if let Some(index) = index_bytes {
        validate_oci_index_json_bytes(&index, expected_tag)?;
    }
    if let Some(repos) = repositories_bytes {
        validate_repositories_json_bytes(&repos, expected_tag)?;
    }
    Ok(())
}

fn canonical_docker_image_ref(image_ref: &str) -> String {
    match image_ref.split_once('/') {
        None => format!("docker.io/library/{image_ref}"),
        Some((first, _)) => {
            if first.contains('.') || first.contains(':') || first == "localhost" {
                image_ref.to_string()
            } else {
                format!("docker.io/{image_ref}")
            }
        }
    }
}

fn validate_manifest_json_bytes(
    bytes: &[u8],
    expected_tag: &str,
) -> std::result::Result<(), String> {
    let manifests: Vec<DockerArchiveManifest> = serde_json::from_slice(bytes)
        .map_err(|e| format!("Invalid manifest.json in uploaded image archive: {e}"))?;
    if manifests.is_empty() {
        return Err("Uploaded image archive manifest.json has no image entries.".to_string());
    }
    let canonical_tag = canonical_docker_image_ref(expected_tag);
    let mut saw_expected = false;
    for entry in &manifests {
        let Some(tags) = entry.repo_tags.as_ref() else {
            return Err("Uploaded image archive contains an untagged image entry.".to_string());
        };
        if tags.is_empty() {
            return Err("Uploaded image archive contains an empty RepoTags list.".to_string());
        }
        for tag in tags {
            if tag != expected_tag && tag != &canonical_tag {
                return Err(format!(
                    "Uploaded image archive targets unexpected tag '{tag}' (expected '{expected_tag}')."
                ));
            }
            saw_expected = true;
        }
    }
    if !saw_expected {
        return Err(format!(
            "Uploaded image archive manifest.json did not contain expected tag '{expected_tag}'."
        ));
    }
    Ok(())
}

fn validate_oci_index_json_bytes(
    bytes: &[u8],
    expected_tag: &str,
) -> std::result::Result<(), String> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("Invalid index.json in uploaded image archive: {e}"))?;
    let Some(manifests) = val.get("manifests").and_then(Value::as_array) else {
        return Err("Uploaded image archive index.json is missing manifests array.".to_string());
    };
    let canonical_tag = canonical_docker_image_ref(expected_tag);
    let tag_suffix = expected_tag.rsplit_once(':').map(|(_, t)| t);

    for desc in manifests {
        let Some(annotations) = desc.get("annotations").and_then(Value::as_object) else {
            continue;
        };
        if let Some(val) = annotations.get("io.containerd.image.name") {
            let Some(name) = val.as_str() else {
                return Err("Uploaded image archive has invalid io.containerd.image.name.".into());
            };
            if name != expected_tag && name != canonical_tag {
                return Err(format!(
                    "Uploaded image archive OCI index targets unexpected image '{name}' (expected '{expected_tag}')."
                ));
            }
        }
        if let Some(val) = annotations.get("org.opencontainers.image.ref.name") {
            let Some(ref_name) = val.as_str() else {
                return Err(
                    "Uploaded image archive has invalid org.opencontainers.image.ref.name.".into(),
                );
            };
            let matches_tag = ref_name == expected_tag
                || ref_name == canonical_tag
                || tag_suffix.is_some_and(|t| ref_name == t);
            if !matches_tag {
                return Err(format!(
                    "Uploaded image archive OCI ref targets unexpected tag '{ref_name}' (expected '{expected_tag}')."
                ));
            }
        }
    }
    Ok(())
}

fn validate_repositories_json_bytes(
    bytes: &[u8],
    expected_tag: &str,
) -> std::result::Result<(), String> {
    let Some((expected_repo, expected_ref)) = expected_tag.rsplit_once(':') else {
        return Err(format!(
            "Expected image tag '{expected_tag}' is missing a tag separator."
        ));
    };
    let canonical_repo = canonical_docker_image_ref(expected_repo);

    // Deserialize into Vec pairs rather than a Map so duplicate JSON keys can
    // never overwrite and hide an earlier rogue repository or tag entry.
    struct RepoTags(Vec<(String, String)>);
    impl<'de> serde::Deserialize<'de> for RepoTags {
        fn deserialize<D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = RepoTags;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object mapping tag names to layer IDs")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some((k, v)) = map.next_entry::<String, String>()? {
                        out.push((k, v));
                    }
                    Ok(RepoTags(out))
                }
            }
            deserializer.deserialize_map(V)
        }
    }
    struct ReposFile(Vec<(String, RepoTags)>);
    impl<'de> serde::Deserialize<'de> for ReposFile {
        fn deserialize<D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = ReposFile;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object mapping repository names to tag maps")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some((k, v)) = map.next_entry::<String, RepoTags>()? {
                        out.push((k, v));
                    }
                    Ok(ReposFile(out))
                }
            }
            deserializer.deserialize_map(V)
        }
    }

    let ReposFile(repos) = serde_json::from_slice(bytes)
        .map_err(|e| format!("Invalid repositories file in uploaded image archive: {e}"))?;
    if repos.is_empty() {
        return Err("Uploaded image archive repositories file has no entries.".to_string());
    }
    for (repo, RepoTags(tags)) in repos {
        if repo != expected_repo && repo != canonical_repo {
            return Err(format!(
                "Uploaded image archive repositories file targets unexpected repository '{repo}' (expected '{expected_repo}')."
            ));
        }
        if tags.is_empty() {
            return Err(format!(
                "Uploaded image archive repositories entry for '{repo}' has no tags."
            ));
        }
        for (tag, layer_id) in tags {
            if tag != expected_ref {
                return Err(format!(
                    "Uploaded image archive repositories file targets unexpected tag '{repo}:{tag}' (expected '{expected_tag}')."
                ));
            }
            if layer_id.trim().is_empty() {
                return Err(format!(
                    "Uploaded image archive repositories entry for '{repo}:{tag}' has an empty layer ID."
                ));
            }
        }
    }
    Ok(())
}

async fn verify_archive_manifest_tags(
    archive_path: &Path,
    expected_tag: &str,
) -> std::result::Result<(), String> {
    // Stream through `gzip -dc` and inspect EVERY tar entry header in-process
    // with strict path normalization so `./manifest.json`, `.//index.json`,
    // duplicate entries, or crafted `repositories` files can never bypass checks.
    let mut child = Command::new("gzip")
        .args(["-dc", "--"])
        .arg(archive_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed decompressing build archive for inspection: {e}"))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed reading gzip stdout while inspecting build archive.".to_string())?;

    tokio::time::timeout(Duration::from_secs(60), async {
        let audit_res = audit_tar_stream(&mut stdout, expected_tag).await;
        drop(stdout);
        if audit_res.is_err() {
            let _ = child.kill().await;
        }
        let status = child
            .wait()
            .await
            .map_err(|e| format!("Failed waiting for gzip inspection: {e}"))?;
        audit_res?;
        if !status.success() {
            return Err("Uploaded build archive failed gzip integrity check.".to_string());
        }
        Ok(())
    })
    .await
    .map_err(|_| "Timed out inspecting uploaded build archive.".to_string())?
}

pub async fn complete_job(
    db: &PgPool,
    worker_id: PrimaryKey,
    job_id: PrimaryKey,
    succeeded: bool,
    error_message: &str,
) -> Result<()> {
    let _ = sqlx::query!(
        "UPDATE homebody_build_workers SET last_seen_at = NOW() WHERE id = $1",
        worker_id
    )
    .execute(db)
    .await;

    if job_id <= 0 {
        return Err(AppError::BadRequest("Invalid build job ID.".into()));
    }

    struct JobLockCleanup(PrimaryKey);
    impl Drop for JobLockCleanup {
        fn drop(&mut self) {
            evict_job_artifact_lock(self.0);
        }
    }
    // Declared before `job_lock` and `_job_guard` so it drops AFTER the lock is released.
    let _lock_cleanup = JobLockCleanup(job_id);
    let job_lock = job_artifact_lock(job_id);
    let _job_guard = job_lock.lock().await;

    if !succeeded {
        let err_clean: String = error_message.trim().chars().take(500).collect();
        let Some(verified_job_id) = sqlx::query_scalar!(
            r#"
            UPDATE homebody_build_jobs
               SET status = 'failed',
                   error_message = $3,
                   github_token_encrypted = '',
                   registry_password_encrypted = '',
                   updated_at = NOW()
             WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')
            RETURNING id
            "#,
            job_id,
            worker_id,
            err_clean,
        )
        .fetch_optional(db)
        .await?
        else {
            return Err(AppError::Forbidden(
                "Build job not found or not owned by this worker.".into(),
            ));
        };
        let verified_job_dir = validated_artifact_job_dir(verified_job_id)?;
        let _ = tokio::fs::remove_dir_all(&verified_job_dir).await;
        return Ok(());
    }

    // Atomically transition from ('building', 'uploading') -> 'loading' so
    // concurrent `complete_job` calls can never race on `image.tar.gz`.
    let row = sqlx::query!(
        r#"
        UPDATE homebody_build_jobs
           SET status = 'loading',
               updated_at = NOW()
         WHERE id = $1 AND worker_id = $2 AND status IN ('building', 'uploading')
        RETURNING id, image_tag, push_to_registry
        "#,
        job_id,
        worker_id
    )
    .fetch_optional(db)
    .await?;
    let Some(job) = row else {
        return Err(AppError::Forbidden(
            "Build job not found or not owned by this worker.".into(),
        ));
    };

    let job_dir = validated_artifact_job_dir(job.id)?;

    // Direct registry-push jobs (Cloud Compute / BYO GHCR / ECR) bypass local
    // tarball reassembly and `docker load` entirely.
    if job.push_to_registry {
        let _ = tokio::fs::remove_dir_all(&job_dir).await;
        let note = "[homebody:builds] ✓ built image pushed\n";
        sqlx::query!(
            r#"
            UPDATE homebody_build_jobs
               SET status = 'succeeded',
                   logs = RIGHT(logs || $3, $4),
                   github_token_encrypted = '',
                   registry_password_encrypted = '',
                   updated_at = NOW()
             WHERE id = $1 AND worker_id = $2
            "#,
            job_id,
            worker_id,
            note,
            MAX_JOB_LOGS_BYTES as i32,
        )
        .execute(db)
        .await?;
        return Ok(());
    }

    // Reassemble chunks in deterministic numeric part order inside the private 0700 dir.
    let mut part_files: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&job_dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(num_str) = name
                .strip_prefix("part-")
                .and_then(|s| s.strip_suffix(".bin"))
                && let Ok(part_num) = num_str.parse::<u32>()
                && let Ok(safe_part_path) = safe_artifact_child(&job_dir, &name)
            {
                part_files.push((part_num, safe_part_path));
            }
        }
    }
    part_files.sort_by_key(|(num, _)| *num);
    if part_files.is_empty() {
        let err = "No uploaded build artifact chunks found for this job.";
        mark_job_failed(db, worker_id, job_id, &job_dir, err).await;
        return Err(AppError::BadRequest(err.into()));
    }

    // Perform chunk reassembly, archive verification, and `docker load` in a
    // detached background task so reverse proxies / Cloudflare Tunnels (100s
    // origin timeout) never abort large image loads with HTTP 524 or leave
    // `/tmp` artifact directories behind. Callers poll `homebody_build_jobs`
    // until status leaves `'loading'`.
    let bg_db = db.clone();
    let expected_tag = job.image_tag.clone();
    let artifact_path = safe_artifact_child(&job_dir, "image.tar.gz")?;
    tokio::spawn(async move {
        let reassemble_res: Result<()> = async {
            let mut out_opts = tokio::fs::OpenOptions::new();
            out_opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            out_opts.mode(0o600);
            let mut combined = out_opts.open(&artifact_path).await.map_err(|e| {
                AppError::Internal(format!("Failed assembling build artifact: {e}"))
            })?;
            for (_, part_path) in &part_files {
                let mut src = tokio::fs::File::open(part_path).await.map_err(|e| {
                    AppError::Internal(format!("Failed reading artifact chunk: {e}"))
                })?;
                tokio::io::copy(&mut src, &mut combined)
                    .await
                    .map_err(|e| {
                        AppError::Internal(format!("Failed copying artifact chunk: {e}"))
                    })?;
            }
            combined.flush().await.map_err(|e| {
                AppError::Internal(format!("Failed flushing assembled artifact: {e}"))
            })?;
            Ok(())
        }
        .await;
        if let Err(err) = reassemble_res {
            mark_job_failed(&bg_db, worker_id, job_id, &job_dir, &err.to_string()).await;
            return;
        }

        // Verify archive manifest tags BEFORE invoking `docker load` so a compromised
        // worker can never overwrite or delete legitimate host image tags.
        if let Err(err) = verify_archive_manifest_tags(&artifact_path, &expected_tag).await {
            mark_job_failed(&bg_db, worker_id, job_id, &job_dir, &err).await;
            return;
        }

        // Stream the compressed tarball into local Docker Engine with kill_on_drop.
        let load_child = Command::new("docker")
            .args(["load", "-i"])
            .arg(&artifact_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let load_out = match load_child {
            Ok(child) => {
                tokio::time::timeout(Duration::from_secs(180), child.wait_with_output()).await
            }
            Err(e) => Ok(Err(e)),
        };
        let _ = tokio::fs::remove_dir_all(&job_dir).await;

        match load_out {
            Ok(Ok(out)) if out.status.success() => {
                // Defense-in-depth post-load check: confirm Docker only loaded expected_tag.
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut loaded_tags = Vec::new();
                for line in stdout.lines() {
                    if let Some(tag) = line.trim().strip_prefix("Loaded image:") {
                        let t = tag.trim();
                        if !t.is_empty() {
                            loaded_tags.push(t.to_string());
                        }
                    }
                }
                let canonical_tag = canonical_docker_image_ref(&expected_tag);
                let unexpected: Vec<String> = loaded_tags
                    .iter()
                    .filter(|t| {
                        t.as_str() != expected_tag.as_str() && t.as_str() != canonical_tag.as_str()
                    })
                    .cloned()
                    .collect();
                if !unexpected.is_empty()
                    || !loaded_tags
                        .iter()
                        .any(|t| t == &expected_tag || t == &canonical_tag)
                {
                    if !unexpected.is_empty() {
                        warn!(
                            job_id,
                            expected_tag = %expected_tag,
                            unexpected_tags = ?unexpected,
                            "docker load reported unexpected tags after pre-load verification"
                        );
                    }
                    let err = format!(
                        "Uploaded image archive did not match expected tag '{}' (loaded: {}).",
                        expected_tag,
                        if loaded_tags.is_empty() {
                            "none".to_string()
                        } else {
                            loaded_tags.join(", ")
                        }
                    );
                    let _ = sqlx::query!(
                        r#"
                        UPDATE homebody_build_jobs
                           SET status = 'failed',
                               error_message = $3,
                               github_token_encrypted = '',
                               registry_password_encrypted = '',
                               updated_at = NOW()
                         WHERE id = $1 AND worker_id = $2
                        "#,
                        job_id,
                        worker_id,
                        err,
                    )
                    .execute(&bg_db)
                    .await;
                    return;
                }
                let note = format!(
                    "[homebody:builds] ✓ loaded image '{}' into local Docker Engine\n",
                    expected_tag
                );
                let _ = sqlx::query!(
                    r#"
                    UPDATE homebody_build_jobs
                       SET status = 'succeeded',
                           logs = RIGHT(logs || $3, $4),
                           github_token_encrypted = '',
                           registry_password_encrypted = '',
                           updated_at = NOW()
                     WHERE id = $1 AND worker_id = $2
                    "#,
                    job_id,
                    worker_id,
                    note,
                    MAX_JOB_LOGS_BYTES as i32,
                )
                .execute(&bg_db)
                .await;
            }
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let err = if stderr.is_empty() {
                    "docker load failed on Homebody server".to_string()
                } else {
                    format!("docker load failed: {stderr}")
                };
                let _ = sqlx::query!(
                    r#"
                    UPDATE homebody_build_jobs
                       SET status = 'failed',
                           error_message = $3,
                           github_token_encrypted = '',
                           registry_password_encrypted = '',
                           updated_at = NOW()
                     WHERE id = $1 AND worker_id = $2
                    "#,
                    job_id,
                    worker_id,
                    err,
                )
                .execute(&bg_db)
                .await;
            }
            _ => {
                let err = "Timed out loading built image into local Docker Engine.".to_string();
                let _ = sqlx::query!(
                    r#"
                    UPDATE homebody_build_jobs
                       SET status = 'failed',
                           error_message = $3,
                           github_token_encrypted = '',
                           registry_password_encrypted = '',
                           updated_at = NOW()
                     WHERE id = $1 AND worker_id = $2
                    "#,
                    job_id,
                    worker_id,
                    err,
                )
                .execute(&bg_db)
                .await;
            }
        }
    });

    Ok(())
}

pub struct EnqueueBuildJobParams<'a> {
    pub service_id: PrimaryKey,
    pub git_repo: &'a str,
    pub git_branch: &'a str,
    pub target_platform: &'a str,
    pub image_tag: &'a str,
    pub github_token_encrypted: &'a str,
    pub owner_user_id: Option<PrimaryKey>,
    pub push_to_registry: bool,
    pub registry_server: &'a str,
    pub registry_username: &'a str,
    pub registry_password_encrypted: &'a str,
}

/// Atomically selects the next eligible Build Machine in round-robin order
/// (skipping workers currently at their concurrency limit) and inserts the
/// queued build job inside a single serialized dispatch transaction.
pub async fn enqueue_build_job(
    db: &PgPool,
    service_id: PrimaryKey,
    git_repo: &str,
    git_branch: &str,
    target_platform: &str,
    image_tag: &str,
    github_token_encrypted: &str,
) -> Result<(PrimaryKey, Option<(PrimaryKey, String)>)> {
    enqueue_build_job_with_options(
        db,
        EnqueueBuildJobParams {
            service_id,
            git_repo,
            git_branch,
            target_platform,
            image_tag,
            github_token_encrypted,
            owner_user_id: None,
            push_to_registry: false,
            registry_server: "",
            registry_username: "",
            registry_password_encrypted: "",
        },
    )
    .await
}

pub async fn enqueue_build_job_with_options(
    db: &PgPool,
    params: EnqueueBuildJobParams<'_>,
) -> Result<(PrimaryKey, Option<(PrimaryKey, String)>)> {
    let mut tx = db.begin().await?;

    // Serialize round-robin selection + job insert across concurrent deploys
    // so parallel builds never pick the same worker out of order.
    sqlx::query_scalar!("SELECT pg_advisory_xact_lock($1)", BUILD_DISPATCH_LOCK_KEY)
        .fetch_one(&mut *tx)
        .await?;

    let chosen = sqlx::query!(
        r#"
        UPDATE homebody_build_workers
           SET last_dispatched_seq = nextval('homebody_build_dispatch_seq')
         WHERE id = (
             SELECT w.id
               FROM homebody_build_workers w
              WHERE w.owner_user_id IS NOT DISTINCT FROM $1
                AND (
                  w.last_seen_at > NOW() - INTERVAL '45 seconds'
                  OR EXISTS (
                      SELECT 1
                        FROM homebody_build_jobs j
                       WHERE j.worker_id = w.id
                         AND j.status IN ('building', 'uploading', 'loading')
                         AND j.updated_at > NOW() - INTERVAL '120 seconds'
                  )
              )
                AND (
                    SELECT COUNT(*)
                      FROM homebody_build_jobs j
                     WHERE (
                         j.worker_id = w.id
                         AND j.status IN ('building', 'uploading', 'loading')
                         AND j.updated_at > NOW() - INTERVAL '120 seconds'
                     ) OR (
                         j.preferred_worker_id = w.id
                         AND j.status = 'queued'
                         AND j.created_at > NOW() - INTERVAL '10 seconds'
                     )
                ) < w.max_concurrent_builds
              ORDER BY w.last_dispatched_seq ASC, w.id ASC
              LIMIT 1
         )
        RETURNING id, name
        "#,
        params.owner_user_id,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let preferred_worker_id = chosen.as_ref().map(|w| w.id);
    let preferred_worker = chosen.map(|w| (w.id, w.name));

    let job_id = sqlx::query_scalar!(
        r#"
        INSERT INTO homebody_build_jobs (
            service_id, git_repo, git_branch, target_platform, image_tag,
            github_token_encrypted, preferred_worker_id, owner_user_id,
            push_to_registry, registry_server, registry_username, registry_password_encrypted
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        RETURNING id
        "#,
        params.service_id,
        params.git_repo,
        params.git_branch,
        params.target_platform,
        params.image_tag,
        params.github_token_encrypted,
        preferred_worker_id,
        params.owner_user_id,
        params.push_to_registry,
        params.registry_server,
        params.registry_username,
        params.registry_password_encrypted,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((job_id, preferred_worker))
}

#[derive(Debug, Clone, Default)]
pub struct PairedBuildOptions {
    pub owner_user_id: Option<PrimaryKey>,
    pub registry_push: Option<RegistryPushConfig>,
}

/// Enqueues a build job for an online paired Build Machine, streams its live
/// output back into `log_tx`, and returns the built image reference.
pub async fn run_paired_worker_build(
    db: &PgPool,
    service: &Service,
    spec: &DeploySpec,
    platform: &str,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<String, String> {
    run_paired_worker_build_with_options(
        db,
        service,
        spec,
        platform,
        PairedBuildOptions::default(),
        full_logs,
        log_tx,
    )
    .await
}

pub async fn run_paired_worker_build_with_options(
    db: &PgPool,
    service: &Service,
    spec: &DeploySpec,
    platform: &str,
    options: PairedBuildOptions,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<String, String> {
    let PairedBuildOptions {
        owner_user_id,
        registry_push,
    } = options;
    let emit = |buf: &mut String, line: &str| {
        buf.push_str(line);
        if !line.ends_with('\n') {
            buf.push('\n');
        }
        if let Some(tx) = log_tx {
            let mut s = line.to_string();
            if !s.ends_with('\n') {
                s.push('\n');
            }
            let _ = tx.send(s);
        }
    };

    let branch = if spec.git_branch.trim().is_empty() {
        "main"
    } else {
        spec.git_branch.trim()
    };
    let (push_to_registry, image_tag, registry_server, registry_username, registry_password_enc) =
        match registry_push {
            Some(push) => {
                let enc = if push.password.trim().is_empty() {
                    String::new()
                } else {
                    encryption::encrypt(&push.password).map_err(|e| {
                        format!("Failed to encrypt registry credentials for build job: {e}")
                    })?
                };
                (true, push.image_tag, push.server, push.username, enc)
            }
            None => {
                let tag_suffix: u16 = rand::rng().random();
                let tag = format!(
                    "hb-remote/{}-{}-{}:hb-{}-{tag_suffix:04x}",
                    spec.project_slug,
                    spec.environment_slug,
                    spec.service_slug,
                    Utc::now().timestamp()
                );
                (false, tag, String::new(), String::new(), String::new())
            }
        };

    // Never leak host/admin GitHub credentials to a user's personal builder or
    // in multi-tenant Cloud Compute mode.
    let cloud_compute = crate::infra::capabilities::current().cloud_compute_enabled;
    let mut token_opt = spec
        .git_auth_token
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            spec.env_vars
                .get("GITHUB_TOKEN")
                .or_else(|| spec.env_vars.get("GH_TOKEN"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if token_opt.is_none() {
        if let Some(uid) = owner_user_id {
            token_opt = source_picker::resolve_github_token_for_user(db, uid, false).await;
        } else if !cloud_compute {
            token_opt = source_picker::cached_github_token()
                .or(source_picker::resolve_github_token(db).await);
        }
    }

    let token_encrypted = match token_opt {
        Some(t) => encryption::encrypt(&t)
            .map_err(|e| format!("Failed to encrypt GitHub token for build job: {e}"))?,
        None => String::new(),
    };

    let (job_id, preferred_worker) = enqueue_build_job_with_options(
        db,
        EnqueueBuildJobParams {
            service_id: service.id,
            git_repo: spec.git_repo.trim(),
            git_branch: branch,
            target_platform: platform,
            image_tag: &image_tag,
            github_token_encrypted: &token_encrypted,
            owner_user_id,
            push_to_registry,
            registry_server: &registry_server,
            registry_username: &registry_username,
            registry_password_encrypted: &registry_password_enc,
        },
    )
    .await
    .map_err(|e| format!("Failed to enqueue paired build job: {e}"))?;

    if let Some((_, ref worker_name)) = preferred_worker {
        emit(
            full_logs,
            &format!(
                "[homebody:builds] queued build job #{job_id} for Build Machine '{worker_name}' (target={platform})..."
            ),
        );
    } else {
        emit(
            full_logs,
            &format!(
                "[homebody:builds] queued build job #{job_id} for next available Build Machine (target={platform})..."
            ),
        );
    }

    let started = tokio::time::Instant::now();
    let mut queued_without_busy_since: Option<tokio::time::Instant> = None;
    let mut logged_waiting_for_busy = false;
    let mut last_seen_logs = String::new();
    let mut last_status = "queued".to_string();

    loop {
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let row = sqlx::query!(
            r#"
            SELECT j.status, j.logs, j.error_message, j.updated_at, w.name as "worker_name?"
              FROM homebody_build_jobs j
              LEFT JOIN homebody_build_workers w ON w.id = j.worker_id
             WHERE j.id = $1
            "#,
            job_id
        )
        .fetch_optional(db)
        .await
        .map_err(|e| format!("Failed to poll paired build job: {e}"))?;

        let Some(r) = row else {
            return Err("Paired build job disappeared unexpectedly.".to_string());
        };

        if r.status != last_status {
            let worker_label = r.worker_name.as_deref().unwrap_or("Build Machine");
            match r.status.as_str() {
                "building" => emit(
                    full_logs,
                    &format!(
                        "[homebody:builds] ▶ claimed by '{worker_label}', compiling Docker image..."
                    ),
                ),
                "uploading" => emit(
                    full_logs,
                    &format!(
                        "[homebody:builds] ↑ '{worker_label}' is transferring compressed image to this server..."
                    ),
                ),
                "loading" => emit(
                    full_logs,
                    "[homebody:builds] loading image into local Docker Engine...",
                ),
                _ => {}
            }
            last_status = r.status.clone();
        }

        let delta = diff_sliding_logs(&last_seen_logs, &r.logs);
        if !delta.is_empty() {
            full_logs.push_str(delta);
            if let Some(tx) = log_tx {
                let _ = tx.send(delta.to_string());
            }
        }
        if r.logs != last_seen_logs {
            last_seen_logs = r.logs;
        }

        match r.status.as_str() {
            "succeeded" => return Ok(image_tag),
            "failed" => {
                let msg = if r.error_message.trim().is_empty() {
                    "Build failed on paired Build Machine (see logs)".to_string()
                } else {
                    r.error_message
                };
                return Err(msg);
            }
            "queued" => {
                // If Build Machines are actively compiling other jobs, wait patiently
                // in the queue instead of failing after 60s.
                let any_busy = list_workers_by_owner(db, owner_user_id)
                    .await
                    .iter()
                    .any(|w| w.is_busy);
                if any_busy {
                    queued_without_busy_since = None;
                    if !logged_waiting_for_busy {
                        emit(
                            full_logs,
                            "[homebody:builds] all Build Machine slots are busy; waiting in queue for the next available slot...",
                        );
                        logged_waiting_for_busy = true;
                    }
                } else {
                    let idle_since =
                        *queued_without_busy_since.get_or_insert_with(tokio::time::Instant::now);
                    if idle_since.elapsed() > WORKER_CLAIM_WAIT {
                        let _ = sqlx::query!(
                            "UPDATE homebody_build_jobs SET status = 'failed', error_message = 'No online Build Machine picked up the job within 60s', github_token_encrypted = '', registry_password_encrypted = '', updated_at = NOW() WHERE id = $1",
                            job_id
                        )
                        .execute(db)
                        .await;
                        return Err(
                            "Paired Build Machine did not respond within 60s. Check that it is powered on and still pointed at this server's URL."
                                .to_string(),
                        );
                    }
                }
                if started.elapsed() > WORKER_BUILD_MAX_WAIT {
                    let _ = tokio::fs::remove_dir_all(artifact_job_dir(job_id)).await;
                    let _ = sqlx::query!(
                        "UPDATE homebody_build_jobs SET status = 'failed', error_message = 'Build timed out after 25m', github_token_encrypted = '', registry_password_encrypted = '', updated_at = NOW() WHERE id = $1",
                        job_id
                    )
                    .execute(db)
                    .await;
                    return Err("Paired Build Machine build timed out after 25m.".to_string());
                }
            }
            "building" | "uploading"
                if (Utc::now() - r.updated_at).num_seconds() > WORKER_ACTIVE_STALE_SECS =>
            {
                let _ = tokio::fs::remove_dir_all(artifact_job_dir(job_id)).await;
                let _ = sqlx::query!(
                    "UPDATE homebody_build_jobs SET status = 'failed', error_message = 'Lost connection to Build Machine mid-build', github_token_encrypted = '', registry_password_encrypted = '', updated_at = NOW() WHERE id = $1",
                    job_id
                )
                .execute(db)
                .await;
                return Err(
                    "Lost connection to Build Machine mid-build (no heartbeat for 2m). Check that it is online and pointed at this server's current URL."
                        .to_string(),
                );
            }
            _ if started.elapsed() > WORKER_BUILD_MAX_WAIT => {
                let _ = tokio::fs::remove_dir_all(artifact_job_dir(job_id)).await;
                let _ = sqlx::query!(
                    "UPDATE homebody_build_jobs SET status = 'failed', error_message = 'Build timed out after 25m', github_token_encrypted = '', registry_password_encrypted = '', updated_at = NOW() WHERE id = $1",
                    job_id
                )
                .execute(db)
                .await;
                return Err("Paired Build Machine build timed out after 25m.".to_string());
            }
            _ => {}
        }
    }
}

/// Renders the hardened, POSIX-compliant 1-command installer script served at
/// `GET /api/builds/worker.sh` (zero secrets baked into the script itself).
pub fn render_worker_install_script(default_server_url: &str) -> String {
    let safe_default = default_server_url.trim().trim_end_matches('/');
    format!(
        r##"#!/bin/sh
set -eu

SERVER_URL="${{HOMEBODY_SERVER_URL:-{safe_default}}}"
BUILD_TOKEN="${{HOMEBODY_BUILD_TOKEN:-}}"
BUILD_CONCURRENCY="${{HOMEBODY_BUILD_CONCURRENCY:-}}"
IMAGE="${{HOMEBODY_WORKER_IMAGE:-{WORKER_IMAGE}}}"
HOST_SLUG="$(printf '%s' "$SERVER_URL" | sed -e 's|^[a-zA-Z]*://||' -e 's|/.*||' -e 's|[^a-zA-Z0-9]|-|g' -e 's|--*|-|g' -e 's|^-||' -e 's|-$||' | tr '[:upper:]' '[:lower:]')"
if [ -n "${{HOMEBODY_WORKER_CONTAINER_NAME:-}}" ]; then
  CONTAINER_NAME="$HOMEBODY_WORKER_CONTAINER_NAME"
elif [ -n "$HOST_SLUG" ]; then
  CONTAINER_NAME="homebody-build-worker-$HOST_SLUG"
else
  CONTAINER_NAME="homebody-build-worker"
fi

if [ -z "$SERVER_URL" ] || [ -z "$BUILD_TOKEN" ]; then
  echo "Error: HOMEBODY_SERVER_URL and HOMEBODY_BUILD_TOKEN are required." >&2
  echo "Copy the full pairing command from your Homebody /node page." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required on your Build Machine. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Error: Cannot talk to Docker daemon. Make sure Docker is running (or run with sudo / docker group)." >&2
  exit 1
fi

DOCKER_SOCK="/var/run/docker.sock"
DOCKER_GID=""
if [ -S "$DOCKER_SOCK" ]; then
  DOCKER_GID="$(stat -c '%g' "$DOCKER_SOCK" 2>/dev/null || stat -f '%g' "$DOCKER_SOCK" 2>/dev/null || true)"
fi

echo "==> Pulling Homebody Build Worker ($IMAGE)..."
docker pull "$IMAGE"

if docker ps -a --format '{{{{.Names}}}}' | grep -qx "$CONTAINER_NAME"; then
  echo "==> Replacing existing $CONTAINER_NAME container..."
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
fi

echo "==> Starting $CONTAINER_NAME connected to $SERVER_URL..."
if [ -n "$DOCKER_GID" ]; then
  docker run -d \
    --name "$CONTAINER_NAME" \
    --restart unless-stopped \
    --security-opt no-new-privileges:true \
    --group-add "$DOCKER_GID" \
    -v "$DOCKER_SOCK:/var/run/docker.sock" \
    -e "HOMEBODY_SERVER_URL=$SERVER_URL" \
    -e "HOMEBODY_BUILD_TOKEN=$BUILD_TOKEN" \
    -e "HOMEBODY_BUILD_CONCURRENCY=$BUILD_CONCURRENCY" \
    "$IMAGE" ./app builder-worker >/dev/null
else
  docker run -d \
    --name "$CONTAINER_NAME" \
    --restart unless-stopped \
    --security-opt no-new-privileges:true \
    -v "$DOCKER_SOCK:/var/run/docker.sock" \
    -e "HOMEBODY_SERVER_URL=$SERVER_URL" \
    -e "HOMEBODY_BUILD_TOKEN=$BUILD_TOKEN" \
    -e "HOMEBODY_BUILD_CONCURRENCY=$BUILD_CONCURRENCY" \
    "$IMAGE" ./app builder-worker >/dev/null
fi

echo ""
echo "✓ Homebody Build Machine is now running!"
echo "  Connected to: $SERVER_URL"
echo "  Logs:         docker logs -f $CONTAINER_NAME"
echo "  Stop/Remove:  docker rm -f $CONTAINER_NAME"
"##
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WorkerState {
    token_hash: String,
    server_url: String,
    #[serde(default)]
    connect_relay_url: Option<String>,
    #[serde(default)]
    connect_node_id: Option<PrimaryKey>,
    #[serde(default)]
    connect_lookup_key: Option<String>,
}

type SharedWorkerEndpoint = std::sync::Arc<std::sync::RwLock<WorkerState>>;

fn worker_state_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join(".homebody-worker-state.json");
    }
    std::env::temp_dir().join("homebody-worker-state.json")
}

fn load_worker_state(token_hash: &str) -> Option<WorkerState> {
    let raw = std::fs::read_to_string(worker_state_path()).ok()?;
    let state: WorkerState = serde_json::from_str(&raw).ok()?;
    if state.token_hash == token_hash && is_valid_worker_server_url(&state.server_url) {
        Some(state)
    } else {
        None
    }
}

fn save_worker_state(state: &WorkerState) {
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(worker_state_path(), json);
    }
}

fn is_valid_worker_server_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    matches!(parsed.scheme(), "https" | "http") && parsed.host_str().is_some()
}

fn is_valid_resolved_https_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "https" && parsed.host_str().is_some()
}

fn current_endpoint_url(endpoint: &SharedWorkerEndpoint) -> String {
    endpoint
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .server_url
        .clone()
}

fn update_endpoint_from_claim(endpoint: &SharedWorkerEndpoint, val: &Value) {
    let mut guard = endpoint.write().unwrap_or_else(|e| e.into_inner());
    let mut changed = false;

    if let Some(url) = val.get("server_url").and_then(Value::as_str) {
        let clean = url.trim().trim_end_matches('/').to_string();
        if is_valid_worker_server_url(&clean) && guard.server_url != clean {
            println!(
                "[homebody-worker] server reported updated URL: {} -> {}",
                guard.server_url, clean
            );
            guard.server_url = clean;
            changed = true;
        }
    }
    if let Some(relay) = val.get("connect_relay_url").and_then(Value::as_str) {
        let clean = relay.trim().trim_end_matches('/').to_string();
        if is_valid_worker_server_url(&clean) && guard.connect_relay_url.as_deref() != Some(&clean)
        {
            guard.connect_relay_url = Some(clean);
            changed = true;
        }
    }
    if let Some(node_id) = val.get("connect_node_id").and_then(Value::as_i64)
        && let Ok(id) = i32::try_from(node_id)
        && guard.connect_node_id != Some(id)
    {
        guard.connect_node_id = Some(id);
        changed = true;
    }
    if let Some(key) = val.get("connect_lookup_key").and_then(Value::as_str) {
        let clean = key.trim().to_string();
        if clean.len() == 64 && guard.connect_lookup_key.as_deref() != Some(&clean) {
            guard.connect_lookup_key = Some(clean);
            changed = true;
        }
    }

    if changed {
        save_worker_state(&guard);
    }
}

/// Asks the Homebody Connect relay (`homebody.cloud`) for this node's latest
/// `dashboard_url` using the read-only lookup key. If the user renamed their
/// subdomain, updates the active URL in memory and on disk so the worker
/// recovers automatically without re-pairing.
async fn try_resolve_renamed_url(
    client: &Client,
    endpoint: &SharedWorkerEndpoint,
) -> Option<String> {
    let (current_url, relay_url, node_id, lookup_key) = {
        let guard = endpoint.read().unwrap_or_else(|e| e.into_inner());
        (
            guard.server_url.clone(),
            guard.connect_relay_url.clone()?,
            guard.connect_node_id?,
            guard.connect_lookup_key.clone()?,
        )
    };

    let resolve_url = format!(
        "{}/api/connect/node/resolve",
        relay_url.trim_end_matches('/')
    );
    let resp = client
        .post(&resolve_url)
        .json(&json!({
            "node_id": node_id,
            "lookup_key": lookup_key,
        }))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let resolved = body
        .get("dashboard_url")
        .and_then(Value::as_str)?
        .trim()
        .trim_end_matches('/')
        .to_string();

    if !is_valid_resolved_https_url(&resolved) || resolved == current_url {
        return None;
    }

    let mut guard = endpoint.write().unwrap_or_else(|e| e.into_inner());
    println!(
        "[homebody-worker] detected renamed server subdomain: {} -> {}",
        guard.server_url, resolved
    );
    guard.server_url = resolved.clone();
    save_worker_state(&guard);
    Some(resolved)
}

fn is_subdomain_disconnect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 404 | 502 | 503 | 522 | 525 | 526 | 530)
}

/// Entrypoint for `./app builder-worker` running on a paired fast machine.
/// Requires ONLY `HOMEBODY_SERVER_URL` and `HOMEBODY_BUILD_TOKEN` (no Postgres,
/// no encryption key, no open ports).
pub async fn run_worker_cli() -> Result<()> {
    let env_server_url = std::env::var("HOMEBODY_SERVER_URL")
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    let token = std::env::var("HOMEBODY_BUILD_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();

    if env_server_url.is_empty() || token.is_empty() {
        return Err(AppError::BadRequest(
            "Set HOMEBODY_SERVER_URL and HOMEBODY_BUILD_TOKEN to start the Homebody build worker."
                .into(),
        ));
    }

    let token_hash = sha256_hex(&token);
    let initial_state = load_worker_state(&token_hash).unwrap_or(WorkerState {
        token_hash,
        server_url: env_server_url,
        connect_relay_url: None,
        connect_node_id: None,
        connect_lookup_key: None,
    });
    let endpoint: SharedWorkerEndpoint = std::sync::Arc::new(std::sync::RwLock::new(initial_state));

    let client = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .user_agent("homebody-build-worker/0.1")
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client init failed: {e}")))?;

    let upload_client = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .user_agent("homebody-build-worker/0.1")
        .build()
        .map_err(|e| AppError::Internal(format!("Upload HTTP client init failed: {e}")))?;

    let env_concurrency = std::env::var("HOMEBODY_BUILD_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|&n| n > 0)
        .map(clamp_concurrency);
    let mut max_concurrency = env_concurrency.unwrap_or(DEFAULT_MAX_CONCURRENT_BUILDS) as usize;
    let mut synced_env_concurrency = env_concurrency.is_none();

    let base_heartbeat = detect_local_worker_specs().await;
    println!(
        "[homebody-worker] online as '{}' ({} cores, {} MiB RAM, {}, Docker {}, up to {} concurrent build(s))",
        base_heartbeat.hostname,
        base_heartbeat.cpu_cores,
        base_heartbeat.ram_mib,
        base_heartbeat.arch,
        base_heartbeat.docker_version,
        max_concurrency,
    );
    println!(
        "[homebody-worker] polling {} for build jobs...",
        current_endpoint_url(&endpoint)
    );

    let active_jobs: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<PrimaryKey>>> =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let slot_freed = std::sync::Arc::new(tokio::sync::Notify::new());

    struct ActiveJobGuard {
        job_id: PrimaryKey,
        active_jobs: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<PrimaryKey>>>,
        slot_freed: std::sync::Arc<tokio::sync::Notify>,
    }
    impl Drop for ActiveJobGuard {
        fn drop(&mut self) {
            self.active_jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.job_id);
            self.slot_freed.notify_one();
        }
    }

    let mut consecutive_errors: u32 = 0;
    let mut last_update_attempt: Option<std::time::Instant> = None;

    loop {
        let active_count = active_jobs.lock().unwrap_or_else(|e| e.into_inner()).len();
        let available_slots = max_concurrency.saturating_sub(active_count);
        let mut heartbeat = base_heartbeat.clone();
        heartbeat.active_builds = Some(active_count as i32);
        heartbeat.available_slots = Some(available_slots as i32);
        heartbeat.requested_concurrency = if !synced_env_concurrency {
            env_concurrency
        } else {
            None
        };

        let server_url = current_endpoint_url(&endpoint);
        let claim_url = format!("{server_url}/api/builds/worker/claim");
        let mut claimed_and_has_capacity = false;

        match client
            .post(&claim_url)
            .bearer_auth(&token)
            .json(&heartbeat)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                consecutive_errors = 0;
                synced_env_concurrency = true;
                if let Ok(val) = resp.json::<Value>().await {
                    update_endpoint_from_claim(&endpoint, &val);
                    if let Some(server_max) = val
                        .get("max_concurrent_builds")
                        .and_then(Value::as_i64)
                        .and_then(|n| i32::try_from(n).ok())
                    {
                        let next_max = clamp_concurrency(server_max) as usize;
                        if next_max != max_concurrency {
                            println!(
                                "[homebody-worker] concurrency limit updated: {max_concurrency} -> {next_max} concurrent build(s)"
                            );
                            max_concurrency = next_max;
                        }
                    }
                    if let Some(job_val) = val.get("job")
                        && !job_val.is_null()
                        && let Ok(job) = serde_json::from_value::<ClaimedBuildJob>(job_val.clone())
                    {
                        let (inserted, new_active) = {
                            let mut set = active_jobs.lock().unwrap_or_else(|e| e.into_inner());
                            let inserted = set.insert(job.id);
                            (inserted, set.len())
                        };
                        if inserted {
                            println!(
                                "[homebody-worker] claimed job #{} -> {} ({}) [{new_active}/{max_concurrency} active]",
                                job.id, job.image_tag, job.target_platform
                            );
                            let job_client = client.clone();
                            let job_upload_client = upload_client.clone();
                            let job_endpoint = endpoint.clone();
                            let job_token = token.clone();
                            let guard = ActiveJobGuard {
                                job_id: job.id,
                                active_jobs: active_jobs.clone(),
                                slot_freed: slot_freed.clone(),
                            };
                            tokio::spawn(async move {
                                let _guard = guard;
                                execute_worker_job(
                                    &job_client,
                                    &job_upload_client,
                                    &job_endpoint,
                                    &job_token,
                                    &job,
                                )
                                .await;
                            });
                            if new_active < max_concurrency {
                                claimed_and_has_capacity = true;
                            }
                        }
                    } else if active_count == 0
                        && let Some(sv) = val.get("server_version").and_then(|v| v.as_str())
                    {
                        crate::infra::docker::maybe_self_update_container(
                            WORKER_IMAGE,
                            sv,
                            &mut last_update_attempt,
                        )
                        .await;
                    }
                }
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
                eprintln!(
                    "[homebody-worker] authentication rejected (401): token may have been revoked on /node. Retrying in 15s..."
                );
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
            Ok(resp) => {
                let status = resp.status();
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors == 1 || consecutive_errors.is_multiple_of(10) {
                    eprintln!(
                        "[homebody-worker] server returned HTTP {}: retrying...",
                        status.as_u16()
                    );
                }
                if is_subdomain_disconnect_status(status)
                    && consecutive_errors >= 2
                    && try_resolve_renamed_url(&client, &endpoint).await.is_some()
                {
                    consecutive_errors = 0;
                    continue;
                }
            }
            Err(err) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors == 1 || consecutive_errors.is_multiple_of(10) {
                    eprintln!("[homebody-worker] could not reach {server_url}: {err}");
                }
                if consecutive_errors >= 2
                    && try_resolve_renamed_url(&client, &endpoint).await.is_some()
                {
                    consecutive_errors = 0;
                    continue;
                }
            }
        }

        if claimed_and_has_capacity {
            continue;
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            _ = slot_freed.notified() => {}
        }
    }
}

async fn detect_local_worker_specs() -> WorkerHeartbeat {
    let mut hb = WorkerHeartbeat {
        hostname: std::env::var("HOSTNAME").unwrap_or_else(|_| "build-machine".to_string()),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores: std::thread::available_parallelism()
            .map(|n| n.get() as i32)
            .unwrap_or(0),
        ram_mib: 0,
        docker_version: String::new(),
        active_builds: None,
        available_slots: None,
        requested_concurrency: None,
    };

    if let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args([
                "info",
                "--format",
                "{{.Name}}|{{.Architecture}}|{{.NCPU}}|{{.MemTotal}}|{{.ServerVersion}}",
            ])
            .output(),
    )
    .await
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout);
        let parts: Vec<&str> = raw.trim().split('|').collect();
        if parts.len() >= 5 {
            if !parts[0].trim().is_empty() {
                hb.hostname = parts[0].trim().to_string();
            }
            if !parts[1].trim().is_empty() {
                hb.arch = parts[1].trim().to_string();
            }
            if let Ok(cores) = parts[2].trim().parse::<i32>()
                && cores > 0
            {
                hb.cpu_cores = cores;
            }
            if let Ok(mem_bytes) = parts[3].trim().parse::<u64>()
                && mem_bytes > 0
            {
                hb.ram_mib = (mem_bytes / (1024 * 1024)) as i64;
            }
            if !parts[4].trim().is_empty() {
                hb.docker_version = parts[4].trim().to_string();
            }
        }
    }
    hb
}

async fn send_log_chunk(
    client: &Client,
    endpoint: &SharedWorkerEndpoint,
    token: &str,
    job_id: PrimaryKey,
    chunk: &str,
) {
    let url = format!(
        "{}/api/builds/worker/jobs/{job_id}/logs",
        current_endpoint_url(endpoint)
    );
    let failed = match client
        .post(&url)
        .bearer_auth(token)
        .json(&json!({ "chunk": chunk }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => false,
        Ok(resp) => is_subdomain_disconnect_status(resp.status()),
        Err(_) => true,
    };
    if failed && try_resolve_renamed_url(client, endpoint).await.is_some() {
        let retry_url = format!(
            "{}/api/builds/worker/jobs/{job_id}/logs",
            current_endpoint_url(endpoint)
        );
        let _ = client
            .post(&retry_url)
            .bearer_auth(token)
            .json(&json!({ "chunk": chunk }))
            .send()
            .await;
    }
}

async fn execute_worker_job(
    client: &Client,
    upload_client: &Client,
    endpoint: &SharedWorkerEndpoint,
    token: &str,
    job: &ClaimedBuildJob,
) {
    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let flush_client = client.clone();
    let flush_token = token.to_string();
    let flush_endpoint = endpoint.clone();
    let job_id = job.id;
    let flusher = tokio::spawn(async move {
        let mut buf = String::new();
        let mut tick = tokio::time::interval(Duration::from_millis(1200));
        let mut silent_ticks: u32 = 0;
        loop {
            tokio::select! {
                maybe = log_rx.recv() => {
                    match maybe {
                        Some(line) => {
                            buf.push_str(&line);
                            if buf.len() >= 4096 {
                                send_log_chunk(&flush_client, &flush_endpoint, &flush_token, job_id, &buf).await;
                                buf.clear();
                                silent_ticks = 0;
                            }
                        }
                        None => {
                            if !buf.is_empty() {
                                send_log_chunk(&flush_client, &flush_endpoint, &flush_token, job_id, &buf).await;
                            }
                            break;
                        }
                    }
                }
                _ = tick.tick() => {
                    if !buf.is_empty() {
                        send_log_chunk(&flush_client, &flush_endpoint, &flush_token, job_id, &buf).await;
                        buf.clear();
                        silent_ticks = 0;
                    } else {
                        silent_ticks += 1;
                        if silent_ticks >= 12 {
                            send_log_chunk(&flush_client, &flush_endpoint, &flush_token, job_id, "").await;
                            silent_ticks = 0;
                        }
                    }
                }
            }
        }
    });

    let result = run_job_steps(client, upload_client, endpoint, token, job, &log_tx).await;
    drop(log_tx);
    let _ = flusher.await;

    let (succeeded, error) = match result {
        Ok(()) => (true, String::new()),
        Err(err) => (false, err),
    };

    let complete_url = format!(
        "{}/api/builds/worker/jobs/{}/complete",
        current_endpoint_url(endpoint),
        job.id
    );
    let complete_failed = match upload_client
        .post(&complete_url)
        .bearer_auth(token)
        .json(&json!({ "succeeded": succeeded, "error": error }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => false,
        Ok(resp) => is_subdomain_disconnect_status(resp.status()),
        Err(_) => true,
    };
    if complete_failed && try_resolve_renamed_url(client, endpoint).await.is_some() {
        let retry_url = format!(
            "{}/api/builds/worker/jobs/{}/complete",
            current_endpoint_url(endpoint),
            job.id
        );
        let _ = upload_client
            .post(&retry_url)
            .bearer_auth(token)
            .json(&json!({ "succeeded": succeeded, "error": error }))
            .send()
            .await;
    }

    println!(
        "[homebody-worker] finished job #{} (succeeded={succeeded})",
        job.id
    );

    // Tidy up temporary image tag on the worker while keeping BuildKit layer cache warm.
    let _ = Command::new("docker")
        .args(["rmi", "--", &job.image_tag])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

async fn run_job_steps(
    client: &Client,
    upload_client: &Client,
    endpoint: &SharedWorkerEndpoint,
    token: &str,
    job: &ClaimedBuildJob,
    log_tx: &tokio::sync::mpsc::UnboundedSender<String>,
) -> std::result::Result<(), String> {
    let emit = |msg: &str| {
        let mut s = msg.to_string();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        let _ = log_tx.send(s);
    };

    let work_dir = std::env::temp_dir().join(format!(
        "hb-worker-job-{}-{}",
        job.id,
        Utc::now().timestamp()
    ));
    tokio::fs::create_dir_all(&work_dir)
        .await
        .map_err(|e| format!("Failed to create worker temp dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700));
    }

    let outcome = run_job_steps_in_dir(
        client,
        upload_client,
        endpoint,
        token,
        job,
        &work_dir,
        &emit,
    )
    .await;

    let _ = tokio::fs::remove_dir_all(&work_dir).await;
    outcome
}

async fn run_job_steps_in_dir<F: Fn(&str)>(
    client: &Client,
    upload_client: &Client,
    endpoint: &SharedWorkerEndpoint,
    token: &str,
    job: &ClaimedBuildJob,
    work_dir: &Path,
    emit: &F,
) -> std::result::Result<(), String> {
    let repo_dir = work_dir.join("src");
    emit(&format!(
        "[worker] cloning {} (branch '{}')...",
        crate::infra::docker::scrub_git_url(&job.git_repo),
        job.git_branch
    ));

    crate::infra::docker::validate_git_source(&job.git_repo, &job.git_branch)?;

    let mut git = Command::new("git");
    git.env("GIT_TERMINAL_PROMPT", "0").kill_on_drop(true);
    if let Some(ref gh_tok) = job.github_token
        && job.git_repo.starts_with("https://github.com/")
        && !job.git_repo.contains('@')
    {
        let basic = BASE64.encode(format!("x-access-token:{gh_tok}"));
        git.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("AUTHORIZATION: basic {basic}"),
            );
    }

    let git_child = git
        .args([
            "clone",
            "--depth",
            "1",
            "--branch",
            &job.git_branch,
            "--single-branch",
            "--",
            &job.git_repo,
        ])
        .arg(&repo_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run git clone: {e}"))?;
    let clone_out = tokio::time::timeout(Duration::from_secs(120), git_child.wait_with_output())
        .await
        .map_err(|_| "Git clone timed out after 120s".to_string())?
        .map_err(|e| format!("Failed to run git clone: {e}"))?;

    if !clone_out.status.success() {
        let stderr = String::from_utf8_lossy(&clone_out.stderr);
        let safe_stderr = crate::infra::docker::scrub_git_output(stderr.trim());
        emit(&format!("[worker] git clone failed:\n{safe_stderr}"));
        return Err("Git clone failed on Build Machine".to_string());
    }

    // Use repository Dockerfile, or auto-generate a BuildKit-cached multi-stage
    // Dockerfile for Rust (cargo-chef), Node/Bun/Next.js/Vite, Go, Python (uv), or Static sites.
    let (dockerfile_path, build_strategy) =
        crate::infra::docker::detect_or_generate_dockerfile(&repo_dir, work_dir, 8080, true)?;
    emit(&format!("[worker] {build_strategy}"));

    emit(&format!(
        "[worker] building {} for {}...",
        job.image_tag, job.target_platform
    ));

    let dockerfile_str = dockerfile_path.to_string_lossy().to_string();
    let mut build = Command::new("docker");
    build
        .env("DOCKER_BUILDKIT", "1")
        .args([
            "buildx",
            "build",
            "--platform",
            &job.target_platform,
            "--load",
            "--progress=plain",
            "--build-arg",
            "BUILDKIT_INLINE_CACHE=1",
            "-f",
            &dockerfile_str,
            "-t",
            &job.image_tag,
            ".",
        ])
        .current_dir(&repo_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = build
        .spawn()
        .map_err(|e| format!("Failed to start docker buildx: {e}"))?;

    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    if let Some(out) = child.stdout.take() {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                let _ = tx.send(l);
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                let _ = tx.send(l);
            }
        });
    }
    drop(line_tx);

    let status = tokio::time::timeout(Duration::from_secs(1200), async {
        while let Some(line) = line_rx.recv().await {
            emit(&line);
        }
        child.wait().await
    })
    .await
    .map_err(|_| "Docker build timed out on Build Machine after 20 minutes".to_string())?
    .map_err(|e| format!("docker buildx wait error: {e}"))?;
    if !status.success() {
        return Err("Docker build failed on Build Machine (see logs)".to_string());
    }

    if job.push_to_registry {
        let docker_cfg = ensure_private_work_subdir(work_dir, "docker-cfg")
            .map_err(|e| format!("Failed creating temp docker config dir: {e}"))?;

        if let (Some(server), Some(username), Some(password)) = (
            job.registry_server.as_deref().filter(|s| !s.is_empty()),
            job.registry_username.as_deref().filter(|s| !s.is_empty()),
            job.registry_password.as_deref().filter(|s| !s.is_empty()),
        ) {
            emit("[worker] authenticating with build registry...");
            let mut login = Command::new("docker")
                .args(["login", server, "--username", username, "--password-stdin"])
                .env("DOCKER_CONFIG", &docker_cfg)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| format!("Failed to start docker login: {e}"))?;
            if let Some(mut stdin) = login.stdin.take() {
                let _ = stdin.write_all(password.as_bytes()).await;
            }
            let login_out = tokio::time::timeout(Duration::from_secs(30), login.wait_with_output())
                .await
                .map_err(|_| "docker login timed out on Build Machine".to_string())?
                .map_err(|e| format!("docker login error: {e}"))?;
            if !login_out.status.success() {
                return Err("Registry login failed on Build Machine.".to_string());
            }
        }

        emit("[worker] pushing built image...");
        let mut push_child = Command::new("docker")
            .args(["push", "--", &job.image_tag])
            .env("DOCKER_CONFIG", &docker_cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("Failed to start docker push: {e}"))?;

        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<String>();
        if let Some(out) = push_child.stdout.take() {
            let tx = ptx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    let _ = tx.send(l);
                }
            });
        }
        if let Some(err) = push_child.stderr.take() {
            let tx = ptx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    let _ = tx.send(l);
                }
            });
        }
        drop(ptx);

        let registry_host = job.registry_server.as_deref().unwrap_or("");
        let mut saw_scope_error = false;
        let push_status = tokio::time::timeout(Duration::from_secs(600), async {
            while let Some(line) = prx.recv().await {
                let lower = line.to_ascii_lowercase();
                if lower.contains("does not match expected scopes")
                    || lower.contains("permission_denied")
                {
                    saw_scope_error = true;
                }
                if !line.contains(&job.image_tag)
                    && (registry_host.is_empty() || !line.contains(registry_host))
                    && !line.contains(".dkr.ecr.")
                {
                    emit(&line);
                }
            }
            push_child.wait().await
        })
        .await
        .map_err(|_| "docker push timed out on Build Machine after 10 minutes".to_string())?
        .map_err(|e| format!("docker push wait error: {e}"))?;

        if !push_status.success() {
            if saw_scope_error && registry_host == "ghcr.io" {
                emit(
                    "[worker] hint: GHCR rejected the GitHub token scopes. Reconnect GitHub in Settings -> Integrations to grant write:packages.",
                );
            }
            return Err("docker push failed on Build Machine (see logs)".to_string());
        }
        emit("[worker] ✓ built image pushed");
        return Ok(());
    }

    // Export and gzip-compress the built runtime image, verifying BOTH exit statuses.
    let tar_gz_path = work_dir.join("image.tar.gz");
    emit("[worker] packaging & compressing built image...");
    let out_file = std::fs::File::create(&tar_gz_path)
        .map_err(|e| format!("Failed creating image archive file: {e}"))?;
    let mut save_child = Command::new("docker")
        .args(["save", "--", &job.image_tag])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to start docker save: {e}"))?;
    let mut save_stdout = save_child
        .stdout
        .take()
        .ok_or_else(|| "docker save stdout unavailable".to_string())?;
    let mut gzip_child = Command::new("gzip")
        .arg("-1")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to start gzip: {e}"))?;
    let mut gzip_stdin = gzip_child
        .stdin
        .take()
        .ok_or_else(|| "gzip stdin unavailable".to_string())?;

    let pipe_res = tokio::time::timeout(Duration::from_secs(180), async {
        let copy_res = tokio::io::copy(&mut save_stdout, &mut gzip_stdin).await;
        drop(save_stdout);
        drop(gzip_stdin);
        let (save_res, gzip_res) =
            tokio::join!(save_child.wait_with_output(), gzip_child.wait_with_output());
        (copy_res, save_res, gzip_res)
    })
    .await
    .map_err(|_| "Timed out exporting built Docker image".to_string())?;

    let (copy_res, save_res, gzip_res) = pipe_res;
    copy_res.map_err(|e| format!("Failed piping docker save to gzip: {e}"))?;
    let save_out = save_res.map_err(|e| format!("Failed waiting for docker save: {e}"))?;
    let gzip_out = gzip_res.map_err(|e| format!("Failed waiting for gzip: {e}"))?;
    if !save_out.status.success() {
        let stderr = String::from_utf8_lossy(&save_out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "Failed to export built Docker image via docker save".to_string()
        } else {
            format!("docker save failed: {stderr}")
        });
    }
    if !gzip_out.status.success() {
        return Err("Failed compressing built Docker image with gzip".to_string());
    }

    let total_bytes = tokio::fs::metadata(&tar_gz_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let mb = total_bytes as f64 / (1024.0 * 1024.0);
    emit(&format!(
        "[worker] uploading compressed image ({mb:.1} MB) to Homebody server..."
    ));

    let mut file = tokio::fs::File::open(&tar_gz_path)
        .await
        .map_err(|e| format!("Failed to read exported image archive: {e}"))?;
    let mut part: u32 = 0;
    let mut buf = vec![0u8; UPLOAD_CHUNK_BYTES];

    loop {
        let mut filled = 0;
        while filled < buf.len() {
            let n = file
                .read(&mut buf[filled..])
                .await
                .map_err(|e| format!("Read error on image archive: {e}"))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }

        let chunk = buf[..filled].to_vec();
        let mut uploaded = false;
        let mut last_err = String::new();
        for attempt in 1..=3 {
            let url = format!(
                "{}/api/builds/worker/jobs/{}/artifact/{part}",
                current_endpoint_url(endpoint),
                job.id
            );
            match upload_client
                .put(&url)
                .bearer_auth(token)
                .header("Content-Type", "application/octet-stream")
                .body(chunk.clone())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    uploaded = true;
                    break;
                }
                Ok(resp) => {
                    let status = resp.status();
                    last_err = format!("HTTP {}", status.as_u16());
                    if is_subdomain_disconnect_status(status) {
                        let _ = try_resolve_renamed_url(client, endpoint).await;
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                    let _ = try_resolve_renamed_url(client, endpoint).await;
                }
            }
            if attempt < 3 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        if !uploaded {
            return Err(format!("Failed uploading image chunk #{part}: {last_err}"));
        }
        part += 1;
    }

    emit(&format!(
        "[worker] ✓ uploaded {mb:.1} MB in {part} chunk(s), loading onto server..."
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_clean_one_line_pairing_command_without_token_in_url() {
        let cmd = build_install_command("https://demo.homebody.nexus/", "hbb_secret123");
        assert!(
            cmd.starts_with("curl -fsSL 'https://demo.homebody.nexus/api/builds/worker.sh' | ")
        );
        assert!(cmd.contains("HOMEBODY_SERVER_URL='https://demo.homebody.nexus'"));
        assert!(cmd.contains("HOMEBODY_BUILD_TOKEN='hbb_secret123'"));
        assert!(!cmd.contains("?token="));
    }

    #[test]
    fn worker_install_script_is_valid_posix_sh() {
        let script = render_worker_install_script("https://demo.homebody.nexus");
        assert!(script.contains("./app builder-worker"));
        assert!(script.contains("--security-opt no-new-privileges:true"));
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", &script])
            .output()
            .expect("sh -n should execute");
        assert!(
            out.status.success(),
            "worker.sh syntax error: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn hashes_tokens_deterministically_and_formats_specs() {
        let h1 = sha256_hex("hbb_test_token");
        let h2 = sha256_hex("hbb_test_token");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let w = BuildWorkerInfo {
            id: 1,
            name: "Gaming PC".to_string(),
            token_prefix: "hbb_1234".to_string(),
            hostname: "desktop".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 16,
            ram_mib: 32768,
            docker_version: "27.5.1".to_string(),
            max_concurrent_builds: 4,
            active_builds: 1,
            last_seen_at: Some(Utc::now()),
            created_at: Utc::now(),
            is_online: true,
            is_busy: true,
            is_node_worker: true,
        };
        assert_eq!(w.specs_summary(), "16 cores · 32.0 GB RAM · x86_64");
    }

    #[test]
    fn derives_matching_lookup_key_and_updates_endpoint_metadata() {
        let token = "hbn_example_secret_token_12345";
        let hash = sha256_hex(token);
        let k1 = crate::infra::connect::derive_node_lookup_key(42, token);
        let k2 = crate::infra::connect::derive_node_lookup_key_from_hash(42, &hash);
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 64);
        assert_ne!(k1, hash);

        let endpoint: SharedWorkerEndpoint =
            std::sync::Arc::new(std::sync::RwLock::new(WorkerState {
                token_hash: sha256_hex("hbb_worker"),
                server_url: "https://old.homebody.nexus".into(),
                connect_relay_url: None,
                connect_node_id: None,
                connect_lookup_key: None,
            }));
        let claim_resp = json!({
            "job": null,
            "server_url": "https://web.homebody.nexus/",
            "connect_relay_url": "https://homebody.cloud/",
            "connect_node_id": 42,
            "connect_lookup_key": k1,
        });
        update_endpoint_from_claim(&endpoint, &claim_resp);
        let guard = endpoint.read().unwrap();
        assert_eq!(guard.server_url, "https://web.homebody.nexus");
        assert_eq!(
            guard.connect_relay_url.as_deref(),
            Some("https://homebody.cloud")
        );
        assert_eq!(guard.connect_node_id, Some(42));
        assert_eq!(guard.connect_lookup_key.as_deref(), Some(k2.as_str()));

        assert!(is_valid_resolved_https_url("https://web.homebody.nexus"));
        assert!(!is_valid_resolved_https_url("http://web.homebody.nexus"));
        assert!(!is_valid_resolved_https_url("javascript:alert(1)"));
    }

    #[test]
    fn validates_archive_manifest_and_oci_index_tags() {
        let expected = "homebody-svc-42:build-99";
        let ok_manifest = format!(r#"[{{"RepoTags":["{expected}"]}}]"#);
        assert!(validate_manifest_json_bytes(ok_manifest.as_bytes(), expected).is_ok());

        let rogue_manifest = format!(r#"[{{"RepoTags":["{expected}","postgres:18-alpine"]}}]"#);
        assert!(validate_manifest_json_bytes(rogue_manifest.as_bytes(), expected).is_err());

        let untagged = r#"[{"RepoTags":null}]"#;
        assert!(validate_manifest_json_bytes(untagged.as_bytes(), expected).is_err());

        let ok_oci = format!(
            r#"{{"manifests":[{{"annotations":{{"io.containerd.image.name":"docker.io/library/{expected}","org.opencontainers.image.ref.name":"build-99"}}}}]}}"#
        );
        assert!(validate_oci_index_json_bytes(ok_oci.as_bytes(), expected).is_ok());

        let rogue_oci = r#"{"manifests":[{"annotations":{"io.containerd.image.name":"docker.io/library/postgres:18-alpine"}}]}"#;
        assert!(validate_oci_index_json_bytes(rogue_oci.as_bytes(), expected).is_err());

        // Real `hb-remote/...` tags emitted by Docker 25+/containerd image store
        let namespaced = "hb-remote/homebody-production-homebody:hb-123456";
        let namespaced_oci = format!(
            r#"{{"manifests":[{{"annotations":{{"io.containerd.image.name":"docker.io/{namespaced}","org.opencontainers.image.ref.name":"hb-123456"}}}}]}}"#
        );
        assert!(validate_oci_index_json_bytes(namespaced_oci.as_bytes(), namespaced).is_ok());

        let ok_repos = r#"{"hb-remote/homebody-production-homebody":{"hb-123456":"a3b78e0dc3e2195587e6fcc811320b0de5d71e946f8227c5da531d22d7af1c91"}}"#;
        assert!(validate_repositories_json_bytes(ok_repos.as_bytes(), namespaced).is_ok());

        let rogue_repo = r#"{"postgres":{"18-alpine":"deadbeef"}}"#;
        assert!(validate_repositories_json_bytes(rogue_repo.as_bytes(), namespaced).is_err());

        let rogue_tag = r#"{"hb-remote/homebody-production-homebody":{"latest":"deadbeef"}}"#;
        assert!(validate_repositories_json_bytes(rogue_tag.as_bytes(), namespaced).is_err());

        let dup_key_smuggle = r#"{"hb-remote/homebody-production-homebody":{"latest":"bad"},"hb-remote/homebody-production-homebody":{"hb-123456":"good"}}"#;
        assert!(validate_repositories_json_bytes(dup_key_smuggle.as_bytes(), namespaced).is_err());

        assert_eq!(
            canonical_docker_image_ref("homebody-svc-42:build-99"),
            "docker.io/library/homebody-svc-42:build-99"
        );
        assert_eq!(
            canonical_docker_image_ref(namespaced),
            format!("docker.io/{namespaced}")
        );
        assert_eq!(
            canonical_docker_image_ref("ghcr.io/bytebury/homebody:v1"),
            "ghcr.io/bytebury/homebody:v1"
        );

        assert_eq!(
            normalize_tar_path("./manifest.json").unwrap(),
            "manifest.json"
        );
        assert_eq!(normalize_tar_path(".//index.json").unwrap(), "index.json");
        assert!(normalize_tar_path("../etc/passwd").is_err());
        assert!(normalize_tar_path("/etc/passwd").is_err());
    }

    fn make_tar_header(name: &str, typeflag: u8, size: u64, linkname: &str) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let size_oct = format!("{size:011o}\0");
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[156] = typeflag;
        h[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(chk.as_bytes());
        h
    }

    fn append_tar_entry(buf: &mut Vec<u8>, name: &str, typeflag: u8, data: &[u8], linkname: &str) {
        buf.extend_from_slice(&make_tar_header(
            name,
            typeflag,
            data.len() as u64,
            linkname,
        ));
        buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            buf.resize(buf.len() + (512 - rem), 0);
        }
    }

    #[tokio::test]
    async fn audit_tar_stream_drains_zero_blocks_and_blocks_pax_and_gnu_longlink_escapes() {
        let expected = "homebody-svc-7:build-1";
        let manifest = format!(r#"[{{"RepoTags":["{expected}"]}}]"#);

        // 1. Valid archive with multiple trailing zero blocks (10 KiB padding like docker save)
        let mut valid_tar = Vec::new();
        append_tar_entry(
            &mut valid_tar,
            "manifest.json",
            b'0',
            manifest.as_bytes(),
            "",
        );
        valid_tar.resize(valid_tar.len() + 2048, 0);
        let mut cursor = std::io::Cursor::new(valid_tar.clone());
        assert!(audit_tar_stream(&mut cursor, expected).await.is_ok());
        assert_eq!(cursor.position() as usize, valid_tar.len());

        // 2. Trailing non-zero garbage after EOF zero blocks must fail
        let mut bad_tail = valid_tar.clone();
        bad_tail.extend_from_slice(&[b'x'; 512]);
        let mut cursor = std::io::Cursor::new(bad_tail);
        assert!(audit_tar_stream(&mut cursor, expected).await.is_err());

        // 3. Global PAX header overriding path must fail
        let mut pax_global = Vec::new();
        let rec = "19 path=../etc/pwn\n";
        assert_eq!(rec.len(), 19);
        append_tar_entry(&mut pax_global, "pax_global", b'g', rec.as_bytes(), "");
        append_tar_entry(
            &mut pax_global,
            "manifest.json",
            b'0',
            manifest.as_bytes(),
            "",
        );
        pax_global.resize(pax_global.len() + 1024, 0);
        let mut cursor = std::io::Cursor::new(pax_global);
        assert!(audit_tar_stream(&mut cursor, expected).await.is_err());

        // 4. GNU LongLink ('K') pointing outside archive root must fail
        let mut gnu_longlink = Vec::new();
        append_tar_entry(
            &mut gnu_longlink,
            "manifest.json",
            b'0',
            manifest.as_bytes(),
            "",
        );
        append_tar_entry(
            &mut gnu_longlink,
            "././@LongLink",
            b'K',
            b"/etc/shadow\0",
            "",
        );
        append_tar_entry(&mut gnu_longlink, "leak", b'2', b"", "placeholder");
        gnu_longlink.resize(gnu_longlink.len() + 1024, 0);
        let mut cursor = std::io::Cursor::new(gnu_longlink);
        assert!(audit_tar_stream(&mut cursor, expected).await.is_err());

        // 5. Realistic `docker save` archive with `index.json`, `manifest.json`, and `repositories`
        let hb_tag = "hb-remote/homebody-production-homebody:hb-999";
        let hb_manifest = format!(r#"[{{"RepoTags":["{hb_tag}"]}}]"#);
        let hb_index = format!(
            r#"{{"manifests":[{{"annotations":{{"io.containerd.image.name":"docker.io/{hb_tag}","org.opencontainers.image.ref.name":"hb-999"}}}}]}}"#
        );
        let hb_repos = r#"{"hb-remote/homebody-production-homebody":{"hb-999":"deadbeef"}}"#;
        let mut docker_save_tar = Vec::new();
        append_tar_entry(
            &mut docker_save_tar,
            "index.json",
            b'0',
            hb_index.as_bytes(),
            "",
        );
        append_tar_entry(
            &mut docker_save_tar,
            "manifest.json",
            b'0',
            hb_manifest.as_bytes(),
            "",
        );
        append_tar_entry(
            &mut docker_save_tar,
            "repositories",
            b'0',
            hb_repos.as_bytes(),
            "",
        );
        docker_save_tar.resize(docker_save_tar.len() + 1024, 0);
        let mut cursor = std::io::Cursor::new(docker_save_tar);
        assert!(audit_tar_stream(&mut cursor, hb_tag).await.is_ok());

        // 6. Archive with a rogue `repositories` entry must still be rejected
        let mut rogue_repos_tar = Vec::new();
        append_tar_entry(
            &mut rogue_repos_tar,
            "manifest.json",
            b'0',
            hb_manifest.as_bytes(),
            "",
        );
        append_tar_entry(
            &mut rogue_repos_tar,
            "repositories",
            b'0',
            br#"{"postgres":{"18-alpine":"deadbeef"}}"#,
            "",
        );
        rogue_repos_tar.resize(rogue_repos_tar.len() + 1024, 0);
        let mut cursor = std::io::Cursor::new(rogue_repos_tar);
        assert!(audit_tar_stream(&mut cursor, hb_tag).await.is_err());
    }

    async fn insert_test_service(pool: &PgPool, slug_suffix: &str) -> PrimaryKey {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::CreateService;
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use std::collections::BTreeMap;

        let user = crate::test_support::insert_user(
            pool,
            &format!("builder-test-{slug_suffix}@example.com"),
            Role::Admin,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            pool,
            &CreateProject {
                user_id: user.id,
                name: format!("Build Test {slug_suffix}"),
                slug: Slug::parse(&format!("build-test-{slug_suffix}")).unwrap(),
                description: String::new(),
                logo: "bolt".into(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = Environment::create(
            pool,
            project.id,
            "Production",
            &Slug::parse("production").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                name: "Web".into(),
                slug: Slug::parse("web").unwrap(),
                source_kind: ServiceSourceKind::Git,
                image: String::new(),
                git_repo: "https://github.com/bytebury/homebody".into(),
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
        svc.id
    }

    fn test_heartbeat(
        available_slots: Option<i32>,
        requested_concurrency: Option<i32>,
    ) -> WorkerHeartbeat {
        WorkerHeartbeat {
            hostname: "builder-box".into(),
            arch: "x86_64".into(),
            cpu_cores: 8,
            ram_mib: 16384,
            docker_version: "27.5.1".into(),
            active_builds: None,
            available_slots,
            requested_concurrency,
        }
    }

    #[sqlx::test]
    async fn single_worker_handles_multiple_concurrent_builds_up_to_limit(pool: PgPool) {
        let service_id = insert_test_service(&pool, "concurrent").await;
        let worker = create_worker_pairing(&pool, "Mac Studio", Some(3), "https://hb.test")
            .await
            .unwrap();

        // Initial heartbeat brings worker online.
        let init = heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(3), None))
            .await
            .unwrap();
        assert!(init.job.is_none());
        assert_eq!(init.max_concurrent_builds, 3);

        // Enqueue 4 jobs: first 3 get preferred_worker_id = worker, 4th queues as overflow.
        let mut job_ids = Vec::new();
        for i in 0..4 {
            let (jid, pref) = enqueue_build_job(
                &pool,
                service_id,
                "https://github.com/bytebury/homebody",
                "main",
                "linux/amd64",
                &format!("hb-remote/p-e-s:hb-{i}"),
                "",
            )
            .await
            .unwrap();
            if i < 3 {
                assert_eq!(pref.map(|(id, _)| id), Some(worker.worker_id));
            } else {
                assert!(pref.is_none());
            }
            job_ids.push(jid);
        }

        // Worker claims 3 jobs concurrently.
        let c1 = heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(3), None))
            .await
            .unwrap();
        let c2 = heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(2), None))
            .await
            .unwrap();
        let c3 = heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap();
        assert_eq!(c1.job.as_ref().map(|j| j.id), Some(job_ids[0]));
        assert_eq!(c2.job.as_ref().map(|j| j.id), Some(job_ids[1]));
        assert_eq!(c3.job.as_ref().map(|j| j.id), Some(job_ids[2]));

        // 4th claim is blocked because worker is at 3/3 active builds.
        let c4_full =
            heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(1), None))
                .await
                .unwrap();
        assert!(c4_full.job.is_none());

        let workers = list_workers(&pool).await;
        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0].active_builds, 3);
        assert_eq!(workers[0].max_concurrent_builds, 3);
        assert!(workers[0].is_busy);

        // Complete (fail) job #1 to free a slot; available_slots=0 must still skip claiming.
        complete_job(&pool, worker.worker_id, job_ids[0], false, "cancelled")
            .await
            .unwrap();
        let c_local_full =
            heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(0), None))
                .await
                .unwrap();
        assert!(c_local_full.job.is_none());

        // Now claiming with available_slots=1 picks up the 4th queued job.
        let c4 = heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap();
        assert_eq!(c4.job.as_ref().map(|j| j.id), Some(job_ids[3]));

        // Dynamic concurrency update via UI and initial env override.
        update_worker_concurrency(&pool, worker.worker_id, 6)
            .await
            .unwrap();
        let after_ui =
            heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(0), None))
                .await
                .unwrap();
        assert_eq!(after_ui.max_concurrent_builds, 6);

        let after_env =
            heartbeat_and_claim_job(&pool, worker.worker_id, &test_heartbeat(Some(0), Some(4)))
                .await
                .unwrap();
        assert_eq!(after_env.max_concurrent_builds, 4);
    }

    #[sqlx::test]
    async fn multiple_workers_distribute_builds_round_robin_and_failover(pool: PgPool) {
        let service_id = insert_test_service(&pool, "rr").await;
        let w_a = create_worker_pairing(&pool, "Worker A", Some(2), "https://hb.test")
            .await
            .unwrap();
        let w_b = create_worker_pairing(&pool, "Worker B", Some(2), "https://hb.test")
            .await
            .unwrap();
        let w_c = create_worker_pairing(&pool, "Worker C", Some(2), "https://hb.test")
            .await
            .unwrap();

        // Bring all three workers online.
        for wid in [w_a.worker_id, w_b.worker_id, w_c.worker_id] {
            let res = heartbeat_and_claim_job(&pool, wid, &test_heartbeat(Some(2), None))
                .await
                .unwrap();
            assert!(res.job.is_none());
        }

        // Enqueue 6 jobs and verify strict round-robin assignment: A, B, C, A, B, C.
        let mut assigned = Vec::new();
        let mut job_ids = Vec::new();
        for i in 0..6 {
            let (jid, pref) = enqueue_build_job(
                &pool,
                service_id,
                "https://github.com/bytebury/homebody",
                "main",
                "linux/amd64",
                &format!("hb-remote/p-e-s:rr-{i}"),
                "",
            )
            .await
            .unwrap();
            assigned.push(pref.map(|(id, _)| id));
            job_ids.push(jid);
        }
        assert_eq!(
            assigned,
            vec![
                Some(w_a.worker_id),
                Some(w_b.worker_id),
                Some(w_c.worker_id),
                Some(w_a.worker_id),
                Some(w_b.worker_id),
                Some(w_c.worker_id),
            ]
        );

        // Even if Worker A polls 3 times before B or C poll, A only receives its 2 assigned jobs.
        let a1 = heartbeat_and_claim_job(&pool, w_a.worker_id, &test_heartbeat(Some(2), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        let a2 = heartbeat_and_claim_job(&pool, w_a.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        let a3 = heartbeat_and_claim_job(&pool, w_a.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        assert_eq!(a1, Some(job_ids[0]));
        assert_eq!(a2, Some(job_ids[3]));
        assert_eq!(a3, None);

        // B and C claim their respective round-robin jobs.
        let b1 = heartbeat_and_claim_job(&pool, w_b.worker_id, &test_heartbeat(Some(2), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        let b2 = heartbeat_and_claim_job(&pool, w_b.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        assert_eq!(b1, Some(job_ids[1]));
        assert_eq!(b2, Some(job_ids[4]));

        let c1 = heartbeat_and_claim_job(&pool, w_c.worker_id, &test_heartbeat(Some(2), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        let c2 = heartbeat_and_claim_job(&pool, w_c.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap()
            .job
            .map(|j| j.id);
        assert_eq!(c1, Some(job_ids[2]));
        assert_eq!(c2, Some(job_ids[5]));

        // Free one slot on A and one slot on B, enqueue a job assigned to A, then
        // simulate A failing to pick it up within the 10s grace window -> B fails over and claims it.
        complete_job(&pool, w_a.worker_id, job_ids[0], false, "done")
            .await
            .unwrap();
        complete_job(&pool, w_b.worker_id, job_ids[1], false, "done")
            .await
            .unwrap();

        let (failover_job_id, pref) = enqueue_build_job(
            &pool,
            service_id,
            "https://github.com/bytebury/homebody",
            "main",
            "linux/amd64",
            "hb-remote/p-e-s:rr-failover",
            "",
        )
        .await
        .unwrap();
        assert_eq!(pref.map(|(id, _)| id), Some(w_a.worker_id));

        // Before 10s grace window expires, B must NOT steal A's job.
        let b_early = heartbeat_and_claim_job(&pool, w_b.worker_id, &test_heartbeat(Some(1), None))
            .await
            .unwrap();
        assert!(b_early.job.is_none());

        // Age the queued job past the 10s reservation window; now B claims it.
        sqlx::query!(
            "UPDATE homebody_build_jobs SET created_at = NOW() - INTERVAL '15 seconds' WHERE id = $1",
            failover_job_id
        )
        .execute(&pool)
        .await
        .unwrap();

        let b_failover =
            heartbeat_and_claim_job(&pool, w_b.worker_id, &test_heartbeat(Some(1), None))
                .await
                .unwrap();
        assert_eq!(b_failover.job.map(|j| j.id), Some(failover_job_id));
    }

    #[sqlx::test]
    async fn round_robin_skips_full_workers_with_heterogeneous_concurrency(pool: PgPool) {
        let service_id = insert_test_service(&pool, "hetero").await;
        let small = create_worker_pairing(&pool, "Small Mac", Some(1), "https://hb.test")
            .await
            .unwrap();
        let big = create_worker_pairing(&pool, "Big Linux", Some(3), "https://hb.test")
            .await
            .unwrap();

        for wid in [small.worker_id, big.worker_id] {
            heartbeat_and_claim_job(&pool, wid, &test_heartbeat(Some(1), None))
                .await
                .unwrap();
        }

        // Job 1 -> Small (1/1 full), Jobs 2..4 -> Big (1/3, 2/3, 3/3 full), Job 5 -> None (overflow).
        let mut prefs = Vec::new();
        for i in 0..5 {
            let (_, pref) = enqueue_build_job(
                &pool,
                service_id,
                "https://github.com/bytebury/homebody",
                "main",
                "linux/amd64",
                &format!("hb-remote/p-e-s:het-{i}"),
                "",
            )
            .await
            .unwrap();
            prefs.push(pref.map(|(id, _)| id));
        }

        assert_eq!(
            prefs,
            vec![
                Some(small.worker_id),
                Some(big.worker_id),
                Some(big.worker_id),
                Some(big.worker_id),
                None,
            ]
        );
    }

    #[sqlx::test]
    async fn personal_builders_enforce_strict_tenant_isolation_and_registry_push_wipes_secrets(
        pool: PgPool,
    ) {
        let service_id = insert_test_service(&pool, "byo").await;
        let alice = crate::test_support::insert_user(
            &pool,
            "alice-byo@example.com",
            crate::domain::user::Role::Free,
            "127.0.0.1",
        )
        .await;
        let bob = crate::test_support::insert_user(
            &pool,
            "bob-byo@example.com",
            crate::domain::user::Role::Free,
            "127.0.0.1",
        )
        .await;

        let alice_w = create_worker_pairing_for_owner(
            &pool,
            "Alice Mac",
            Some(2),
            "https://homebody.cloud",
            Some(alice.id),
        )
        .await
        .unwrap();
        let bob_w = create_worker_pairing_for_owner(
            &pool,
            "Bob VPS",
            Some(2),
            "https://homebody.cloud",
            Some(bob.id),
        )
        .await
        .unwrap();
        let platform_w =
            create_worker_pairing(&pool, "Platform Farm", Some(2), "https://homebody.cloud")
                .await
                .unwrap();

        // Listing isolation: personal vs platform lists never bleed across tenants.
        assert_eq!(
            list_workers_for_user(&pool, alice.id)
                .await
                .iter()
                .map(|w| w.id)
                .collect::<Vec<_>>(),
            vec![alice_w.worker_id]
        );
        assert_eq!(
            list_workers(&pool)
                .await
                .iter()
                .map(|w| w.id)
                .collect::<Vec<_>>(),
            vec![platform_w.worker_id]
        );

        // IDOR check: Bob cannot mutate or delete Alice's personal builder.
        assert!(
            update_worker_concurrency_for_user(&pool, alice_w.worker_id, bob.id, 4)
                .await
                .is_err()
        );
        assert!(
            delete_worker_for_user(&pool, alice_w.worker_id, bob.id)
                .await
                .is_err()
        );

        // Bring all 3 workers online.
        for wid in [alice_w.worker_id, bob_w.worker_id, platform_w.worker_id] {
            heartbeat_and_claim_job(&pool, wid, &test_heartbeat(Some(2), None))
                .await
                .unwrap();
        }

        let gh_enc = crate::infra::encryption::encrypt("gho_alice_secret").unwrap();
        let reg_enc = crate::infra::encryption::encrypt("ghcr_alice_pass").unwrap();
        let (job_id, pref) = enqueue_build_job_with_options(
            &pool,
            EnqueueBuildJobParams {
                service_id,
                git_repo: "https://github.com/alice/app",
                git_branch: "main",
                target_platform: "linux/amd64",
                image_tag: "ghcr.io/alice/app:web-hb-1",
                github_token_encrypted: &gh_enc,
                owner_user_id: Some(alice.id),
                push_to_registry: true,
                registry_server: "ghcr.io",
                registry_username: "x-access-token",
                registry_password_encrypted: &reg_enc,
            },
        )
        .await
        .unwrap();
        assert_eq!(pref.map(|(id, _)| id), Some(alice_w.worker_id));

        // Even if the job ages past 10s, Bob's worker and the platform worker MUST NEVER claim it!
        sqlx::query!(
            "UPDATE homebody_build_jobs SET created_at = NOW() - INTERVAL '30 seconds' WHERE id = $1",
            job_id
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            heartbeat_and_claim_job(&pool, bob_w.worker_id, &test_heartbeat(Some(2), None))
                .await
                .unwrap()
                .job
                .is_none()
        );
        assert!(
            heartbeat_and_claim_job(&pool, platform_w.worker_id, &test_heartbeat(Some(2), None))
                .await
                .unwrap()
                .job
                .is_none()
        );

        // Alice's own worker claims it and receives decrypted registry push credentials.
        let claimed =
            heartbeat_and_claim_job(&pool, alice_w.worker_id, &test_heartbeat(Some(2), None))
                .await
                .unwrap()
                .job
                .expect("Alice's worker should claim Alice's job");
        assert_eq!(claimed.id, job_id);
        assert!(claimed.push_to_registry);
        assert_eq!(claimed.registry_server.as_deref(), Some("ghcr.io"));
        assert_eq!(claimed.registry_username.as_deref(), Some("x-access-token"));
        assert_eq!(
            claimed.registry_password.as_deref(),
            Some("ghcr_alice_pass")
        );
        assert_eq!(claimed.github_token.as_deref(), Some("gho_alice_secret"));

        // Registry-push completion succeeds with no local tarball and wipes BOTH encrypted secrets.
        complete_job(&pool, alice_w.worker_id, job_id, true, "")
            .await
            .unwrap();
        let row = sqlx::query!(
            "SELECT status, github_token_encrypted, registry_password_encrypted FROM homebody_build_jobs WHERE id = $1",
            job_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.status, "succeeded");
        assert!(row.github_token_encrypted.is_empty());
        assert!(row.registry_password_encrypted.is_empty());
    }

    #[test]
    fn ensure_private_work_subdir_creates_private_child_and_blocks_traversal() {
        let root =
            std::env::temp_dir().join(format!("hb-worker-subdir-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        let cfg = ensure_private_work_subdir(&root, "docker-cfg").unwrap();
        assert_eq!(cfg, root.join("docker-cfg"));
        assert!(cfg.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        assert!(ensure_private_work_subdir(&root, "").is_err());
        assert!(ensure_private_work_subdir(&root, "../escape").is_err());
        assert!(ensure_private_work_subdir(&root, "a/b").is_err());
        assert!(ensure_private_work_subdir(&root, r"a\b").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[sqlx::test]
    async fn list_workers_visible_to_user_includes_node_workers_only_when_allowed(pool: PgPool) {
        let user = crate::test_support::insert_user(
            &pool,
            "admin-builders@example.com",
            crate::domain::user::Role::Admin,
            "127.0.0.1",
        )
        .await;

        let personal = create_worker_pairing_for_owner(
            &pool,
            "My Laptop",
            Some(2),
            "https://homebody.cloud",
            Some(user.id),
        )
        .await
        .expect("create personal worker");
        let node = create_worker_pairing_for_owner(
            &pool,
            "Node Box",
            Some(4),
            "https://homebody.cloud",
            None,
        )
        .await
        .expect("create node worker");

        let non_admin_visible = list_workers_visible_to_user(&pool, user.id, false).await;
        assert_eq!(non_admin_visible.len(), 1);
        assert_eq!(non_admin_visible[0].id, personal.worker_id);
        assert!(!non_admin_visible[0].is_node_worker);

        let admin_visible = list_workers_visible_to_user(&pool, user.id, true).await;
        assert_eq!(admin_visible.len(), 2);
        let p = admin_visible
            .iter()
            .find(|w| w.id == personal.worker_id)
            .expect("personal worker present");
        let n = admin_visible
            .iter()
            .find(|w| w.id == node.worker_id)
            .expect("node worker present");
        assert!(!p.is_node_worker);
        assert!(n.is_node_worker);
    }
}
