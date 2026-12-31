//! Homebody Builds: serverless Docker image builds for small home servers & VPSes.
//!
//! Small boxes (512 MB DigitalOcean droplets, Raspberry Pis, old mini-PCs) easily
//! run production containers in 20-80 MB RAM, but compiling Rust/Next.js/Go inside
//! `docker build` can exhaust RAM or disk. **Homebody Builds** offloads the build
//! step off-box and hands the tiny runtime image back to `DockerDriver` for a
//! fast `docker pull` + zero-downtime blue/green swap:
//!
//! 1. **GitHub Actions Serverless (default · $0)** — automatically installs
//!    `.github/workflows/homebody-build.yml` into the repo via the GitHub Contents
//!    API, dispatches an ephemeral 7 GB RAM / 2-4 vCPU runner targeting this node's
//!    exact CPU architecture (`linux/amd64` or `linux/arm64`) with BuildKit GHA
//!    layer caching, streams live step progress into Homebody's deployment logs,
//!    pushes to `ghcr.io/<owner>/<repo>:<tag>`, and pulls it locally.
//! 2. **Remote BuildKit / Docker Host (optional)** — runs `docker buildx build`
//!    against a user-supplied remote Docker/BuildKit daemon (e.g. a beefy home PC
//!    or cloud BuildKit endpoint) and pushes to the configured registry prefix.

use crate::domain::service::Service;
use crate::infra::build_worker::{self, BuildWorkerInfo};
use crate::infra::docker::{DeploySpec, LogSender, validate_container_image};
use crate::infra::encryption;
use crate::infra::source_picker::{self, GitHubAuthScopes};
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngExt;
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

pub const WORKFLOW_PATH: &str = ".github/workflows/homebody-build.yml";
const WORKFLOW_FILE_NAME: &str = "homebody-build.yml";
const SMALL_HOST_RAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const BUILD_POLL_INTERVAL: Duration = Duration::from_secs(4);
const BUILD_MAX_WAIT: Duration = Duration::from_secs(25 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildsBackend {
    GithubActions,
    AwsCodeBuild,
    RemoteBuildkit,
}

impl BuildsBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GithubActions => "github_actions",
            Self::AwsCodeBuild => "aws_codebuild",
            Self::RemoteBuildkit => "remote_buildkit",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aws_codebuild" => Self::AwsCodeBuild,
            "remote_buildkit" => Self::RemoteBuildkit,
            _ => Self::GithubActions,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::GithubActions => "GitHub Actions Serverless",
            Self::AwsCodeBuild => "AWS CodeBuild Serverless",
            Self::RemoteBuildkit => "Remote BuildKit / Docker Host",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AwsBuildComputeType {
    #[default]
    ProjectDefault,
    Small,
    Medium,
    Large,
    XLarge,
    TwoXLarge,
}

impl AwsBuildComputeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProjectDefault => "",
            Self::Small => "BUILD_GENERAL1_SMALL",
            Self::Medium => "BUILD_GENERAL1_MEDIUM",
            Self::Large => "BUILD_GENERAL1_LARGE",
            Self::XLarge => "BUILD_GENERAL1_XLARGE",
            Self::TwoXLarge => "BUILD_GENERAL1_2XLARGE",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ProjectDefault => "Project default (AWS console)",
            Self::Small => "Small (2 vCPU, 4 GiB RAM)",
            Self::Medium => "Medium (4 vCPU, 8 GiB RAM)",
            Self::Large => "Large (8 vCPU, 16 GiB RAM)",
            Self::XLarge => "XL (36 vCPU, 72 GiB RAM)",
            Self::TwoXLarge => "2XL (72 vCPU, 144 GiB RAM)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::ProjectDefault => "project default",
            Self::Small => "2 vCPU / 4 GiB",
            Self::Medium => "4 vCPU / 8 GiB",
            Self::Large => "8 vCPU / 16 GiB",
            Self::XLarge => "36 vCPU / 72 GiB",
            Self::TwoXLarge => "72 vCPU / 144 GiB",
        }
    }

    pub fn is_high_tier(self) -> bool {
        matches!(self, Self::XLarge | Self::TwoXLarge)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "DEFAULT" => Ok(Self::ProjectDefault),
            "BUILD_GENERAL1_SMALL" => Ok(Self::Small),
            "BUILD_GENERAL1_MEDIUM" => Ok(Self::Medium),
            "BUILD_GENERAL1_LARGE" => Ok(Self::Large),
            "BUILD_GENERAL1_XLARGE" => Ok(Self::XLarge),
            "BUILD_GENERAL1_2XLARGE" => Ok(Self::TwoXLarge),
            other => Err(AppError::BadRequest(format!(
                "Unsupported AWS CodeBuild runner size '{other}'."
            ))),
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        Self::parse(raw).unwrap_or_default()
    }

    /// Resolves the effective runner size: per-service override wins over node
    /// default; both empty means AWS CodeBuild uses the project console default.
    pub fn resolve_effective(service_override: &str, config_default: &str) -> Self {
        let svc = Self::parse_lossy(service_override);
        if svc != Self::ProjectDefault {
            svc
        } else {
            Self::parse_lossy(config_default)
        }
    }
}

#[derive(Debug, Clone)]
pub struct HomebodyBuildsConfig {
    pub backend: BuildsBackend,
    pub auto_offload_small_host: bool,
    pub remote_builder_endpoint: String,
    pub remote_registry_prefix: String,
    pub registry_username: String,
    pub registry_token: String,
    pub aws_region: String,
    pub aws_codebuild_project: String,
    pub aws_access_key_id: String,
    pub aws_secret_access_key: String,
    pub aws_compute_type: String,
    pub updated_at: Option<DateTime<Utc>>,
}

impl HomebodyBuildsConfig {
    pub fn is_aws_configured(&self) -> bool {
        !self.aws_region.trim().is_empty()
            && !self.aws_codebuild_project.trim().is_empty()
            && !self.aws_access_key_id.trim().is_empty()
            && !self.aws_secret_access_key.trim().is_empty()
            && !self.remote_registry_prefix.trim().is_empty()
    }

    pub fn aws_compute_short_label(&self) -> &'static str {
        AwsBuildComputeType::parse_lossy(&self.aws_compute_type).short_label()
    }
}

impl Default for HomebodyBuildsConfig {
    fn default() -> Self {
        let env_project = std::env::var("HOMEBODY_AWS_CODEBUILD_PROJECT")
            .unwrap_or_default()
            .trim()
            .to_string();
        let env_region = std::env::var("HOMEBODY_AWS_REGION")
            .or_else(|_| std::env::var("AWS_REGION"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let env_key_id = std::env::var("HOMEBODY_AWS_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let env_secret = std::env::var("HOMEBODY_AWS_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let env_ecr = std::env::var("HOMEBODY_AWS_ECR_PREFIX")
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_string();
        let env_compute = std::env::var("HOMEBODY_AWS_CODEBUILD_COMPUTE_TYPE")
            .ok()
            .map(|v| AwsBuildComputeType::parse_lossy(&v).as_str().to_string())
            .unwrap_or_default();
        let backend = if !env_project.is_empty() {
            BuildsBackend::AwsCodeBuild
        } else {
            BuildsBackend::GithubActions
        };
        Self {
            backend,
            auto_offload_small_host: true,
            remote_builder_endpoint: String::new(),
            remote_registry_prefix: env_ecr,
            registry_username: String::new(),
            registry_token: String::new(),
            aws_region: env_region,
            aws_codebuild_project: env_project,
            aws_access_key_id: env_key_id,
            aws_secret_access_key: env_secret,
            aws_compute_type: env_compute,
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateBuildsConfig {
    pub backend: BuildsBackend,
    pub auto_offload_small_host: bool,
    pub remote_builder_endpoint: String,
    pub remote_registry_prefix: String,
    pub registry_username: String,
    /// When `None` or blank, keeps the previously stored encrypted token.
    pub registry_token: Option<String>,
    pub aws_region: String,
    pub aws_codebuild_project: String,
    pub aws_access_key_id: String,
    /// When `None` or blank, keeps the previously stored encrypted AWS secret.
    pub aws_secret_access_key: Option<String>,
    pub aws_compute_type: String,
}

/// View-model rendered by `/node` (`templates/node/_builds_card.html`).
#[derive(Debug, Clone)]
pub struct BuildsStatusView {
    pub config: HomebodyBuildsConfig,
    pub target_platform: String,
    pub is_small_host: bool,
    pub host_ram_mib: u64,
    pub github: GitHubAuthScopes,
    pub workers: Vec<BuildWorkerInfo>,
    pub online_workers: usize,
    pub total_build_slots: i64,
    pub active_builds: i64,
    pub ready: bool,
    pub status_label: String,
    pub status_badge_class: &'static str,
    pub has_registry_token: bool,
    pub has_aws_secret: bool,
    pub notice: Option<String>,
    pub error: Option<String>,
}

/// Loads persisted node-level Homebody Builds settings (falling back to
/// AWS env vars when DB fields are empty for zero-click cloud configuration).
pub async fn load_config(db: &PgPool) -> Result<HomebodyBuildsConfig> {
    let row = sqlx::query!(
        r#"
        SELECT backend, auto_offload_small_host, remote_builder_endpoint,
               remote_registry_prefix, registry_username, registry_token_encrypted,
               aws_region, aws_codebuild_project, aws_access_key_id,
               aws_secret_access_key_encrypted, aws_compute_type, updated_at
          FROM homebody_builds_config
         WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    let env_defaults = HomebodyBuildsConfig::default();
    let Some(r) = row else {
        return Ok(env_defaults);
    };

    let registry_token = if r.registry_token_encrypted.is_empty() {
        String::new()
    } else {
        match encryption::decrypt(&r.registry_token_encrypted) {
            Ok(plain) => plain,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "Failed to decrypt Homebody Builds registry token (check ENCRYPTION_KEY / ENCRYPTION_KEY_PREVIOUS)"
                );
                String::new()
            }
        }
    };

    let aws_secret_access_key = if r.aws_secret_access_key_encrypted.is_empty() {
        env_defaults.aws_secret_access_key
    } else {
        match encryption::decrypt(&r.aws_secret_access_key_encrypted) {
            Ok(plain) => plain,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "Failed to decrypt Homebody Builds AWS secret key (check ENCRYPTION_KEY / ENCRYPTION_KEY_PREVIOUS)"
                );
                String::new()
            }
        }
    };

    Ok(HomebodyBuildsConfig {
        backend: BuildsBackend::parse(&r.backend),
        auto_offload_small_host: r.auto_offload_small_host,
        remote_builder_endpoint: r.remote_builder_endpoint,
        remote_registry_prefix: if r.remote_registry_prefix.is_empty() {
            env_defaults.remote_registry_prefix
        } else {
            r.remote_registry_prefix
        },
        registry_username: r.registry_username,
        registry_token,
        aws_region: if r.aws_region.is_empty() {
            env_defaults.aws_region
        } else {
            r.aws_region
        },
        aws_codebuild_project: if r.aws_codebuild_project.is_empty() {
            env_defaults.aws_codebuild_project
        } else {
            r.aws_codebuild_project
        },
        aws_access_key_id: if r.aws_access_key_id.is_empty() {
            env_defaults.aws_access_key_id
        } else {
            r.aws_access_key_id
        },
        aws_secret_access_key,
        aws_compute_type: if r.aws_compute_type.is_empty() {
            env_defaults.aws_compute_type
        } else {
            AwsBuildComputeType::parse_lossy(&r.aws_compute_type)
                .as_str()
                .to_string()
        },
        updated_at: Some(r.updated_at),
    })
}

/// Validates and persists node-level Homebody Builds settings.
pub async fn save_config(db: &PgPool, input: UpdateBuildsConfig) -> Result<HomebodyBuildsConfig> {
    let endpoint = input.remote_builder_endpoint.trim().to_string();
    let registry_prefix = input
        .remote_registry_prefix
        .trim()
        .trim_end_matches('/')
        .to_string();
    let registry_username = input.registry_username.trim().to_string();
    let aws_region = input.aws_region.trim().to_ascii_lowercase();
    let aws_codebuild_project = input.aws_codebuild_project.trim().to_string();
    let aws_access_key_id = input.aws_access_key_id.trim().to_string();
    let aws_compute_type = AwsBuildComputeType::parse(&input.aws_compute_type)?
        .as_str()
        .to_string();

    match input.backend {
        BuildsBackend::RemoteBuildkit => {
            validate_remote_builder_endpoint(&endpoint)?;
            validate_registry_prefix(&registry_prefix)?;
        }
        BuildsBackend::AwsCodeBuild => {
            validate_aws_region(&aws_region)?;
            validate_aws_codebuild_project(&aws_codebuild_project)?;
            validate_registry_prefix(&registry_prefix)?;
            if aws_access_key_id.is_empty() {
                return Err(AppError::BadRequest(
                    "AWS Access Key ID is required for AWS CodeBuild.".into(),
                ));
            }
        }
        BuildsBackend::GithubActions => {
            if !endpoint.is_empty() {
                validate_remote_builder_endpoint(&endpoint)?;
            }
            if !registry_prefix.is_empty() {
                validate_registry_prefix(&registry_prefix)?;
            }
            if !aws_region.is_empty() {
                validate_aws_region(&aws_region)?;
            }
            if !aws_codebuild_project.is_empty() {
                validate_aws_codebuild_project(&aws_codebuild_project)?;
            }
        }
    }

    let existing = load_config(db).await.unwrap_or_default();
    let final_token = match input.registry_token {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => existing.registry_token,
    };
    let encrypted_token = if final_token.is_empty() {
        String::new()
    } else {
        encryption::encrypt(&final_token)?
    };

    let final_aws_secret = match input.aws_secret_access_key {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => existing.aws_secret_access_key,
    };
    if input.backend == BuildsBackend::AwsCodeBuild && final_aws_secret.is_empty() {
        return Err(AppError::BadRequest(
            "AWS Secret Access Key is required for AWS CodeBuild.".into(),
        ));
    }
    let encrypted_aws_secret = if final_aws_secret.is_empty() {
        String::new()
    } else {
        encryption::encrypt(&final_aws_secret)?
    };

    sqlx::query!(
        r#"
        INSERT INTO homebody_builds_config (
            id, backend, auto_offload_small_host, remote_builder_endpoint,
            remote_registry_prefix, registry_username, registry_token_encrypted,
            aws_region, aws_codebuild_project, aws_access_key_id,
            aws_secret_access_key_encrypted, aws_compute_type, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
        ON CONFLICT (id) DO UPDATE SET
            backend = EXCLUDED.backend,
            auto_offload_small_host = EXCLUDED.auto_offload_small_host,
            remote_builder_endpoint = EXCLUDED.remote_builder_endpoint,
            remote_registry_prefix = EXCLUDED.remote_registry_prefix,
            registry_username = EXCLUDED.registry_username,
            registry_token_encrypted = EXCLUDED.registry_token_encrypted,
            aws_region = EXCLUDED.aws_region,
            aws_codebuild_project = EXCLUDED.aws_codebuild_project,
            aws_access_key_id = EXCLUDED.aws_access_key_id,
            aws_secret_access_key_encrypted = EXCLUDED.aws_secret_access_key_encrypted,
            aws_compute_type = EXCLUDED.aws_compute_type,
            updated_at = NOW()
        "#,
        input.backend.as_str(),
        input.auto_offload_small_host,
        endpoint,
        registry_prefix,
        registry_username,
        encrypted_token,
        aws_region,
        aws_codebuild_project,
        aws_access_key_id,
        encrypted_aws_secret,
        aws_compute_type,
    )
    .execute(db)
    .await?;

    load_config(db).await
}

/// Quick-updates only the default AWS CodeBuild runner size without requiring
/// the full configuration form to be resubmitted.
pub async fn update_aws_compute_type(db: &PgPool, raw: &str) -> Result<AwsBuildComputeType> {
    let parsed = AwsBuildComputeType::parse(raw)?;
    sqlx::query!(
        r#"
        INSERT INTO homebody_builds_config (id, aws_compute_type, updated_at)
        VALUES (1, $1, NOW())
        ON CONFLICT (id) DO UPDATE SET
            aws_compute_type = EXCLUDED.aws_compute_type,
            updated_at = NOW()
        "#,
        parsed.as_str(),
    )
    .execute(db)
    .await?;
    Ok(parsed)
}

static TARGET_PLATFORM_CACHE: std::sync::LazyLock<tokio::sync::OnceCell<String>> =
    std::sync::LazyLock::new(tokio::sync::OnceCell::new);

/// Detects the target Docker platform (`linux/amd64` or `linux/arm64`) of the
/// host Docker daemon so serverless builds always match the target machine.
/// Cached once per process lifetime since host CPU architecture never changes.
pub async fn detect_target_platform() -> String {
    TARGET_PLATFORM_CACHE
        .get_or_init(|| async {
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(3),
                Command::new("docker")
                    .args(["info", "--format", "{{.Architecture}}"])
                    .output(),
            )
            .await
                && out.status.success()
            {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if let Some(plat) = normalize_platform_arch(&raw) {
                    return plat.to_string();
                }
            }
            normalize_platform_arch(std::env::consts::ARCH)
                .unwrap_or("linux/amd64")
                .to_string()
        })
        .await
        .clone()
}

pub fn normalize_platform_arch(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "linux/amd64" => Some("linux/amd64"),
        "aarch64" | "arm64" | "linux/arm64" | "linux/arm64/v8" => Some("linux/arm64"),
        "armv7l" | "arm/v7" | "linux/arm/v7" => Some("linux/arm/v7"),
        _ => None,
    }
}

/// Reads total host RAM in bytes (`/proc/meminfo`, cached in `node.rs`) to
/// decide whether this node benefits from automatic serverless build offloading.
pub fn host_total_ram_bytes() -> u64 {
    crate::infra::node::host_total_ram_bytes()
}

pub fn is_small_host() -> bool {
    let total = host_total_ram_bytes();
    total > 0 && total < SMALL_HOST_RAM_BYTES
}

/// Computes the rich status view shown in the `/node` Homebody Builds card.
pub async fn inspect_status(db: &PgPool, error: Option<String>) -> BuildsStatusView {
    let (config, target_platform, github, workers) = tokio::join!(
        async { load_config(db).await.unwrap_or_default() },
        detect_target_platform(),
        source_picker::inspect_github_scopes(db),
        build_worker::list_workers(db),
    );
    let ram_bytes = host_total_ram_bytes();
    let host_ram_mib = ram_bytes / (1024 * 1024);
    let small = ram_bytes > 0 && ram_bytes < SMALL_HOST_RAM_BYTES;
    let has_registry_token = !config.registry_token.is_empty();
    let has_aws_secret = !config.aws_secret_access_key.is_empty();
    let online_workers = workers.iter().filter(|w| w.is_online).count();
    let total_build_slots: i64 = workers
        .iter()
        .filter(|w| w.is_online)
        .map(|w| i64::from(w.max_concurrent_builds))
        .sum();
    let active_builds: i64 = workers.iter().map(|w| w.active_builds).sum();

    let (ready, status_label, status_badge_class) = if online_workers > 0 {
        (true, "active".to_string(), "badge-success")
    } else {
        match config.backend {
            BuildsBackend::GithubActions => {
                if !github.authenticated || !github.has_workflow_scope {
                    (false, "setup needed".to_string(), "badge-warning")
                } else {
                    (true, "active".to_string(), "badge-success")
                }
            }
            BuildsBackend::AwsCodeBuild => {
                if !config.is_aws_configured() {
                    (false, "setup needed".to_string(), "badge-warning")
                } else {
                    (true, "connected to AWS".to_string(), "badge-success")
                }
            }
            BuildsBackend::RemoteBuildkit => {
                if config.remote_builder_endpoint.is_empty()
                    || config.remote_registry_prefix.is_empty()
                {
                    (false, "setup needed".to_string(), "badge-warning")
                } else {
                    (true, "active".to_string(), "badge-success")
                }
            }
        }
    };

    BuildsStatusView {
        config,
        target_platform,
        is_small_host: small,
        host_ram_mib,
        github,
        workers,
        online_workers,
        total_build_slots,
        active_builds,
        ready,
        status_label,
        status_badge_class,
        has_registry_token,
        has_aws_secret,
        notice: None,
        error,
    }
}

/// Parses a GitHub repository URL into `(owner, repo)`.
/// Supports `https://github.com/owner/repo`, `.git`, embedded token URLs, and
/// `git@github.com:owner/repo.git`.
pub fn parse_github_owner_repo(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }

    let path = if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else {
        let idx = trimmed.find("github.com/")?;
        let prefix = &trimmed[..idx];
        if !prefix.starts_with("https://") && !prefix.starts_with("http://") {
            return None;
        }
        &trimmed[idx + "github.com/".len()..]
    };

    let mut parts = path.split('/').filter(|s| !s.is_empty());
    let owner = parts.next()?.trim();
    let repo_raw = parts.next()?.trim();
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);

    if !is_safe_github_segment(owner) || !is_safe_github_segment(repo) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

fn is_safe_github_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn expected_ghcr_repo(owner: &str, repo: &str) -> String {
    format!(
        "ghcr.io/{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    )
}

/// Validates a webhook-pushed Docker image against the service's expected
/// repository/registry so an attacker cannot substitute an arbitrary image.
pub fn validate_pushed_image_for_service(
    service: &Service,
    config: &HomebodyBuildsConfig,
    image: &str,
) -> std::result::Result<String, String> {
    let clean = image.trim();
    validate_container_image(clean)?;

    let mut allowed_prefixes: Vec<String> = Vec::new();
    if let Some((owner, repo)) = parse_github_owner_repo(&service.git_repo) {
        allowed_prefixes.push(expected_ghcr_repo(&owner, &repo));
    }
    if !config.remote_registry_prefix.trim().is_empty() {
        let prefix = config.remote_registry_prefix.trim().trim_end_matches('/');
        if is_aws_ecr_repo_uri(prefix) {
            allowed_prefixes.push(prefix.to_string());
        } else {
            allowed_prefixes.push(format!("{prefix}/{}", service.slug));
        }
    }

    if allowed_prefixes.is_empty() {
        return Err(
            "Service has no GitHub repository or configured Homebody Builds registry prefix."
                .to_string(),
        );
    }

    let lower = clean.to_ascii_lowercase();
    let expected_ecr_tag_prefix =
        format!("{}-s{}-", service.slug.as_str(), service.id).to_ascii_lowercase();
    let cloud_compute = crate::infra::capabilities::current().cloud_compute_enabled;
    let matches_allowed = allowed_prefixes.iter().any(|repo_ref| {
        let repo_lower = repo_ref.to_ascii_lowercase();
        if is_aws_ecr_repo_uri(repo_ref) {
            if cloud_compute {
                lower.starts_with(&format!("{repo_lower}:{expected_ecr_tag_prefix}"))
            } else {
                lower.starts_with(&format!("{repo_lower}:{expected_ecr_tag_prefix}"))
                    || lower.starts_with(&format!(
                        "{repo_lower}:{}-",
                        service.slug.as_str().to_ascii_lowercase()
                    ))
                    || lower.starts_with(&format!("{repo_lower}@"))
            }
        } else {
            lower.starts_with(&format!("{repo_lower}:"))
                || lower.starts_with(&format!("{repo_lower}@"))
        }
    });
    if !matches_allowed {
        return Err(format!(
            "Rejected image '{clean}': expected a tag under {}.",
            allowed_prefixes.join(" or ")
        ));
    }

    Ok(clean.to_string())
}

fn validate_remote_builder_endpoint(endpoint: &str) -> Result<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Remote builder endpoint is required (e.g. ssh://user@builder-host or tcp://builder:2375)."
                .into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.len() > 256 {
        return Err(AppError::BadRequest(
            "Invalid remote builder endpoint.".into(),
        ));
    }
    let valid_scheme = trimmed.starts_with("ssh://")
        || trimmed.starts_with("tcp://")
        || trimmed.starts_with("unix://")
        || trimmed.starts_with("https://");
    if !valid_scheme {
        return Err(AppError::BadRequest(
            "Remote builder endpoint must start with ssh://, tcp://, https://, or unix://.".into(),
        ));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'@' | b'[' | b']')
    }) {
        return Err(AppError::BadRequest(
            "Remote builder endpoint contains invalid characters.".into(),
        ));
    }
    Ok(())
}

fn validate_registry_prefix(prefix: &str) -> Result<()> {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Target registry prefix is required (e.g. ghcr.io/yourname or registry.example.com/apps)."
                .into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.len() > 200 || !trimmed.contains('/') {
        return Err(AppError::BadRequest(
            "Registry prefix must look like 'ghcr.io/owner' or 'registry.example.com/namespace'."
                .into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'))
    {
        return Err(AppError::BadRequest(
            "Registry prefix contains invalid characters.".into(),
        ));
    }
    Ok(())
}

fn is_aws_ecr_repo_uri(prefix: &str) -> bool {
    let trimmed = prefix.trim().trim_end_matches('/');
    let Some((host, repo)) = trimmed.split_once('/') else {
        return false;
    };
    !repo.is_empty() && host.contains(".dkr.ecr.") && host.ends_with(".amazonaws.com")
}

/// Formats the target container image reference for an offloaded build.
/// For AWS ECR repository URIs (e.g. `123.dkr.ecr.us-east-2.amazonaws.com/homebody/release`),
/// pushes all services into that single repo using unique `<service_slug>-<tag>` tags
/// so immutable ECR repos work out of the box with zero per-service repo creation.
pub fn build_target_image_ref(prefix: &str, service_slug: &str, tag: &str) -> String {
    let clean = prefix.trim().trim_end_matches('/');
    if is_aws_ecr_repo_uri(clean) {
        format!("{clean}:{service_slug}-{tag}")
    } else {
        format!("{clean}/{service_slug}:{tag}")
    }
}

fn validate_aws_region(region: &str) -> Result<()> {
    let r = region.trim();
    if r.is_empty()
        || r.len() > 32
        || !r
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !r.contains('-')
    {
        return Err(AppError::BadRequest(
            "AWS region must look like 'us-east-1' or 'eu-central-1'.".into(),
        ));
    }
    Ok(())
}

fn validate_aws_codebuild_project(name: &str) -> Result<()> {
    let n = name.trim();
    if n.is_empty()
        || n.len() > 255
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AppError::BadRequest(
            "AWS CodeBuild project name may only contain letters, digits, hyphens, and underscores."
                .into(),
        ));
    }
    Ok(())
}

/// Generates the clean, fast `.github/workflows/homebody-build.yml` workflow
/// file automatically installed into repositories using Homebody Builds.
pub fn render_github_workflow(owner: &str, repo: &str, branch: &str, platform: &str) -> String {
    let safe_branch = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let ghcr_repo = expected_ghcr_repo(owner, repo);
    let default_platform = normalize_platform_arch(platform).unwrap_or("linux/amd64");

    format!(
        r#"# Managed by Homebody Builds — serverless Docker builds for small servers.
name: Homebody Builds

on:
  workflow_dispatch:
    inputs:
      image_tag:
        description: Unique image tag requested by Homebody
        required: false
        default: ""
      platform:
        description: Target container platform (e.g. linux/amd64 or linux/arm64)
        required: false
        default: "{default_platform}"
  push:
    branches:
      - "{safe_branch}"
    paths-ignore:
      - ".github/workflows/homebody-build.yml"

concurrency:
  group: homebody-builds-${{{{ github.ref }}}}
  cancel-in-progress: true

permissions:
  contents: read
  packages: write

jobs:
  build:
    name: Build & Push ({ghcr_repo})
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Ensure Dockerfile exists
        run: |
          if [ ! -f Dockerfile ]; then
            if [ -f index.html ]; then
              printf 'FROM nginx:alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 80\n' > Dockerfile
            else
              echo "No Dockerfile found in repository root." >&2
              exit 1
            fi
          fi

      - name: Compute image tags & platform
        id: meta
        env:
          INPUT_IMAGE_TAG: ${{{{ inputs.image_tag }}}}
          INPUT_PLATFORM: ${{{{ inputs.platform }}}}
        run: |
          SHORT_SHA="${{GITHUB_SHA::12}}"
          TAG="$INPUT_IMAGE_TAG"
          if [ -z "$TAG" ]; then
            TAG="sha-$SHORT_SHA"
          fi
          PLAT="$INPUT_PLATFORM"
          if [ -z "$PLAT" ]; then
            PLAT="{default_platform}"
          fi
          echo "tag=$TAG" >> "$GITHUB_OUTPUT"
          echo "platform=$PLAT" >> "$GITHUB_OUTPUT"
          echo "image={ghcr_repo}:$TAG" >> "$GITHUB_OUTPUT"

      - name: Set up QEMU (for ARM64 targets)
        if: contains(steps.meta.outputs.platform, 'arm')
        uses: docker/setup-qemu-action@v3

      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: Log in to GitHub Container Registry
        uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{{{ github.actor }}}}
          password: ${{{{ secrets.GITHUB_TOKEN }}}}

      - name: Build and push Docker image
        uses: docker/build-push-action@v6
        with:
          context: .
          platforms: ${{{{ steps.meta.outputs.platform }}}}
          push: true
          tags: |
            ${{{{ steps.meta.outputs.image }}}}
            {ghcr_repo}:latest
          cache-from: type=gha
          cache-to: type=gha,mode=max

      - name: Notify Homebody on push
        if: github.event_name == 'push' && vars.HOMEBODY_BUILD_WEBHOOK_URL != '' && secrets.HOMEBODY_BUILD_WEBHOOK_SECRET != ''
        env:
          WEBHOOK_URL: ${{{{ vars.HOMEBODY_BUILD_WEBHOOK_URL }}}}
          WEBHOOK_SECRET: ${{{{ secrets.HOMEBODY_BUILD_WEBHOOK_SECRET }}}}
          IMAGE_REF: ${{{{ steps.meta.outputs.image }}}}
        run: |
          PAYLOAD=$(printf '{{"image":"%s","sha":"%s","branch":"%s"}}' "$IMAGE_REF" "$GITHUB_SHA" "${{GITHUB_REF_NAME}}")
          SIG=$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | sed 's/^.* //')
          curl -fsS -X POST "$WEBHOOK_URL" \
            -H "Content-Type: application/json" \
            -H "X-Homebody-Builds-Signature: sha256=$SIG" \
            -d "$PAYLOAD"
"#
    )
}

fn send_log(log_tx: &Option<LogSender>, line: &str) {
    if let Some(tx) = log_tx {
        let mut msg = line.to_string();
        if !msg.ends_with('\n') {
            msg.push('\n');
        }
        let _ = tx.send(msg);
    }
}

/// Decides whether a service deployment should offload its Docker build via
/// Homebody Builds (either explicitly attached via the `homebody-builds` plugin,
/// an online personal BYO Build Machine for the project owner, or automatically
/// offloaded on a small host `< 2 GB RAM`).
pub async fn should_offload_build(
    db: &PgPool,
    service: &Service,
    owner_user_id: PrimaryKey,
    plugin_attached: bool,
    config: &HomebodyBuildsConfig,
) -> bool {
    if !service.image.trim().is_empty() || service.git_repo.trim().is_empty() {
        return false;
    }
    if !service.git_repo.starts_with('/')
        && build_worker::has_online_worker_for_user(db, owner_user_id).await
    {
        return true;
    }
    if plugin_attached {
        return true;
    }
    if !service.git_repo.starts_with('/') && build_worker::has_online_worker(db).await {
        return true;
    }
    if config.backend == BuildsBackend::AwsCodeBuild
        && config.is_aws_configured()
        && (crate::infra::capabilities::current().cloud_compute_enabled
            || (config.auto_offload_small_host && is_small_host()))
    {
        return true;
    }
    if !config.auto_offload_small_host || !is_small_host() {
        return false;
    }
    match config.backend {
        BuildsBackend::GithubActions => {
            parse_github_owner_repo(&service.git_repo).is_some()
                && source_picker::resolve_github_token(db).await.is_some()
        }
        BuildsBackend::AwsCodeBuild => config.is_aws_configured(),
        BuildsBackend::RemoteBuildkit => {
            !config.remote_builder_endpoint.trim().is_empty()
                && !config.remote_registry_prefix.trim().is_empty()
        }
    }
}

pub struct OffloadBuildOutcome {
    pub image: String,
    pub logs: String,
    /// True when the build ran on the user's own personal BYO Build Machine
    /// (exempt from Homebody Cloud build-minute billing).
    pub used_personal_builder: bool,
}

async fn resolve_platform_registry_push(
    db: &PgPool,
    config: &HomebodyBuildsConfig,
    service: &Service,
) -> Option<build_worker::RegistryPushConfig> {
    let prefix = config.remote_registry_prefix.trim().trim_end_matches('/');
    if prefix.is_empty() {
        return None;
    }
    let suffix: u16 = rand::rng().random();
    let tag = format!("s{}-hb-{}-{suffix:04x}", service.id, Utc::now().timestamp());
    let image_tag = build_target_image_ref(prefix, service.slug.as_str(), &tag);
    if let Some(ecr) = crate::infra::aws::resolve_ecr_pull_auth_for_image(db, &image_tag).await {
        return Some(build_worker::RegistryPushConfig {
            image_tag,
            server: ecr.host,
            username: ecr.username,
            password: ecr.password,
        });
    }
    let server = prefix.split('/').next().unwrap_or("").to_string();
    let username = config.registry_username.trim().to_string();
    let password = config.registry_token.trim().to_string();
    if server.is_empty() || username.is_empty() || password.is_empty() {
        return None;
    }
    Some(build_worker::RegistryPushConfig {
        image_tag,
        server,
        username,
        password,
    })
}

enum PersonalGhcrPush {
    Ready(build_worker::RegistryPushConfig),
    MissingWritePackagesScope,
    NotConfigured,
}

async fn resolve_personal_ghcr_push(
    db: &PgPool,
    owner_user_id: PrimaryKey,
    service: &Service,
    spec: &DeploySpec,
) -> PersonalGhcrPush {
    let Some((owner, repo)) = parse_github_owner_repo(&spec.git_repo) else {
        return PersonalGhcrPush::NotConfigured;
    };
    let Some(token) = spec
        .git_auth_token
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or(source_picker::resolve_github_token_for_user(db, owner_user_id, false).await)
    else {
        return PersonalGhcrPush::NotConfigured;
    };
    let check = source_picker::inspect_token_for_ghcr_push(&token).await;
    if !check.valid {
        return PersonalGhcrPush::NotConfigured;
    }
    if !check.can_push_packages {
        return PersonalGhcrPush::MissingWritePackagesScope;
    }
    let suffix: u16 = rand::rng().random();
    let tag = format!(
        "{}-hb-{}-{suffix:04x}",
        service.slug.as_str().to_ascii_lowercase(),
        Utc::now().timestamp()
    );
    let image_tag = format!("{}:{tag}", expected_ghcr_repo(&owner, &repo));
    PersonalGhcrPush::Ready(build_worker::RegistryPushConfig {
        image_tag,
        server: "ghcr.io".to_string(),
        username: check.login.unwrap_or_else(|| "x-access-token".to_string()),
        password: token,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OffloadBuildRoute {
    PairedWorker,
    ConfiguredBackend { overflowed_from_workers: bool },
}

/// Decides whether an offloaded build should run on a paired Build Machine or
/// on the configured cloud/remote backend.
///
/// Paired Build Machines are favored whenever local Docker delivery is enabled
/// and at least one worker has a free build slot. When every paired worker slot
/// is saturated and a cloud/remote backend is ready, deploys automatically burst
/// to that backend instead of waiting in a queue.
fn select_offload_route(
    local_docker_delivery: bool,
    is_local_path_repo: bool,
    has_online_worker: bool,
    has_free_worker_slot: bool,
    fallback_backend_ready: bool,
) -> OffloadBuildRoute {
    if is_local_path_repo || !local_docker_delivery {
        return OffloadBuildRoute::ConfiguredBackend {
            overflowed_from_workers: false,
        };
    }
    if has_free_worker_slot {
        return OffloadBuildRoute::PairedWorker;
    }
    if has_online_worker {
        if fallback_backend_ready {
            return OffloadBuildRoute::ConfiguredBackend {
                overflowed_from_workers: true,
            };
        }
        return OffloadBuildRoute::PairedWorker;
    }
    OffloadBuildRoute::ConfiguredBackend {
        overflowed_from_workers: false,
    }
}

async fn is_configured_backend_ready(
    db: &PgPool,
    config: &HomebodyBuildsConfig,
    git_repo: &str,
) -> bool {
    match config.backend {
        BuildsBackend::GithubActions => {
            parse_github_owner_repo(git_repo).is_some()
                && source_picker::resolve_github_token(db).await.is_some()
        }
        BuildsBackend::AwsCodeBuild => config.is_aws_configured(),
        BuildsBackend::RemoteBuildkit => {
            !config.remote_builder_endpoint.trim().is_empty()
                && !config.remote_registry_prefix.trim().is_empty()
        }
    }
}

/// Executes a serverless / remote Docker build and returns the built container
/// image reference (`hb-remote/...:<tag>`, `ghcr.io/...:<tag>`, or
/// `<registry>/<slug>:<tag>`) ready for `DockerDriver` or Fleet to run.
async fn resolve_fleet_target_platform(db: &PgPool, service_id: PrimaryKey) -> String {
    let targets = crate::domain::fleet::ServiceFleetTarget::list_for_service(db, service_id)
        .await
        .unwrap_or_default();
    let nodes = crate::domain::fleet::FleetNode::list_all(db)
        .await
        .unwrap_or_default();
    for target in &targets {
        if let Some(node) = nodes
            .iter()
            .find(|n| n.id == target.fleet_node_id && n.is_online())
        {
            return match node.arch.trim().to_ascii_lowercase().as_str() {
                "aarch64" | "arm64" | "linux/arm64" => "linux/arm64".to_string(),
                _ => "linux/amd64".to_string(),
            };
        }
    }
    "linux/amd64".to_string()
}

pub async fn run_offloaded_build(
    db: &PgPool,
    config: &HomebodyBuildsConfig,
    service: &Service,
    spec: &DeploySpec,
    owner_user_id: PrimaryKey,
    log_tx: &Option<LogSender>,
) -> std::result::Result<OffloadBuildOutcome, String> {
    let mut full_logs = String::new();
    let mut emit = |line: &str| {
        full_logs.push_str(line);
        full_logs.push('\n');
        send_log(log_tx, line);
    };

    let local_docker_delivery =
        crate::infra::capabilities::current().local_docker_workloads_enabled();
    let platform = if local_docker_delivery {
        detect_target_platform().await
    } else {
        resolve_fleet_target_platform(db, service.id).await
    };
    let is_local_path_repo = spec.git_repo.starts_with('/');
    let (user_workers, workers, fallback_ready) = tokio::join!(
        build_worker::list_workers_for_user(db, owner_user_id),
        build_worker::list_workers(db),
        is_configured_backend_ready(db, config, &spec.git_repo),
    );

    // Priority 1: Project owner's personal BYO Build Machine ($0 cloud build fees).
    if !is_local_path_repo && user_workers.iter().any(|w| w.is_online) {
        if local_docker_delivery {
            emit(&format!(
                "[homebody:builds] using your personal Build Machine (target_platform={platform})"
            ));
            let image = build_worker::run_paired_worker_build_with_options(
                db,
                service,
                spec,
                &platform,
                build_worker::PairedBuildOptions {
                    owner_user_id: Some(owner_user_id),
                    registry_push: None,
                },
                &mut full_logs,
                log_tx,
            )
            .await?;
            return Ok(OffloadBuildOutcome {
                image,
                logs: full_logs,
                used_personal_builder: true,
            });
        } else {
            match resolve_personal_ghcr_push(db, owner_user_id, service, spec).await {
                PersonalGhcrPush::Ready(push_cfg) => {
                    emit(&format!(
                        "[homebody:builds] using your personal Build Machine (target_platform={platform}, $0 build fee)"
                    ));
                    let image = build_worker::run_paired_worker_build_with_options(
                        db,
                        service,
                        spec,
                        &platform,
                        build_worker::PairedBuildOptions {
                            owner_user_id: Some(owner_user_id),
                            registry_push: Some(push_cfg),
                        },
                        &mut full_logs,
                        log_tx,
                    )
                    .await?;
                    record_last_built_image(db, service.id, &image).await;
                    return Ok(OffloadBuildOutcome {
                        image,
                        logs: full_logs,
                        used_personal_builder: true,
                    });
                }
                PersonalGhcrPush::MissingWritePackagesScope => {
                    emit(
                        "[homebody:builds] personal Build Machine is online, but your GitHub token is missing the write:packages scope needed to push to GHCR. Reconnect GitHub in Settings -> Integrations to grant write:packages; falling back to platform build...",
                    );
                }
                PersonalGhcrPush::NotConfigured => {
                    emit(
                        "[homebody:builds] personal Build Machine is online, but pushing to GHCR on Homebody Cloud requires a GitHub repo + connected GitHub account (Settings -> Integrations); falling back to platform build...",
                    );
                }
            }
        }
    }

    // Priority 2: Platform / admin Build Machines (local tarball on self-hosted,
    // or direct ECR/registry push on Cloud Compute when a registry prefix is configured).
    let has_online_worker = workers.iter().any(|w| w.is_online);
    let has_free_worker_slot = workers
        .iter()
        .any(|w| w.is_online && w.active_builds < i64::from(w.max_concurrent_builds));
    let platform_registry_push =
        if !local_docker_delivery && !is_local_path_repo && has_online_worker {
            resolve_platform_registry_push(db, config, service).await
        } else {
            None
        };
    let can_use_platform_worker = local_docker_delivery || platform_registry_push.is_some();

    match select_offload_route(
        can_use_platform_worker,
        is_local_path_repo,
        has_online_worker,
        has_free_worker_slot,
        fallback_ready,
    ) {
        OffloadBuildRoute::PairedWorker => {
            emit(&format!(
                "[homebody:builds] using paired Build Machine (target_platform={platform})"
            ));
            let image = build_worker::run_paired_worker_build_with_options(
                db,
                service,
                spec,
                &platform,
                build_worker::PairedBuildOptions {
                    owner_user_id: None,
                    registry_push: platform_registry_push,
                },
                &mut full_logs,
                log_tx,
            )
            .await?;
            record_last_built_image(db, service.id, &image).await;
            return Ok(OffloadBuildOutcome {
                image,
                logs: full_logs,
                used_personal_builder: false,
            });
        }
        OffloadBuildRoute::ConfiguredBackend {
            overflowed_from_workers,
        } => {
            if overflowed_from_workers {
                emit(&format!(
                    "[homebody:builds] all paired Build Machine slots are busy; bursting build to {} (target_platform={platform})",
                    config.backend.label()
                ));
            } else {
                emit(&format!(
                    "[homebody:builds] serverless build enabled (backend={}, target_platform={platform})",
                    config.backend.as_str()
                ));
            }
        }
    }

    let image = match config.backend {
        BuildsBackend::GithubActions => {
            run_github_actions_build(db, service, spec, &platform, &mut full_logs, log_tx).await?
        }
        BuildsBackend::AwsCodeBuild => {
            run_aws_codebuild_build(db, config, service, spec, &platform, &mut full_logs, log_tx)
                .await?
        }
        BuildsBackend::RemoteBuildkit => {
            run_remote_buildkit_build(config, service, spec, &platform, &mut full_logs, log_tx)
                .await?
        }
    };

    record_last_built_image(db, service.id, &image).await;

    Ok(OffloadBuildOutcome {
        image,
        logs: full_logs,
        used_personal_builder: false,
    })
}

pub(crate) async fn load_last_built_image(db: &PgPool, service_id: PrimaryKey) -> Option<String> {
    sqlx::query_scalar!(
        "SELECT last_built_image FROM services WHERE id = $1",
        service_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty() && !s.starts_with("hb-remote/"))
}

async fn record_last_built_image(db: &PgPool, service_id: PrimaryKey, image: &str) {
    let clean = image.trim();
    if clean.is_empty() || clean.starts_with("hb-remote/") {
        return;
    }
    let _ = sqlx::query!(
        "UPDATE services SET last_built_image = $2 WHERE id = $1",
        service_id,
        clean,
    )
    .execute(db)
    .await;
}

/// Inline CodeBuild buildspec override that logs in to AWS ECR (or a custom
/// registry), shallow-clones the customer repo, auto-generates a fast
/// BuildKit-cached multi-stage Dockerfile for Rust (cargo-chef), Node/Bun/pnpm/
/// yarn/npm, Go, Python (uv), or Static sites when no Dockerfile is present,
/// and builds with `DOCKER_BUILDKIT=1`, `--cache-from` (previous image tag),
/// and `BUILDKIT_INLINE_CACHE=1` (works cleanly on immutable ECR repos!).
pub fn render_codebuild_buildspec() -> &'static str {
    r#"version: 0.2
env:
  variables:
    DOCKER_BUILDKIT: "1"
phases:
  pre_build:
    commands:
      - set -eu
      - REG_HOST="${HB_REGISTRY_PREFIX%%/*}"
      - |
        if echo "$REG_HOST" | grep -q '\.dkr\.ecr\..*\.amazonaws\.com$'; then
          aws ecr get-login-password --region "$HB_AWS_REGION" | docker login --username AWS --password-stdin "$REG_HOST"
        elif [ -n "${HB_REGISTRY_USER:-}" ] && [ -n "${HB_REGISTRY_TOKEN:-}" ]; then
          printf '%s' "$HB_REGISTRY_TOKEN" | docker login "$REG_HOST" --username "$HB_REGISTRY_USER" --password-stdin
        fi
      - rm -rf /tmp/hb-src
      - |
        if [ -n "${HB_GIT_TOKEN:-}" ] && echo "$HB_GIT_REPO" | grep -q '^https://'; then
          BASIC_AUTH="$(printf 'x-access-token:%s' "$HB_GIT_TOKEN" | base64 | tr -d '\n')"
          GIT_CONFIG_COUNT=1 \
          GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" \
          GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${BASIC_AUTH}" \
          git -c protocol.file.allow=never -c protocol.ext.allow=never -c http.followRedirects=false \
            clone --depth 1 --branch "$HB_GIT_BRANCH" --single-branch -- "$HB_GIT_REPO" /tmp/hb-src
          unset BASIC_AUTH HB_GIT_TOKEN
        else
          git -c protocol.file.allow=never -c protocol.ext.allow=never -c http.followRedirects=false \
            clone --depth 1 --branch "$HB_GIT_BRANCH" --single-branch -- "$HB_GIT_REPO" /tmp/hb-src
        fi
        rm -rf /tmp/hb-src/.git
      - cd /tmp/hb-src
      - |
        PORT_NUM="${HB_PORT:-8080}"
        if [ -f Dockerfile ] || [ -f dockerfile ] || [ -f Containerfile ]; then
          echo "[homebody:detect] using repository Dockerfile"
        elif [ -f Cargo.toml ]; then
          echo "[homebody:detect] auto-detected Rust (Cargo.toml): generating cargo-chef multi-stage Dockerfile"
          SQLX_LINE=""
          if [ -d .sqlx ]; then SQLX_LINE="ENV SQLX_OFFLINE=true"; fi
          cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
        WORKDIR /app
        FROM chef AS planner
        COPY . .
        RUN cargo chef prepare --recipe-path recipe.json
        FROM chef AS builder
        RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
        COPY --from=planner /app/recipe.json recipe.json
        RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git cargo chef cook --release --recipe-path recipe.json
        COPY . .
        ${SQLX_LINE}
        RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git cargo build --release && BIN=\$(find target/release -maxdepth 1 -type f -executable ! -name '*.d' ! -name '*.so' | head -n 1) && cp "\$BIN" /app/app-bin
        FROM debian:bookworm-slim
        WORKDIR /app
        RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
        COPY --from=builder /app/app-bin /app/app-bin
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["/app/app-bin"]
        EOF
        elif [ -f package.json ]; then
          if [ -f bun.lock ] || [ -f bun.lockb ]; then
            echo "[homebody:detect] auto-detected Bun: generating BuildKit-cached Dockerfile"
            cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM oven/bun:1-alpine
        WORKDIR /app
        COPY package.json bun.lock* ./
        RUN --mount=type=cache,target=/root/.bun/install/cache bun install --frozen-lockfile || bun install
        COPY . .
        RUN bun run build 2>/dev/null || true
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["bun", "run", "start"]
        EOF
          elif [ -f pnpm-lock.yaml ]; then
            echo "[homebody:detect] auto-detected Node.js (pnpm): generating BuildKit-cached Dockerfile"
            cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM node:22-alpine
        WORKDIR /app
        RUN corepack enable
        COPY package.json pnpm-lock.yaml ./
        RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
        COPY . .
        RUN pnpm run build --if-present
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["pnpm", "start"]
        EOF
          elif [ -f yarn.lock ]; then
            echo "[homebody:detect] auto-detected Node.js (yarn): generating BuildKit-cached Dockerfile"
            cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM node:22-alpine
        WORKDIR /app
        RUN corepack enable
        COPY package.json yarn.lock ./
        RUN --mount=type=cache,target=/usr/local/share/.cache/yarn yarn install --frozen-lockfile || yarn install
        COPY . .
        RUN yarn build 2>/dev/null || true
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["yarn", "start"]
        EOF
          else
            echo "[homebody:detect] auto-detected Node.js (npm): generating BuildKit-cached Dockerfile"
            cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM node:22-alpine
        WORKDIR /app
        COPY package*.json ./
        RUN --mount=type=cache,target=/root/.npm npm ci 2>/dev/null || npm install
        COPY . .
        RUN npm run build --if-present
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["npm", "start"]
        EOF
          fi
        elif [ -f go.mod ]; then
          echo "[homebody:detect] auto-detected Go (go.mod): generating multi-stage cached Dockerfile"
          cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM golang:1.24-alpine AS builder
        WORKDIR /app
        COPY go.* ./
        RUN --mount=type=cache,target=/go/pkg/mod go mod download
        COPY . .
        RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=0 go build -o /app/server ./...
        FROM alpine:3.21
        WORKDIR /app
        RUN apk add --no-cache ca-certificates
        COPY --from=builder /app/server /app/server
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["/app/server"]
        EOF
        elif [ -f pyproject.toml ] || [ -f requirements.txt ]; then
          echo "[homebody:detect] auto-detected Python: generating uv cached Dockerfile"
          cat > Dockerfile <<EOF
        # syntax=docker/dockerfile:1
        FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
        WORKDIR /app
        ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
        COPY pyproject.toml* uv.lock* requirements.txt* ./
        RUN --mount=type=cache,target=/root/.cache/uv if [ -f uv.lock ]; then uv sync --frozen --no-dev; elif [ -f requirements.txt ]; then uv pip install --system -r requirements.txt; elif [ -f pyproject.toml ]; then uv pip install --system .; fi
        COPY . .
        ENV PATH="/app/.venv/bin:\$PATH"
        ENV PORT=${PORT_NUM}
        EXPOSE ${PORT_NUM}
        CMD ["sh", "-c", "if [ -f app.py ]; then python app.py; elif [ -f main.py ]; then python main.py; else python -m http.server \$PORT; fi"]
        EOF
        elif [ -f index.html ]; then
          echo "[homebody:detect] auto-detected Static site (index.html)"
          printf 'FROM nginx:alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 80\n' > Dockerfile
        elif [ -f dist/index.html ]; then
          echo "[homebody:detect] auto-detected Static site (dist/index.html)"
          printf 'FROM nginx:alpine\nCOPY dist /usr/share/nginx/html\nEXPOSE 80\n' > Dockerfile
        elif [ -f public/index.html ]; then
          echo "[homebody:detect] auto-detected Static site (public/index.html)"
          printf 'FROM nginx:alpine\nCOPY public /usr/share/nginx/html\nEXPOSE 80\n' > Dockerfile
        else
          echo "No Dockerfile found and project language could not be auto-detected." >&2
          exit 1
        fi
  build:
    commands:
      - set -eu
      - cd /tmp/hb-src
      - export DOCKER_BUILDKIT=1
      - |
        DF="Dockerfile"
        if [ ! -f "$DF" ] && [ -f dockerfile ]; then DF="dockerfile"; fi
        if [ ! -f "$DF" ] && [ -f Containerfile ]; then DF="Containerfile"; fi
        if [ -n "${HB_CACHE_FROM:-}" ]; then
          echo "[homebody:builds] warming BuildKit layer cache from $HB_CACHE_FROM"
          docker build --platform "$HB_TARGET_PLATFORM" --build-arg BUILDKIT_INLINE_CACHE=1 --cache-from "$HB_CACHE_FROM" -f "$DF" -t "$HB_FULL_IMAGE" .
        else
          docker build --platform "$HB_TARGET_PLATFORM" --build-arg BUILDKIT_INLINE_CACHE=1 -f "$DF" -t "$HB_FULL_IMAGE" .
        fi
  post_build:
    commands:
      - set -eu
      - docker push "$HB_FULL_IMAGE"
"#
}

fn aws_hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

fn aws_hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct AwsSigV4Headers {
    amz_date: String,
    payload_hash: String,
    authorization: String,
}

fn sign_aws_codebuild_v4(
    region: &str,
    host: &str,
    amz_target: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    now: DateTime<Utc>,
) -> AwsSigV4Headers {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = aws_hex_sha256(body);
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target";
    let canonical_headers = format!(
        "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n"
    );
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date_stamp}/{region}/codebuild/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        aws_hex_sha256(canonical_request.as_bytes())
    );

    let k_date = aws_hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = aws_hmac_sha256(&k_date, region.as_bytes());
    let k_service = aws_hmac_sha256(&k_region, b"codebuild");
    let k_signing = aws_hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&aws_hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    AwsSigV4Headers {
        amz_date,
        payload_hash,
        authorization,
    }
}

async fn aws_codebuild_rpc(
    client: &Client,
    config: &HomebodyBuildsConfig,
    action: &str,
    payload: &Value,
) -> std::result::Result<Value, String> {
    validate_aws_region(&config.aws_region).map_err(|e| e.to_string())?;
    let host = format!("codebuild.{}.amazonaws.com", config.aws_region.trim());
    let url = format!("https://{host}/");
    let target = format!("CodeBuild_20161006.{action}");
    let body = serde_json::to_vec(payload).map_err(|e| format!("serialize error: {e}"))?;
    let sig = sign_aws_codebuild_v4(
        config.aws_region.trim(),
        &host,
        &target,
        &body,
        config.aws_access_key_id.trim(),
        config.aws_secret_access_key.trim(),
        Utc::now(),
    );

    let resp = client
        .post(&url)
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("Host", &host)
        .header("X-Amz-Date", &sig.amz_date)
        .header("X-Amz-Content-Sha256", &sig.payload_hash)
        .header("X-Amz-Target", &target)
        .header("Authorization", &sig.authorization)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Build service request failed: {}", e.without_url()))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let msg = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("Message"))
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(format!("Build service error: {msg}"));
    }
    serde_json::from_str::<Value>(&text).map_err(|e| format!("Invalid build service response: {e}"))
}

/// Verifies AWS credentials, region, and that the configured CodeBuild project
/// exists and has privileged Docker build mode enabled.
pub async fn test_aws_codebuild_connection(db: &PgPool) -> Result<String> {
    let config = load_config(db).await?;
    if !config.is_aws_configured() {
        return Err(AppError::BadRequest(
            "Save your AWS region, CodeBuild project name, ECR/registry prefix, and AWS credentials first."
                .into(),
        ));
    }
    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client error: {e}")))?;

    let res = aws_codebuild_rpc(
        &client,
        &config,
        "BatchGetProjects",
        &json!({ "names": [config.aws_codebuild_project] }),
    )
    .await
    .map_err(AppError::BadRequest)?;

    let projects = res
        .get("projects")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    let Some(proj) = projects.first() else {
        return Err(AppError::BadRequest(format!(
            "CodeBuild project '{}' was not found in region '{}'.",
            config.aws_codebuild_project, config.aws_region
        )));
    };
    let privileged = proj
        .pointer("/environment/privilegedMode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let compute = proj
        .pointer("/environment/computeType")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    if !privileged {
        return Err(AppError::BadRequest(format!(
            "Connected to '{}', but Privileged Mode is disabled in CodeBuild (required for docker build).",
            config.aws_codebuild_project
        )));
    }
    Ok(format!(
        "Connected to AWS CodeBuild '{}' in {} ({compute}, Docker privileged mode enabled).",
        config.aws_codebuild_project, config.aws_region
    ))
}

async fn run_aws_codebuild_build(
    db: &PgPool,
    config: &HomebodyBuildsConfig,
    service: &Service,
    spec: &DeploySpec,
    platform: &str,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<String, String> {
    let mut emit = |line: &str| {
        full_logs.push_str(line);
        full_logs.push('\n');
        send_log(log_tx, line);
    };

    if !config.is_aws_configured() {
        let msg = "Remote builder is not fully configured yet.".to_string();
        emit(&format!("[homebody:builds] {msg}"));
        return Err(msg);
    }
    let repo_url = spec.git_repo.trim();
    if !repo_url.starts_with("https://") {
        let msg = "Remote builds require an HTTPS Git repository URL.".to_string();
        emit(&format!("[homebody:builds] {msg}"));
        return Err(msg);
    }
    let branch = if spec.git_branch.trim().is_empty() {
        "main"
    } else {
        spec.git_branch.trim()
    };
    if let Err(err) = crate::infra::docker::validate_git_source(repo_url, branch) {
        emit(&format!("[homebody:builds] {err}"));
        return Err(err);
    }

    let tag = format!("hb-{}", Utc::now().format("%Y%m%d%H%M%S"));
    let prefix = config.remote_registry_prefix.trim().trim_end_matches('/');
    let scoped_slug = if is_aws_ecr_repo_uri(prefix) {
        format!("{}-s{}", service.slug.as_str(), service.id)
    } else {
        service.slug.to_string()
    };
    let full_image = build_target_image_ref(prefix, &scoped_slug, &tag);

    let prev_image = load_last_built_image(db, service.id).await;
    let mut env_overrides = vec![
        json!({ "name": "HB_GIT_REPO", "value": repo_url, "type": "PLAINTEXT" }),
        json!({ "name": "HB_GIT_BRANCH", "value": branch, "type": "PLAINTEXT" }),
        json!({ "name": "HB_FULL_IMAGE", "value": full_image, "type": "PLAINTEXT" }),
        json!({ "name": "HB_REGISTRY_PREFIX", "value": prefix, "type": "PLAINTEXT" }),
        json!({ "name": "HB_TARGET_PLATFORM", "value": platform, "type": "PLAINTEXT" }),
        json!({ "name": "HB_AWS_REGION", "value": config.aws_region.trim(), "type": "PLAINTEXT" }),
        json!({ "name": "HB_PORT", "value": service.internal_port.to_string(), "type": "PLAINTEXT" }),
    ];
    if let Some(cache_ref) = prev_image {
        env_overrides.push(json!({
            "name": "HB_CACHE_FROM",
            "value": cache_ref,
            "type": "PLAINTEXT"
        }));
    }
    if !config.registry_username.trim().is_empty() && !config.registry_token.trim().is_empty() {
        env_overrides.push(json!({
            "name": "HB_REGISTRY_USER",
            "value": config.registry_username.trim(),
            "type": "PLAINTEXT"
        }));
        env_overrides.push(json!({
            "name": "HB_REGISTRY_TOKEN",
            "value": config.registry_token.trim(),
            "type": "PLAINTEXT"
        }));
    }
    let allow_host_gh = !crate::infra::capabilities::current().cloud_compute_enabled;
    let tenant_gh_token = spec
        .git_auth_token
        .as_deref()
        .or_else(|| spec.env_vars.get("GITHUB_TOKEN").map(String::as_str))
        .or_else(|| spec.env_vars.get("GH_TOKEN").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if repo_url.starts_with("https://github.com/") {
        let resolved_gh = if let Some(tok) = tenant_gh_token {
            Some(tok)
        } else if allow_host_gh {
            source_picker::resolve_github_token(db).await
        } else {
            None
        };
        if let Some(gh_token) = resolved_gh {
            env_overrides.push(json!({
                "name": "HB_GIT_TOKEN",
                "value": gh_token,
                "type": "PLAINTEXT"
            }));
        }
    }

    let client = crate::infra::plugins::hooks::trusted_http_client();

    let effective_compute = AwsBuildComputeType::resolve_effective(
        &service.build_compute_type,
        &config.aws_compute_type,
    );
    emit(&format!(
        "[homebody:builds] starting remote build runner (runner={})...",
        effective_compute.short_label()
    ));

    let mut start_payload = json!({
        "projectName": config.aws_codebuild_project,
        "buildspecOverride": render_codebuild_buildspec(),
        "environmentVariablesOverride": env_overrides,
    });
    if !effective_compute.as_str().is_empty() {
        start_payload["computeTypeOverride"] = json!(effective_compute.as_str());
    }

    let started = aws_codebuild_rpc(client, config, "StartBuild", &start_payload).await?;

    let build_id = started
        .pointer("/build/id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Remote build runner did not return a build ID.".to_string())?
        .to_string();
    emit("[homebody:builds] build queued...");

    let deadline = std::time::Instant::now() + BUILD_MAX_WAIT;
    let mut last_phase = String::new();
    let mut consecutive_poll_errors: u32 = 0;
    loop {
        if std::time::Instant::now() > deadline {
            let msg = "Remote build timed out waiting for completion.".to_string();
            emit(&format!("[homebody:builds] {msg}"));
            return Err(msg);
        }
        tokio::time::sleep(BUILD_POLL_INTERVAL).await;

        let poll = match aws_codebuild_rpc(
            client,
            config,
            "BatchGetBuilds",
            &json!({ "ids": [&build_id] }),
        )
        .await
        {
            Ok(val) => {
                consecutive_poll_errors = 0;
                val
            }
            Err(err) => {
                consecutive_poll_errors += 1;
                if consecutive_poll_errors >= 5 {
                    return Err(err);
                }
                continue;
            }
        };
        let Some(build) = poll
            .get("builds")
            .and_then(|b| b.as_array())
            .and_then(|arr| arr.first())
        else {
            continue;
        };
        let phase = build
            .get("currentPhase")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let status = build
            .get("buildStatus")
            .and_then(|v| v.as_str())
            .unwrap_or("IN_PROGRESS");

        if phase != last_phase {
            last_phase = phase.to_string();
            emit(&format!("[homebody:builds] build phase: {phase}"));
        }

        match status {
            "IN_PROGRESS" => continue,
            "SUCCEEDED" => {
                emit("[homebody:builds] ✓ built image pushed");
                return Ok(full_image);
            }
            other => {
                let reason = build
                    .get("phases")
                    .and_then(|p| p.as_array())
                    .and_then(|phases| {
                        phases.iter().rev().find_map(|ph| {
                            ph.get("contexts")
                                .and_then(|c| c.as_array())
                                .and_then(|arr| arr.first())
                                .and_then(|ctx| ctx.get("message"))
                                .and_then(|m| m.as_str())
                        })
                    })
                    .unwrap_or("build runner returned an error");
                let msg = format!("Remote build finished with status {other}: {reason}");
                emit(&format!("[homebody:builds] {msg}"));
                return Err(msg);
            }
        }
    }
}

async fn run_github_actions_build(
    db: &PgPool,
    service: &Service,
    spec: &DeploySpec,
    platform: &str,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<String, String> {
    let log = |buf: &mut String, msg: &str| {
        buf.push_str(msg);
        buf.push('\n');
        send_log(log_tx, msg);
    };

    let Some((owner, repo)) = parse_github_owner_repo(&spec.git_repo) else {
        let msg = "Homebody Builds (GitHub Actions) requires a GitHub repository URL. Switch backend to Remote BuildKit on /node for local folders.".to_string();
        log(full_logs, &format!("[homebody:builds] {msg}"));
        return Err(msg);
    };

    let branch = if spec.git_branch.trim().is_empty() {
        "main"
    } else {
        spec.git_branch.trim()
    };
    crate::infra::docker::validate_git_source(spec.git_repo.trim(), branch)?;

    let allow_host_gh = !crate::infra::capabilities::current().cloud_compute_enabled;
    let mut token = spec
        .env_vars
        .get("GITHUB_TOKEN")
        .or_else(|| spec.env_vars.get("GH_TOKEN"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if token.is_none() && allow_host_gh {
        token = source_picker::cached_github_token();
        if token.is_none() {
            token = source_picker::resolve_github_token(db).await;
        }
    }
    let token = token.ok_or_else(|| {
        let msg = if allow_host_gh {
            "Not signed in to GitHub: sign in on /node -> Homebody Builds or set GITHUB_TOKEN."
        } else {
            "Private GitHub builds require a GITHUB_TOKEN environment variable on this service."
        }
        .to_string();
        log(full_logs, &format!("[homebody:builds] {msg}"));
        msg
    })?;

    let client = crate::infra::plugins::hooks::trusted_http_client();

    // Step 1: Ensure `.github/workflows/homebody-build.yml` exists in the repo.
    let installed_fresh = ensure_github_workflow(
        client, &token, &owner, &repo, branch, platform, full_logs, log_tx,
    )
    .await?;

    // Step 2: Dispatch the workflow with a unique tag for this deploy.
    let image_tag = format!("hb-{}", Utc::now().timestamp());
    let ghcr_repo = expected_ghcr_repo(&owner, &repo);
    let expected_image = format!("{ghcr_repo}:{image_tag}");
    let dispatch_started = Utc::now() - chrono::Duration::seconds(5);

    log(
        full_logs,
        &format!(
            "[homebody:builds] dispatching serverless runner for {owner}/{repo}@{branch} ({platform})..."
        ),
    );

    let dispatch_url = format!(
        "https://api.github.com/repos/{owner}/{repo}/actions/workflows/{WORKFLOW_FILE_NAME}/dispatches"
    );
    let max_attempts = if installed_fresh { 5 } else { 2 };
    let mut dispatched = false;
    let mut last_dispatch_err = String::new();
    for attempt in 1..=max_attempts {
        if installed_fresh && attempt == 1 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let resp = client
            .post(&dispatch_url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .json(&json!({
                "ref": branch,
                "inputs": {
                    "image_tag": image_tag,
                    "platform": platform,
                }
            }))
            .send()
            .await
            .map_err(|e| format!("GitHub workflow dispatch request failed: {e}"))?;

        if resp.status().is_success() {
            dispatched = true;
            break;
        }

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        last_dispatch_err = format!(
            "HTTP {}: {}",
            status.as_u16(),
            extract_github_error_message(&body)
        );
        if (status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::UNPROCESSABLE_ENTITY)
            && attempt < max_attempts
        {
            log(
                full_logs,
                &format!(
                    "[homebody:builds] waiting for GitHub to index new workflow (attempt {attempt}/{max_attempts})..."
                ),
            );
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        break;
    }

    if !dispatched {
        let msg = format!("Failed to dispatch GitHub Actions build: {last_dispatch_err}");
        log(full_logs, &format!("[homebody:builds] {msg}"));
        return Err(msg);
    }

    // Step 3: Discover the triggered workflow run ID.
    let runs_url = format!(
        "https://api.github.com/repos/{owner}/{repo}/actions/workflows/{WORKFLOW_FILE_NAME}/runs?event=workflow_dispatch&branch={branch}&per_page=6"
    );
    let mut run_id: Option<u64> = None;
    let mut run_html_url = String::new();
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if let Ok(resp) = client
            .get(&runs_url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && let Some(runs) = val.get("workflow_runs").and_then(|v| v.as_array())
        {
            for r in runs {
                let created = r
                    .get("created_at")
                    .and_then(|v| v.as_str())
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                if let Some(created_at) = created
                    && created_at >= dispatch_started
                    && let Some(id) = r.get("id").and_then(|v| v.as_u64())
                {
                    run_id = Some(id);
                    run_html_url = r
                        .get("html_url")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    break;
                }
            }
        }
        if run_id.is_some() {
            break;
        }
    }

    let Some(run_id) = run_id else {
        let msg = "Dispatched GitHub Actions build, but could not locate the workflow run within 45s. Check the repo's Actions tab to ensure Actions are enabled.".to_string();
        log(full_logs, &format!("[homebody:builds] {msg}"));
        return Err(msg);
    };

    log(
        full_logs,
        &format!(
            "[homebody:builds] serverless run #{run_id} started: {}",
            if run_html_url.is_empty() {
                format!("https://github.com/{owner}/{repo}/actions/runs/{run_id}")
            } else {
                run_html_url.clone()
            }
        ),
    );

    // Step 4: Poll run & step transitions until completion, streaming progress live.
    let run_url = format!("https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}");
    let jobs_url = format!("{run_url}/jobs");
    let deadline = tokio::time::Instant::now() + BUILD_MAX_WAIT;
    let mut step_states: HashMap<String, String> = HashMap::new();
    let mut last_run_status = String::new();

    loop {
        if tokio::time::Instant::now() >= deadline {
            let msg = format!(
                "Serverless build timed out after 25m (run #{run_id}). Inspect logs at {run_html_url}"
            );
            log(full_logs, &format!("[homebody:builds] {msg}"));
            return Err(msg);
        }

        // Stream individual step progress from jobs endpoint.
        if let Ok(resp) = client
            .get(&jobs_url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && let Some(jobs) = val.get("jobs").and_then(|v| v.as_array())
        {
            for job in jobs {
                if let Some(steps) = job.get("steps").and_then(|v| v.as_array()) {
                    for step in steps {
                        let name = step.get("name").and_then(|v| v.as_str()).unwrap_or("step");
                        let status = step
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("queued");
                        let conclusion = step
                            .get("conclusion")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let state_key = format!("{status}:{conclusion}");
                        let prev = step_states.get(name).map(String::as_str).unwrap_or("");
                        if prev != state_key {
                            if status == "in_progress" {
                                log(full_logs, &format!("[serverless] ▶ {name}"));
                            } else if status == "completed" {
                                let icon = match conclusion {
                                    "success" => "✓",
                                    "skipped" => "·",
                                    _ => "✕",
                                };
                                log(
                                    full_logs,
                                    &format!("[serverless] {icon} {name} ({conclusion})"),
                                );
                            }
                            step_states.insert(name.to_string(), state_key);
                        }
                    }
                }
            }
        }

        if let Ok(resp) = client
            .get(&run_url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            let status = val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("queued");
            let conclusion = val.get("conclusion").and_then(|v| v.as_str()).unwrap_or("");

            if status != last_run_status {
                if status == "queued" {
                    log(
                        full_logs,
                        "[homebody:builds] waiting for GitHub serverless runner...",
                    );
                }
                last_run_status = status.to_string();
            }

            if status == "completed" {
                if conclusion == "success" {
                    log(
                        full_logs,
                        &format!(
                            "[homebody:builds] ✓ built image pushed for '{}'",
                            service.slug
                        ),
                    );
                    return Ok(expected_image);
                } else {
                    let msg = format!(
                        "Serverless build {conclusion} on GitHub Actions (inspect run: {run_html_url})"
                    );
                    log(full_logs, &format!("[homebody:builds] {msg}"));
                    return Err(msg);
                }
            }
        }

        tokio::time::sleep(BUILD_POLL_INTERVAL).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn ensure_github_workflow(
    client: &Client,
    token: &str,
    owner: &str,
    repo: &str,
    branch: &str,
    platform: &str,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<bool, String> {
    let contents_url =
        format!("https://api.github.com/repos/{owner}/{repo}/contents/{WORKFLOW_PATH}");
    let check_url = format!("{contents_url}?ref={branch}");

    let check = client
        .get(&check_url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Could not check GitHub workflow file: {e}"))?;

    if check.status().is_success() {
        return Ok(false);
    }
    if check.status() != reqwest::StatusCode::NOT_FOUND {
        let status = check.status().as_u16();
        let body = check.text().await.unwrap_or_default();
        return Err(format!(
            "Could not inspect {owner}/{repo} workflow (HTTP {status}): {}",
            extract_github_error_message(&body)
        ));
    }

    let msg = format!(
        "[homebody:builds] installing {WORKFLOW_PATH} in {owner}/{repo}@{branch} (one-time setup)..."
    );
    full_logs.push_str(&msg);
    full_logs.push('\n');
    send_log(log_tx, &msg);

    let yaml = render_github_workflow(owner, repo, branch, platform);
    let put_resp = client
        .put(&contents_url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .json(&json!({
            "message": "ci: add Homebody Builds serverless Docker workflow",
            "content": BASE64.encode(yaml.as_bytes()),
            "branch": branch,
        }))
        .send()
        .await
        .map_err(|e| format!("Failed to create workflow file on GitHub: {e}"))?;

    if !put_resp.status().is_success() {
        let status = put_resp.status().as_u16();
        let body = put_resp.text().await.unwrap_or_default();
        let detail = extract_github_error_message(&body);
        let hint = if detail.to_ascii_lowercase().contains("workflow")
            || status == 403
            || status == 404
        {
            " Your GitHub login needs the 'workflow' permission — go to /node → Homebody Builds and click 'Grant Workflow Scope' (1 click), then retry."
        } else {
            ""
        };
        let err = format!(
            "Could not install {WORKFLOW_PATH} in {owner}/{repo} (HTTP {status}: {detail}).{hint}"
        );
        full_logs.push_str(&format!("[homebody:builds] {err}\n"));
        send_log(log_tx, &format!("[homebody:builds] {err}"));
        return Err(err);
    }

    let ok_msg =
        format!("[homebody:builds] ✓ installed {WORKFLOW_PATH} in {owner}/{repo}@{branch}");
    full_logs.push_str(&ok_msg);
    full_logs.push('\n');
    send_log(log_tx, &ok_msg);
    Ok(true)
}

async fn run_remote_buildkit_build(
    config: &HomebodyBuildsConfig,
    service: &Service,
    spec: &DeploySpec,
    platform: &str,
    full_logs: &mut String,
    log_tx: &Option<LogSender>,
) -> std::result::Result<String, String> {
    let endpoint = config.remote_builder_endpoint.trim();
    let registry_prefix = config.remote_registry_prefix.trim().trim_end_matches('/');
    if endpoint.is_empty() || registry_prefix.is_empty() {
        return Err(
            "Remote BuildKit is selected, but builder endpoint or registry prefix is empty. Configure them on /node → Homebody Builds."
                .to_string(),
        );
    }

    let tag = format!("hb-{}", Utc::now().timestamp());
    let image = format!("{registry_prefix}/{}:{tag}", service.slug);
    let latest = format!("{registry_prefix}/{}:latest", service.slug);
    let branch = if spec.git_branch.trim().is_empty() {
        "main"
    } else {
        spec.git_branch.trim()
    };
    crate::infra::docker::validate_git_source(spec.git_repo.trim(), branch)?;

    // Determine build context: either local folder or remote git URL.
    // If the git URL embeds credentials, strip them from the argv context and
    // pass the secret via BuildKit's `--secret id=GIT_AUTH_TOKEN` env mechanism
    // so credentials never appear in `/proc/<pid>/cmdline` or build logs.
    let mut git_auth_secret: Option<String> = None;
    let context = if spec.git_repo.starts_with('/') && Path::new(&spec.git_repo).is_dir() {
        spec.git_repo.clone()
    } else if let Ok(mut parsed) = url::Url::parse(spec.git_repo.trim()) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let token = parsed
                .password()
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| parsed.username())
                .to_string();
            if !token.is_empty() {
                git_auth_secret = Some(token);
            }
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        format!("{parsed}#{branch}")
    } else {
        format!("{}#{branch}", spec.git_repo.trim())
    };

    // Optional registry login on the remote builder before pushing.
    if !config.registry_username.is_empty() && !config.registry_token.is_empty() {
        let registry_host = registry_prefix.split('/').next().unwrap_or(registry_prefix);
        let mut login = Command::new("docker");
        login
            .env("DOCKER_HOST", endpoint)
            .args([
                "login",
                registry_host,
                "-u",
                config.registry_username.trim(),
                "--password-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Ok(mut child) = login.spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(config.registry_token.as_bytes()).await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        }
    }

    let start_line =
        format!("[homebody:builds] building on remote Docker/BuildKit ({platform})...");
    full_logs.push_str(&start_line);
    full_logs.push('\n');
    send_log(log_tx, &start_line);

    let mut cmd = Command::new("docker");
    cmd.env("DOCKER_HOST", endpoint).args([
        "buildx",
        "build",
        "--platform",
        platform,
        "--push",
        "-t",
        &image,
        "-t",
        &latest,
        "--progress=plain",
    ]);
    if let Some(ref secret) = git_auth_secret {
        cmd.args(["--secret", "id=GIT_AUTH_TOKEN,env=HB_GIT_AUTH_TOKEN"])
            .env("HB_GIT_AUTH_TOKEN", secret);
    }
    cmd.arg("--")
        .arg(&context)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch remote docker buildx: {e}"))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    if let Some(out) = stdout {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let _ = tx.send(line);
            }
        });
    }
    if let Some(err) = stderr {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let _ = tx.send(line);
            }
        });
    }
    drop(line_tx);

    let status = tokio::time::timeout(Duration::from_secs(1200), async {
        while let Some(line) = line_rx.recv().await {
            let safe_line = crate::infra::docker::scrub_git_output(&line);
            if full_logs.len() < 256 * 1024 {
                full_logs.push_str(&safe_line);
                full_logs.push('\n');
            }
            send_log(log_tx, &safe_line);
        }
        child.wait().await
    })
    .await
    .map_err(|_| "Remote BuildKit build timed out after 20 minutes".to_string())?
    .map_err(|e| format!("Remote builder process failed: {e}"))?;

    if !status.success() {
        return Err("Remote BuildKit build failed (see build logs)".to_string());
    }

    let done = "[homebody:builds] ✓ built image pushed".to_string();
    full_logs.push_str(&done);
    full_logs.push('\n');
    send_log(log_tx, &done);
    Ok(image)
}

fn extract_github_error_message(body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body)
        && let Some(msg) = val.get("message").and_then(|v| v.as_str())
        && !msg.trim().is_empty()
    {
        return msg.trim().to_string();
    }
    let clean = body.trim();
    if clean.chars().count() > 200 {
        let truncated: String = clean.chars().take(200).collect();
        format!("{truncated}...")
    } else if clean.is_empty() {
        "unexpected GitHub API response".to_string()
    } else {
        clean.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_owner_and_repo_variants() {
        assert_eq!(
            parse_github_owner_repo("https://github.com/bytebury/bibby"),
            Some(("bytebury".to_string(), "bibby".to_string()))
        );
        assert_eq!(
            parse_github_owner_repo("https://github.com/Bytebury/Homebody.git/"),
            Some(("Bytebury".to_string(), "Homebody".to_string()))
        );
        assert_eq!(
            parse_github_owner_repo("git@github.com:bytebury/bibby.git"),
            Some(("bytebury".to_string(), "bibby".to_string()))
        );
        assert_eq!(
            parse_github_owner_repo("https://ghp_secret@github.com/bytebury/bibby.git"),
            Some(("bytebury".to_string(), "bibby".to_string()))
        );
        assert_eq!(parse_github_owner_repo("/home/user/local-app"), None);
        assert_eq!(parse_github_owner_repo("https://gitlab.com/org/repo"), None);
    }

    #[test]
    fn normalizes_docker_platform_architectures() {
        assert_eq!(normalize_platform_arch("x86_64"), Some("linux/amd64"));
        assert_eq!(normalize_platform_arch("amd64"), Some("linux/amd64"));
        assert_eq!(normalize_platform_arch("aarch64"), Some("linux/arm64"));
        assert_eq!(normalize_platform_arch("arm64"), Some("linux/arm64"));
        assert_eq!(normalize_platform_arch("unknown"), None);
    }

    #[test]
    fn renders_valid_github_workflow_yaml() {
        let yaml = render_github_workflow("Bytebury", "Bibby", "main", "linux/amd64");
        assert!(yaml.contains("name: Homebody Builds"));
        assert!(yaml.contains("ghcr.io/bytebury/bibby:latest"));
        assert!(yaml.contains("default: \"linux/amd64\""));
        assert!(yaml.contains("cache-from: type=gha"));
        assert!(yaml.contains("X-Homebody-Builds-Signature"));
    }

    #[test]
    fn validates_remote_builder_endpoints_and_registry_prefixes() {
        assert!(validate_remote_builder_endpoint("ssh://builder@10.0.0.5").is_ok());
        assert!(validate_remote_builder_endpoint("tcp://buildkit.internal:2375").is_ok());
        assert!(validate_remote_builder_endpoint("ftp://bad").is_err());
        assert!(validate_remote_builder_endpoint("ssh://host;rm -rf /").is_err());

        assert!(validate_registry_prefix("ghcr.io/bytebury").is_ok());
        assert!(validate_registry_prefix("registry.internal:5000/apps").is_ok());
        assert!(validate_registry_prefix("dockerhub").is_err());
        assert!(validate_registry_prefix("-flag/evil").is_err());
    }

    #[test]
    fn validates_aws_codebuild_settings_and_sigv4_headers() {
        assert!(validate_aws_region("us-east-1").is_ok());
        assert!(validate_aws_region("eu-central-1").is_ok());
        assert!(validate_aws_region("us_east_1").is_err());
        assert!(validate_aws_region("us-east-1.evil.com").is_err());

        assert!(validate_aws_codebuild_project("homebody-cloud-builder").is_ok());
        assert!(validate_aws_codebuild_project("bad project;id").is_err());

        let fixed = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 30, 4, 0, 0).unwrap();
        let sig = sign_aws_codebuild_v4(
            "us-east-1",
            "codebuild.us-east-1.amazonaws.com",
            "CodeBuild_20161006.StartBuild",
            br#"{"projectName":"homebody-builder"}"#,
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            fixed,
        );
        assert_eq!(sig.amz_date, "20261230T040000Z");
        assert_eq!(sig.payload_hash.len(), 64);
        assert!(sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261230/us-east-1/codebuild/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target, Signature="
        ));

        let spec = render_codebuild_buildspec();
        assert!(spec.contains("aws ecr get-login-password"));
        assert!(spec.contains("DOCKER_BUILDKIT: \"1\""));
        assert!(spec.contains("BUILDKIT_INLINE_CACHE=1"));
        assert!(spec.contains("--cache-from \"$HB_CACHE_FROM\""));
        assert!(spec.contains("cargo-chef"));
        assert!(spec.contains("ghcr.io/astral-sh/uv"));
        assert!(spec.contains("pnpm-lock.yaml"));
        assert!(spec.contains("go mod download"));
        assert!(spec.contains("docker push \"$HB_FULL_IMAGE\""));

        // Single immutable ECR repo uses unique <slug>-<tag> tags; GHCR uses <prefix>/<slug>:<tag>
        assert_eq!(
            build_target_image_ref(
                "978355607776.dkr.ecr.us-east-2.amazonaws.com/homebody/release",
                "api",
                "hb-20261230"
            ),
            "978355607776.dkr.ecr.us-east-2.amazonaws.com/homebody/release:api-hb-20261230"
        );
        assert_eq!(
            build_target_image_ref("ghcr.io/bytebury", "api", "hb-20261230"),
            "ghcr.io/bytebury/api:hb-20261230"
        );

        assert_eq!(
            AwsBuildComputeType::parse("BUILD_GENERAL1_MEDIUM").unwrap(),
            AwsBuildComputeType::Medium
        );
        assert!(AwsBuildComputeType::parse("BUILD_EVIL").is_err());
        assert_eq!(
            AwsBuildComputeType::resolve_effective("", "BUILD_GENERAL1_LARGE"),
            AwsBuildComputeType::Large
        );
        assert_eq!(
            AwsBuildComputeType::resolve_effective("BUILD_GENERAL1_SMALL", "BUILD_GENERAL1_LARGE"),
            AwsBuildComputeType::Small
        );

        // Paired Build Machines are favored when free slots exist; overflow to
        // cloud backend when all slots are saturated and fallback is ready.
        assert_eq!(
            select_offload_route(true, false, true, true, true),
            OffloadBuildRoute::PairedWorker
        );
        assert_eq!(
            select_offload_route(true, false, true, false, true),
            OffloadBuildRoute::ConfiguredBackend {
                overflowed_from_workers: true
            }
        );
        assert_eq!(
            select_offload_route(true, false, true, false, false),
            OffloadBuildRoute::PairedWorker
        );
        // Cloud Compute control plane (remote Fleet nodes) must push to a registry.
        assert_eq!(
            select_offload_route(false, false, true, true, true),
            OffloadBuildRoute::ConfiguredBackend {
                overflowed_from_workers: false
            }
        );
    }
}
