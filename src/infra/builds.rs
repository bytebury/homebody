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
    RemoteBuildkit,
}

impl BuildsBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GithubActions => "github_actions",
            Self::RemoteBuildkit => "remote_buildkit",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "remote_buildkit" => Self::RemoteBuildkit,
            _ => Self::GithubActions,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::GithubActions => "GitHub Actions Serverless",
            Self::RemoteBuildkit => "Remote BuildKit / Docker Host",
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
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for HomebodyBuildsConfig {
    fn default() -> Self {
        Self {
            backend: BuildsBackend::GithubActions,
            auto_offload_small_host: true,
            remote_builder_endpoint: String::new(),
            remote_registry_prefix: String::new(),
            registry_username: String::new(),
            registry_token: String::new(),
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
    pub ready: bool,
    pub status_label: String,
    pub status_badge_class: &'static str,
    pub has_registry_token: bool,
    pub error: Option<String>,
}

/// Loads persisted node-level Homebody Builds settings (or defaults if never saved).
pub async fn load_config(db: &PgPool) -> Result<HomebodyBuildsConfig> {
    let row = sqlx::query!(
        r#"
        SELECT backend, auto_offload_small_host, remote_builder_endpoint,
               remote_registry_prefix, registry_username, registry_token_encrypted, updated_at
          FROM homebody_builds_config
         WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        return Ok(HomebodyBuildsConfig::default());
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

    Ok(HomebodyBuildsConfig {
        backend: BuildsBackend::parse(&r.backend),
        auto_offload_small_host: r.auto_offload_small_host,
        remote_builder_endpoint: r.remote_builder_endpoint,
        remote_registry_prefix: r.remote_registry_prefix,
        registry_username: r.registry_username,
        registry_token,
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

    if input.backend == BuildsBackend::RemoteBuildkit {
        validate_remote_builder_endpoint(&endpoint)?;
        validate_registry_prefix(&registry_prefix)?;
    } else {
        if !endpoint.is_empty() {
            validate_remote_builder_endpoint(&endpoint)?;
        }
        if !registry_prefix.is_empty() {
            validate_registry_prefix(&registry_prefix)?;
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

    sqlx::query!(
        r#"
        INSERT INTO homebody_builds_config (
            id, backend, auto_offload_small_host, remote_builder_endpoint,
            remote_registry_prefix, registry_username, registry_token_encrypted, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, NOW())
        ON CONFLICT (id) DO UPDATE SET
            backend = EXCLUDED.backend,
            auto_offload_small_host = EXCLUDED.auto_offload_small_host,
            remote_builder_endpoint = EXCLUDED.remote_builder_endpoint,
            remote_registry_prefix = EXCLUDED.remote_registry_prefix,
            registry_username = EXCLUDED.registry_username,
            registry_token_encrypted = EXCLUDED.registry_token_encrypted,
            updated_at = NOW()
        "#,
        input.backend.as_str(),
        input.auto_offload_small_host,
        endpoint,
        registry_prefix,
        registry_username,
        encrypted_token,
    )
    .execute(db)
    .await?;

    load_config(db).await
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

/// Reads total host RAM in bytes (`/proc/meminfo`) to decide whether this node
/// benefits from automatic serverless build offloading.
pub fn host_total_ram_bytes() -> u64 {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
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
    let online_workers = workers.iter().filter(|w| w.is_online).count();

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
        ready,
        status_label,
        status_badge_class,
        has_registry_token,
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
        allowed_prefixes.push(format!("{prefix}/{}", service.slug));
    }

    if allowed_prefixes.is_empty() {
        return Err(
            "Service has no GitHub repository or configured Homebody Builds registry prefix."
                .to_string(),
        );
    }

    let lower = clean.to_ascii_lowercase();
    let matches_allowed = allowed_prefixes.iter().any(|repo_ref| {
        let repo_lower = repo_ref.to_ascii_lowercase();
        lower.starts_with(&format!("{repo_lower}:")) || lower.starts_with(&format!("{repo_lower}@"))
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
        run: |
          SHORT_SHA="${{GITHUB_SHA::12}}"
          TAG="${{{{ inputs.image_tag }}}}"
          if [ -z "$TAG" ]; then
            TAG="sha-$SHORT_SHA"
          fi
          PLAT="${{{{ inputs.platform }}}}"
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
/// Homebody Builds (either explicitly attached via the `homebody-builds` plugin
/// or automatically offloaded on a small host `< 2 GB RAM`).
pub async fn should_offload_build(
    db: &PgPool,
    service: &Service,
    plugin_attached: bool,
    config: &HomebodyBuildsConfig,
) -> bool {
    if !service.image.trim().is_empty() || service.git_repo.trim().is_empty() {
        return false;
    }
    if plugin_attached {
        return true;
    }
    if !config.auto_offload_small_host || !is_small_host() {
        return false;
    }
    if !service.git_repo.starts_with('/') && build_worker::has_online_worker(db).await {
        return true;
    }
    match config.backend {
        BuildsBackend::GithubActions => {
            parse_github_owner_repo(&service.git_repo).is_some()
                && source_picker::resolve_github_token(db).await.is_some()
        }
        BuildsBackend::RemoteBuildkit => {
            !config.remote_builder_endpoint.trim().is_empty()
                && !config.remote_registry_prefix.trim().is_empty()
        }
    }
}

/// Executes a serverless / remote Docker build and returns the built container
/// image reference (`hb-remote/...:<tag>`, `ghcr.io/...:<tag>`, or
/// `<registry>/<slug>:<tag>`) ready for `DockerDriver` to run and blue/green swap.
pub async fn run_offloaded_build(
    db: &PgPool,
    config: &HomebodyBuildsConfig,
    service: &Service,
    spec: &DeploySpec,
    log_tx: &Option<LogSender>,
) -> std::result::Result<(String, String), String> {
    let mut full_logs = String::new();
    let mut emit = |line: &str| {
        full_logs.push_str(line);
        full_logs.push('\n');
        send_log(log_tx, line);
    };

    let platform = detect_target_platform().await;

    // Prefer an online paired Build Machine first (fast, unlimited, zero registry
    // needed) unless the user explicitly selected Custom Remote BuildKit.
    if config.backend != BuildsBackend::RemoteBuildkit
        && !spec.git_repo.starts_with('/')
        && build_worker::has_online_worker(db).await
    {
        emit(&format!(
            "[homebody:builds] using online paired Build Machine (target_platform={platform})"
        ));
        let image = build_worker::run_paired_worker_build(
            db,
            service,
            spec,
            &platform,
            &mut full_logs,
            log_tx,
        )
        .await?;
        return Ok((image, full_logs));
    }

    emit(&format!(
        "[homebody:builds] serverless build enabled (backend={}, target_platform={platform})",
        config.backend.as_str()
    ));

    let image = match config.backend {
        BuildsBackend::GithubActions => {
            run_github_actions_build(db, service, spec, &platform, &mut full_logs, log_tx).await?
        }
        BuildsBackend::RemoteBuildkit => {
            run_remote_buildkit_build(config, service, spec, &platform, &mut full_logs, log_tx)
                .await?
        }
    };

    Ok((image, full_logs))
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

    let token = spec
        .env_vars
        .get("GITHUB_TOKEN")
        .or_else(|| spec.env_vars.get("GH_TOKEN"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(source_picker::cached_github_token)
        .or(source_picker::resolve_github_token(db).await)
        .ok_or_else(|| {
            let msg = "Not signed in to GitHub — sign in on /node → Homebody Builds or Settings → GitHub Account.".to_string();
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
            "[homebody:builds] dispatching serverless runner for {owner}/{repo}@{branch} -> {expected_image} ({platform})..."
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
                            "[homebody:builds] ✓ serverless build succeeded for '{}' — handing image '{expected_image}' to local Docker Engine",
                            service.slug
                        ),
                    );
                    return Ok(expected_image);
                } else {
                    let msg = format!(
                        "Serverless build {conclusion} on GitHub Actions — inspect run: {run_html_url}"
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

    let start_line = format!(
        "[homebody:builds] building on remote Docker/BuildKit ({endpoint}) -> {image} ({platform})..."
    );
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

    let done = format!("[homebody:builds] ✓ remote build pushed '{image}'");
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
}
